//! Opens the storage and brings back the state of the last run.

use agenc_relay_admin::{MaintenanceAuditScope, RelayIdentity};
use agenc_relay_config::{
    Config, DEFAULT_REDB_CACHE_BYTES, SecretSet, TrustedKey, load_audit_trust_manifest,
    load_backup_trust_manifest,
};
use agenc_relay_crypto::OsEntropy;
use agenc_relay_storage::history_records::parse_history_key;
use agenc_relay_storage::{
    BackupTrustKey, InspectedStorage, StateDirectory, StorageEngineLimits, StorageError,
    StorageLimitWriter, StorageOpenConfig, StorageOwner, TableId,
};
use agenc_relay_types::{EntropySource as _, MonotonicClock as _, TransactionId, WallClock as _};

use super::prepare::{memory_budget, require_trusted_signers};
use super::{DaemonError, ReconstructionSurface};
use crate::admin::{AuditAuthority, check_stored_log};
use crate::budget::MemoryBudget;
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::state_core::durable::{AccountingCeilings, KeyDeriver};
use crate::state_core::history;
use crate::state_core::reconstruct::{Reconstruction, reconstruct, scan_table};
use crate::sync::Arc;
use crate::{RuntimeError, StateCoreSeed};

/// The open storage with everything that was read from it.
pub(super) struct LiveStorage {
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) owner: StorageOwner,
    pub(super) limit_writer: StorageLimitWriter,
    pub(super) seed: StateCoreSeed,
    pub(super) keys: KeyDeriver,
    pub(super) reconstruction: Reconstruction,
    pub(super) audit: AuditAuthority,
    pub(super) backup_trust: Vec<BackupTrustKey>,
}

impl LiveStorage {
    pub(super) fn open(
        config: &Config,
        secrets: &SecretSet,
        process_clock: SystemMonotonicClock,
    ) -> Result<Self, DaemonError> {
        require_trusted_signers(config, secrets)?;
        let state_directory = StateDirectory::open(&config.storage.state_dir)?;
        Self::open_in(state_directory, config, secrets, process_clock)
    }

    /// Opens the storage in its directory, which nobody else uses.
    pub(super) fn open_in(
        state_directory: StateDirectory,
        config: &Config,
        secrets: &SecretSet,
        process_clock: SystemMonotonicClock,
    ) -> Result<Self, DaemonError> {
        let mut owner = StorageOwner::start(storage_open_config(config, secrets, state_directory))?;
        let limit_writer = owner.take_limit_writer()?;
        let seed = StateCoreSeed::from_storage(&owner)?;
        let storage = seed.storage();
        let key_deriver = || {
            KeyDeriver::new(
                secrets.storage_master(),
                storage.database_binding(),
                storage.storage_key_generation(),
            )
        };
        let keys = key_deriver()?;
        let now = SystemWallClock
            .utc_now()
            .map_err(|_| DaemonError::Runtime(RuntimeError::InvalidValue))?;
        let budget = memory_budget(config)?;
        let reconstruction = reconstruct(&seed, &owner.port(), &keys, process_clock.now(), now)
            .map_err(|error| {
                DaemonError::Reconstruction(ReconstructionSurface::DurableState, error)
            })?;
        let audit = AuditAuthority::reconstruct(
            MaintenanceAuditScope {
                relay: relay_identity(config),
                database_instance_id: storage.database_binding().database_instance_id(),
                server_incarnation: storage.database_binding().server_incarnation(),
                recovery_epoch: storage.recovery_epoch(),
            },
            secrets.audit_signing(),
            &trusted_audit_keys(config)?,
            owner.port(),
            key_deriver()?,
        )
        .map_err(|error| DaemonError::Reconstruction(ReconstructionSurface::AuditLog, error))?;
        let backup_trust = &config.storage.backup_trust_manifest_file;
        let backup_trust = load_backup_trust_manifest(backup_trust)
            .map_err(|error| DaemonError::File(backup_trust.clone(), error))?
            .iter()
            .map(|key| {
                BackupTrustKey::new(key.public_key.fingerprint(), key.not_before, key.not_after)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            budget,
            owner,
            limit_writer,
            seed,
            keys,
            reconstruction,
            audit,
            backup_trust,
        })
    }
}

/// Requires room in the memory for the messages that the channels of a stopped relay keep.
pub(crate) fn check_history(
    config: &Config,
    storage: &InspectedStorage,
) -> Result<(), DaemonError> {
    let mut messages = 0_u64;
    scan_table(storage, TableId::History, |key, _row| {
        // The channel has a row too. Its number is zero.
        let (_channel, number) = parse_history_key(&key)?;
        messages = messages.saturating_add(u64::from(number != 0));
        Ok(())
    })?;
    if history::has_room(messages, memory_budget(config)?.capacity()) {
        Ok(())
    } else {
        Err(DaemonError::HistoryMemory)
    }
}

/// Reads what a start of a stopped relay needs to know about its encrypted conversations. The
/// storage does not look into this table by itself.
pub(crate) fn check_conversations(storage: &InspectedStorage) -> Result<(), DaemonError> {
    scan_table(storage, TableId::ConversationState, |_key, _row| Ok(()))
        .map_err(|error| DaemonError::Reconstruction(ReconstructionSurface::DurableState, error))
}

/// Checks the audit log of a stopped relay, as a start does.
pub(crate) fn check_audit_log(
    config: &Config,
    secrets: &SecretSet,
    storage: InspectedStorage,
) -> Result<(), DaemonError> {
    let trusted = trusted_audit_keys(config)?;
    let state = storage.state();
    let keys = KeyDeriver::new(
        secrets.storage_master(),
        state.database_binding(),
        state.storage_key_generation(),
    )?;
    check_stored_log(relay_identity(config), &trusted, storage, keys)
        .map_err(|error| DaemonError::Reconstruction(ReconstructionSurface::AuditLog, error))
}

const fn relay_identity(config: &Config) -> RelayIdentity {
    RelayIdentity {
        network_id: config.network.network_id,
        server_id: config.server.server_id,
    }
}

fn trusted_audit_keys(config: &Config) -> Result<Vec<TrustedKey>, DaemonError> {
    let file = &config.moderation.audit_trust_manifest_file;
    load_audit_trust_manifest(file).map_err(|error| DaemonError::File(file.clone(), error))
}

/// How large the database and a backup may become.
pub(super) const fn accounting_ceilings(config: &Config) -> AccountingCeilings {
    AccountingCeilings {
        database_max_bytes: config.storage.database_max_bytes,
        backup_max_bytes: config.storage.backup_max_bytes,
    }
}

fn storage_open_config(
    config: &Config,
    secrets: &SecretSet,
    state_directory: StateDirectory,
) -> StorageOpenConfig {
    StorageOpenConfig {
        expected_network_id: config.network.network_id,
        expected_server_id: config.server.server_id,
        state_directory,
        storage_master_key: secrets.storage_master(),
        rollback_guard_root_key: secrets.rollback_guard_root(),
        login_index_key: secrets.login_index(),
        previous_login_index_key: secrets.login_index_previous(),
        limits: storage_engine_limits(config),
    }
}

/// The limits that `[storage]` sets for the database.
pub(crate) const fn storage_engine_limits(config: &Config) -> StorageEngineLimits {
    let storage = &config.storage;
    StorageEngineLimits {
        redb_cache_bytes: DEFAULT_REDB_CACHE_BYTES,
        fixed_reserve_bytes: storage.disk_reserve_bytes,
        reserve_percent: storage.disk_reserve_percent,
        database_max_bytes: storage.database_max_bytes,
        backup_max_bytes: storage.backup_max_bytes,
        integrity_checkpoint_manifests: storage.integrity_checkpoint_manifests,
    }
}

pub(super) fn startup_transaction_id() -> Result<TransactionId, DaemonError> {
    let mut bytes = [0_u8; 16];
    OsEntropy
        .fill_exact(&mut bytes)
        .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
    Ok(TransactionId::from_bytes(bytes))
}
