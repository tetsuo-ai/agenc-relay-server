//! Opening a database: whether it is the right one, and whether its files fit together.

use std::cell::Cell;

use agenc_relay_crypto::{
    LoginIndexKey, RollbackGuardRootKey, StorageDigest, StorageIntegrityKeys, StorageMasterKey,
};
use agenc_relay_types::{NetworkId, ServerId};

use super::StorageEngine;
use super::directory::EngineStateDirectory;
use super::figures::RecoveredStorageState;
use super::limits::{
    EngineControl, MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS, StorageEngineLimits,
    StorageRuntimeLimits,
};
use crate::redb_store::{HEADER_META_KEY, RESERVATION_META_KEY, RedbStore};
use crate::{
    DatabaseHeader, InspectionStateDirectory, KEY_CHECK_STORED_KEY, NonceReservationState,
    ROLLBACK_GUARD_BYTES, ReadPlan, ReadResult, RecoveryDisposition, RollbackGuard,
    STATE_META_STORED_KEY, SealedRecord, StateDirectory, StateMeta, StorageError, StoredKey,
    TableId, classify_recovery_state,
};

/// What the opening of a database needs. `D` is the directory, opened to write or only to read.
pub struct StorageOpenConfig<D = StateDirectory> {
    /// The network to which the database has to belong.
    pub expected_network_id: NetworkId,
    /// The server to which it has to belong.
    pub expected_server_id: ServerId,
    /// Where the database is.
    pub state_directory: D,
    /// The key that seals the records.
    pub storage_master_key: StorageMasterKey,
    /// The key behind those that authenticate the guard and the state.
    pub rollback_guard_root_key: RollbackGuardRootKey,
    /// The key of the login index.
    pub login_index_key: LoginIndexKey,
    /// The one before it, as long as there are logins under it.
    pub previous_login_index_key: Option<LoginIndexKey>,
    /// The limits of the database.
    pub limits: StorageEngineLimits,
}

/// What a look at the database of a stopped relay needs.
pub type StorageInspectionConfig = StorageOpenConfig<InspectionStateDirectory>;

type EngineOpenConfig = StorageOpenConfig<EngineStateDirectory>;

impl<D> StorageOpenConfig<D> {
    fn for_engine(self, directory: impl FnOnce(D) -> EngineStateDirectory) -> EngineOpenConfig {
        EngineOpenConfig {
            expected_network_id: self.expected_network_id,
            expected_server_id: self.expected_server_id,
            state_directory: directory(self.state_directory),
            storage_master_key: self.storage_master_key,
            rollback_guard_root_key: self.rollback_guard_root_key,
            login_index_key: self.login_index_key,
            previous_login_index_key: self.previous_login_index_key,
            limits: self.limits,
        }
    }
}

struct AuthenticatedOpenState {
    integrity_keys: StorageIntegrityKeys,
    header: DatabaseHeader,
    state_meta: StateMeta,
    state_meta_record_id: StorageDigest,
    reservation: NonceReservationState,
    disposition: RecoveryDisposition,
    retained_manifest_count: u64,
    retained_manifest_bytes: u64,
}

/// A database that was opened only to read it, after everything in it was checked.
pub struct InspectedStorage {
    pub(super) engine: StorageEngine,
    state: RecoveredStorageState,
}

impl InspectedStorage {
    /// Returns what the check has found.
    #[must_use]
    pub const fn state(&self) -> &RecoveredStorageState {
        &self.state
    }

    /// Reads rows as the owner of an open storage does.
    pub fn read(&self, plan: &ReadPlan) -> Result<ReadResult, StorageError> {
        self.engine.read(plan)
    }
}

/// Checks everything in the database of a stopped relay, as a start does, and changes nothing.
///
/// [`StorageError::DatabaseNotClosed`] means that the keys, the files and the free space are right,
/// and that the next start repairs the database before it reads it.
pub fn inspect_storage(config: StorageInspectionConfig) -> Result<InspectedStorage, StorageError> {
    let engine = StorageEngine::open_inspection(config)?;
    let state = engine.startup_scan()?;
    Ok(InspectedStorage { engine, state })
}

fn authenticate_open_state(
    config: &EngineOpenConfig,
    store: &RedbStore,
) -> Result<AuthenticatedOpenState, StorageError> {
    let header = DatabaseHeader::decode(&require_meta(store, HEADER_META_KEY)?)?;
    if header.tbs().schema_generation != crate::SCHEMA_GENERATION {
        return Err(StorageError::UnsupportedVersion);
    }
    if header.tbs().network_id != config.expected_network_id
        || header.tbs().server_id != config.expected_server_id
    {
        return Err(StorageError::AuthenticationFailed);
    }
    let integrity_keys = header
        .tbs()
        .integrity_keys(&config.rollback_guard_root_key)?;
    let reservation = NonceReservationState::decode_and_verify(
        &require_meta(store, RESERVATION_META_KEY)?,
        &integrity_keys,
    )?;
    let guard = RollbackGuard::decode_and_verify(
        &config.state_directory.read_guard(ROLLBACK_GUARD_BYTES)?,
        &integrity_keys,
    )?;
    verify_key_check(store, &config.storage_master_key, &header)?;
    let (state_meta, state_meta_record_id) =
        read_state_meta(store, &config.storage_master_key, &header, &integrity_keys)?;
    let disposition = classify_recovery_state(
        &header,
        &state_meta,
        state_meta_record_id,
        &reservation,
        &guard,
    )?;
    let (retained_manifest_count, retained_manifest_bytes) =
        read_retained_manifests(store, &state_meta)?;
    Ok(AuthenticatedOpenState {
        integrity_keys,
        header,
        state_meta,
        state_meta_record_id,
        reservation,
        disposition,
        retained_manifest_count,
        retained_manifest_bytes,
    })
}

fn validate_open_schema(config: &EngineOpenConfig) -> Result<(), StorageError> {
    let guard = RollbackGuard::decode_with_root(
        &config.state_directory.read_guard(ROLLBACK_GUARD_BYTES)?,
        &config.rollback_guard_root_key,
    )?;
    if guard.tbs().network_id != config.expected_network_id
        || guard.tbs().server_id != config.expected_server_id
    {
        return Err(StorageError::AuthenticationFailed);
    }
    if guard.tbs().schema_generation != crate::SCHEMA_GENERATION {
        return Err(StorageError::UnsupportedVersion);
    }
    Ok(())
}

/// Returns the number and the bytes of the manifests that the checkpoint has not replaced.
fn read_retained_manifests(
    store: &RedbStore,
    state_meta: &StateMeta,
) -> Result<(u64, u64), StorageError> {
    let state = state_meta.tbs();
    let manifests = store.manifest_usage(
        state.checkpoint_manifest_sequence,
        MAX_RETAINED_MANIFEST_BYTES,
    )?;
    let expected_manifest_count = state
        .manifest_sequence
        .checked_sub(state.checkpoint_manifest_sequence)
        .ok_or(StorageError::StaleState)?;
    if manifests.0 != expected_manifest_count || manifests.0 > MAX_RETAINED_MANIFESTS {
        return Err(StorageError::StaleState);
    }
    Ok(manifests)
}

fn require_meta(store: &RedbStore, key: &[u8]) -> Result<Vec<u8>, StorageError> {
    store.read_meta(key)?.ok_or(StorageError::InvalidEncoding)
}

fn verify_key_check(
    store: &RedbStore,
    master_key: &StorageMasterKey,
    header: &DatabaseHeader,
) -> Result<(), StorageError> {
    let key = StoredKey::new(KEY_CHECK_STORED_KEY.to_vec())?;
    let encoded = store
        .read_record(TableId::KeyCheck, key.as_bytes())?
        .ok_or(StorageError::InvalidEncoding)?;
    let record = SealedRecord::decode(&encoded)?;
    if record.record_id()? != header.key_check_object_id() {
        return Err(StorageError::AuthenticationFailed);
    }
    let plaintext = record.open(
        master_key,
        header.tbs().binding(),
        TableId::KeyCheck,
        1,
        header.tbs().storage_key_generation,
        &key,
    )?;
    if plaintext.expose_for_storage_codec() != header.tbs().key_check_plaintext()?.as_bytes() {
        return Err(StorageError::AuthenticationFailed);
    }
    Ok(())
}

fn read_state_meta(
    store: &RedbStore,
    master_key: &StorageMasterKey,
    header: &DatabaseHeader,
    keys: &StorageIntegrityKeys,
) -> Result<(StateMeta, StorageDigest), StorageError> {
    let key = StoredKey::new(STATE_META_STORED_KEY.to_vec())?;
    let encoded = store
        .read_record(TableId::StateMeta, key.as_bytes())?
        .ok_or(StorageError::InvalidEncoding)?;
    let sealed = SealedRecord::decode(&encoded)?;
    let record_id = sealed.record_id()?;
    let plaintext = sealed.open(
        master_key,
        header.tbs().binding(),
        TableId::StateMeta,
        1,
        header.tbs().storage_key_generation,
        &key,
    )?;
    let state_meta = StateMeta::decode_and_verify(
        plaintext.expose_for_storage_codec(),
        header.complete_hash()?,
        keys,
    )?;
    Ok((state_meta, record_id))
}

impl StorageEngine {
    pub(crate) fn open(config: StorageOpenConfig) -> Result<Self, StorageError> {
        Self::open_authenticated(config.for_engine(EngineStateDirectory::Writable))
    }

    pub(super) fn open_inspection(config: StorageInspectionConfig) -> Result<Self, StorageError> {
        let config = config.for_engine(EngineStateDirectory::Inspection);
        // The scan of a closed database asks for this room too. A database that was not closed is
        // not scanned.
        config
            .state_directory
            .capacity(&config.limits)?
            .require_growth()?;
        Self::open_authenticated(config)
    }

    fn open_authenticated(config: EngineOpenConfig) -> Result<Self, StorageError> {
        let limits = config.limits.validate()?;
        let control = EngineControl::new(StorageRuntimeLimits::from_engine(limits)?);
        validate_open_schema(&config)?;
        let store = config.state_directory.open_store(limits.redb_cache_bytes)?;
        let authenticated = authenticate_open_state(&config, &store)?;
        let mut engine = Self {
            store,
            state_directory: config.state_directory,
            master_key: config.storage_master_key,
            guard_root_key: config.rollback_guard_root_key,
            login_index_key: config.login_index_key,
            previous_login_index_key: config.previous_login_index_key,
            integrity_keys: authenticated.integrity_keys,
            header: authenticated.header,
            state_meta: authenticated.state_meta,
            state_meta_record_id: authenticated.state_meta_record_id,
            nonces_drawn: authenticated.reservation.tbs().nonces_reserved,
            reservation: authenticated.reservation,
            steps_since_guard: 0,
            limits,
            control,
            retained_manifest_count: authenticated.retained_manifest_count,
            retained_manifest_bytes: authenticated.retained_manifest_bytes,
            replaced_manifests_left: true,
            checkpoint_due_at: (0, 0),
            checkpoint_job: None,
            backup_job: None,
            verification_deferred: Cell::new(false),
            // The last run may have left freed pages.
            operations_before_cleanup: 0,
            close_handled: false,
            #[cfg(test)]
            allowance_left: None,
            #[cfg(test)]
            collected_pages: 0,
        };
        if authenticated.disposition == RecoveryDisposition::InstallGuard
            && engine.state_directory.writable().is_ok()
        {
            engine.replace_guard()?;
        }
        engine.schedule_checkpoint();
        Ok(engine)
    }
}
