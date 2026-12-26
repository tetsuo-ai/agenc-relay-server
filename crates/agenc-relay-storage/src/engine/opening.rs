//! Opening a database: whether it is the right one, and whether its files fit together.

use std::sync::atomic::AtomicBool;

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, RollbackGuardRootKey, StorageDigest, StorageIntegrityContext,
    StorageIntegrityKeys, StorageMasterKey, derive_storage_integrity_keys,
};
use agenc_relay_types::{NetworkId, ServerId};

use super::directory::{EngineStateDirectory, ScratchGate};
use super::figures::RecoveredStorageState;
use super::limits::{
    EngineControl, MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS, StorageEngineLimits,
    StorageRuntimeLimits,
};
use super::steps::DeferredCleanup;
use super::{KEY_CHECK_KEY, STATE_META_KEY, StorageEngine};
use crate::redb_store::{HEADER_META_KEY, RESERVATION_META_KEY, RedbStore};
use crate::scratch::SCRATCH_TRANSACTION_ALLOWANCE;
use crate::scratch::ScratchAdmission as _;
use crate::{
    DatabaseHeader, InspectionStateDirectory, NonceReservationState, ROLLBACK_GUARD_BYTES,
    ReadPlan, ReadResult, RecoveryDisposition, RollbackGuard, SealedRecord, StateDirectory,
    StateMeta, StorageError, StoredKey, TableId, classify_recovery_state,
};

/// Secret-bearing startup inputs moved directly onto the storage thread.
pub struct StorageOpenConfig {
    /// Expected permanent network identity from validated configuration.
    pub expected_network_id: NetworkId,
    /// Expected permanent server identity from validated configuration.
    pub expected_server_id: ServerId,
    /// Validated state-directory authority and writer lock.
    pub state_directory: StateDirectory,
    /// Active external storage master key.
    pub storage_master_key: StorageMasterKey,
    /// Independently provisioned rollback-guard root.
    pub rollback_guard_root_key: RollbackGuardRootKey,
    /// Configured current login-index key.
    pub login_index_key: LoginIndexKey,
    /// Configured previous login-index key, present only during a transition.
    pub previous_login_index_key: Option<LoginIndexKey>,
    /// Final storage and filesystem limits.
    pub limits: StorageEngineLimits,
}

/// Secret-bearing inputs for one non-mutating stopped-daemon inspection.
pub struct StorageInspectionConfig {
    /// Expected permanent network identity from validated configuration.
    pub expected_network_id: NetworkId,
    /// Expected permanent server identity from validated configuration.
    pub expected_server_id: ServerId,
    /// Existing state directory opened without writer authority.
    pub state_directory: InspectionStateDirectory,
    /// Active external storage master key.
    pub storage_master_key: StorageMasterKey,
    /// Independently provisioned rollback-guard root.
    pub rollback_guard_root_key: RollbackGuardRootKey,
    /// Configured current login-index key.
    pub login_index_key: LoginIndexKey,
    /// Configured previous login-index key, present only during a transition.
    pub previous_login_index_key: Option<LoginIndexKey>,
    /// Final storage and filesystem limits.
    pub limits: StorageEngineLimits,
}

struct EngineOpenConfig {
    expected_network_id: NetworkId,
    expected_server_id: ServerId,
    state_directory: EngineStateDirectory,
    storage_master_key: StorageMasterKey,
    rollback_guard_root_key: RollbackGuardRootKey,
    login_index_key: LoginIndexKey,
    previous_login_index_key: Option<LoginIndexKey>,
    limits: StorageEngineLimits,
}

struct AuthenticatedOpenState {
    integrity_keys: StorageIntegrityKeys,
    header: DatabaseHeader,
    binding: DatabaseBinding,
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

/// Authenticates and reconstructs an existing database without taking writer
/// authority or changing persistent state.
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
    let context = StorageIntegrityContext::new(
        header.tbs().network_id,
        header.tbs().server_id,
        header.tbs().database_instance_id,
    );
    let integrity_keys = derive_storage_integrity_keys(&config.rollback_guard_root_key, context)?;
    let reservation = NonceReservationState::decode_and_verify(
        &require_meta(store, RESERVATION_META_KEY)?,
        &integrity_keys,
    )?;
    let guard = RollbackGuard::decode_and_verify(
        &config.state_directory.read_guard(ROLLBACK_GUARD_BYTES)?,
        &integrity_keys,
    )?;
    let binding = database_binding(&header);
    verify_key_check(store, &config.storage_master_key, binding, &header)?;
    let (state_meta, state_meta_record_id) = read_state_meta(
        store,
        &config.storage_master_key,
        binding,
        &header,
        &integrity_keys,
    )?;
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
        binding,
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

pub(super) fn database_binding(header: &DatabaseHeader) -> DatabaseBinding {
    DatabaseBinding::new(
        header.tbs().network_id,
        header.tbs().server_id,
        header.tbs().server_incarnation,
        header.tbs().database_instance_id,
    )
}

fn verify_key_check(
    store: &RedbStore,
    master_key: &StorageMasterKey,
    binding: DatabaseBinding,
    header: &DatabaseHeader,
) -> Result<(), StorageError> {
    let key = StoredKey::new(KEY_CHECK_KEY.to_vec())?;
    let encoded = store
        .read_record(TableId::KeyCheck, key.as_bytes())?
        .ok_or(StorageError::InvalidEncoding)?;
    let record = SealedRecord::decode(&encoded)?;
    if record.record_id()? != header.key_check_object_id() {
        return Err(StorageError::AuthenticationFailed);
    }
    let plaintext = record.open(
        master_key,
        binding,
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
    binding: DatabaseBinding,
    header: &DatabaseHeader,
    keys: &StorageIntegrityKeys,
) -> Result<(StateMeta, StorageDigest), StorageError> {
    let key = StoredKey::new(STATE_META_KEY.to_vec())?;
    let encoded = store
        .read_record(TableId::StateMeta, key.as_bytes())?
        .ok_or(StorageError::InvalidEncoding)?;
    let sealed = SealedRecord::decode(&encoded)?;
    let record_id = sealed.record_id()?;
    let plaintext = sealed.open(
        master_key,
        binding,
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
        Self::open_authenticated(EngineOpenConfig {
            expected_network_id: config.expected_network_id,
            expected_server_id: config.expected_server_id,
            state_directory: EngineStateDirectory::Writable(config.state_directory),
            storage_master_key: config.storage_master_key,
            rollback_guard_root_key: config.rollback_guard_root_key,
            login_index_key: config.login_index_key,
            previous_login_index_key: config.previous_login_index_key,
            limits: config.limits,
        })
    }

    pub(super) fn open_inspection(config: StorageInspectionConfig) -> Result<Self, StorageError> {
        let state_directory = EngineStateDirectory::Inspection(config.state_directory);
        // The scan of a closed database asks for this room too. A database that was not closed is
        // not scanned.
        ScratchGate {
            directory: &state_directory,
            fixed_reserve_bytes: config.limits.fixed_reserve_bytes,
            reserve_percent: config.limits.reserve_percent,
        }
        .admit_scratch(SCRATCH_TRANSACTION_ALLOWANCE)?;
        Self::open_authenticated(EngineOpenConfig {
            expected_network_id: config.expected_network_id,
            expected_server_id: config.expected_server_id,
            state_directory,
            storage_master_key: config.storage_master_key,
            rollback_guard_root_key: config.rollback_guard_root_key,
            login_index_key: config.login_index_key,
            previous_login_index_key: config.previous_login_index_key,
            limits: config.limits,
        })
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
            binding: authenticated.binding,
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
            verification_deferred: AtomicBool::new(false),
            cleanup: DeferredCleanup::default(),
            last_operation_charged_bytes: 0,
            close_handled: false,
        };
        if authenticated.disposition == RecoveryDisposition::InstallGuard
            && engine.state_directory.installs_repairable_guard()
        {
            engine.replace_guard()?;
        }
        engine.schedule_checkpoint();
        Ok(engine)
    }
}
