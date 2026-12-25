//! Authenticated storage transaction state machine owned by one blocking thread.

pub(crate) mod backup_job;
mod checkpoint_job;

use std::fs::File;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, OpenedStoragePlaintext, OsEntropy, RollbackGuardRootKey,
    StorageDigest, StorageIntegrityContext, StorageIntegrityKeys, StorageMasterKey,
    derive_storage_integrity_keys,
};
use agenc_relay_types::{NetworkId, RecoveryEpoch, ServerId, TransactionId};
use redb::AllocationAllowance;
use subtle::ConstantTimeEq as _;

use crate::bounded::{MaintenanceOutcome, OperationAllowance};
use crate::construction::StorageOperation;
use crate::mutation::{ReadPlanKind, StoredBytes};
use crate::records::hashed_row_key;
use crate::redb_store::{
    BulkChange, HEADER_META_KEY, RESERVATION_META_KEY, RecoveryScratch, RedbCommitFailure,
    RedbStore, RedbWrite, ReferenceScratch,
};
use crate::scratch::{
    SCRATCH_TRANSACTION_ALLOWANCE, ScratchAdmission, ScratchLocation, ScratchUsage,
};
use crate::{
    BACKUP_FIXED_STREAM_BYTES, BULK_RECORD_SCHEMA, CommitOutcome, CommitReceipt, CommittedRecord,
    DatabaseHeader, ExistingRecord, FilesystemCapacity, InspectionStateDirectory,
    IntegrityCheckpoint, IntegrityManifest, IntegrityManifestTbs, IntegrityRecordMutation,
    IntegrityRecordVersion, LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValueKind,
    MAX_NONCE_DRAWS, NonceReservationState, NonceReservationTbs, ROLLBACK_GUARD_BYTES, ReadPlan,
    ReadRecord, ReadResult, RecordMutation, RecordReference, RecoveryDisposition, RollbackGuard,
    RollbackGuardTbs, SealedRecord, StateDirectory, StateMeta, StateMetaTbs,
    StorageAccountingLimits, StorageError, StorageFaultBoundary, StorageFaultInjector,
    StorageFaultSite, StorageMutationBatch, StorageMutationHead, StorageSealContext, StoredKey,
    TableId, classify_recovery_state, logical_meta_charge, logical_record_charge,
};

const KEY_CHECK_KEY: &[u8] = b"agenc-chat/key-check/v1";
const STATE_META_KEY: &[u8] = b"agenc-chat/state-meta/v1";
const MAX_RETAINED_MANIFESTS: u64 = 1_000_000;
const MAX_RETAINED_MANIFEST_BYTES: u64 = 4_294_967_296;
const MIN_STORAGE_BYTES: u64 = 1_073_741_824;
const MAX_STORAGE_BYTES: u64 = 1_099_511_627_776;
const MIN_FIXED_RESERVE_BYTES: u64 = 67_108_864;
const MIN_CHECKPOINT_MANIFESTS: u64 = 10_000;
/// Nonces that one step reserves. The step costs four disk syncs of its own, so it covers
/// thousands of small batches. What is left of a block when the database is closed or the process
/// dies is never used; the supply of 2^40 nonces still lasts for 16 million starts.
const NONCE_BLOCK: u64 = 65_536;
/// Length prefix the backup stream adds ahead of every logical record charge.
const BACKUP_RECORD_LENGTH_PREFIX_BYTES: u64 = 8;

/// Bounded state reconstructed before the storage owner accepts requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveredStorageState {
    table_record_counts: [u64; TableId::ALL.len()],
    state_generation: u64,
    storage_commit_sequence: u64,
    manifest_sequence: u64,
    logical_database_bytes: u64,
    bulk_database_bytes: u64,
    backup_stream_bytes: u64,
    database_binding: DatabaseBinding,
    storage_key_generation: u32,
    recovery_epoch: RecoveryEpoch,
    restored_backup_time: Option<u64>,
    capacity: FilesystemCapacity,
    database_repaired: bool,
    verification_scratch: ScratchUsage,
    reference_scratch: ScratchUsage,
}

/// One coherent, input-free storage-owner sample for authenticated
/// administrative statistics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageStatistics {
    logical_database_bytes: u64,
    bulk_database_bytes: u64,
    database_file_bytes: u64,
    database_max_bytes: u64,
    backup_stream_bytes: u64,
    backup_max_bytes: u64,
    state_generation: u64,
    manifest_sequence: u64,
    storage_commit_sequence: u64,
    nonces_reserved: u64,
    checkpoint_manifest_sequence: u64,
    filesystem_available_bytes: u64,
    filesystem_reserve_bytes: u64,
    pending_storage_constructions: u64,
    last_operation_charged_bytes: u64,
    deferred_cleanup_pending: bool,
    reclaimed_pages_since_open: u64,
}

impl StorageStatistics {
    /// Returns the exact committed logical database charge.
    #[must_use]
    pub const fn logical_database_bytes(self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows, which share the database limit with the logical
    /// charge.
    #[must_use]
    pub const fn bulk_database_bytes(self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the exact encoded backup-stream length.
    #[must_use]
    pub const fn backup_stream_bytes(self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns the fresh filesystem-availability sample.
    #[must_use]
    pub const fn filesystem_available_bytes(self) -> u64 {
        self.filesystem_available_bytes
    }

    /// Returns the effective filesystem reserve.
    #[must_use]
    pub const fn filesystem_reserve_bytes(self) -> u64 {
        self.filesystem_reserve_bytes
    }

    /// Returns the bytes the last completed durable operation charged against its physical
    /// growth allowance `G`: its guard headroom and every redb allocation of its transactions.
    #[must_use]
    pub const fn last_operation_charged_bytes(self) -> u64 {
        self.last_operation_charged_bytes
    }

    /// Reports whether freed-page records eligible for reclaiming may remain: true from the
    /// open until a deferred cleanup proves that nothing eligible is left, and true again after
    /// a cleanup was refused or stopped at its record bound. Records a live reader still needs
    /// are not eligible; they are reclaimed by the first cleanup after the reader releases.
    #[must_use]
    pub const fn deferred_cleanup_pending(self) -> bool {
        self.deferred_cleanup_pending
    }

    /// Returns the pages the deferred cleanups of this open returned to the allocator.
    #[must_use]
    pub const fn reclaimed_pages_since_open(self) -> u64 {
        self.reclaimed_pages_since_open
    }

    /// Returns values in the normative `STATS STORAGE` field order.
    #[must_use]
    pub const fn values(self) -> [u64; 14] {
        [
            self.logical_database_bytes,
            self.bulk_database_bytes,
            self.database_file_bytes,
            self.database_max_bytes,
            self.backup_stream_bytes,
            self.backup_max_bytes,
            self.state_generation,
            self.manifest_sequence,
            self.storage_commit_sequence,
            self.nonces_reserved,
            self.checkpoint_manifest_sequence,
            self.filesystem_available_bytes,
            self.filesystem_reserve_bytes,
            self.pending_storage_constructions,
        ]
    }
}

/// Exact counters committed by one installed integrity checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointReceipt {
    /// Manifest sequence covered by the immutable checkpoint cut.
    pub cut_manifest_sequence: u64,
    /// Manifest sequence present when the checkpoint was installed.
    pub installation_manifest_sequence: u64,
    /// Resulting authenticated storage commit sequence.
    pub storage_commit_sequence: u64,
    /// Unchanged logical state generation at installation.
    pub state_generation: u64,
    /// Resulting exact logical database charge.
    pub logical_database_bytes: u64,
    /// Resulting exact encoded backup-stream length.
    pub backup_stream_bytes: u64,
    /// Complete committed rollback-guard hash.
    pub rollback_guard_hash: StorageDigest,
}

/// Closed result of one explicit integrity-checkpoint request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointOutcome {
    /// The active checkpoint already covers the current manifest head.
    NotNeeded,
    /// The checkpoint transaction and committed guard are durable.
    Installed(CheckpointReceipt),
    /// The irreversible checkpoint transaction was proven not to have begun.
    Rejected(StorageError),
    /// Persistence may have occurred and startup reconciliation is required.
    Indeterminate,
}

impl RecoveredStorageState {
    /// Returns the exact committed logical database charge.
    #[must_use]
    pub const fn logical_database_bytes(&self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows.
    #[must_use]
    pub const fn bulk_database_bytes(&self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the exact committed backup stream length.
    #[must_use]
    pub const fn backup_stream_bytes(&self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns the immutable record-encryption binding of the open database.
    #[must_use]
    pub const fn database_binding(&self) -> DatabaseBinding {
        self.database_binding
    }

    /// Returns the current record-key generation of the open database.
    #[must_use]
    pub const fn storage_key_generation(&self) -> u32 {
        self.storage_key_generation
    }

    /// Returns the authenticated recovery epoch advertised during onboarding.
    #[must_use]
    pub const fn recovery_epoch(&self) -> RecoveryEpoch {
        self.recovery_epoch
    }

    /// Returns when the backup was made from which this database was restored, in Unix seconds.
    #[must_use]
    pub const fn restored_backup_time(&self) -> Option<u64> {
        self.restored_backup_time
    }

    /// Reports whether this open had to repair the database's allocator state, which a close
    /// that persisted it within its allowance makes unnecessary and a refused or interrupted
    /// close leaves to the open, exactly as a crash does.
    #[must_use]
    pub const fn database_repaired(&self) -> bool {
        self.database_repaired
    }

    /// Returns the exact row count reconstructed for one numbered table. The rows of bulk tables
    /// are not counted.
    #[must_use]
    pub fn table_record_count(&self, table: TableId) -> u64 {
        self.table_record_counts
            .get(usize::from(table.as_u16()))
            .copied()
            .unwrap_or(0)
    }

    /// Returns the durable logical state generation.
    #[must_use]
    pub const fn state_generation(&self) -> u64 {
        self.state_generation
    }

    /// Returns the durable storage commit sequence.
    #[must_use]
    pub const fn storage_commit_sequence(&self) -> u64 {
        self.storage_commit_sequence
    }

    /// Returns the durable integrity-manifest sequence.
    #[must_use]
    pub const fn manifest_sequence(&self) -> u64 {
        self.manifest_sequence
    }

    /// Returns the startup filesystem capacity sample.
    #[must_use]
    pub const fn capacity(&self) -> FilesystemCapacity {
        self.capacity
    }

    /// Returns the metered scratch of the startup integrity reconstruction.
    #[must_use]
    pub const fn verification_scratch(&self) -> ScratchUsage {
        self.verification_scratch
    }

    /// Returns the metered scratch of the startup reference validation.
    #[must_use]
    pub const fn reference_scratch(&self) -> ScratchUsage {
        self.reference_scratch
    }
}

/// Runtime limits enforced at the final durable storage boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageEngineLimits {
    /// redb cache allocation in bytes.
    pub redb_cache_bytes: usize,
    /// Fixed free-space reserve.
    pub fixed_reserve_bytes: u64,
    /// Percentage free-space reserve.
    pub reserve_percent: u8,
    /// Logical database maximum.
    pub database_max_bytes: u64,
    /// Exact backup-stream maximum.
    pub backup_max_bytes: u64,
    /// Soft manifest count that starts a checkpoint scan.
    pub integrity_checkpoint_manifests: u64,
}

/// The storage ceilings that may change at a StateCore reload safe point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageRuntimeLimits {
    database_max_bytes: u64,
    backup_max_bytes: u64,
    integrity_checkpoint_manifests: u64,
}

impl StorageRuntimeLimits {
    /// Validates one coherent live storage-limit view.
    pub const fn new(
        database_max_bytes: u64,
        backup_max_bytes: u64,
        integrity_checkpoint_manifests: u64,
    ) -> Result<Self, StorageError> {
        let candidate = Self {
            database_max_bytes,
            backup_max_bytes,
            integrity_checkpoint_manifests,
        };
        if candidate.database_max_bytes < MIN_STORAGE_BYTES
            || candidate.database_max_bytes > MAX_STORAGE_BYTES
            || candidate.backup_max_bytes < MIN_STORAGE_BYTES
            || candidate.backup_max_bytes > MAX_STORAGE_BYTES
            || candidate.database_max_bytes > candidate.backup_max_bytes
            || candidate.integrity_checkpoint_manifests < MIN_CHECKPOINT_MANIFESTS
            || candidate.integrity_checkpoint_manifests > MAX_RETAINED_MANIFESTS
        {
            return Err(StorageError::LimitExceeded);
        }
        Ok(candidate)
    }

    pub(crate) const fn from_engine(limits: StorageEngineLimits) -> Result<Self, StorageError> {
        Self::new(
            limits.database_max_bytes,
            limits.backup_max_bytes,
            limits.integrity_checkpoint_manifests,
        )
    }

    const fn install_into(self, limits: &mut StorageEngineLimits) {
        limits.database_max_bytes = self.database_max_bytes;
        limits.backup_max_bytes = self.backup_max_bytes;
        limits.integrity_checkpoint_manifests = self.integrity_checkpoint_manifests;
    }

    /// Returns the logical database ceiling.
    #[must_use]
    pub const fn database_max_bytes(self) -> u64 {
        self.database_max_bytes
    }

    /// Returns the exact backup-stream ceiling.
    #[must_use]
    pub const fn backup_max_bytes(self) -> u64 {
        self.backup_max_bytes
    }

    /// Returns the retained-manifest checkpoint target.
    #[must_use]
    pub const fn integrity_checkpoint_manifests(self) -> u64 {
        self.integrity_checkpoint_manifests
    }
}

#[derive(Clone, Copy)]
struct StorageLimitReservation {
    token: TransactionId,
    previous: StorageRuntimeLimits,
}

/// What the storage owner last said about its database.
#[derive(Clone, Copy)]
struct StorageFacts {
    stored: StoredBytes,
    /// Whether the scan of a checkpoint has ended, so that it can be installed.
    checkpoint_ready: bool,
}

struct StorageLimitState {
    current: StorageRuntimeLimits,
    facts: Option<StorageFacts>,
    checkpoint_active: bool,
    poisoned: bool,
    limit_change_pending: bool,
    reservation: Option<StorageLimitReservation>,
}

#[derive(Clone)]
pub(crate) struct StorageLimitReader {
    state: Arc<Mutex<StorageLimitState>>,
}

#[derive(Clone)]
pub(crate) struct StorageLimitCell {
    state: Arc<Mutex<StorageLimitState>>,
}

pub(crate) fn storage_limit_pair(
    initial: StorageRuntimeLimits,
) -> (StorageLimitCell, StorageLimitReader) {
    let state = Arc::new(Mutex::new(StorageLimitState {
        current: initial,
        facts: None,
        checkpoint_active: false,
        poisoned: false,
        limit_change_pending: false,
        reservation: None,
    }));
    (
        StorageLimitCell {
            state: Arc::clone(&state),
        },
        StorageLimitReader { state },
    )
}

fn recover_limit_lock(limits: &Mutex<StorageLimitState>) -> MutexGuard<'_, StorageLimitState> {
    match limits.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl StorageLimitCell {
    pub(crate) fn activate(
        &self,
        candidate: StorageRuntimeLimits,
    ) -> Result<StorageRuntimeLimits, StorageError> {
        let mut state = recover_limit_lock(&self.state);
        validate_limit_activation(&state, candidate)?;
        let previous = state.current;
        state.current = candidate;
        state.limit_change_pending = true;
        Ok(previous)
    }

    pub(crate) fn reserve(
        &self,
        token: TransactionId,
        candidate: StorageRuntimeLimits,
    ) -> Result<(), StorageError> {
        let mut state = recover_limit_lock(&self.state);
        validate_limit_activation(&state, candidate)?;
        let previous = state.current;
        state.current = candidate;
        state.limit_change_pending = true;
        state.reservation = Some(StorageLimitReservation { token, previous });
        Ok(())
    }

    pub(crate) fn finalize(&self, token: TransactionId) -> Result<(), StorageError> {
        let mut state = recover_limit_lock(&self.state);
        if state.poisoned {
            return Err(StorageError::Unavailable);
        }
        let Some(reservation) = state.reservation else {
            return Err(StorageError::StaleState);
        };
        if reservation.token != token {
            return Err(StorageError::StaleState);
        }
        state.reservation = None;
        state.limit_change_pending = true;
        Ok(())
    }

    pub(crate) fn rollback(&self, token: TransactionId) -> Result<(), StorageError> {
        let mut state = recover_limit_lock(&self.state);
        if state.poisoned {
            return Err(StorageError::Unavailable);
        }
        let Some(reservation) = state.reservation else {
            return Err(StorageError::StaleState);
        };
        if reservation.token != token {
            return Err(StorageError::StaleState);
        }
        state.current = reservation.previous;
        state.reservation = None;
        state.limit_change_pending = true;
        Ok(())
    }

    pub(crate) fn restore_unreserved(&self, previous: StorageRuntimeLimits) {
        let mut state = recover_limit_lock(&self.state);
        if state.reservation.is_none() {
            state.current = previous;
            state.limit_change_pending = true;
        }
    }

    pub(crate) fn checkpoint_ready(&self) -> Result<bool, StorageError> {
        let state = recover_limit_lock(&self.state);
        if state.poisoned {
            return Err(StorageError::Unavailable);
        }
        Ok(state.facts()?.checkpoint_ready)
    }
}

impl StorageLimitState {
    fn facts(&self) -> Result<StorageFacts, StorageError> {
        self.facts.ok_or(StorageError::Unavailable)
    }
}

/// Checks that the limits may change to `candidate` now. None is lowered below what there is. One
/// that stays may already be below that, since a start accepts it.
fn validate_limit_activation(
    state: &StorageLimitState,
    candidate: StorageRuntimeLimits,
) -> Result<(), StorageError> {
    if state.poisoned {
        return Err(StorageError::Unavailable);
    }
    if state.reservation.is_some() || state.checkpoint_active {
        return Err(StorageError::QueueFull);
    }
    let stored = state.facts()?.stored;
    let is_too_low =
        |current: u64, candidate: u64, stored: u64| candidate < current && candidate < stored;
    if is_too_low(
        state.current.database_max_bytes,
        candidate.database_max_bytes,
        stored.database,
    ) || is_too_low(
        state.current.backup_max_bytes,
        candidate.backup_max_bytes,
        stored.backup,
    ) {
        return Err(StorageError::LimitExceeded);
    }
    Ok(())
}

impl StorageLimitReader {
    fn load(&self) -> StorageRuntimeLimits {
        recover_limit_lock(&self.state).current
    }

    fn begin_checkpoint(&self) -> Result<(), StorageError> {
        let mut state = recover_limit_lock(&self.state);
        if state.poisoned {
            return Err(StorageError::Unavailable);
        }
        if state.reservation.is_some() || state.checkpoint_active {
            return Err(StorageError::QueueFull);
        }
        state.checkpoint_active = true;
        Ok(())
    }

    fn publish_facts(&self, facts: StorageFacts) {
        recover_limit_lock(&self.state).facts = Some(facts);
    }

    fn finish_checkpoint(&self) {
        recover_limit_lock(&self.state).checkpoint_active = false;
    }

    fn poison_checkpoint(&self) {
        let mut state = recover_limit_lock(&self.state);
        state.poisoned = true;
        state.limit_change_pending = false;
    }

    fn take_limit_change(&self) -> bool {
        let mut state = recover_limit_lock(&self.state);
        let pending = state.limit_change_pending;
        state.limit_change_pending = false;
        pending
    }
}

impl StorageEngineLimits {
    /// Validates every storage limit against its supported range.
    pub const fn validate(self) -> Result<Self, StorageError> {
        if !storage_limits_are_valid(self)
            || !reserve_limits_are_valid(self)
            || !checkpoint_limit_is_valid(self)
        {
            return Err(StorageError::LimitExceeded);
        }
        Ok(self)
    }
}

const fn storage_limits_are_valid(limits: StorageEngineLimits) -> bool {
    limits.redb_cache_bytes != 0
        && limits.database_max_bytes >= MIN_STORAGE_BYTES
        && limits.database_max_bytes <= MAX_STORAGE_BYTES
        && limits.backup_max_bytes >= MIN_STORAGE_BYTES
        && limits.backup_max_bytes <= MAX_STORAGE_BYTES
        && limits.database_max_bytes <= limits.backup_max_bytes
}

const fn reserve_limits_are_valid(limits: StorageEngineLimits) -> bool {
    limits.fixed_reserve_bytes >= MIN_FIXED_RESERVE_BYTES
        && limits.fixed_reserve_bytes <= MAX_STORAGE_BYTES
        && limits.reserve_percent != 0
        && limits.reserve_percent <= 25
}

const fn checkpoint_limit_is_valid(limits: StorageEngineLimits) -> bool {
    limits.integrity_checkpoint_manifests >= MIN_CHECKPOINT_MANIFESTS
        && limits.integrity_checkpoint_manifests <= MAX_RETAINED_MANIFESTS
}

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
    guard: RollbackGuard,
    retained_manifest_count: u64,
    retained_manifest_bytes: u64,
}

enum EngineStateDirectory {
    Writable(StateDirectory),
    Inspection(InspectionStateDirectory),
}

impl EngineStateDirectory {
    fn open_store(&self, cache_bytes: usize) -> Result<RedbStore, StorageError> {
        match self {
            Self::Writable(directory) => RedbStore::open_with_faults(
                directory.open_database_file()?,
                cache_bytes,
                directory.faults(),
            ),
            Self::Inspection(directory) => {
                RedbStore::open_read_only(&directory.database_descriptor_path(), cache_bytes)
            }
        }
    }

    fn open_database_file(&self) -> Result<File, StorageError> {
        match self {
            Self::Writable(directory) => directory.open_database_file(),
            Self::Inspection(directory) => directory.open_database_file(),
        }
    }

    fn faults(&self) -> StorageFaultInjector {
        match self {
            Self::Writable(directory) => directory.faults(),
            Self::Inspection(_) => StorageFaultInjector::disabled(),
        }
    }

    fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        match self {
            Self::Writable(directory) => directory.read_guard(expected_bytes),
            Self::Inspection(directory) => directory.read_guard(expected_bytes),
        }
    }

    fn replace_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        match self {
            Self::Writable(directory) => directory.replace_guard(bytes),
            Self::Inspection(_) => Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::PermissionRejected,
            )),
        }
    }

    fn capacity(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        match self {
            Self::Writable(directory) => directory.capacity(fixed_reserve_bytes, reserve_percent),
            Self::Inspection(directory) => directory.capacity(fixed_reserve_bytes, reserve_percent),
        }
    }

    fn pending_construction(&self) -> Result<u64, StorageError> {
        match self {
            Self::Writable(directory) => directory.pending_construction(),
            Self::Inspection(directory) => directory.pending_construction(),
        }
    }

    /// The fundamental block size of the state filesystem, the granularity at which the
    /// guard temporaries and the database file grow.
    fn block_size(&self) -> u64 {
        match self {
            Self::Writable(directory) => directory.block_size(),
            Self::Inspection(directory) => directory.block_size(),
        }
    }

    fn admit_transaction(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        match self {
            Self::Writable(directory) => {
                directory.admit_transaction(fixed_reserve_bytes, reserve_percent)
            }
            Self::Inspection(_) => Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::PermissionRejected,
            )),
        }
    }

    /// Creates the private scratch entry a verification writes: a create-exclusive mode-0600
    /// file of the state directory removed through its retained descriptor, or, without
    /// writer authority, an anonymous inode on the same filesystem.
    fn scratch_location(&self) -> Result<ScratchLocation, StorageError> {
        match self {
            Self::Writable(directory) => directory.create_recovery_scratch(),
            Self::Inspection(directory) => Ok(ScratchLocation::Anonymous {
                file: directory.create_anonymous_scratch()?,
            }),
        }
    }

    const fn installs_repairable_guard(&self) -> bool {
        matches!(self, Self::Writable(_))
    }
}

/// Progress of the deferred freed-page reclamation across the operations of one open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DeferredCleanup {
    /// Whether records that need reclaiming may remain: true from the open until a cleanup
    /// reports that nothing eligible is left.
    pending: bool,
    /// Pages returned to the allocator since the open.
    reclaimed_pages: u64,
}

/// The exact-filesystem gate every scratch transaction passes immediately before it begins:
/// a fresh sample of the state filesystem must hold `R(F)` plus the transaction's allowance.
///
/// This repeats the arithmetic of [`StateDirectory::admit_transaction`] for an explicit
/// allowance and for both directory authorities, because inspection samples capacity without
/// holding the writer lock.
struct ScratchGate<'a> {
    directory: &'a EngineStateDirectory,
    fixed_reserve_bytes: u64,
    reserve_percent: u8,
}

impl ScratchAdmission for ScratchGate<'_> {
    fn admit_scratch(&self, allowance: AllocationAllowance) -> Result<(), StorageError> {
        let capacity = self
            .directory
            .capacity(self.fixed_reserve_bytes, self.reserve_percent)?;
        let required = capacity
            .reserve_bytes
            .checked_add(allowance.bytes())
            .ok_or(StorageError::Overflow)?;
        if capacity.available_bytes < required {
            return Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::InsufficientCapacity,
            ));
        }
        Ok(())
    }
}

/// Names the exact state of one database. The guard changes with every commit, so equal
/// boundaries mean the same rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DatabaseBoundary {
    pub(crate) header: DatabaseHeader,
    pub(crate) state_generation: u64,
    pub(crate) rollback_guard_hash: StorageDigest,
}

/// The read-only half of the ledger verification: what the control chain proves without any
/// scratch, and which manifests the record-set reconstruction has to reverse.
struct LedgerChain {
    tracked_record_count: u64,
    tracked_state_digest: StorageDigest,
    replay: Option<std::ops::RangeInclusive<u64>>,
}

/// One tracked-state reconstruction from the current records back to a cut, with the metered
/// scratch that produced it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TrackedStateReconstruction {
    record_count: u64,
    digest: StorageDigest,
    scratch: ScratchUsage,
}

pub(crate) struct StorageEngine {
    store: RedbStore,
    state_directory: EngineStateDirectory,
    master_key: StorageMasterKey,
    guard_root_key: RollbackGuardRootKey,
    login_index_key: LoginIndexKey,
    previous_login_index_key: Option<LoginIndexKey>,
    integrity_keys: StorageIntegrityKeys,
    header: DatabaseHeader,
    binding: DatabaseBinding,
    state_meta: StateMeta,
    state_meta_record_id: StorageDigest,
    reservation: NonceReservationState,
    guard: RollbackGuard,
    /// Nonces drawn so far, never more than the control record has reserved. After a start this
    /// is everything that was reserved before: nobody knows how much of it was used.
    nonces_drawn: u64,
    limits: StorageEngineLimits,
    runtime_limits: StorageLimitReader,
    /// Number and bytes of the manifests that no checkpoint has replaced.
    retained_manifest_count: u64,
    retained_manifest_bytes: u64,
    /// Whether manifests that the checkpoint has replaced may still be stored.
    replaced_manifests_left: bool,
    /// Number and bytes of the manifests with which the next checkpoint starts.
    checkpoint_due_at: (u64, u64),
    checkpoint_job: Option<checkpoint_job::CheckpointJob>,
    backup_job: Option<backup_job::BackupJob>,
    /// Whether the scratch half of the startup verification is still owed: the filesystem could
    /// not admit it when the owner opened, so the owner opened with every durable write refused
    /// until a write finds the space to run it first.
    verification_deferred: AtomicBool,
    cleanup: DeferredCleanup,
    last_operation_charged_bytes: u64,
    close_handled: bool,
}

/// A database that was opened only to read it, after everything in it was checked.
pub struct InspectedStorage {
    engine: StorageEngine,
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
    let guard = reconcile_open_guard(
        &config.state_directory,
        &header,
        &state_meta,
        state_meta_record_id,
        &reservation,
        guard,
        &integrity_keys,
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
        guard,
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

fn reconcile_open_guard(
    directory: &EngineStateDirectory,
    header: &DatabaseHeader,
    state_meta: &StateMeta,
    state_meta_record_id: StorageDigest,
    reservation: &NonceReservationState,
    guard: RollbackGuard,
    integrity_keys: &StorageIntegrityKeys,
) -> Result<RollbackGuard, StorageError> {
    match classify_recovery_state(
        header,
        state_meta,
        state_meta_record_id,
        reservation,
        &guard,
    )? {
        RecoveryDisposition::Exact => Ok(guard),
        RecoveryDisposition::InstallGuard => {
            let replacement = RollbackGuard::authenticate(
                RollbackGuardTbs::new(header, reservation)?,
                integrity_keys,
            )?;
            if directory.installs_repairable_guard() {
                directory.replace_guard(&replacement.encode()?)?;
            }
            Ok(replacement)
        }
    }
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

impl StorageEngine {
    pub(crate) fn open(config: StorageOpenConfig) -> Result<Self, StorageError> {
        let initial = StorageRuntimeLimits::from_engine(config.limits)?;
        let (_writer, reader) = storage_limit_pair(initial);
        Self::open_with_runtime_limits(config, reader)
    }

    pub(crate) fn open_with_runtime_limits(
        config: StorageOpenConfig,
        runtime_limits: StorageLimitReader,
    ) -> Result<Self, StorageError> {
        Self::open_authenticated(
            EngineOpenConfig {
                expected_network_id: config.expected_network_id,
                expected_server_id: config.expected_server_id,
                state_directory: EngineStateDirectory::Writable(config.state_directory),
                storage_master_key: config.storage_master_key,
                rollback_guard_root_key: config.rollback_guard_root_key,
                login_index_key: config.login_index_key,
                previous_login_index_key: config.previous_login_index_key,
                limits: config.limits,
            },
            runtime_limits,
        )
    }

    fn open_inspection(config: StorageInspectionConfig) -> Result<Self, StorageError> {
        let initial = StorageRuntimeLimits::from_engine(config.limits)?;
        let (_writer, reader) = storage_limit_pair(initial);
        let state_directory = EngineStateDirectory::Inspection(config.state_directory);
        // The scan of a closed database asks for this room too. A database that was not closed is
        // not scanned.
        ScratchGate {
            directory: &state_directory,
            fixed_reserve_bytes: config.limits.fixed_reserve_bytes,
            reserve_percent: config.limits.reserve_percent,
        }
        .admit_scratch(SCRATCH_TRANSACTION_ALLOWANCE)?;
        Self::open_authenticated(
            EngineOpenConfig {
                expected_network_id: config.expected_network_id,
                expected_server_id: config.expected_server_id,
                state_directory,
                storage_master_key: config.storage_master_key,
                rollback_guard_root_key: config.rollback_guard_root_key,
                login_index_key: config.login_index_key,
                previous_login_index_key: config.previous_login_index_key,
                limits: config.limits,
            },
            reader,
        )
    }

    fn open_authenticated(
        config: EngineOpenConfig,
        runtime_limits: StorageLimitReader,
    ) -> Result<Self, StorageError> {
        let limits = config.limits.validate()?;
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
            guard: authenticated.guard,
            limits,
            runtime_limits,
            retained_manifest_count: authenticated.retained_manifest_count,
            retained_manifest_bytes: authenticated.retained_manifest_bytes,
            replaced_manifests_left: true,
            checkpoint_due_at: (0, 0),
            checkpoint_job: None,
            backup_job: None,
            verification_deferred: AtomicBool::new(false),
            cleanup: DeferredCleanup {
                pending: true,
                reclaimed_pages: 0,
            },
            last_operation_charged_bytes: 0,
            close_handled: false,
        };
        engine.schedule_checkpoint();
        engine.publish_runtime_facts();
        Ok(engine)
    }

    pub(crate) fn refresh_runtime_limits(&mut self) {
        self.runtime_limits.load().install_into(&mut self.limits);
    }

    pub(crate) fn take_runtime_limit_change(&mut self) -> bool {
        let changed = self.runtime_limits.take_limit_change();
        if changed {
            self.refresh_runtime_limits();
            self.schedule_checkpoint();
            self.publish_runtime_facts();
        }
        changed
    }

    pub(crate) fn statistics(&self) -> Result<StorageStatistics, StorageError> {
        let database_file_bytes = self
            .state_directory
            .open_database_file()?
            .metadata()
            .map_err(crate::filesystem_rejected)?
            .len();
        let capacity = self
            .state_directory
            .capacity(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)?;
        Ok(StorageStatistics {
            logical_database_bytes: self.state_meta.tbs().logical_database_bytes,
            bulk_database_bytes: self.state_meta.tbs().bulk_database_bytes,
            database_file_bytes,
            database_max_bytes: self.limits.database_max_bytes,
            backup_stream_bytes: self.state_meta.tbs().backup_stream_bytes,
            backup_max_bytes: self.limits.backup_max_bytes,
            state_generation: self.state_meta.tbs().state_generation,
            manifest_sequence: self.state_meta.tbs().manifest_sequence,
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            nonces_reserved: self.reservation.tbs().nonces_reserved,
            checkpoint_manifest_sequence: self.state_meta.tbs().checkpoint_manifest_sequence,
            filesystem_available_bytes: capacity.available_bytes,
            filesystem_reserve_bytes: capacity.reserve_bytes,
            pending_storage_constructions: self.state_directory.pending_construction()?,
            last_operation_charged_bytes: self.last_operation_charged_bytes,
            deferred_cleanup_pending: self.cleanup.pending,
            reclaimed_pages_since_open: self.cleanup.reclaimed_pages,
        })
    }

    pub(crate) fn read(&self, plan: &ReadPlan) -> Result<ReadResult, StorageError> {
        let (table, rows, truncated) = match plan.kind() {
            ReadPlanKind::Exact { table, key } => {
                let value = self.store.read_record(*table, key.as_bytes())?;
                let rows = value.map(|value| vec![(key.as_bytes().to_vec(), value)]);
                (*table, rows.unwrap_or_default(), false)
            }
            ReadPlanKind::ExactKeys { table, keys } => {
                (*table, self.store.read_exact_keys(*table, keys)?, false)
            }
            ReadPlanKind::Range {
                table,
                start,
                end,
                limit,
                byte_limit,
            } => {
                let (rows, truncated) = self.store.read_range(
                    *table,
                    start.as_bytes(),
                    end.as_bytes(),
                    usize::from(*limit),
                    *byte_limit,
                )?;
                (*table, rows, truncated)
            }
        };
        let records = rows
            .into_iter()
            .map(|(key, sealed_record)| {
                Ok(ReadRecord {
                    table,
                    key: StoredKey::new(key)?,
                    sealed_record,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        Ok(ReadResult {
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            records,
            truncated,
        })
    }

    /// Returns what names the exact state of this database.
    pub(crate) fn boundary(&self) -> Result<DatabaseBoundary, StorageError> {
        Ok(DatabaseBoundary {
            header: self.header,
            state_generation: self.state_meta.tbs().state_generation,
            rollback_guard_hash: self.guard.complete_hash()?,
        })
    }

    /// The keys under which the rows of this database are sealed.
    pub(crate) fn seal_context(&self) -> Result<StorageSealContext<'_>, StorageError> {
        StorageSealContext::new(
            &self.master_key,
            self.binding,
            self.header.tbs().storage_key_generation,
        )
    }

    /// Reads and opens the row under one key, with the identity of its sealed record.
    pub(crate) fn open_row(
        &self,
        table: TableId,
        key: &StoredKey,
    ) -> Result<Option<(ExistingRecord, OpenedStoragePlaintext)>, StorageError> {
        let Some(encoded) = self.store.read_record(table, key.as_bytes())? else {
            return Ok(None);
        };
        let sealed = SealedRecord::decode(&encoded)?;
        let opened = sealed.open(
            &self.master_key,
            self.binding,
            table,
            sealed.record_schema(),
            self.header.tbs().storage_key_generation,
            key,
        )?;
        let existing =
            ExistingRecord::new(sealed.record_schema(), sealed.record_id()?, encoded.len())?;
        Ok(Some((existing, opened)))
    }

    /// Commits rows of a restore, which do not advance the state generation.
    pub(crate) fn commit_restored(
        &mut self,
        mutations: Vec<RecordMutation>,
        site: StorageFaultSite,
    ) -> Result<(), StorageError> {
        let mut transaction_id = [0_u8; 16];
        OsEntropy::fill(&mut transaction_id)?;
        let state = *self.state_meta.tbs();
        let batch = StorageMutationBatch::new_restored(
            StorageMutationHead {
                transaction_id: TransactionId::from_bytes(transaction_id),
                expected_storage_commit_sequence: state.storage_commit_sequence,
                expected_state_generation: state.state_generation,
                advances_state: false,
            },
            self.accounting(),
            mutations,
        )?
        .with_fault_site(site);
        match self.commit(batch) {
            CommitOutcome::Committed(_) => Ok(()),
            CommitOutcome::Rejected(error) => Err(error),
            CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
    }

    /// Verifies the whole database, also when an ordinary start would put a part of that off
    /// for want of disk space.
    pub(crate) fn verify_completely(&self) -> Result<(), StorageError> {
        self.startup_scan()?;
        self.ensure_verified()
    }

    pub(crate) fn commit(&mut self, batch: StorageMutationBatch) -> CommitOutcome {
        let outcome = match self.commit_inner(&batch) {
            Ok(receipt) => CommitOutcome::Committed(receipt),
            // The relay has to end, because only a start opens the database again.
            Err(_) if self.store.has_failed() => CommitOutcome::Indeterminate,
            Err(EngineCommitFailure::Rejected(error)) => CommitOutcome::Rejected(error),
            Err(EngineCommitFailure::Indeterminate) => CommitOutcome::Indeterminate,
        };
        if matches!(outcome, CommitOutcome::Committed(_)) {
            self.publish_runtime_facts();
        }
        outcome
    }

    fn publish_runtime_facts(&self) {
        self.runtime_limits.publish_facts(StorageFacts {
            stored: StoredBytes::of(self.state_meta.tbs()),
            checkpoint_ready: self.checkpoint_is_scanned(),
        });
    }

    #[cfg(test)]
    pub(crate) fn replace_runtime_limit_reader(&mut self, reader: StorageLimitReader) {
        self.runtime_limits = reader;
        self.publish_runtime_facts();
    }

    /// Seals the record of the next StateMeta and prepares the step that makes it current.
    fn prepare_state(
        &self,
        next: StateMetaTbs,
        nonce: [u8; 24],
    ) -> Result<PreparedState, StorageError> {
        let state_meta =
            StateMeta::authenticate(next, self.header.complete_hash()?, &self.integrity_keys)?;
        let sealed = self.seal_context()?.seal(
            TableId::StateMeta,
            1,
            nonce,
            &StoredKey::new(STATE_META_KEY.to_vec())?,
            &state_meta.encode()?,
        )?;
        let record_id = sealed.record_id()?;
        let step = self.next_step(
            &state_meta,
            record_id,
            self.reservation.tbs().nonces_reserved,
        )?;
        Ok(PreparedState {
            state_meta,
            record: sealed.encode()?,
            record_id,
            step,
        })
    }

    /// Replaces the guard once the transaction that stored this state is durable.
    fn install_state(&mut self, state: PreparedState) -> Result<(), EngineCommitFailure> {
        self.finish_step(state.step)?;
        self.state_meta = state.state_meta;
        self.state_meta_record_id = state.record_id;
        Ok(())
    }

    fn commit_inner(
        &mut self,
        batch: &StorageMutationBatch,
    ) -> Result<CommitReceipt, EngineCommitFailure> {
        self.validate_batch_head(batch).map_err(rejected)?;
        if let Some(site) = batch.fault_site() {
            self.state_directory
                .faults()
                .check(site, StorageFaultBoundary::Before)
                .map_err(rejected)?;
        }
        self.ensure_verified().map_err(verification_failure)?;
        let _capacity = self
            .state_directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .map_err(rejected)?;
        let mut allowance = self.operation_allowance(2).map_err(rejected)?;
        self.validate_existing_records(batch).map_err(rejected)?;
        let mut nonces = self
            .draw_nonces(batch.seal_count(), &mut allowance)?
            .into_iter();
        let mut next_nonce = || nonces.next().ok_or(StorageError::InvalidEncoding);
        self.state_directory
            .faults()
            .check(StorageFaultSite::Batch, StorageFaultBoundary::Before)
            .map_err(rejected)?;
        let rows = self
            .prepare_rows(batch, &mut next_nonce)
            .map_err(rejected)?;
        verify_prepared_accounting(batch, &rows).map_err(rejected)?;
        let (retained_manifest_count, retained_manifest_bytes) =
            match self.manifests_retained_with(&rows) {
                Ok(retained) => retained,
                Err(error) => {
                    // Nothing more can be stored before the next checkpoint, so it does not wait.
                    self.schedule_checkpoint();
                    return Err(rejected(error));
                }
            };
        let transaction = self.store.begin_batch(allowance.allowance())?;
        transaction.write(&rows.writes())?;
        let seal_context = self.seal_context().map_err(rejected)?;
        let bulk_change =
            transaction.write_bulk(batch.bulk_writes(), |table, key, plaintext| {
                seal_context
                    .seal(table, BULK_RECORD_SCHEMA, next_nonce()?, key, plaintext)?
                    .encode()
            })?;
        // The state counts the bulk rows, so it is known only now. If it exceeds a limit, the
        // transaction is dropped and has changed nothing.
        let next = self
            .state_after(batch, &rows, &bulk_change)
            .and_then(|state| self.prepare_state(state, next_nonce()?))
            .map_err(rejected)?;
        transaction.write(&[RedbWrite {
            table: TableId::StateMeta,
            key: STATE_META_KEY,
            value: Some(&next.record),
        }])?;
        let replaced_manifests_left = self.replaced_manifests_left
            && transaction
                .delete_replaced_manifests(next.state_meta.tbs().checkpoint_manifest_sequence)?;
        let charged = transaction.commit(&next.step.reservation.encode().map_err(rejected)?)?;
        self.install_state(next)?;
        let rollback_guard_hash = self.guard.complete_hash().map_err(indeterminate)?;
        self.replaced_manifests_left = replaced_manifests_left;
        self.retained_manifest_count = retained_manifest_count;
        self.retained_manifest_bytes = retained_manifest_bytes;
        allowance.charge(charged).map_err(indeterminate)?;
        self.finish_operation(allowance)?;
        self.state_directory
            .faults()
            .check(StorageFaultSite::Batch, StorageFaultBoundary::After)
            .map_err(indeterminate)?;
        if let Some(site) = batch.fault_site() {
            self.state_directory
                .faults()
                .check(site, StorageFaultBoundary::After)
                .map_err(indeterminate)?;
        }
        let state = self.state_meta.tbs();
        Ok(CommitReceipt {
            transaction_id: batch.transaction_id(),
            storage_commit_sequence: state.storage_commit_sequence,
            state_generation: state.state_generation,
            logical_database_bytes: state.logical_database_bytes,
            bulk_database_bytes: state.bulk_database_bytes,
            backup_stream_bytes: state.backup_stream_bytes,
            rollback_guard_hash,
            records: rows.records,
            range_deletions: bulk_change.range_deletions,
        })
    }

    fn validate_batch_head(&self, batch: &StorageMutationBatch) -> Result<(), StorageError> {
        let state = self.state_meta.tbs();
        if batch.expected_storage_commit_sequence() != state.storage_commit_sequence
            || batch.expected_state_generation() != state.state_generation
            || batch.expected_logical_database_bytes() != state.logical_database_bytes
            || batch.expected_bulk_database_bytes() != state.bulk_database_bytes
            || batch.expected_backup_stream_bytes() != state.backup_stream_bytes
        {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }

    /// Returns the number and the bytes of the retained manifests once the manifest of these
    /// rows is one of them, and refuses more than a start could verify.
    fn manifests_retained_with(&self, rows: &PreparedRows) -> Result<(u64, u64), StorageError> {
        let Some(manifest) = &rows.manifest else {
            return Ok((self.retained_manifest_count, self.retained_manifest_bytes));
        };
        let row_bytes = manifest
            .key
            .len()
            .checked_add(manifest.record.len())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(StorageError::Overflow)?;
        let count = self
            .retained_manifest_count
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let bytes = self
            .retained_manifest_bytes
            .checked_add(row_bytes)
            .ok_or(StorageError::Overflow)?;
        if count > MAX_RETAINED_MANIFESTS || bytes > MAX_RETAINED_MANIFEST_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok((count, bytes))
    }

    /// Returns the state that a batch leads to, given what its bulk writes did, and checks it
    /// against the limits.
    fn state_after(
        &self,
        batch: &StorageMutationBatch,
        rows: &PreparedRows,
        bulk_change: &BulkChange,
    ) -> Result<StateMetaTbs, StorageError> {
        let state = *self.state_meta.tbs();
        let (manifest_sequence, latest_manifest_hash) = match &rows.manifest {
            Some(manifest) => (manifest.sequence, manifest.hash),
            None => (state.manifest_sequence, state.latest_manifest_hash),
        };
        let next = StateMetaTbs {
            storage_commit_sequence: state
                .storage_commit_sequence
                .checked_add(1)
                .ok_or(StorageError::Overflow)?,
            manifest_sequence,
            state_generation: batch.resulting_state_generation(),
            logical_database_bytes: batch.resulting_logical_database_bytes(),
            // The rows that are removed were counted when they were stored. They cannot come to
            // more than the total, unless somebody changed them in the file.
            bulk_database_bytes: state
                .bulk_database_bytes
                .saturating_add(bulk_change.stored_bytes)
                .saturating_sub(bulk_change.removed_bytes),
            backup_stream_bytes: batch.resulting_backup_stream_bytes(),
            latest_manifest_hash,
            ..state
        };
        let bulk = StoredBytes::of_bulk_rows(next.bulk_database_bytes);
        self.accounting().require_room(batch.resulting(), bulk)?;
        Ok(next)
    }

    /// Returns what there is and what the limits allow, as the next batch has to know it.
    pub(crate) const fn accounting(&self) -> StorageAccountingLimits {
        let state = self.state_meta.tbs();
        StorageAccountingLimits {
            current_logical_database_bytes: state.logical_database_bytes,
            current_bulk_database_bytes: state.bulk_database_bytes,
            current_backup_stream_bytes: state.backup_stream_bytes,
            database_max_bytes: self.limits.database_max_bytes,
            backup_max_bytes: self.limits.backup_max_bytes,
        }
    }

    fn validate_existing_records(&self, batch: &StorageMutationBatch) -> Result<(), StorageError> {
        for mutation in batch.mutations() {
            let current = self
                .store
                .read_record(mutation.table(), mutation.key().as_bytes())?;
            match (mutation.before(), current) {
                (None, None) => {}
                (Some(expected), Some(encoded)) => verify_existing(expected, &encoded)?,
                _ => return Err(StorageError::StaleState),
            }
        }
        let next_manifest = self
            .state_meta
            .tbs()
            .manifest_sequence
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        if self
            .store
            .read_record(TableId::IntegrityManifest, &next_manifest.to_be_bytes())?
            .is_some()
        {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }

    /// Draws the nonces of `count` seals from the reserved ones, after reserving more if needed.
    fn draw_nonces(
        &mut self,
        count: u32,
        allowance: &mut OperationAllowance,
    ) -> Result<Vec<[u8; 24]>, EngineCommitFailure> {
        let drawn = self
            .nonces_drawn
            .checked_add(u64::from(count))
            .ok_or_else(|| rejected(StorageError::Overflow))?;
        if drawn > self.reservation.tbs().nonces_reserved {
            self.reserve_nonces(drawn, allowance)?;
        }
        // Counted before the first draw: what a failed batch drew is never drawn again.
        self.nonces_drawn = drawn;
        draw_nonces_with_faults(count, &self.state_directory.faults()).map_err(rejected)
    }

    /// Reserves another block, or more if `needed` nonces in total are more than that, in a
    /// durable step of its own.
    fn reserve_nonces(
        &mut self,
        needed: u64,
        allowance: &mut OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        if needed > MAX_NONCE_DRAWS {
            return Err(rejected(StorageError::LimitExceeded));
        }
        let nonces_reserved = self
            .reservation
            .tbs()
            .nonces_reserved
            .saturating_add(NONCE_BLOCK)
            .max(needed)
            .min(MAX_NONCE_DRAWS);
        let step = self
            .next_step(&self.state_meta, self.state_meta_record_id, nonces_reserved)
            .map_err(rejected)?;
        let reservation_bytes = step.reservation.encode().map_err(rejected)?;
        let charged = self.store.write_meta(
            RESERVATION_META_KEY,
            &reservation_bytes,
            allowance.allowance(),
        )?;
        self.finish_step(step)?;
        allowance.charge(charged).map_err(rejected)
    }

    /// Prepares the control record and the guard that belong to this StateMeta record.
    fn next_step(
        &self,
        state_meta: &StateMeta,
        state_meta_record_id: StorageDigest,
        nonces_reserved: u64,
    ) -> Result<ControlStep, StorageError> {
        let reservation = NonceReservationState::authenticate(
            NonceReservationTbs {
                database_instance_id: self.header.tbs().database_instance_id,
                nonces_reserved,
                storage_commit_sequence: state_meta.tbs().storage_commit_sequence,
                database_header_hash: self.header.complete_hash()?,
                state_meta_record_id,
                previous_guard_hash: self.guard.complete_hash()?,
            },
            &self.integrity_keys,
        )?;
        let guard = RollbackGuard::authenticate(
            RollbackGuardTbs::new(&self.header, &reservation)?,
            &self.integrity_keys,
        )?;
        Ok(ControlStep { reservation, guard })
    }

    /// Replaces the guard once the transaction of a step is durable.
    fn finish_step(&mut self, step: ControlStep) -> Result<(), EngineCommitFailure> {
        self.state_directory
            .replace_guard(&step.guard.encode().map_err(indeterminate)?)
            .map_err(indeterminate)?;
        self.reservation = step.reservation;
        self.guard = step.guard;
        Ok(())
    }

    /// Derives one durable operation's allowance from `G`, with its guard replacements charged
    /// first and any test cap applied.
    fn operation_allowance(
        &self,
        guard_replacements: u64,
    ) -> Result<OperationAllowance, StorageError> {
        Ok(
            OperationAllowance::new(self.state_directory.block_size(), guard_replacements)?
                .capped(self.state_directory.faults().growth_cap()),
        )
    }

    /// Completes one durable operation after its committed guard is published: records the
    /// bytes it charged against `G` and runs its deferred cleanup with what remains.
    ///
    /// The operation is already durable here, so nothing determinate can be reported any more:
    /// a refused cleanup waits for a later operation, and an uncertain one is indeterminate.
    fn finish_operation(
        &mut self,
        allowance: OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        self.last_operation_charged_bytes = allowance.charged();
        match self.store.reclaim_deferred(allowance.allowance()) {
            Ok(MaintenanceOutcome::Completed(progress)) => {
                self.cleanup.pending = progress.remaining;
                self.cleanup.reclaimed_pages = self
                    .cleanup
                    .reclaimed_pages
                    .saturating_add(u64::try_from(progress.pages).unwrap_or(u64::MAX));
                Ok(())
            }
            Ok(MaintenanceOutcome::Refused(_)) => {
                self.cleanup.pending = true;
                Ok(())
            }
            Err(_) => Err(EngineCommitFailure::Indeterminate),
        }
    }

    /// Reports whether the bounded close already ran for this engine.
    pub(crate) const fn close_handled(&self) -> bool {
        self.close_handled
    }

    /// Persists the allocator state within one admitted allowance and takes the close duty
    /// from the drop path, so that no database close allocates outside `G`.
    ///
    /// Whatever the outcome, the next open repairs exactly as after a crash: a refused
    /// admission or allowance persists nothing, and a refused admission still hands the close
    /// an empty allowance so the drop path cannot run its own unmetered transaction. A database
    /// already latched by an earlier uncertain failure cannot persist either, and that failure
    /// was reported when it happened, so the close itself never fails a shutdown.
    ///
    /// A clean stop reclaims first. The persisting transaction frees the pages of the state it
    /// replaces and, being bounded, never reclaims them itself, so a close that only persisted
    /// grew an idle database by six pages at every open and close. The reclamation and the
    /// persistence each receive half of the close's one allowance, because the fork does not
    /// report what a reclamation charged. An owner stopped by an uncertain outcome only
    /// persists; its freed pages wait for the first operation after the restart.
    pub(crate) fn close_bounded(&mut self, reclaim: bool) {
        self.close_handled = true;
        let admitted = self
            .state_directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .is_ok();
        let bytes = match self.operation_allowance(0) {
            Ok(allowance) if admitted => allowance.allowance().bytes(),
            _ => 0,
        };
        let half = redb::AllocationAllowance::new(bytes / 2);
        if reclaim {
            let _reclaimed = self.store.reclaim_deferred(half);
        }
        let _persisted = self.store.persist_for_close(half);
    }

    /// Seals the tracked rows of a batch and their manifest.
    fn prepare_rows(
        &self,
        batch: &StorageMutationBatch,
        mut next_nonce: impl FnMut() -> Result<[u8; 24], StorageError>,
    ) -> Result<PreparedRows, StorageError> {
        let seal_context = self.seal_context()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut integrity_mutations = Vec::new();
        integrity_mutations
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        for mutation in batch.mutations() {
            let (value, record) = if let Some(plaintext) = mutation.plaintext() {
                crate::validate_record_plaintext(
                    mutation.table(),
                    mutation.key(),
                    mutation.record_schema(),
                    plaintext,
                )?;
                let sealed = seal_context.seal(
                    mutation.table(),
                    mutation.record_schema(),
                    next_nonce()?,
                    mutation.key(),
                    plaintext,
                )?;
                let encoded = sealed.encode()?;
                let record = ExistingRecord::new(
                    mutation.record_schema(),
                    sealed.record_id()?,
                    encoded.len(),
                )?;
                (Some(encoded), Some(record))
            } else {
                (None, None)
            };
            integrity_mutations.push(IntegrityRecordMutation::new(
                mutation.table(),
                mutation.key().clone(),
                IntegrityRecordVersion::of(mutation.before()),
                IntegrityRecordVersion::of(record),
            )?);
            values.push(value);
            records.push(CommittedRecord {
                table: mutation.table(),
                key: mutation.key().clone(),
                record,
            });
        }
        let manifest = if integrity_mutations.is_empty() {
            None
        } else {
            Some(self.prepare_manifest(batch, integrity_mutations, next_nonce()?)?)
        };
        Ok(PreparedRows {
            records,
            values,
            manifest,
        })
    }

    /// Seals the manifest that names every tracked row of a batch.
    fn prepare_manifest(
        &self,
        batch: &StorageMutationBatch,
        mutations: Vec<IntegrityRecordMutation>,
        nonce: [u8; 24],
    ) -> Result<PreparedManifest, StorageError> {
        let state = self.state_meta.tbs();
        let sequence = state
            .manifest_sequence
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let manifest = IntegrityManifest::new(IntegrityManifestTbs::new(
            self.header.tbs().database_instance_id,
            sequence,
            state
                .storage_commit_sequence
                .checked_add(1)
                .ok_or(StorageError::Overflow)?,
            state.state_generation,
            batch.resulting_state_generation(),
            state.latest_manifest_hash,
            mutations,
        )?)?;
        let key = sequence.to_be_bytes();
        let record = self
            .seal_context()?
            .seal(
                TableId::IntegrityManifest,
                1,
                nonce,
                &StoredKey::new(key.to_vec())?,
                &manifest.encode()?,
            )?
            .encode()?;
        Ok(PreparedManifest {
            sequence,
            hash: manifest.manifest_hash(),
            key,
            record,
        })
    }

    pub(crate) fn startup_scan(&self) -> Result<RecoveredStorageState, StorageError> {
        self.store.validate_inventory()?;
        self.store.validate_meta_membership()?;
        // Below the reserve durable mutation is disabled, the node is not. A
        // scratch the filesystem cannot admit never refuses the open of a writer: the control
        // chain and the complete domain scan below still run, the scratch half is owed, and
        // `ensure_verified` pays it before the first durable write is accepted. An inspection
        // has no later write to gate, so it is refused instead of skipping verification.
        let may_defer = self.state_directory.installs_repairable_guard();
        let mut deferred = false;
        let verification_scratch = match self.verify_integrity_ledger_metered() {
            Ok(usage) => usage,
            Err(error) if may_defer && scratch_unadmitted(error) => {
                deferred = true;
                ScratchUsage::default()
            }
            Err(error) => return Err(error),
        };
        let gate = self.scratch_gate();
        let mut reference_scratch = if deferred {
            None
        } else {
            match ReferenceScratch::create(self.state_directory.scratch_location()?, &gate) {
                Ok(scratch) => Some(scratch),
                Err(error) if may_defer && scratch_unadmitted(error) => {
                    deferred = true;
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let mut reference_writer = reference_scratch.as_mut().map(ReferenceScratch::begin);
        let mut logical_bytes = meta_records_charge()?;
        let mut backup_bytes = BACKUP_FIXED_STREAM_BYTES;
        let mut key_check_count = 0_u64;
        let mut state_meta_count = 0_u64;
        let mut login_key_state_count = 0_u64;
        let mut construction_count = 0_u64;
        let login_key_state = self.read_login_index_key_state()?;
        login_key_state.validate_configured_keys(
            self.header.tbs().network_id,
            &self.login_index_key,
            self.previous_login_index_key.as_ref(),
        )?;
        let current_login_generation = login_key_state.current_generation();
        let previous_login_generation = login_key_state.previous();
        let mut previous_login_entries = 0_u64;
        let mut table_record_counts = [0_u64; TableId::ALL.len()];
        let mut restored_backup_time = None;
        let mut history_inventory = crate::history_records::HistoryInventory::default();
        let seal_context = self.seal_context()?;
        let manifest_cut = self
            .state_meta
            .tbs()
            .checkpoint_manifest_sequence
            .to_be_bytes();
        for table in TableId::ALL {
            // A damaged bulk row must not keep the store from starting.
            if table.is_bulk() {
                continue;
            }
            // The manifests that the checkpoint has replaced only wait for their deletion.
            let start = match table {
                TableId::IntegrityManifest => Excluded(manifest_cut.as_slice()),
                _ => Unbounded,
            };
            self.store
                .visit_rows(table, start, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    let plaintext = sealed.open(
                        &self.master_key,
                        self.binding,
                        table,
                        sealed.record_schema(),
                        self.header.tbs().storage_key_generation,
                        &stored_key,
                    )?;
                    crate::validate_record_plaintext(
                        table,
                        &stored_key,
                        sealed.record_schema(),
                        plaintext.expose_for_storage_codec(),
                    )?;
                    history_inventory.observe(
                        table,
                        &stored_key,
                        encoded.len(),
                        plaintext.expose_for_storage_codec(),
                    )?;
                    let count = table_record_counts
                        .get_mut(usize::from(table.as_u16()))
                        .ok_or(StorageError::InvalidEncoding)?;
                    *count = count.checked_add(1).ok_or(StorageError::Overflow)?;
                    if crate::table_schema(table).codec() == crate::RecordCodecKind::Domain {
                        let value = crate::PersistentRecordValue::decode(
                            table,
                            plaintext.expose_for_storage_codec(),
                        )?;
                        validate_recovered_domain_record(table, &value)?;
                        verify_hashed_key(&stored_key, &value, &seal_context)?;
                    }
                    if table.is_integrity_tracked() {
                        let references = record_references(
                            table,
                            &stored_key,
                            plaintext.expose_for_storage_codec(),
                        )?;
                        let inserted = reference_writer.as_mut().map_or(Ok(()), |writer| {
                            writer.insert(table, &stored_key, &references)
                        });
                        match inserted {
                            Ok(()) => {}
                            Err(error) if may_defer && scratch_unadmitted(error) => {
                                reference_writer = None;
                                deferred = true;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    logical_bytes = logical_bytes
                        .checked_add(logical_record_charge(key.len(), encoded.len())?)
                        .ok_or(StorageError::Overflow)?;
                    backup_bytes = backup_bytes
                        .checked_add(
                            logical_record_charge(key.len(), encoded.len())?
                                .checked_add(8)
                                .ok_or(StorageError::Overflow)?,
                        )
                        .ok_or(StorageError::Overflow)?;
                    match table {
                        TableId::KeyCheck => {
                            key_check_count = key_check_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                        }
                        TableId::StateMeta => {
                            state_meta_count = state_meta_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                        }
                        TableId::IntegrityManifest => {
                            let _manifest =
                                IntegrityManifest::decode(plaintext.expose_for_storage_codec())?;
                        }
                        TableId::IntegrityCheckpoint => {
                            let _checkpoint =
                                IntegrityCheckpoint::decode(plaintext.expose_for_storage_codec())?;
                        }
                        TableId::LoginIndex => {
                            let login_key = LoginIndexStoredKey::decode(key)?;
                            if login_key.generation() != current_login_generation {
                                if previous_login_generation.is_some_and(|(generation, _)| {
                                    generation == login_key.generation()
                                }) {
                                    previous_login_entries = previous_login_entries
                                        .checked_add(1)
                                        .ok_or(StorageError::Overflow)?;
                                } else {
                                    return Err(StorageError::StaleState);
                                }
                            }
                            let _value = crate::LoginIndexValue::decode(
                                plaintext.expose_for_storage_codec(),
                                &login_key,
                            )?;
                        }
                        TableId::LoginIndexKeyState => {
                            login_key_state_count = login_key_state_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                            let _key_state =
                                LoginIndexKeyState::decode(plaintext.expose_for_storage_codec())?;
                        }
                        TableId::StorageConstruction => {
                            construction_count = construction_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                        }
                        TableId::StorageOperation => {
                            let restore =
                                StorageOperation::decode(plaintext.expose_for_storage_codec())?;
                            // The others are the restores of the databases before this one.
                            let database = self.header.tbs().database_instance_id;
                            if restore.database_instance_id == database {
                                restored_backup_time = Some(restore.backup_created_at);
                            }
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
        }
        history_inventory.finish()?;
        match reference_writer
            .take()
            .map_or(Ok(()), |writer| writer.finish())
        {
            Ok(()) => {}
            Err(error) if may_defer && scratch_unadmitted(error) => deferred = true,
            Err(error) => return Err(error),
        }
        let reference_scratch = match reference_scratch {
            Some(scratch) if !deferred => {
                scratch.validate()?;
                scratch.close()
            }
            _ => ScratchUsage::default(),
        };
        if deferred {
            self.verification_deferred.store(true, Ordering::Release);
        }
        let expected_previous_login_entries =
            previous_login_generation.map_or(0, |(_, count)| count);
        if (
            key_check_count,
            state_meta_count,
            login_key_state_count,
            construction_count,
            previous_login_entries,
            logical_bytes,
            backup_bytes,
        ) != (
            1,
            1,
            1,
            0,
            expected_previous_login_entries,
            self.state_meta.tbs().logical_database_bytes,
            self.state_meta.tbs().backup_stream_bytes,
        ) {
            return Err(StorageError::StaleState);
        }
        let capacity = self
            .state_directory
            .capacity(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)?;
        Ok(RecoveredStorageState {
            table_record_counts,
            state_generation: self.state_meta.tbs().state_generation,
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            manifest_sequence: self.state_meta.tbs().manifest_sequence,
            logical_database_bytes: self.state_meta.tbs().logical_database_bytes,
            bulk_database_bytes: self.state_meta.tbs().bulk_database_bytes,
            backup_stream_bytes: self.state_meta.tbs().backup_stream_bytes,
            database_binding: self.binding,
            storage_key_generation: self.header.tbs().storage_key_generation,
            recovery_epoch: self.header.tbs().recovery_epoch,
            restored_backup_time,
            capacity,
            database_repaired: self.store.opened_after_repair(),
            verification_scratch,
            reference_scratch,
        })
    }

    fn read_login_index_key_state(&self) -> Result<LoginIndexKeyState, StorageError> {
        let key = StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
        let encoded = self
            .store
            .read_record(TableId::LoginIndexKeyState, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &self.master_key,
            self.binding,
            TableId::LoginIndexKeyState,
            1,
            self.header.tbs().storage_key_generation,
            &key,
        )?;
        LoginIndexKeyState::decode(plaintext.expose_for_storage_codec())
    }

    #[cfg(test)]
    fn verify_integrity_ledger(&self) -> Result<(), StorageError> {
        self.verify_integrity_ledger_metered().map(|_usage| ())
    }

    /// Whether the scratch half of the startup verification is still owed.
    pub(crate) fn verification_is_deferred(&self) -> bool {
        self.verification_deferred.load(Ordering::Acquire)
    }

    /// Pays a deferred startup verification before a durable write is accepted: the bounded
    /// ledger reconstruction and the complete reference validation, exactly what the open would
    /// have run. While the filesystem still cannot admit the scratch this refuses with the same
    /// capacity rejection the write itself would get; a verification that fails is the fatal
    /// ledger mismatch it would have been at startup. Nothing is ever written on unverified
    /// state and nothing is skipped.
    fn ensure_verified(&self) -> Result<(), StorageError> {
        if !self.verification_is_deferred() {
            return Ok(());
        }
        let _ledger = self.verify_integrity_ledger_metered()?;
        let _references = self.verify_references()?;
        self.verification_deferred.store(false, Ordering::Release);
        Ok(())
    }

    /// Validates every record reference in a bounded scratch of its own, as the startup scan
    /// does while it walks the tables.
    fn verify_references(&self) -> Result<ScratchUsage, StorageError> {
        let gate = self.scratch_gate();
        let mut scratch =
            ReferenceScratch::create(self.state_directory.scratch_location()?, &gate)?;
        let mut writer = scratch.begin();
        for table in TableId::ALL {
            if !table.is_integrity_tracked() {
                continue;
            }
            self.store
                .visit_table(table, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    let plaintext = sealed.open(
                        &self.master_key,
                        self.binding,
                        table,
                        sealed.record_schema(),
                        self.header.tbs().storage_key_generation,
                        &stored_key,
                    )?;
                    let references = record_references(
                        table,
                        &stored_key,
                        plaintext.expose_for_storage_codec(),
                    )?;
                    writer.insert(table, &stored_key, &references)
                })?;
        }
        writer.finish()?;
        scratch.validate()?;
        Ok(scratch.close())
    }

    /// Verifies the complete ledger: the control chain, then the tracked record set
    /// reconstructed in bounded scratch back to the checkpoint cut. Reports the metered scratch
    /// that the reconstruction used.
    fn verify_integrity_ledger_metered(&self) -> Result<ScratchUsage, StorageError> {
        let chain = self.verify_integrity_chain()?;
        let reconstruction = self.reconstruct_tracked_state(chain.replay)?;
        if (reconstruction.record_count, reconstruction.digest)
            != (chain.tracked_record_count, chain.tracked_state_digest)
        {
            return Err(StorageError::StaleState);
        }
        Ok(reconstruction.scratch)
    }

    /// The gate every scratch transaction of this engine passes: the state filesystem sampled
    /// afresh against the configured reserve plus the transaction's allowance.
    fn scratch_gate(&self) -> ScratchGate<'_> {
        ScratchGate {
            directory: &self.state_directory,
            fixed_reserve_bytes: self.limits.fixed_reserve_bytes,
            reserve_percent: self.limits.reserve_percent,
        }
    }

    /// Rebuilds the tracked record set in bounded scratch: every current tracked row in
    /// admitted slices, then every manifest of `replay` reversed newest first, then the
    /// canonical count and digest. The scratch is removed before this returns; nothing of it
    /// is trusted afterwards except the count, the digest and the metered usage.
    fn reconstruct_tracked_state(
        &self,
        replay: Option<std::ops::RangeInclusive<u64>>,
    ) -> Result<TrackedStateReconstruction, StorageError> {
        let gate = self.scratch_gate();
        let mut scratch = RecoveryScratch::create(self.state_directory.scratch_location()?, &gate)?;
        self.index_current_tracked_records(&mut scratch)?;
        if let Some(replay) = replay {
            let mut reversal = scratch.begin_reversal();
            for sequence in replay.rev() {
                reversal.undo(&self.read_manifest(sequence)?)?;
            }
            reversal.finish()?;
        }
        let (record_count, digest) = scratch.digest()?;
        Ok(TrackedStateReconstruction {
            record_count,
            digest,
            scratch: scratch.close(),
        })
    }

    /// Indexes every current tracked row: table by table in canonical order, published in
    /// bounded slices as the writer fills.
    fn index_current_tracked_records(
        &self,
        scratch: &mut RecoveryScratch<'_>,
    ) -> Result<(), StorageError> {
        let mut writer = scratch.begin_current();
        for table in TableId::ALL {
            if !table.is_integrity_tracked() {
                continue;
            }
            self.store
                .visit_table(table, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    writer.insert_current(
                        table,
                        &stored_key,
                        sealed.record_schema(),
                        sealed.record_id()?,
                    )
                })?;
        }
        writer.finish()
    }

    fn verify_integrity_chain(&self) -> Result<LedgerChain, StorageError> {
        let state = self.state_meta.tbs();
        let checkpoint_key =
            StoredKey::new(state.checkpoint_manifest_sequence.to_be_bytes().to_vec())?;
        let checkpoint_encoded = self
            .store
            .read_record(TableId::IntegrityCheckpoint, checkpoint_key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let checkpoint_sealed = SealedRecord::decode(&checkpoint_encoded)?;
        let checkpoint_plaintext = checkpoint_sealed.open(
            &self.master_key,
            self.binding,
            TableId::IntegrityCheckpoint,
            1,
            self.header.tbs().storage_key_generation,
            &checkpoint_key,
        )?;
        let checkpoint =
            IntegrityCheckpoint::decode(checkpoint_plaintext.expose_for_storage_codec())?;
        if (
            checkpoint.checkpoint_hash(),
            checkpoint.tbs().cut_manifest_sequence,
            checkpoint.tbs().cut_manifest_sequence > state.manifest_sequence,
            checkpoint.tbs().installation_manifest_sequence > state.manifest_sequence,
        ) != (
            state.checkpoint_hash,
            state.checkpoint_manifest_sequence,
            false,
            false,
        ) {
            return Err(StorageError::StaleState);
        }
        let zero = StorageDigest::from_bytes([0_u8; 32]);
        let genesis = (
            checkpoint.tbs().cut_manifest_sequence,
            checkpoint.tbs().installation_manifest_sequence,
            checkpoint.tbs().cut_storage_commit_sequence,
            checkpoint.tbs().installation_storage_commit_sequence,
        ) == (0, 0, 0, 0);
        if genesis {
            if (
                checkpoint.tbs().previous_checkpoint_hash,
                checkpoint.tbs().cut_manifest_hash,
            ) != (zero, zero)
            {
                return Err(StorageError::StaleState);
            }
        } else if (
            checkpoint.tbs().cut_manifest_sequence == 0,
            checkpoint.tbs().installation_storage_commit_sequence == 0,
            checkpoint.tbs().previous_checkpoint_hash == zero,
        ) != (false, false, false)
        {
            return Err(StorageError::StaleState);
        }
        let mut checkpoint_count = 0_u64;
        self.store.visit_table(
            TableId::IntegrityCheckpoint,
            MAX_STORAGE_BYTES,
            |_key, _value| {
                checkpoint_count = checkpoint_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
                if checkpoint_count > 2 {
                    return Err(StorageError::LimitExceeded);
                }
                Ok(())
            },
        )?;
        let expected_manifest_count = state
            .manifest_sequence
            .checked_sub(state.checkpoint_manifest_sequence)
            .ok_or(StorageError::StaleState)?;
        if expected_manifest_count > MAX_RETAINED_MANIFESTS {
            return Err(StorageError::LimitExceeded);
        }
        let (actual_manifest_count, _) = self.store.manifest_usage(
            state.checkpoint_manifest_sequence,
            MAX_RETAINED_MANIFEST_BYTES,
        )?;
        if actual_manifest_count != expected_manifest_count {
            return Err(StorageError::StaleState);
        }
        let mut previous_hash = checkpoint.tbs().cut_manifest_hash;
        let mut last_state_generation = checkpoint.tbs().cut_state_generation;
        // Commit numbers grow, but not by one: a batch of bulk writes alone has a number and no
        // manifest.
        let mut last_commit = checkpoint.tbs().cut_storage_commit_sequence;
        let cut = state.checkpoint_manifest_sequence;
        for sequence in cut..=state.manifest_sequence {
            if sequence > cut {
                let manifest = self.read_manifest(sequence)?;
                let fields = manifest.tbs();
                let advance = fields
                    .resulting_state_generation
                    .checked_sub(fields.previous_state_generation);
                if fields.database_instance_id != self.header.tbs().database_instance_id
                    || fields.manifest_sequence != sequence
                    || fields.previous_manifest_hash != previous_hash
                    || fields.previous_state_generation != last_state_generation
                    || fields.storage_commit_sequence <= last_commit
                    || !matches!(advance, Some(0 | 1))
                {
                    return Err(StorageError::StaleState);
                }
                previous_hash = manifest.manifest_hash();
                last_state_generation = fields.resulting_state_generation;
                last_commit = fields.storage_commit_sequence;
            }
            // The checkpoint was installed by a commit of its own, after this manifest.
            if sequence == checkpoint.tbs().installation_manifest_sequence && !genesis {
                let installation = checkpoint.tbs().installation_storage_commit_sequence;
                if installation <= last_commit {
                    return Err(StorageError::StaleState);
                }
                last_commit = installation;
            }
        }
        if (previous_hash, last_state_generation)
            != (state.latest_manifest_hash, state.state_generation)
            || last_commit > state.storage_commit_sequence
        {
            return Err(StorageError::StaleState);
        }
        let first_manifest = cut.checked_add(1).ok_or(StorageError::Overflow)?;
        Ok(LedgerChain {
            tracked_record_count: checkpoint.tbs().tracked_record_count,
            tracked_state_digest: checkpoint.tbs().tracked_state_digest,
            replay: (expected_manifest_count > 0)
                .then_some(first_manifest..=state.manifest_sequence),
        })
    }

    fn read_manifest(&self, sequence: u64) -> Result<IntegrityManifest, StorageError> {
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let encoded = self
            .store
            .read_record(TableId::IntegrityManifest, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &self.master_key,
            self.binding,
            TableId::IntegrityManifest,
            1,
            self.header.tbs().storage_key_generation,
            &key,
        )?;
        IntegrityManifest::decode(plaintext.expose_for_storage_codec())
    }
}

fn record_references(
    table: TableId,
    stored_key: &StoredKey,
    plaintext: &[u8],
) -> Result<Vec<RecordReference>, StorageError> {
    if table == TableId::LoginIndex {
        let login_key = LoginIndexStoredKey::decode(stored_key.as_bytes())?;
        let value = crate::LoginIndexValue::decode(plaintext, &login_key)?;
        return match value.kind() {
            LoginIndexValueKind::Live { account_id, .. } => Ok(vec![
                RecordReference::new(
                    TableId::Account,
                    StoredKey::new(account_id.to_text().as_bytes().to_vec())?,
                )?,
                RecordReference::new(
                    TableId::OpaqueRecord,
                    StoredKey::new(account_id.to_text().as_bytes().to_vec())?,
                )?,
            ]),
            LoginIndexValueKind::Deleted { .. } => Ok(Vec::new()),
        };
    }
    if crate::table_schema(table).codec() == crate::RecordCodecKind::Domain {
        return Ok(crate::PersistentRecordValue::decode(table, plaintext)?
            .references()
            .to_vec());
    }
    Ok(Vec::new())
}

/// Verifies that a row whose key is a keyed hash of its content is stored under that hash.
fn verify_hashed_key(
    stored_key: &StoredKey,
    value: &crate::PersistentRecordValue,
    context: &StorageSealContext<'_>,
) -> Result<(), StorageError> {
    match hashed_row_key(value, context)? {
        Some(expected) if !bool::from(expected.as_bytes().ct_eq(stored_key.as_bytes())) => {
            Err(StorageError::AuthenticationFailed)
        }
        _ => Ok(()),
    }
}

fn validate_recovered_domain_record(
    table: TableId,
    value: &crate::PersistentRecordValue,
) -> Result<(), StorageError> {
    if (
        value.table() != table,
        value
            .references()
            .iter()
            .any(|reference| !reference_is_legal(table, reference.table())),
    ) != (false, false)
    {
        return Err(StorageError::StaleState);
    }
    let required_reference = match (table, value.record_kind()) {
        (TableId::NicknameReservation, 1) => Some(TableId::Account),
        (TableId::ChannelName, 1) => Some(TableId::Channel),
        _ => None,
    };
    if let Some(required) = required_reference {
        let matching_count = value
            .references()
            .iter()
            .filter(|reference| reference.table() == required)
            .count();
        if matching_count != 1 {
            return Err(StorageError::StaleState);
        }
    }
    Ok(())
}

const fn reference_is_legal(source: TableId, target: TableId) -> bool {
    match source {
        TableId::Account => matches!(target, TableId::OpaqueRecord),
        TableId::OpaqueRecord | TableId::NicknameReservation => {
            matches!(target, TableId::Account)
        }
        TableId::Session => matches!(target, TableId::Account | TableId::Channel),
        TableId::Channel => matches!(target, TableId::Account | TableId::Session),
        TableId::ChannelName => matches!(target, TableId::Channel),
        TableId::FederationOrigin => matches!(target, TableId::FederationPeer),
        TableId::RequestResult => matches!(
            target,
            TableId::FederationPeer | TableId::FederationOrigin | TableId::EdgeOutbox
        ),
        TableId::EdgeOutbox => {
            matches!(target, TableId::FederationPeer | TableId::RequestResult)
        }
        TableId::EdgeProjection => matches!(
            target,
            TableId::FederationPeer | TableId::Account | TableId::Session | TableId::Channel
        ),
        TableId::Audit => matches!(
            target,
            TableId::Account | TableId::Session | TableId::Channel | TableId::FederationPeer
        ),
        TableId::AuditCheckpoint => matches!(target, TableId::Audit),
        TableId::KeyCheck
        | TableId::LoginIndex
        | TableId::SpentInvite
        | TableId::History
        | TableId::StateMeta
        | TableId::IntegrityManifest
        | TableId::IntegrityCheckpoint
        | TableId::LoginIndexKeyState
        | TableId::StorageConstruction
        | TableId::StorageOperation
        | TableId::FederationPeer
        | TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => false,
    }
}

/// Converts one logical record charge into its backup stream charge.
fn backup_charge(logical_charge: u64) -> Result<u64, StorageError> {
    logical_charge
        .checked_add(BACKUP_RECORD_LENGTH_PREFIX_BYTES)
        .ok_or(StorageError::Overflow)
}

/// Returns what rows count against the limits of the database and of a backup, given their number
/// and the bytes of their keys and sealed records.
fn row_charges(rows: u64, bytes: u64) -> Result<(u64, u64), StorageError> {
    let overhead = u64::try_from(crate::ROW_OVERHEAD_BYTES).map_err(|_| StorageError::Overflow)?;
    let logical = rows
        .checked_mul(overhead)
        .and_then(|overhead| overhead.checked_add(bytes))
        .ok_or(StorageError::Overflow)?;
    let backup = rows
        .checked_mul(BACKUP_RECORD_LENGTH_PREFIX_BYTES)
        .and_then(|prefixes| prefixes.checked_add(logical))
        .ok_or(StorageError::Overflow)?;
    Ok((logical, backup))
}

/// Returns what the two control records count against the database limit.
fn meta_records_charge() -> Result<u64, StorageError> {
    let header = logical_meta_charge(HEADER_META_KEY.len(), crate::DATABASE_HEADER_BYTES)?;
    let reservation =
        logical_meta_charge(RESERVATION_META_KEY.len(), crate::NONCE_RESERVATION_BYTES)?;
    header
        .checked_add(reservation)
        .ok_or(StorageError::Overflow)
}

/// Rejects prepared rows whose exact sealed bytes disagree with the batch estimate.
///
/// `StorageMutationBatch` predicts the successor accounting from the envelope and manifest
/// layouts before anything is sealed. Startup and backup later require byte-exact equality
/// between StateMeta and the stored rows, so a wrong prediction must fail here instead of
/// producing an authenticated StateMeta that no later open can reconcile.
fn verify_prepared_accounting(
    batch: &StorageMutationBatch,
    rows: &PreparedRows,
) -> Result<(), StorageError> {
    let mut logical = batch.expected_logical_database_bytes();
    let mut backup = batch.expected_backup_stream_bytes();
    for (mutation, value) in batch.mutations().iter().zip(&rows.values) {
        let key_bytes = mutation.key().as_bytes().len();
        if let Some(before) = mutation.before() {
            let before_bytes = usize::try_from(before.sealed_record_bytes())
                .map_err(|_| StorageError::Overflow)?;
            let charge = logical_record_charge(key_bytes, before_bytes)?;
            logical = logical
                .checked_sub(charge)
                .ok_or(StorageError::StaleState)?;
            backup = backup
                .checked_sub(backup_charge(charge)?)
                .ok_or(StorageError::StaleState)?;
        }
        if let Some(value) = value {
            let charge = logical_record_charge(key_bytes, value.len())?;
            logical = logical.checked_add(charge).ok_or(StorageError::Overflow)?;
            backup = backup
                .checked_add(backup_charge(charge)?)
                .ok_or(StorageError::Overflow)?;
        }
    }
    if let Some(manifest) = &rows.manifest {
        let charge = logical_record_charge(manifest.key.len(), manifest.record.len())?;
        logical = logical.checked_add(charge).ok_or(StorageError::Overflow)?;
        backup = backup
            .checked_add(backup_charge(charge)?)
            .ok_or(StorageError::Overflow)?;
    }
    if (logical, backup)
        != (
            batch.resulting_logical_database_bytes(),
            batch.resulting_backup_stream_bytes(),
        )
    {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

fn tracked_commitment_tuple(
    table: TableId,
    stored_key: &StoredKey,
    record_schema: u32,
    sealed_record_id: StorageDigest,
) -> Result<Vec<u8>, StorageError> {
    let mut encoded = Vec::new();
    let capacity = 42_usize
        .checked_add(stored_key.as_bytes().len())
        .ok_or(StorageError::Overflow)?;
    encoded
        .try_reserve_exact(capacity)
        .map_err(|_| StorageError::AllocationFailed)?;
    encoded.extend_from_slice(&table.as_u16().to_be_bytes());
    encoded.extend_from_slice(
        &u32::try_from(stored_key.as_bytes().len())
            .map_err(|_| StorageError::Overflow)?
            .to_be_bytes(),
    );
    encoded.extend_from_slice(stored_key.as_bytes());
    encoded.extend_from_slice(&record_schema.to_be_bytes());
    encoded.extend_from_slice(sealed_record_id.as_bytes());
    Ok(encoded)
}

/// The sealed tracked rows of one batch.
struct PreparedRows {
    /// What the receipt says about each row.
    records: Vec<CommittedRecord>,
    /// The sealed record of each of these rows; `None` deletes the row.
    values: Vec<Option<Vec<u8>>>,
    /// The manifest of these rows, unless there are none.
    manifest: Option<PreparedManifest>,
}

struct PreparedManifest {
    sequence: u64,
    hash: StorageDigest,
    key: [u8; 8],
    record: Vec<u8>,
}

impl PreparedRows {
    /// Returns the rows in the order of table and key, and then their manifest.
    fn writes(&self) -> Vec<RedbWrite<'_>> {
        let rows = self
            .records
            .iter()
            .zip(&self.values)
            .map(|(record, value)| RedbWrite {
                table: record.table,
                key: record.key.as_bytes(),
                value: value.as_deref(),
            });
        let manifest = self.manifest.iter().map(|manifest| RedbWrite {
            table: TableId::IntegrityManifest,
            key: &manifest.key,
            value: Some(&manifest.record),
        });
        rows.chain(manifest).collect()
    }
}

/// The next StateMeta, its sealed record, and the step that makes it the current one.
struct PreparedState {
    state_meta: StateMeta,
    record: Vec<u8>,
    record_id: StorageDigest,
    step: ControlStep,
}

/// The control record that a durable step writes in its transaction, and the guard that
/// replaces the present one afterwards.
struct ControlStep {
    reservation: NonceReservationState,
    guard: RollbackGuard,
}

pub(crate) enum EngineCommitFailure {
    Rejected(StorageError),
    Indeterminate,
}

impl From<RedbCommitFailure> for EngineCommitFailure {
    fn from(failure: RedbCommitFailure) -> Self {
        match failure {
            RedbCommitFailure::Rejected(error) => Self::Rejected(error),
            RedbCommitFailure::Indeterminate => Self::Indeterminate,
        }
    }
}

fn rejected(error: StorageError) -> EngineCommitFailure {
    EngineCommitFailure::Rejected(error)
}

fn indeterminate(_error: StorageError) -> EngineCommitFailure {
    EngineCommitFailure::Indeterminate
}

/// Whether a scratch was refused because the filesystem is below `R(F)` plus its allowance:
/// the one condition answered with disabled durable mutation rather than a closed
/// owner. A failed sample, a refused allowance or a scratch I/O failure is not low disk.
fn scratch_unadmitted(error: StorageError) -> bool {
    error == StorageError::FilesystemRejected(crate::FilesystemCause::InsufficientCapacity)
}

/// Classifies a failure of the verification that a start has put off. A resource refusal is a
/// determinate rejection: the scratch was refused its admission or its allowance, or it failed,
/// and the caller may retry once the resource is back. Anything else means that the rows are not
/// the ones that the ledger names, a state this owner cannot vouch for, and closes it.
fn verification_failure(error: StorageError) -> EngineCommitFailure {
    match error {
        StorageError::AllocationFailed
        | StorageError::AllowanceRefused(_)
        | StorageError::UnboundedRegion(_)
        | StorageError::FilesystemRejected(_)
        | StorageError::DatabaseRejected
        | StorageError::QueueFull
        | StorageError::Unavailable => EngineCommitFailure::Rejected(error),
        StorageError::InvalidEncoding
        | StorageError::UnsupportedVersion
        | StorageError::LimitExceeded
        | StorageError::Overflow
        | StorageError::AuthenticationFailed
        | StorageError::StaleState
        | StorageError::WriterLocked
        | StorageError::DatabaseNotClosed
        | StorageError::ResumeMismatch => EngineCommitFailure::Indeterminate,
    }
}

fn require_meta(store: &RedbStore, key: &[u8]) -> Result<Vec<u8>, StorageError> {
    store.read_meta(key)?.ok_or(StorageError::InvalidEncoding)
}

fn database_binding(header: &DatabaseHeader) -> DatabaseBinding {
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

fn verify_existing(expected: ExistingRecord, encoded: &[u8]) -> Result<(), StorageError> {
    if usize::try_from(expected.sealed_record_bytes()).map_err(|_| StorageError::Overflow)?
        != encoded.len()
    {
        return Err(StorageError::StaleState);
    }
    let sealed = SealedRecord::decode(encoded)?;
    if sealed.record_schema() != expected.record_schema()
        || sealed.record_id()? != expected.sealed_record_id()
    {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

pub(crate) fn draw_nonces_with_faults(
    count: u32,
    faults: &StorageFaultInjector,
) -> Result<Vec<[u8; 24]>, StorageError> {
    let count = usize::try_from(count).map_err(|_| StorageError::Overflow)?;
    let mut nonces = Vec::new();
    nonces
        .try_reserve_exact(count)
        .map_err(|_| StorageError::AllocationFailed)?;
    for _ in 0..count {
        let mut nonce = [0_u8; 24];
        faults.check(StorageFaultSite::NonceDraw, StorageFaultBoundary::Before)?;
        OsEntropy::fill(&mut nonce)?;
        faults.check(StorageFaultSite::NonceDraw, StorageFaultBoundary::After)?;
        nonces.push(nonce);
    }
    Ok(nonces)
}

#[cfg(test)]
pub(crate) mod tests {
    mod bounded_scratch;
    mod bulk;
    mod checkpoints;
    mod crash;
    mod damaged_file;
    mod full_database;
    mod history_reads;
    mod limits_reach;
    mod nonces;
    mod not_closed;
    mod receipts;
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use agenc_relay_crypto::{SigningKey, StorageDigest, derive_login_index};
    use agenc_relay_types::{
        AccountRandomId, DatabaseId, NetworkId, NormalizedLogin, OpaqueCredentialId, RecoveryEpoch,
        ServerIncarnation, TransactionId,
    };

    use super::*;
    use crate::BackupDestination;
    use crate::{
        AllowancePhase, InitialStorageRecord, IntegrityCheckpointTbs, LoginIndexValue,
        PersistentRecordValue, SCHEMA_GENERATION, StorageFaultCase, StorageInitializationConfig,
        StorageInitializationOutcome, initialize_storage,
    };

    const ZERO: StorageDigest = StorageDigest::from_bytes([0; 32]);
    static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct EngineFixture {
        engine: Option<StorageEngine>,
        path: PathBuf,
    }

    impl EngineFixture {
        pub(crate) fn create() -> Result<Self, StorageError> {
            Self::create_with_faults(StorageFaultInjector::disabled())
        }

        /// Opens the engine through one fault schedule after a clean initialization.
        pub(crate) fn create_with_faults(
            faults: StorageFaultInjector,
        ) -> Result<Self, StorageError> {
            let sequence = FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join("engine-unit-tests")
                .join(format!("{}-{sequence}", std::process::id()));
            std::fs::create_dir_all(&path).map_err(crate::filesystem_rejected)?;
            std::fs::set_permissions(
                &path,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .map_err(crate::filesystem_rejected)?;
            let network = NetworkId::from_bytes([21; 32]);
            let server = ServerId::from_bytes([22; 16]);
            let login_key = LoginIndexKey::from_bytes([23; 32]);
            let login_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
            let initial = InitialStorageRecord::new(
                TableId::LoginIndexKeyState,
                StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
                1,
                login_state.encode()?,
            )?;
            let limits = engine_limits();
            let outcome = initialize_storage(StorageInitializationConfig {
                state_directory: StateDirectory::open(&path)?,
                header_tbs: crate::DatabaseHeaderTbs::new(
                    network,
                    server,
                    ServerIncarnation::from_bytes([24; 16]),
                    DatabaseId::from_bytes([25; 16]),
                    1,
                    SCHEMA_GENERATION,
                    RecoveryEpoch::from_bytes([26; 16]),
                )?,
                storage_master_key: StorageMasterKey::from_bytes([27; 32]),
                rollback_guard_root_key: RollbackGuardRootKey::from_bytes([28; 32]),
                initial_records: vec![initial],
                state_generation: 0,
                limits,
            })?;
            if !matches!(outcome, StorageInitializationOutcome::Complete { .. }) {
                return Err(StorageError::Unavailable);
            }
            let engine = open_fixture_engine(&path, faults)?;
            Ok(Self {
                engine: Some(engine),
                path,
            })
        }

        /// Closes the engine and opens the same directory again, as a restart does.
        pub(crate) fn reopen(&mut self) -> Result<(), StorageError> {
            drop(self.engine.take());
            self.engine = Some(open_fixture_engine(
                &self.path,
                StorageFaultInjector::disabled(),
            )?);
            Ok(())
        }

        fn engine(&self) -> Result<&StorageEngine, StorageError> {
            self.engine.as_ref().ok_or(StorageError::Unavailable)
        }

        pub(crate) fn engine_mut(&mut self) -> Result<&mut StorageEngine, StorageError> {
            self.engine.as_mut().ok_or(StorageError::Unavailable)
        }

        /// Returns the private mode-0700 directory that holds this fixture's state.
        pub(crate) fn path(&self) -> &std::path::Path {
            &self.path
        }

        /// Returns the account key that [`Self::advancing_batch`] writes for `byte`.
        pub(crate) fn account_key(byte: u8) -> Result<StoredKey, StorageError> {
            account_key_for_test(byte)
        }

        /// Builds one state-advancing account insertion against the engine's current head.
        pub(crate) fn advancing_batch(
            engine: &StorageEngine,
            byte: u8,
        ) -> Result<StorageMutationBatch, StorageError> {
            advancing_batch(engine, byte)
        }
    }

    impl Drop for EngineFixture {
        fn drop(&mut self) {
            drop(self.engine.take());
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn open_fixture_engine(
        path: &std::path::Path,
        faults: StorageFaultInjector,
    ) -> Result<StorageEngine, StorageError> {
        StorageEngine::open(StorageOpenConfig {
            expected_network_id: NetworkId::from_bytes([21; 32]),
            expected_server_id: ServerId::from_bytes([22; 16]),
            state_directory: StateDirectory::open_with_faults(path, faults)?,
            storage_master_key: StorageMasterKey::from_bytes([27; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([28; 32]),
            login_index_key: LoginIndexKey::from_bytes([23; 32]),
            previous_login_index_key: None,
            limits: engine_limits(),
        })
    }

    const fn engine_limits() -> StorageEngineLimits {
        StorageEngineLimits {
            redb_cache_bytes: 8 * 1_024 * 1_024,
            fixed_reserve_bytes: MIN_FIXED_RESERVE_BYTES,
            reserve_percent: 1,
            database_max_bytes: MIN_STORAGE_BYTES,
            backup_max_bytes: MIN_STORAGE_BYTES,
            integrity_checkpoint_manifests: MIN_CHECKPOINT_MANIFESTS,
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct DirectoryFingerprint {
        directory_inode: u64,
        directory_mtime: i64,
        directory_mtime_nanoseconds: i64,
        entries: Vec<FileFingerprint>,
    }

    #[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
    struct FileFingerprint {
        name: String,
        inode: u64,
        mtime: i64,
        mtime_nanoseconds: i64,
        bytes: Vec<u8>,
    }

    fn directory_fingerprint(path: &Path) -> Result<DirectoryFingerprint, StorageError> {
        let directory = std::fs::symlink_metadata(path).map_err(crate::filesystem_rejected)?;
        let mut entries = std::fs::read_dir(path)
            .map_err(crate::filesystem_rejected)?
            .map(|entry| {
                let entry = entry.map_err(crate::filesystem_rejected)?;
                let name = entry.file_name().into_string().map_err(|_| {
                    StorageError::FilesystemRejected(crate::FilesystemCause::UnsafePath)
                })?;
                let metadata = entry.metadata().map_err(crate::filesystem_rejected)?;
                let bytes = std::fs::read(entry.path()).map_err(crate::filesystem_rejected)?;
                Ok(FileFingerprint {
                    name,
                    inode: metadata.ino(),
                    mtime: metadata.mtime(),
                    mtime_nanoseconds: metadata.mtime_nsec(),
                    bytes,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        entries.sort();
        Ok(DirectoryFingerprint {
            directory_inode: directory.ino(),
            directory_mtime: directory.mtime(),
            directory_mtime_nanoseconds: directory.mtime_nsec(),
            entries,
        })
    }

    fn inspection_config(path: &Path) -> Result<StorageInspectionConfig, StorageError> {
        Ok(StorageInspectionConfig {
            expected_network_id: NetworkId::from_bytes([21; 32]),
            expected_server_id: ServerId::from_bytes([22; 16]),
            state_directory: InspectionStateDirectory::open(path)?,
            storage_master_key: StorageMasterKey::from_bytes([27; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([28; 32]),
            login_index_key: LoginIndexKey::from_bytes([23; 32]),
            previous_login_index_key: None,
            limits: engine_limits(),
        })
    }

    fn assert_recovered_durable_facts_match(
        actual: RecoveredStorageState,
        expected: RecoveredStorageState,
    ) {
        assert_eq!(actual.table_record_counts, expected.table_record_counts);
        assert_eq!(actual.state_generation, expected.state_generation);
        assert_eq!(
            actual.storage_commit_sequence,
            expected.storage_commit_sequence
        );
        assert_eq!(actual.manifest_sequence, expected.manifest_sequence);
        assert_eq!(
            actual.logical_database_bytes,
            expected.logical_database_bytes
        );
        assert_eq!(actual.backup_stream_bytes, expected.backup_stream_bytes);
        assert_eq!(actual.database_binding, expected.database_binding);
        assert_eq!(
            actual.storage_key_generation,
            expected.storage_key_generation
        );
        assert_eq!(actual.recovery_epoch, expected.recovery_epoch);
    }

    fn authenticate_state(
        engine: &mut StorageEngine,
        state: StateMetaTbs,
    ) -> Result<(), StorageError> {
        engine.state_meta = StateMeta::authenticate(
            state,
            engine.header.complete_hash()?,
            &engine.integrity_keys,
        )?;
        Ok(())
    }

    fn active_checkpoint(engine: &StorageEngine) -> Result<IntegrityCheckpointTbs, StorageError> {
        let sequence = engine.state_meta.tbs().checkpoint_manifest_sequence;
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let encoded = engine
            .store
            .read_record(TableId::IntegrityCheckpoint, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &engine.master_key,
            engine.binding,
            TableId::IntegrityCheckpoint,
            1,
            engine.header.tbs().storage_key_generation,
            &key,
        )?;
        Ok(*IntegrityCheckpoint::decode(plaintext.expose_for_storage_codec())?.tbs())
    }

    fn replace_checkpoint(
        engine: &mut StorageEngine,
        key_sequence: u64,
        tbs: IntegrityCheckpointTbs,
    ) -> Result<(), StorageError> {
        let checkpoint = IntegrityCheckpoint::new(tbs)?;
        let key = StoredKey::new(key_sequence.to_be_bytes().to_vec())?;
        let encoded = StorageSealContext::new(
            &engine.master_key,
            engine.binding,
            engine.header.tbs().storage_key_generation,
        )?
        .seal(
            TableId::IntegrityCheckpoint,
            1,
            [29; 24],
            &key,
            &checkpoint.encode()?,
        )?
        .encode()?;
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::IntegrityCheckpoint,
                key: key.as_bytes(),
                value: Some(&encoded),
            }],
        )?;
        let mut state = *engine.state_meta.tbs();
        state.checkpoint_manifest_sequence = key_sequence;
        state.checkpoint_hash = checkpoint.checkpoint_hash();
        authenticate_state(engine, state)
    }

    fn active_manifest(engine: &StorageEngine) -> Result<IntegrityManifestTbs, StorageError> {
        let sequence = engine.state_meta.tbs().manifest_sequence;
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let encoded = engine
            .store
            .read_record(TableId::IntegrityManifest, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &engine.master_key,
            engine.binding,
            TableId::IntegrityManifest,
            1,
            engine.header.tbs().storage_key_generation,
            &key,
        )?;
        let manifest = IntegrityManifest::decode(plaintext.expose_for_storage_codec())?;
        let fields = manifest.tbs();
        IntegrityManifestTbs::new(
            fields.database_instance_id,
            fields.manifest_sequence,
            fields.storage_commit_sequence,
            fields.previous_state_generation,
            fields.resulting_state_generation,
            fields.previous_manifest_hash,
            fields.mutations().to_vec(),
        )
    }

    fn replace_manifest(
        engine: &mut StorageEngine,
        tbs: IntegrityManifestTbs,
    ) -> Result<(), StorageError> {
        let manifest = IntegrityManifest::new(tbs)?;
        let sequence = engine.state_meta.tbs().manifest_sequence;
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let encoded = StorageSealContext::new(
            &engine.master_key,
            engine.binding,
            engine.header.tbs().storage_key_generation,
        )?
        .seal(
            TableId::IntegrityManifest,
            1,
            [30; 24],
            &key,
            &manifest.encode()?,
        )?
        .encode()?;
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::IntegrityManifest,
                key: key.as_bytes(),
                value: Some(&encoded),
            }],
        )?;
        let mut state = *engine.state_meta.tbs();
        state.latest_manifest_hash = manifest.manifest_hash();
        state.state_generation = manifest.tbs().resulting_state_generation;
        authenticate_state(engine, state)
    }

    fn mutation_batch(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
    ) -> Result<StorageMutationBatch, StorageError> {
        let key = StoredKey::new(AccountRandomId::from_bytes([40; 16]).to_text().into_bytes())?;
        let plaintext = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?
        .encode()?;
        StorageMutationBatch::new(
            head,
            accounting,
            vec![RecordMutation::put(
                TableId::Account,
                key,
                1,
                None,
                plaintext,
            )?],
            Vec::new(),
        )
    }

    fn advancing_batch(
        engine: &StorageEngine,
        byte: u8,
    ) -> Result<StorageMutationBatch, StorageError> {
        let mut head = current_head(engine);
        head.transaction_id = TransactionId::from_bytes([byte; 16]);
        head.advances_state = true;
        StorageMutationBatch::new(
            head,
            engine.accounting(),
            vec![RecordMutation::put(
                TableId::Account,
                account_key_for_test(byte)?,
                1,
                None,
                account_plaintext(1)?,
            )?],
            Vec::new(),
        )
    }

    fn current_head(engine: &StorageEngine) -> StorageMutationHead {
        let state = engine.state_meta.tbs();
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([41; 16]),
            expected_storage_commit_sequence: state.storage_commit_sequence,
            expected_state_generation: state.state_generation,
            advances_state: false,
        }
    }

    fn account_plaintext(revision: u64) -> Result<Vec<u8>, StorageError> {
        PersistentRecordValue::new(
            TableId::Account,
            1,
            revision,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?
        .encode()
    }

    fn existing_record(
        engine: &StorageEngine,
        table: TableId,
        key: &StoredKey,
    ) -> Result<ExistingRecord, StorageError> {
        let encoded = engine
            .store
            .read_record(table, key.as_bytes())?
            .ok_or(StorageError::StaleState)?;
        let sealed = SealedRecord::decode(&encoded)?;
        ExistingRecord::new(sealed.record_schema(), sealed.record_id()?, encoded.len())
    }

    fn batch_with(
        engine: &StorageEngine,
        mutation: RecordMutation,
    ) -> Result<StorageMutationBatch, StorageError> {
        StorageMutationBatch::new(
            current_head(engine),
            engine.accounting(),
            vec![mutation],
            Vec::new(),
        )
    }

    /// The whole growth allowance, which every test row set fits.
    fn full_allowance() -> redb::AllocationAllowance {
        redb::AllocationAllowance::new(crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)
    }

    /// Writes rows past the engine's own accounting, repeating its current reservation record.
    fn commit_rows(engine: &StorageEngine, writes: &[RedbWrite<'_>]) -> Result<(), StorageError> {
        let reservation = engine.reservation.encode()?;
        engine
            .store
            .commit_records(writes, &reservation, full_allowance())
            .map(|_| ())
            .map_err(|failure| match failure {
                RedbCommitFailure::Rejected(error) => error,
                RedbCommitFailure::Indeterminate => StorageError::Unavailable,
            })
    }

    fn reopen_config(
        path: &std::path::Path,
        network: NetworkId,
        server: ServerId,
    ) -> Result<StorageOpenConfig, StorageError> {
        Ok(StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: StateDirectory::open(path)?,
            storage_master_key: StorageMasterKey::from_bytes([27; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([28; 32]),
            login_index_key: LoginIndexKey::from_bytes([23; 32]),
            previous_login_index_key: None,
            limits: engine_limits(),
        })
    }

    #[test]
    fn recovered_domain_validation_rejects_wrong_references() -> Result<(), StorageError> {
        let account_key =
            StoredKey::new(AccountRandomId::from_bytes([16; 16]).to_text().into_bytes())?;
        let channel_key = StoredKey::new(vec![1; 16])?;
        let account_reference = RecordReference::new(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
        )?;
        let channel_reference = RecordReference::new(
            TableId::Channel,
            StoredKey::new(channel_key.as_bytes().to_vec())?,
        )?;

        let account = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?;
        assert_eq!(
            validate_recovered_domain_record(TableId::Channel, &account),
            Err(StorageError::StaleState)
        );

        let illegal = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            vec![channel_reference],
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?;
        assert_eq!(
            validate_recovered_domain_record(TableId::Account, &illegal),
            Err(StorageError::StaleState)
        );

        let missing_required = PersistentRecordValue::new(
            TableId::NicknameReservation,
            1,
            1,
            1,
            None,
            Vec::new(),
            b"nickname".to_vec(),
        )?;
        assert_eq!(
            validate_recovered_domain_record(TableId::NicknameReservation, &missing_required),
            Err(StorageError::StaleState)
        );

        let duplicate_required = PersistentRecordValue::new(
            TableId::NicknameReservation,
            1,
            1,
            1,
            None,
            vec![
                account_reference,
                RecordReference::new(
                    TableId::Account,
                    StoredKey::new(AccountRandomId::from_bytes([17; 16]).to_text().into_bytes())?,
                )?,
            ],
            b"nickname".to_vec(),
        )?;
        assert_eq!(
            validate_recovered_domain_record(TableId::NicknameReservation, &duplicate_required),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn rows_count_their_bytes_and_a_fixed_part_each() -> Result<(), StorageError> {
        assert_eq!(row_charges(0, 0), Ok((0, 0)));
        let row = logical_record_charge(8, 100)?;
        assert_eq!(row_charges(1, 108), Ok((row, backup_charge(row)?)));
        assert_eq!(row_charges(3, 324), Ok((3 * row, 3 * backup_charge(row)?)));
        for (rows, bytes) in [(u64::MAX, 0), (1, u64::MAX), (1, u64::MAX - 10)] {
            assert_eq!(row_charges(rows, bytes), Err(StorageError::Overflow));
        }
        Ok(())
    }

    #[test]
    fn storage_engine_limits_reject_every_independent_profile_boundary() {
        assert_eq!(engine_limits().validate(), Ok(engine_limits()));
        let cases = [
            StorageEngineLimits {
                redb_cache_bytes: 0,
                ..engine_limits()
            },
            StorageEngineLimits {
                database_max_bytes: MIN_STORAGE_BYTES - 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                database_max_bytes: MAX_STORAGE_BYTES + 1,
                backup_max_bytes: MAX_STORAGE_BYTES + 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                backup_max_bytes: MIN_STORAGE_BYTES - 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                database_max_bytes: MIN_STORAGE_BYTES + 1,
                backup_max_bytes: MIN_STORAGE_BYTES,
                ..engine_limits()
            },
            StorageEngineLimits {
                fixed_reserve_bytes: MIN_FIXED_RESERVE_BYTES - 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                fixed_reserve_bytes: MAX_STORAGE_BYTES + 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                reserve_percent: 0,
                ..engine_limits()
            },
            StorageEngineLimits {
                reserve_percent: 26,
                ..engine_limits()
            },
            StorageEngineLimits {
                integrity_checkpoint_manifests: MIN_CHECKPOINT_MANIFESTS - 1,
                ..engine_limits()
            },
            StorageEngineLimits {
                integrity_checkpoint_manifests: MAX_RETAINED_MANIFESTS + 1,
                ..engine_limits()
            },
        ];
        for limits in cases {
            assert_eq!(limits.validate(), Err(StorageError::LimitExceeded));
        }
    }

    #[test]
    fn a_backup_keeps_the_limits_that_it_started_with() -> Result<(), StorageError> {
        let initial = StorageRuntimeLimits::new(
            MIN_STORAGE_BYTES * 2,
            MIN_STORAGE_BYTES * 3,
            MIN_CHECKPOINT_MANIFESTS + 1,
        )?;
        let replacement = StorageRuntimeLimits::new(
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS,
        )?;
        let (writer, reader) = storage_limit_pair(initial);
        let mut fixture = EngineFixture::create()?;
        let backup_directory = fixture.path().join("live-limit-backups");
        std::fs::create_dir(&backup_directory).map_err(crate::filesystem_rejected)?;
        std::fs::set_permissions(
            &backup_directory,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .map_err(crate::filesystem_rejected)?;
        let engine = fixture.engine_mut()?;
        engine.runtime_limits = reader;
        engine.publish_runtime_facts();
        engine.refresh_runtime_limits();
        assert_eq!(
            engine.limits.database_max_bytes,
            initial.database_max_bytes()
        );

        engine.start_backup(
            BackupDestination::new(&backup_directory, "frozen.backup")?,
            SigningKey::from_seed(&[91; 64]),
            1,
            [92; 16],
        )?;
        writer.activate(replacement)?;
        engine.refresh_runtime_limits();
        assert_eq!(
            engine.limits.database_max_bytes,
            replacement.database_max_bytes()
        );
        assert_eq!(
            engine
                .backup_job
                .as_ref()
                .ok_or(StorageError::StaleState)?
                .maximum_bytes(),
            initial.backup_max_bytes()
        );
        Ok(())
    }

    #[test]
    fn a_checkpoint_is_ready_as_the_engine_says_until_one_fails_in_the_middle()
    -> Result<(), StorageError> {
        let limits = StorageRuntimeLimits::new(
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS,
        )?;
        let (writer, reader) = storage_limit_pair(limits);
        assert_eq!(writer.checkpoint_ready(), Err(StorageError::Unavailable));
        for checkpoint_ready in [false, true, false] {
            reader.publish_facts(StorageFacts {
                stored: StoredBytes::default(),
                checkpoint_ready,
            });
            assert_eq!(writer.checkpoint_ready(), Ok(checkpoint_ready));
        }
        reader.begin_checkpoint()?;
        reader.poison_checkpoint();
        assert_eq!(writer.checkpoint_ready(), Err(StorageError::Unavailable));
        assert_eq!(writer.activate(limits), Err(StorageError::Unavailable));
        Ok(())
    }

    #[test]
    fn integrity_ledger_rejects_each_genesis_anchor_mismatch() -> Result<(), StorageError> {
        let baseline = EngineFixture::create()?;
        baseline.engine()?.verify_integrity_ledger()?;
        drop(baseline);

        for changed in 0..2 {
            let mut fixture = EngineFixture::create()?;
            let mut checkpoint = active_checkpoint(fixture.engine()?)?;
            match changed {
                0 => checkpoint.previous_checkpoint_hash = StorageDigest::from_bytes([31; 32]),
                _ => checkpoint.cut_manifest_hash = StorageDigest::from_bytes([32; 32]),
            }
            replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
            assert_eq!(
                fixture.engine()?.verify_integrity_ledger(),
                Err(StorageError::StaleState)
            );
        }
        Ok(())
    }

    #[test]
    fn integrity_ledger_rejects_each_checkpoint_to_state_anchor_mismatch()
    -> Result<(), StorageError> {
        for changed in 0..3 {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            let mut state = *engine.state_meta.tbs();
            match changed {
                0 => state.latest_manifest_hash = StorageDigest::from_bytes([33; 32]),
                1 => state.state_generation += 1,
                _ => state.checkpoint_hash = StorageDigest::from_bytes([34; 32]),
            }
            authenticate_state(engine, state)?;
            assert_eq!(
                engine.verify_integrity_ledger(),
                Err(StorageError::StaleState)
            );
        }
        Ok(())
    }

    #[test]
    fn commit_numbers_of_manifests_may_leave_gaps_but_must_grow() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        commit_advancing(engine, 2)?;
        assert_eq!(active_manifest(engine)?.storage_commit_sequence, 2);

        for (manifest_commit, state_commit, expected) in [
            (2, 2, Ok(())),
            (2, 7, Ok(())),
            (5, 5, Ok(())),
            (5, 7, Ok(())),
            (1, 7, Err(StorageError::StaleState)),
            (0, 7, Err(StorageError::StaleState)),
            (5, 4, Err(StorageError::StaleState)),
        ] {
            let mut manifest = active_manifest(engine)?;
            manifest.storage_commit_sequence = manifest_commit;
            replace_manifest(engine, manifest)?;
            let state = StateMetaTbs {
                storage_commit_sequence: state_commit,
                ..*engine.state_meta.tbs()
            };
            authenticate_state(engine, state)?;
            assert_eq!(engine.verify_integrity_ledger(), expected);
        }
        Ok(())
    }

    #[test]
    fn integrity_ledger_rejects_non_genesis_shape_and_tracked_digest_mismatches()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        checkpoint.installation_storage_commit_sequence = 1;
        replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
        drop(fixture);

        for missing_installation_or_predecessor in [true, false] {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            let mut state = *engine.state_meta.tbs();
            state.manifest_sequence = 1;
            authenticate_state(engine, state)?;
            let mut checkpoint = active_checkpoint(fixture.engine()?)?;
            checkpoint.cut_storage_commit_sequence = 1;
            checkpoint.cut_manifest_sequence = 1;
            checkpoint.installation_manifest_sequence = 1;
            checkpoint.previous_checkpoint_hash = if missing_installation_or_predecessor {
                StorageDigest::from_bytes([35; 32])
            } else {
                ZERO
            };
            checkpoint.installation_storage_commit_sequence = if missing_installation_or_predecessor
            {
                0
            } else {
                1
            };
            replace_checkpoint(fixture.engine_mut()?, 1, checkpoint)?;
            assert_eq!(
                fixture.engine()?.verify_integrity_ledger(),
                Err(StorageError::StaleState)
            );
        }

        let mut fixture = EngineFixture::create()?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        checkpoint.tracked_state_digest = StorageDigest::from_bytes([36; 32]);
        replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
        drop(fixture);

        let mut fixture = EngineFixture::create()?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        checkpoint.tracked_record_count += 1;
        replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn the_commit_of_a_checkpoint_has_its_place_among_the_manifests() -> Result<(), StorageError> {
        // Commit 1 is manifest 1, commit 2 installs the checkpoint, commit 3 is manifest 2.
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        engine.checkpoint_now()?;
        commit_advancing(engine, 2)?;
        engine.verify_integrity_ledger()?;
        let installed = active_checkpoint(engine)?;
        assert_eq!(
            (
                installed.cut_storage_commit_sequence,
                installed.installation_storage_commit_sequence,
                installed.installation_manifest_sequence,
            ),
            (1, 2, 1)
        );

        for (commit, manifest) in [(1, 1), (3, 1), (2, 2), (4, 2)] {
            let mut checkpoint = installed;
            checkpoint.installation_storage_commit_sequence = commit;
            checkpoint.installation_manifest_sequence = manifest;
            replace_checkpoint(engine, 1, checkpoint)?;
            assert_eq!(
                engine.verify_integrity_ledger(),
                Err(StorageError::StaleState)
            );
        }
        replace_checkpoint(engine, 1, installed)?;
        engine.verify_integrity_ledger()
    }

    #[test]
    fn integrity_ledger_rejects_installation_sequence_beyond_the_state_head()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        checkpoint.installation_manifest_sequence = 1;
        replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn batch_head_validation_binds_every_authenticated_counter_and_ceiling()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let head = current_head(engine);
        let accounting = engine.accounting();
        let valid = mutation_batch(head, accounting)?;
        engine.validate_batch_head(&valid)?;

        let mut wrong = head;
        wrong.expected_storage_commit_sequence += 1;
        let batch = mutation_batch(wrong, accounting)?;
        assert_eq!(
            engine.validate_batch_head(&batch),
            Err(StorageError::StaleState)
        );

        let mut wrong = head;
        wrong.expected_state_generation += 1;
        let batch = mutation_batch(wrong, accounting)?;
        assert_eq!(
            engine.validate_batch_head(&batch),
            Err(StorageError::StaleState)
        );

        for mismatch in [
            StorageAccountingLimits {
                current_logical_database_bytes: accounting.current_logical_database_bytes + 1,
                ..accounting
            },
            StorageAccountingLimits {
                current_bulk_database_bytes: accounting.current_bulk_database_bytes + 1,
                ..accounting
            },
            StorageAccountingLimits {
                current_backup_stream_bytes: accounting.current_backup_stream_bytes + 1,
                ..accounting
            },
        ] {
            let batch = mutation_batch(head, mismatch)?;
            assert_eq!(
                engine.validate_batch_head(&batch),
                Err(StorageError::StaleState)
            );
        }
        Ok(())
    }

    #[test]
    fn existing_record_verification_rejects_length_schema_and_identifier_mismatches()
    -> Result<(), StorageError> {
        let master = StorageMasterKey::from_bytes([44; 32]);
        let binding = DatabaseBinding::new(
            NetworkId::from_bytes([45; 32]),
            ServerId::from_bytes([46; 16]),
            ServerIncarnation::from_bytes([47; 16]),
            DatabaseId::from_bytes([48; 16]),
        );
        let key = StoredKey::new(AccountRandomId::from_bytes([49; 16]).to_text().into_bytes())?;
        let encoded = StorageSealContext::new(&master, binding, 1)?
            .seal(TableId::Account, 1, [50; 24], &key, b"record")?
            .encode()?;
        let sealed = SealedRecord::decode(&encoded)?;
        let expected = ExistingRecord::new(1, sealed.record_id()?, encoded.len())?;
        verify_existing(expected, &encoded)?;
        assert_eq!(
            verify_existing(
                ExistingRecord::new(1, sealed.record_id()?, encoded.len() + 1)?,
                &encoded,
            ),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            verify_existing(
                ExistingRecord::new(2, sealed.record_id()?, encoded.len())?,
                &encoded,
            ),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            verify_existing(
                ExistingRecord::new(1, StorageDigest::from_bytes([51; 32]), encoded.len(),)?,
                &encoded,
            ),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn read_only_inspection_matches_startup_without_persistent_changes() -> Result<(), StorageError>
    {
        let mut fixture = EngineFixture::create()?;
        let expected = fixture.engine()?.startup_scan()?;
        drop(fixture.engine.take());
        let writer_lock = fixture.path.join("writer.lock");
        std::fs::remove_file(&writer_lock).map_err(crate::filesystem_rejected)?;
        for name in [
            format!(".agenc-recovery-scratch-v1-{}", "a".repeat(32)),
            format!(".rollback.guard.agenc-tmp-v1-{}", "b".repeat(32)),
        ] {
            let _file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(fixture.path.join(name))
                .map_err(crate::filesystem_rejected)?;
        }
        let before = directory_fingerprint(&fixture.path)?;

        let inspected = inspect_storage(inspection_config(&fixture.path)?)?;
        assert_recovered_durable_facts_match(*inspected.state(), expected);
        let key_check = ReadPlan::exact(TableId::KeyCheck, StoredKey::new(KEY_CHECK_KEY.to_vec())?);
        assert_eq!(inspected.read(&key_check)?.records.len(), 1);
        let first = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
        let second = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
        assert_recovered_durable_facts_match(first.startup_scan()?, expected);
        assert_recovered_durable_facts_match(second.startup_scan()?, expected);
        drop(first);
        drop(second);

        assert_eq!(directory_fingerprint(&fixture.path)?, before);
        assert!(!writer_lock.exists());
        Ok(())
    }

    #[test]
    fn read_only_inspection_rejects_a_live_writer() -> Result<(), StorageError> {
        let fixture = EngineFixture::create()?;
        assert_eq!(
            inspect_storage(inspection_config(&fixture.path)?).err(),
            Some(StorageError::DatabaseRejected)
        );
        Ok(())
    }

    #[test]
    fn read_only_inspection_validates_both_guard_successors_without_installing_them()
    -> Result<(), StorageError> {
        for (guard_occurrence, expected_commit_sequence) in [(1, 0), (2, 1)] {
            let faults = StorageFaultInjector::new(
                StorageFaultCase {
                    site: StorageFaultSite::GuardTemporaryCreate,
                    boundary: StorageFaultBoundary::Before,
                },
                u64::MAX,
            )?;
            let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
            faults.arm_after_current(guard_occurrence)?;
            let batch = EngineFixture::advancing_batch(fixture.engine()?, 91)?;
            assert!(!matches!(
                fixture.engine_mut()?.commit(batch),
                CommitOutcome::Committed(_)
            ));
            faults.verify_fired()?;
            drop(fixture.engine.take());
            let guard_path = fixture.path.join("rollback.guard");
            let guard_before = std::fs::read(&guard_path).map_err(crate::filesystem_rejected)?;

            let recovered = inspect_storage(inspection_config(&fixture.path)?)?;
            assert_eq!(
                recovered.state().storage_commit_sequence(),
                expected_commit_sequence
            );
            assert_eq!(
                std::fs::read(guard_path).map_err(crate::filesystem_rejected)?,
                guard_before
            );
        }
        Ok(())
    }

    #[test]
    fn startup_scan_rejects_authenticated_accounting_and_untracked_singleton_corruption()
    -> Result<(), StorageError> {
        for logical in [true, false] {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            let mut state = *engine.state_meta.tbs();
            if logical {
                state.logical_database_bytes += 1;
            } else {
                state.backup_stream_bytes += 1;
            }
            authenticate_state(engine, state)?;
            assert_eq!(engine.startup_scan(), Err(StorageError::StaleState));
        }

        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::KeyCheck,
                key: KEY_CHECK_KEY,
                value: None,
            }],
        )?;
        assert_eq!(engine.startup_scan(), Err(StorageError::StaleState));
        Ok(())
    }

    #[test]
    fn rows_with_hashed_keys_are_refused_under_every_other_key() -> Result<(), StorageError> {
        let fixture = EngineFixture::create()?;
        let context = fixture.engine()?.seal_context()?;
        for (table, body) in [
            (TableId::NicknameReservation, b"Nickname".to_vec()),
            (
                TableId::ChannelName,
                crate::domain_records::fixtures::channel_name_body(1, "#Channel")?,
            ),
        ] {
            let value = PersistentRecordValue::new(table, 1, 1, 0, None, Vec::new(), body)?;
            let key = hashed_row_key(&value, &context)?.ok_or(StorageError::StaleState)?;
            verify_hashed_key(&key, &value, &context)?;
            assert_eq!(
                verify_hashed_key(&StoredKey::new(vec![0; 32])?, &value, &context),
                Err(StorageError::AuthenticationFailed)
            );
        }
        let account = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?;
        verify_hashed_key(&account_key_for_test(1)?, &account, &context)
    }

    #[test]
    fn reference_authority_matrix_is_closed_for_every_table_pair() -> Result<(), StorageError> {
        let legal = [
            (TableId::Account, TableId::OpaqueRecord),
            (TableId::OpaqueRecord, TableId::Account),
            (TableId::NicknameReservation, TableId::Account),
            (TableId::Session, TableId::Account),
            (TableId::Session, TableId::Channel),
            (TableId::Channel, TableId::Account),
            (TableId::Channel, TableId::Session),
            (TableId::ChannelName, TableId::Channel),
            (TableId::FederationOrigin, TableId::FederationPeer),
            (TableId::RequestResult, TableId::FederationPeer),
            (TableId::RequestResult, TableId::FederationOrigin),
            (TableId::RequestResult, TableId::EdgeOutbox),
            (TableId::EdgeOutbox, TableId::FederationPeer),
            (TableId::EdgeOutbox, TableId::RequestResult),
            (TableId::EdgeProjection, TableId::FederationPeer),
            (TableId::EdgeProjection, TableId::Account),
            (TableId::EdgeProjection, TableId::Session),
            (TableId::EdgeProjection, TableId::Channel),
            (TableId::Audit, TableId::Account),
            (TableId::Audit, TableId::Session),
            (TableId::Audit, TableId::Channel),
            (TableId::Audit, TableId::FederationPeer),
            (TableId::AuditCheckpoint, TableId::Audit),
        ];
        for source in TableId::ALL {
            for target in TableId::ALL {
                assert_eq!(
                    std::hint::black_box(reference_is_legal(source, target)),
                    legal.contains(&(source, target)),
                    "unexpected reference authority: {source:?} -> {target:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn record_reference_decoder_covers_every_login_arm_and_non_domain_table()
    -> Result<(), StorageError> {
        let network = NetworkId::from_bytes([61; 32]);
        let login_key = LoginIndexKey::from_bytes([62; 32]);
        let normalized = NormalizedLogin::prepare("reference-matrix")
            .map_err(|_| StorageError::InvalidEncoding)?;
        let stored = LoginIndexStoredKey::new(
            1,
            derive_login_index(&login_key, network, &normalized).map_err(StorageError::from)?,
        )?;
        let stored_key = stored.encode()?;
        let account = AccountRandomId::from_bytes([63; 16]).to_account_id();
        let values = [
            LoginIndexValue::new(
                &stored,
                LoginIndexValueKind::Live {
                    account_id: account,
                    opaque_credential_id: OpaqueCredentialId::from_bytes([64; 32]),
                },
            )?,
            LoginIndexValue::new(&stored, LoginIndexValueKind::Deleted { expires_at: 2 })?,
        ];
        assert_eq!(
            record_references(TableId::LoginIndex, &stored_key, &values[0].encode()?)?.len(),
            2
        );
        assert_eq!(
            record_references(TableId::LoginIndex, &stored_key, &values[1].encode()?)?.len(),
            0
        );
        assert!(
            record_references(
                TableId::KeyCheck,
                &StoredKey::new(KEY_CHECK_KEY.to_vec())?,
                &[0; 32]
            )?
            .is_empty()
        );
        Ok(())
    }

    #[test]
    fn reads_find_committed_rows_and_restored_rows_keep_the_state_generation()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let batch = mutation_batch(current_head(engine), engine.accounting())?;
        assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));

        let key = StoredKey::new(AccountRandomId::from_bytes([40; 16]).to_text().into_bytes())?;
        let missing = account_key_for_test(66)?;
        assert_eq!(
            engine
                .read(&ReadPlan::exact(TableId::Account, key.clone()))?
                .records
                .len(),
            1
        );
        assert!(
            engine
                .read(&ReadPlan::exact(TableId::Account, missing.clone()))?
                .records
                .is_empty()
        );
        let range = ReadPlan::range(
            TableId::Account,
            StoredKey::new(vec![0])?,
            StoredKey::new(vec![u8::MAX; 64])?,
            4,
            crate::MAX_RANGE_READ_BYTES,
        )?;
        assert_eq!(engine.read(&range)?.records.len(), 1);
        assert!(engine.open_row(TableId::Account, &key)?.is_some());
        assert!(engine.open_row(TableId::Account, &missing)?.is_none());

        let before = engine.boundary()?;
        engine.commit_restored(
            vec![RecordMutation::put(
                TableId::Account,
                missing.clone(),
                1,
                None,
                account_plaintext(1)?,
            )?],
            StorageFaultSite::ConstructionBatch,
        )?;
        let after = engine.boundary()?;
        assert_eq!(after.header, before.header);
        assert_eq!(after.state_generation, before.state_generation);
        assert_ne!(after.rollback_guard_hash, before.rollback_guard_hash);
        assert!(engine.open_row(TableId::Account, &missing)?.is_some());

        assert!(engine.checkpoint_cut_would_advance());
        engine.checkpoint_now()?;
        assert!(!engine.checkpoint_cut_would_advance());
        engine.checkpoint_now()?;
        engine.verify_completely()
    }

    #[test]
    fn open_rejects_each_expected_server_identity_mismatch() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        drop(fixture.engine.take());
        let correct_network = NetworkId::from_bytes([21; 32]);
        let correct_server = ServerId::from_bytes([22; 16]);
        assert!(matches!(
            StorageEngine::open(reopen_config(
                &fixture.path,
                NetworkId::from_bytes([90; 32]),
                correct_server,
            )?),
            Err(StorageError::AuthenticationFailed)
        ));
        assert!(matches!(
            StorageEngine::open(reopen_config(
                &fixture.path,
                correct_network,
                ServerId::from_bytes([91; 16]),
            )?),
            Err(StorageError::AuthenticationFailed)
        ));
        assert!(
            StorageEngine::open(reopen_config(
                &fixture.path,
                correct_network,
                correct_server,
            )?)
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn preparing_rows_covers_replacement_deletion_and_a_missing_nonce() -> Result<(), StorageError>
    {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let key = account_key_for_test(92)?;
        let initial = batch_with(
            engine,
            RecordMutation::put(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                1,
                None,
                account_plaintext(1)?,
            )?,
        )?;
        assert_eq!(
            engine
                .prepare_rows(&initial, || Err(StorageError::InvalidEncoding))
                .map(|_| ()),
            Err(StorageError::InvalidEncoding)
        );
        assert!(matches!(
            engine.commit(initial),
            CommitOutcome::Committed(_)
        ));

        let existing = existing_record(engine, TableId::Account, &key)?;
        let replacement = batch_with(
            engine,
            RecordMutation::put(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                1,
                Some(existing),
                account_plaintext(2)?,
            )?,
        )?;
        engine.validate_existing_records(&replacement)?;
        assert!(matches!(
            engine.commit(replacement),
            CommitOutcome::Committed(_)
        ));

        let existing = existing_record(engine, TableId::Account, &key)?;
        let deletion = batch_with(
            engine,
            RecordMutation::delete(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                existing,
            ),
        )?;
        engine.validate_existing_records(&deletion)?;
        assert!(matches!(
            engine.commit(deletion),
            CommitOutcome::Committed(_)
        ));
        Ok(())
    }

    #[test]
    fn prepared_accounting_verification_rejects_a_drifted_sealed_length() -> Result<(), StorageError>
    {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let batch = mutation_batch(current_head(engine), engine.accounting())?;
        let mut nonces =
            draw_nonces_with_faults(batch.seal_count(), &StorageFaultInjector::disabled())?
                .into_iter();
        let mut rows = engine.prepare_rows(&batch, || {
            nonces.next().ok_or(StorageError::InvalidEncoding)
        })?;
        verify_prepared_accounting(&batch, &rows)?;
        rows.manifest
            .as_mut()
            .ok_or(StorageError::StaleState)?
            .record
            .push(0);
        assert_eq!(
            verify_prepared_accounting(&batch, &rows),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn existing_record_validation_rejects_both_presence_mismatches_and_manifest_collision()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let key = account_key_for_test(95)?;
        let before_insert = batch_with(
            engine,
            RecordMutation::put(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                1,
                None,
                account_plaintext(1)?,
            )?,
        )?;
        let committed = batch_with(
            engine,
            RecordMutation::put(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                1,
                None,
                account_plaintext(1)?,
            )?,
        )?;
        assert!(matches!(
            engine.commit(committed),
            CommitOutcome::Committed(_)
        ));
        assert_eq!(
            engine.validate_existing_records(&before_insert),
            Err(StorageError::StaleState)
        );

        let existing = existing_record(engine, TableId::Account, &key)?;
        let missing = account_key_for_test(96)?;
        let expects_present = batch_with(
            engine,
            RecordMutation::delete(TableId::Account, missing, existing),
        )?;
        assert_eq!(
            engine.validate_existing_records(&expects_present),
            Err(StorageError::StaleState)
        );

        let next_manifest = engine.state_meta.tbs().manifest_sequence + 1;
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::IntegrityManifest,
                key: &next_manifest.to_be_bytes(),
                value: Some(b"collision"),
            }],
        )?;
        let valid_existing = existing_record(engine, TableId::Account, &key)?;
        let otherwise_valid = batch_with(
            engine,
            RecordMutation::delete(
                TableId::Account,
                StoredKey::new(key.as_bytes().to_vec())?,
                valid_existing,
            ),
        )?;
        assert_eq!(
            engine.validate_existing_records(&otherwise_valid),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn a_commit_is_refused_at_each_manifest_ceiling() -> Result<(), StorageError> {
        for use_bytes in [false, true] {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            let batch = mutation_batch(current_head(engine), engine.accounting())?;
            if use_bytes {
                engine.retained_manifest_bytes = MAX_RETAINED_MANIFEST_BYTES;
            } else {
                engine.retained_manifest_count = MAX_RETAINED_MANIFESTS;
            }
            assert!(matches!(
                engine.commit(batch),
                CommitOutcome::Rejected(StorageError::LimitExceeded)
            ));
        }
        Ok(())
    }

    #[test]
    fn integrity_ledger_rejects_every_manifest_chain_field_independently()
    -> Result<(), StorageError> {
        for changed in 0..7 {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            let first = advancing_batch(engine, 247)?;
            assert!(matches!(engine.commit(first), CommitOutcome::Committed(_)));
            let second = advancing_batch(engine, 248)?;
            assert!(matches!(engine.commit(second), CommitOutcome::Committed(_)));
            let mut manifest = active_manifest(engine)?;
            match changed {
                0 => manifest.database_instance_id = DatabaseId::from_bytes([249; 16]),
                1 => manifest.manifest_sequence += 1,
                2 => manifest.previous_manifest_hash = StorageDigest::from_bytes([250; 32]),
                3 => manifest.previous_state_generation += 1,
                4 => manifest.storage_commit_sequence += 1,
                5 => {
                    manifest.resulting_state_generation = manifest
                        .previous_state_generation
                        .checked_sub(1)
                        .ok_or(StorageError::Overflow)?;
                }
                _ => {
                    manifest.resulting_state_generation = manifest
                        .previous_state_generation
                        .checked_add(2)
                        .ok_or(StorageError::Overflow)?;
                }
            }
            replace_manifest(engine, manifest)?;
            assert_eq!(
                engine.verify_integrity_ledger(),
                Err(StorageError::StaleState)
            );
        }
        Ok(())
    }

    #[test]
    fn storage_engine_limits_reject_backup_maximum_above_protocol_ceiling() {
        assert_eq!(
            StorageEngineLimits {
                backup_max_bytes: MAX_STORAGE_BYTES + 1,
                ..engine_limits()
            }
            .validate(),
            Err(StorageError::LimitExceeded)
        );
    }

    fn account_key_for_test(byte: u8) -> Result<StoredKey, StorageError> {
        StoredKey::new(
            AccountRandomId::from_bytes([byte; 16])
                .to_text()
                .into_bytes(),
        )
    }

    #[test]
    fn an_active_backup_rejects_a_second_one() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let backup_directory = fixture.path.join("backups");
        std::fs::create_dir(&backup_directory).map_err(crate::filesystem_rejected)?;
        std::fs::set_permissions(
            &backup_directory,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .map_err(crate::filesystem_rejected)?;
        let engine = fixture.engine_mut()?;
        engine.start_backup(
            BackupDestination::new(&backup_directory, "first.backup")?,
            SigningKey::from_seed(&[101; 64]),
            1,
            [102; 16],
        )?;
        assert_eq!(
            engine.start_backup(
                BackupDestination::new(&backup_directory, "second.backup")?,
                SigningKey::from_seed(&[103; 64]),
                2,
                [104; 16],
            ),
            Err(StorageError::QueueFull),
        );
        Ok(())
    }

    #[test]
    fn a_ledger_with_a_third_checkpoint_is_refused() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let placeholder = vec![0_u8; crate::MIN_SEALED_RECORD_BYTES];
        for (key, expected) in [(1_u64, Ok(())), (2, Err(StorageError::LimitExceeded))] {
            commit_rows(
                engine,
                &[RedbWrite {
                    table: TableId::IntegrityCheckpoint,
                    key: &key.to_be_bytes(),
                    value: Some(&placeholder),
                }],
            )?;
            assert_eq!(engine.verify_integrity_ledger(), expected);
        }
        Ok(())
    }

    #[test]
    fn open_rejects_manifest_inventory_and_key_check_identifier_corruption()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let manifest_key = 1_u64.to_be_bytes();
        let placeholder = vec![0_u8; crate::MIN_SEALED_RECORD_BYTES];
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::IntegrityManifest,
                key: &manifest_key,
                value: Some(&placeholder),
            }],
        )?;
        drop(fixture.engine.take());
        assert!(matches!(
            StorageEngine::open(reopen_config(
                &fixture.path,
                NetworkId::from_bytes([21; 32]),
                ServerId::from_bytes([22; 16]),
            )?),
            Err(StorageError::StaleState),
        ));
        drop(fixture);

        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let key = StoredKey::new(KEY_CHECK_KEY.to_vec())?;
        let replacement = StorageSealContext::new(
            &StorageMasterKey::from_bytes([27; 32]),
            engine.binding,
            engine.header.tbs().storage_key_generation,
        )?
        .seal(TableId::KeyCheck, 1, [107; 24], &key, &[108; 32])?
        .encode()?;
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::KeyCheck,
                key: KEY_CHECK_KEY,
                value: Some(&replacement),
            }],
        )?;
        drop(fixture.engine.take());
        assert!(matches!(
            StorageEngine::open(reopen_config(
                &fixture.path,
                NetworkId::from_bytes([21; 32]),
                ServerId::from_bytes([22; 16]),
            )?),
            Err(StorageError::AuthenticationFailed),
        ));
        Ok(())
    }

    /// Reopens a fixture's directory with a growth cap on every operation.
    fn reopen_with_cap(path: &std::path::Path, cap: u64) -> Result<StorageEngine, StorageError> {
        StorageEngine::open(StorageOpenConfig {
            expected_network_id: NetworkId::from_bytes([21; 32]),
            expected_server_id: ServerId::from_bytes([22; 16]),
            state_directory: StateDirectory::open_with_faults(
                path,
                StorageFaultInjector::disabled().with_growth_cap(cap),
            )?,
            storage_master_key: StorageMasterKey::from_bytes([27; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([28; 32]),
            login_index_key: LoginIndexKey::from_bytes([23; 32]),
            previous_login_index_key: None,
            limits: engine_limits(),
        })
    }

    fn reopen(path: &std::path::Path) -> Result<StorageEngine, StorageError> {
        StorageEngine::open(reopen_config(
            path,
            NetworkId::from_bytes([21; 32]),
            ServerId::from_bytes([22; 16]),
        )?)
    }

    fn commit_advancing(
        engine: &mut StorageEngine,
        byte: u8,
    ) -> Result<CommitReceipt, StorageError> {
        let batch = EngineFixture::advancing_batch(engine, byte)?;
        match engine.commit(batch) {
            CommitOutcome::Committed(receipt) => Ok(receipt),
            CommitOutcome::Rejected(error) => Err(error),
            CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
    }

    /// Scans the present state and asks for the installation of the checkpoint.
    fn run_checkpoint(engine: &mut StorageEngine) -> CheckpointOutcome {
        engine.start_checkpoint();
        while engine.checkpoint_is_scanning() {
            engine.service_checkpoint();
        }
        engine.install_checkpoint()
    }

    /// The redb bytes a fresh engine's first state-advancing commit charges, measured once so
    /// the same deterministic commit can be replayed against exactly that cap and one byte less.
    fn first_commit_redb_charge() -> Result<u64, StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        let guards = crate::bounded::guard_replacement_charge(engine.state_directory.block_size())?
            .checked_mul(2)
            .ok_or(StorageError::Overflow)?;
        engine
            .last_operation_charged_bytes
            .checked_sub(guards)
            .ok_or(StorageError::Overflow)
    }

    #[test]
    fn a_durable_operation_is_charged_against_one_allowance_and_cleans_up()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let before = engine.statistics()?;
        assert_eq!(before.last_operation_charged_bytes(), 0);
        assert!(before.deferred_cleanup_pending());
        assert_eq!(before.reclaimed_pages_since_open(), 0);

        commit_advancing(engine, 1)?;
        let after = engine.statistics()?;
        let guards = crate::bounded::guard_replacement_charge(engine.state_directory.block_size())?
            .checked_mul(2)
            .ok_or(StorageError::Overflow)?;
        assert!(after.last_operation_charged_bytes() > guards);
        assert!(
            after.last_operation_charged_bytes() <= crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH
        );
        assert!(!after.deferred_cleanup_pending());
        assert!(after.reclaimed_pages_since_open() >= 1);

        // A checkpoint is one more operation under its own allowance with its own cleanup.
        engine.checkpoint_now()?;
        let checkpointed = engine.statistics()?;
        assert!(checkpointed.last_operation_charged_bytes() > guards);
        assert!(!checkpointed.deferred_cleanup_pending());
        assert!(checkpointed.reclaimed_pages_since_open() > after.reclaimed_pages_since_open());
        Ok(())
    }

    #[test]
    fn the_allowance_boundary_is_exact_and_a_refusal_keeps_the_reserved_nonces()
    -> Result<(), StorageError> {
        let charge = first_commit_redb_charge()?;

        // Exactly the charge fits; nothing remains for the deferred cleanup, which is refused
        // and waits for a later operation.
        let mut exact = EngineFixture::create_with_faults(
            StorageFaultInjector::disabled().with_growth_cap(charge),
        )?;
        let engine = exact.engine_mut()?;
        commit_advancing(engine, 1)?;
        let statistics = engine.statistics()?;
        assert!(statistics.deferred_cleanup_pending());
        assert_eq!(statistics.reclaimed_pages_since_open(), 0);

        // One byte less refuses during preparation: no row is written, the engine reports no
        // charge for the refused operation, and what it drew stays used up.
        let mut short = EngineFixture::create_with_faults(
            StorageFaultInjector::disabled().with_growth_cap(charge - 1),
        )?;
        let engine = short.engine_mut()?;
        let reserved_at_creation = engine.reservation.tbs().nonces_reserved;
        let batch = EngineFixture::advancing_batch(engine, 1)?;
        let seal_count = u64::from(batch.seal_count());
        assert!(matches!(
            engine.commit(batch),
            CommitOutcome::Rejected(StorageError::AllowanceRefused(AllowancePhase::Preparation))
        ));
        assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 0);
        assert_eq!(engine.reservation.tbs().storage_commit_sequence, 0);
        assert_eq!(engine.nonces_drawn, reserved_at_creation + seal_count);
        assert_eq!(
            engine.reservation.tbs().nonces_reserved,
            reserved_at_creation + NONCE_BLOCK
        );
        assert!(
            engine
                .read(&ReadPlan::exact(
                    TableId::Account,
                    EngineFixture::account_key(1)?
                ))?
                .records
                .is_empty()
        );
        assert_eq!(engine.statistics()?.last_operation_charged_bytes(), 0);

        // After a restart nobody knows how much of the block was used, so all of it counts.
        let path = short.path().to_path_buf();
        drop(short.engine.take());
        let mut engine = reopen(&path)?;
        assert_eq!(engine.nonces_drawn, reserved_at_creation + NONCE_BLOCK);
        commit_advancing(&mut engine, 1)?;
        assert_eq!(
            engine.reservation.tbs().nonces_reserved,
            reserved_at_creation + NONCE_BLOCK + NONCE_BLOCK
        );
        assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
        Ok(())
    }

    #[test]
    fn an_allowance_that_cannot_hold_the_reservation_burns_nothing() -> Result<(), StorageError> {
        let mut fixture =
            EngineFixture::create_with_faults(StorageFaultInjector::disabled().with_growth_cap(0))?;
        let engine = fixture.engine_mut()?;
        let reservation_before = engine.reservation.encode()?;
        let guard_before = engine.guard.encode()?;
        assert!(matches!(
            commit_advancing(engine, 1),
            Err(StorageError::AllowanceRefused(AllowancePhase::Mutation))
        ));
        assert_eq!(engine.reservation.encode()?, reservation_before);
        assert_eq!(engine.guard.encode()?, guard_before);
        assert_eq!(
            engine.store.read_meta(RESERVATION_META_KEY)?,
            Some(reservation_before)
        );
        assert_eq!(engine.statistics()?.last_operation_charged_bytes(), 0);
        Ok(())
    }

    #[test]
    fn a_checkpoint_refused_by_its_allowance_installs_nothing() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let path = fixture.path().to_path_buf();
        commit_advancing(fixture.engine_mut()?, 1)?;
        drop(fixture.engine.take());

        let mut engine = reopen_with_cap(&path, 0)?;
        let checkpoint_before = engine.state_meta.tbs().checkpoint_manifest_sequence;
        assert!(matches!(
            run_checkpoint(&mut engine),
            CheckpointOutcome::Rejected(StorageError::AllowanceRefused(AllowancePhase::Mutation))
        ));
        assert_eq!(
            engine.state_meta.tbs().checkpoint_manifest_sequence,
            checkpoint_before
        );
        assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
        Ok(())
    }

    #[test]
    fn deferred_cleanup_waits_for_a_live_reader_and_resumes_after_a_reopen()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let path = fixture.path().to_path_buf();
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        assert!(!engine.statistics()?.deferred_cleanup_pending());

        // A reader pins the pages the next operation frees: its cleanup reclaims none of them,
        // and they are not eligible, so nothing eligible is reported pending either.
        let reader = engine.store.snapshot()?;
        let reclaimed_before = engine.statistics()?.reclaimed_pages_since_open();
        commit_advancing(engine, 2)?;
        let pinned = engine.statistics()?;
        assert!(!pinned.deferred_cleanup_pending());
        assert_eq!(pinned.reclaimed_pages_since_open(), reclaimed_before);
        drop(reader);

        // An owner that stops without a clean shutdown only persists, so the reopen finds the
        // backlog and the first reclamation drains it.
        engine.close_bounded(false);
        drop(fixture.engine.take());
        let engine = reopen(&path)?;
        assert!(engine.statistics()?.deferred_cleanup_pending());
        let progress = engine
            .store
            .reclaim_deferred(engine.operation_allowance(0)?.allowance())
            .ok()
            .and_then(MaintenanceOutcome::completed)
            .ok_or(StorageError::StaleState)?;
        assert!(progress.records >= 1);
        assert!(progress.pages >= 1);
        assert!(!progress.remaining);
        Ok(())
    }

    #[test]
    fn a_bounded_close_persists_the_allocator_state_or_leaves_the_repair_to_the_next_open()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let path = fixture.path().to_path_buf();
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        engine.close_bounded(true);
        drop(fixture.engine.take());

        // A close within its allowance leaves the next open clean.
        let engine = reopen(&path)?;
        assert!(!engine.startup_scan()?.database_repaired());
        drop(engine);

        // A close the free-space gate refuses receives no allowance at all, so it persists
        // nothing and the drop path cannot run its own unmetered transaction; the next open
        // repairs exactly as after a crash and finds the committed state intact.
        let mut engine = reopen(&path)?;
        commit_advancing(&mut engine, 2)?;
        engine.limits.fixed_reserve_bytes =
            u64::MAX - crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
        engine.close_bounded(true);
        drop(engine);
        let engine = reopen(&path)?;
        let recovered = engine.startup_scan()?;
        assert!(recovered.database_repaired());
        assert_eq!(recovered.storage_commit_sequence(), 2);
        assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 2);
        Ok(())
    }

    #[test]
    fn idle_open_and_clean_close_cycles_do_not_grow_the_database() -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let path = fixture.path().to_path_buf();
        commit_advancing(fixture.engine_mut()?, 1)?;
        fixture.engine_mut()?.close_bounded(true);
        drop(fixture.engine.take());

        // Every clean close reclaims what the previous close freed before it persists, so a
        // database nobody writes to keeps its length however often it is opened and closed.
        let mut lengths = Vec::new();
        for _ in 0..6 {
            let mut engine = reopen(&path)?;
            assert!(!engine.startup_scan()?.database_repaired());
            engine.close_bounded(true);
            drop(engine);
            lengths.push(
                std::fs::metadata(path.join("database.redb"))
                    .map_err(crate::filesystem_rejected)?
                    .len(),
            );
        }
        let settled = lengths.get(1).copied().ok_or(StorageError::StaleState)?;
        assert!(
            lengths.iter().skip(1).all(|length| *length == settled),
            "idle cycles changed the database length: {lengths:?}"
        );
        Ok(())
    }
}
