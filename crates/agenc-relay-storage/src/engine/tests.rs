//! Tests of the storage engine, and the database that they work with.
#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_crypto::{SigningKey, StorageDigest, derive_login_index};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, NormalizedLogin, OpaqueCredentialId, RecoveryEpoch,
    ServerId, ServerIncarnation, TransactionId,
};

use super::commit::{backup_charge, row_charges, verify_existing, verify_prepared_accounting};
use super::figures::{CheckpointOutcome, CheckpointReceipt, RecoveredStorageState};
use super::limits::{
    MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS, MAX_STORAGE_BYTES,
    MIN_CHECKPOINT_MANIFESTS, MIN_FIXED_RESERVE_BYTES, MIN_STORAGE_BYTES, StorageEngineLimits,
    StorageRuntimeLimits,
};
use super::opening::{StorageInspectionConfig, StorageOpenConfig, inspect_storage};
use super::scan::{
    record_references, reference_is_legal, validate_recovered_domain_record, verify_hashed_key,
};
use super::steps::{
    EngineCommitFailure, NONCE_BLOCK, STEPS_PER_GUARD, draw_nonces_with_faults, rejected,
};
use super::*;
use crate::records::hashed_row_key;
use crate::redb_store::{RESERVATION_META_KEY, RedbCommitFailure, RedbWrite};
use crate::{
    BULK_RECORD_SCHEMA, BackupDestination, CommitOutcome, CommitReceipt, CommittedRecord,
    InitialStorageRecord, InspectionStateDirectory, IntegrityCheckpoint, IntegrityCheckpointTbs,
    IntegrityManifest, IntegrityManifestTbs, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, LoginIndexValueKind, MAX_NONCE_DRAWS, PersistentRecordValue, RecordMutation,
    RecordReference, SCHEMA_GENERATION, StateDirectory, StateMetaTbs, StorageAccountingLimits,
    StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StorageInitializationConfig, StorageInitializationOutcome, StorageMutationBatch,
    StorageMutationHead, initialize_storage, logical_record_charge,
};

mod batches;
mod bounded_scratch;
mod bulk;
mod checkpoints;
mod crash;
mod damaged_file;
mod flushes;
mod full_database;
mod guard;
mod history_reads;
mod ledger;
mod limits;
mod nonces;
mod not_closed;
mod opening;
mod power_failure;
mod receipts;
mod references;
mod room;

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
    pub(crate) fn create_with_faults(faults: StorageFaultInjector) -> Result<Self, StorageError> {
        let mut fixture = Self::without_database()?;
        fixture.initialize(StorageFaultInjector::disabled())?;
        fixture.engine = Some(open_fixture_engine(&fixture.path, faults)?);
        Ok(fixture)
    }

    /// Makes the directory and nothing in it.
    fn without_database() -> Result<Self, StorageError> {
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
        Ok(Self { engine: None, path })
    }

    fn initialize(&self, faults: StorageFaultInjector) -> Result<(), StorageError> {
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
            state_directory: StateDirectory::open_with_faults(&self.path, faults)?,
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
        match outcome {
            StorageInitializationOutcome::Complete { .. } => Ok(()),
            StorageInitializationOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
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
        // Nothing stays in memory, so that a test can let every read of the file fail.
        redb_cache_bytes: 1,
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

fn authenticate_state(engine: &mut StorageEngine, state: StateMetaTbs) -> Result<(), StorageError> {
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

fn advancing_batch(engine: &StorageEngine, byte: u8) -> Result<StorageMutationBatch, StorageError> {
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

/// What the last operation of the engine has taken of its allowance, or nothing before the first.
fn last_charge(engine: &StorageEngine) -> Result<Option<u64>, StorageError> {
    let whole = engine.operation_allowance()?.allowance().bytes();
    Ok(engine.allowance_left.map(|left| whole - left))
}

/// What an operation of the relay may take.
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

fn account_key_for_test(byte: u8) -> Result<StoredKey, StorageError> {
    StoredKey::new(
        AccountRandomId::from_bytes([byte; 16])
            .to_text()
            .into_bytes(),
    )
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

fn commit_advancing(engine: &mut StorageEngine, byte: u8) -> Result<CommitReceipt, StorageError> {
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
