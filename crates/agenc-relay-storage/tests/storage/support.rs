//! What the storage tests share: directories, databases, keys, rows and batches.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_crypto::{
    LoginIndexKey, RollbackGuardRootKey, SigningKey, StorageDigest, StorageMasterKey,
};
use agenc_relay_storage::history_records::HISTORY_COORDINATOR_RESULT_KIND;
use agenc_relay_storage::{
    BackupTrustKey, CommitOutcome, CommitReceipt, DatabaseHeaderTbs, ExistingRecord,
    InitialStorageRecord, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, PersistentRecordValue,
    ReadPlan, RecordMutation, SCHEMA_GENERATION, SealedRecord, StateDirectory,
    StorageAccountingLimits, StorageEngineLimits, StorageError, StorageFaultInjector,
    StorageInitializationConfig, StorageMutationBatch, StorageMutationHead, StorageOpenConfig,
    StorageOwner, StoragePort, StoredKey, TableId, federation_body, initialize_storage,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation,
    TransactionId,
};

pub(crate) static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The names in a directory, in order.
pub(crate) fn directory_names(directory: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let names = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name());
    let mut names: Vec<String> = names
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

pub(crate) const DOMAIN_TABLES: [TableId; 15] = [
    TableId::Account,
    TableId::OpaqueRecord,
    TableId::NicknameReservation,
    TableId::SpentInvite,
    TableId::Session,
    TableId::Channel,
    TableId::ChannelName,
    TableId::FederationPeer,
    TableId::FederationOrigin,
    TableId::RequestResult,
    TableId::EdgeOutbox,
    TableId::EdgeProjection,
    TableId::History,
    TableId::Audit,
    TableId::AuditCheckpoint,
];

pub(crate) fn domain_body(
    table: TableId,
    kind: u16,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, StorageError> {
    if table == TableId::History {
        return crate::history_records::body(kind);
    }
    if table == TableId::RequestResult && kind == HISTORY_COORDINATOR_RESULT_KIND {
        return crate::history_records::result_body();
    }
    if kind == 1
        && matches!(
            table,
            TableId::Account | TableId::Session | TableId::Channel
        )
    {
        return crate::domain_records::live_body(table, bytes.first().copied().unwrap_or(1));
    }
    if table == TableId::NicknameReservation && kind == 1 {
        return Ok(b"nickname".to_vec());
    }
    if table == TableId::ChannelName && kind == 1 {
        return crate::domain_records::channel_name_body(8, "#channel");
    }
    if matches!(
        table,
        TableId::FederationPeer
            | TableId::FederationOrigin
            | TableId::RequestResult
            | TableId::EdgeOutbox
            | TableId::EdgeProjection
    ) {
        federation_body(table, kind, &bytes)
    } else {
        Ok(bytes)
    }
}

pub(crate) fn account_key_bytes(seed: u8) -> Vec<u8> {
    AccountRandomId::from_bytes([seed; 16])
        .to_text()
        .into_bytes()
}

pub(crate) struct TestDirectory(PathBuf);

impl TestDirectory {
    pub(crate) fn create() -> Result<Self, Box<dyn Error>> {
        let sequence = DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agenc-relay-storage-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn protected_key_file(
    directory: &Path,
    name: &str,
    bytes: [u8; 32],
) -> Result<PathBuf, Box<dyn Error>> {
    let path = directory.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(path)
}

pub(crate) fn test_limits() -> StorageEngineLimits {
    StorageEngineLimits {
        redb_cache_bytes: 8 * 1_024 * 1_024,
        fixed_reserve_bytes: 64 * 1_024 * 1_024,
        reserve_percent: 1,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 1_073_741_824,
        integrity_checkpoint_manifests: 10_000,
    }
}

/// What a database of these tests is made with.
pub(crate) fn initialization(
    state_directory: StateDirectory,
    initial_records: Vec<InitialStorageRecord>,
) -> Result<StorageInitializationConfig, StorageError> {
    Ok(StorageInitializationConfig {
        state_directory,
        header_tbs: DatabaseHeaderTbs::new(
            NetworkId::from_bytes([201; 32]),
            ServerId::from_bytes([202; 16]),
            ServerIncarnation::from_bytes([204; 16]),
            DatabaseId::from_bytes([205; 16]),
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([206; 16]),
        )?,
        storage_master_key: StorageMasterKey::from_bytes([207; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([208; 32]),
        initial_records,
        state_generation: 0,
        limits: test_limits(),
    })
}

/// The row that every database begins with.
pub(crate) fn login_key_state() -> Result<InitialStorageRecord, StorageError> {
    let login_key = LoginIndexKey::from_bytes([203; 32]);
    let key_id = login_key.key_id(NetworkId::from_bytes([201; 32]));
    InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        LoginIndexKeyState::stable(1, key_id)?.encode()?,
    )
}

pub(crate) fn new_database() -> Result<TestDirectory, Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let state_directory = StateDirectory::open(directory.path())?;
    initialize_storage(initialization(state_directory, vec![login_key_state()?])?)?;
    Ok(directory)
}

/// Opens the database in this directory and starts its owner.
pub(crate) fn start(database: &TestDirectory) -> Result<StorageOwner, StorageError> {
    start_with_faults(database, StorageFaultInjector::disabled())
}

pub(crate) fn start_with_faults(
    database: &TestDirectory,
    faults: StorageFaultInjector,
) -> Result<StorageOwner, StorageError> {
    let state_directory = StateDirectory::open_with_faults(database.path(), faults)?;
    StorageOwner::start(live_open_config(state_directory))
}

/// What the next batch has to say about the present state of the storage.
pub(crate) fn present_state(
    port: &StoragePort,
) -> Result<(StorageMutationHead, StorageAccountingLimits), StorageError> {
    let figures = port.try_statistics()?.wait()?;
    let [
        _,
        _,
        _,
        _,
        _,
        _,
        state_generation,
        _,
        storage_commit_sequence,
        ..,
    ] = figures.values();
    let head = StorageMutationHead {
        transaction_id: TransactionId::from_bytes([1; 16]),
        expected_storage_commit_sequence: storage_commit_sequence,
        expected_state_generation: state_generation,
        advances_state: true,
    };
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: figures.logical_database_bytes(),
        current_bulk_database_bytes: figures.bulk_database_bytes(),
        current_backup_stream_bytes: figures.backup_stream_bytes(),
        database_max_bytes: test_limits().database_max_bytes,
        backup_max_bytes: test_limits().backup_max_bytes,
    };
    Ok((head, accounting))
}

/// Stores these rows with one batch.
pub(crate) fn commit(
    port: &StoragePort,
    mutations: Vec<RecordMutation>,
) -> Result<CommitReceipt, Box<dyn Error>> {
    let (head, accounting) = present_state(port)?;
    let batch = StorageMutationBatch::new(head, accounting, mutations, Vec::new())?;
    committed(port.try_commit(batch)?.wait()?)
}

pub(crate) fn committed(outcome: CommitOutcome) -> Result<CommitReceipt, Box<dyn Error>> {
    match outcome {
        CommitOutcome::Committed(receipt) => Ok(receipt),
        CommitOutcome::Rejected(error) => Err(error.into()),
        CommitOutcome::Indeterminate => Err("nobody can tell whether the batch is stored".into()),
    }
}

/// The key of the account with this number.
pub(crate) fn account_key(number: u32) -> Result<StoredKey, StorageError> {
    let id = (u128::from(number) << 96).to_be_bytes();
    StoredKey::new(AccountRandomId::from_bytes(id).to_text().into_bytes())
}

/// Adds the account with this number.
pub(crate) fn new_account(number: u32) -> Result<RecordMutation, StorageError> {
    let body = crate::domain_records::live_body(TableId::Account, 1)?;
    let row = PersistentRecordValue::new(TableId::Account, 1, 1, 1, None, Vec::new(), body)?;
    RecordMutation::put(
        TableId::Account,
        account_key(number)?,
        1,
        None,
        row.encode()?,
    )
}

/// Describes a stored row for the change that replaces or deletes it.
pub(crate) fn existing(
    port: &StoragePort,
    table: TableId,
    key: &StoredKey,
) -> Result<ExistingRecord, Box<dyn Error>> {
    let read = port.try_read(ReadPlan::exact(table, key.clone()))?.wait()?;
    let record = read.records.first().ok_or("the row is missing")?;
    let sealed = SealedRecord::decode(&record.sealed_record)?;
    Ok(ExistingRecord::new(
        sealed.record_schema(),
        sealed.record_id()?,
        record.sealed_record.len(),
    )?)
}

pub(crate) fn live_open_config(state_directory: StateDirectory) -> StorageOpenConfig {
    StorageOpenConfig {
        expected_network_id: NetworkId::from_bytes([201; 32]),
        expected_server_id: ServerId::from_bytes([202; 16]),
        state_directory,
        storage_master_key: StorageMasterKey::from_bytes([207; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([208; 32]),
        login_index_key: LoginIndexKey::from_bytes([203; 32]),
        previous_login_index_key: None,
        limits: test_limits(),
    }
}

pub(crate) fn key_for(table: TableId) -> Result<StoredKey, Box<dyn Error>> {
    let bytes = match table {
        TableId::Account => account_key_bytes(1),
        TableId::OpaqueRecord => account_key_bytes(2),
        TableId::SpentInvite | TableId::Session | TableId::Channel => vec![1; 16],
        TableId::NicknameReservation | TableId::ChannelName => vec![2; 32],
        TableId::FederationPeer => vec![4; 16],
        TableId::FederationOrigin => vec![5; 48],
        TableId::RequestResult => vec![6; 64],
        TableId::EdgeOutbox => vec![7; 32],
        TableId::EdgeProjection => vec![7; 58],
        TableId::History => agenc_relay_storage::history_records::history_control_key(
            agenc_relay_types::ChannelInstanceId::from_bytes([1; 16]),
        )?
        .as_bytes()
        .to_vec(),
        TableId::Audit | TableId::AuditCheckpoint => vec![9; 8],
        _ => return Err("not a domain table".into()),
    };
    Ok(StoredKey::new(bytes)?)
}

/// Trusts one signing key for every creation time.
pub(crate) fn trusted_signer(key: &SigningKey) -> Result<BackupTrustKey, StorageError> {
    BackupTrustKey::new(key.public_key().fingerprint(), 0, u64::MAX)
}

pub(crate) fn digest(byte: u8) -> StorageDigest {
    StorageDigest::from_bytes([byte; 32])
}
