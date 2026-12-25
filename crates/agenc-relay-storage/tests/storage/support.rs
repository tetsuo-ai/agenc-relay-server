//! Fixtures the storage tests share: directories, databases, identities and record bodies.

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
    BackupTrustKey, InitialStorageRecord, LoginIndexKeyState, ProtocolRecordBody,
    SCHEMA_GENERATION, StateDirectory, StorageAccountingLimits, StorageEngineLimits, StorageError,
    StorageInitializationConfig, StorageInitializationOutcome, StorageOpenConfig, StoredKey,
    TableId, initialize_storage,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation,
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
        ProtocolRecordBody::new(table, kind, 1, bytes)?.encode()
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

pub(crate) struct InitializedLiveFixture {
    pub(crate) directory: TestDirectory,
    pub(crate) logical_database_bytes: u64,
    pub(crate) backup_stream_bytes: u64,
}

impl InitializedLiveFixture {
    pub(crate) fn accounting(&self) -> StorageAccountingLimits {
        StorageAccountingLimits {
            current_logical_database_bytes: self.logical_database_bytes,
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: self.backup_stream_bytes,
            database_max_bytes: test_limits().database_max_bytes,
            backup_max_bytes: test_limits().backup_max_bytes,
        }
    }
}

pub(crate) fn initialized_live_fixture() -> Result<InitializedLiveFixture, Box<dyn Error>> {
    let network = NetworkId::from_bytes([201; 32]);
    let login_key = LoginIndexKey::from_bytes([203; 32]);
    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    initialized_live_fixture_from(vec![InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?])
}

pub(crate) fn initialized_live_fixture_from(
    initial_records: Vec<InitialStorageRecord>,
) -> Result<InitializedLiveFixture, Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let network = NetworkId::from_bytes([201; 32]);
    let outcome = initialize_storage(StorageInitializationConfig {
        state_directory: StateDirectory::open(directory.path())?,
        header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
            network,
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
    })?;
    let StorageInitializationOutcome::Complete {
        logical_database_bytes,
        backup_stream_bytes,
        ..
    } = outcome
    else {
        return Err("live fixture initialization was indeterminate".into());
    };
    Ok(InitializedLiveFixture {
        directory,
        logical_database_bytes,
        backup_stream_bytes,
    })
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
        TableId::RequestResult => vec![6; 16],
        TableId::EdgeOutbox | TableId::EdgeProjection => vec![7; 10],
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
