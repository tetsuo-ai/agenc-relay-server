//! Fixtures the storage tests share: directories, databases, identities and record bodies.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, RollbackGuardRootKey, StorageDigest, StorageMasterKey,
    rekey_transform_profile_hash,
};
use agenc_relay_storage::{
    ConstructionAdmission, ConstructionAdmissionPolicy, ConstructionCapacityObserver,
    ConstructionDirectory, ConstructionExecutor, ConstructionLimits, ConstructionPlan,
    ConstructionSourceReader, ConstructionSourceRecord, ConstructionTarget, ExactCopyTransformer,
    InitialStorageRecord, LoginIndexKeyState, PersistentRecordValue, ProtocolRecordBody,
    SCHEMA_GENERATION, SealedRecord, StateDirectory, StorageAccountingLimits, StorageConstruction,
    StorageConstructionAction, StorageConstructionCursor, StorageConstructionKind,
    StorageConstructionPlanEntry, StorageConstructionSource, StorageConstructionSourceKind,
    StorageEngineLimits, StorageError, StorageFaultInjector, StorageInitializationConfig,
    StorageInitializationMode, StorageInitializationOutcome, StorageOpenConfig,
    StorageOperationIdentity, StorageSealContext, StoredKey, TableId, construction_plan_hash,
    initialize_storage,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation,
};

pub(crate) static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) const DOMAIN_TABLES: [TableId; 17] = [
    TableId::Account,
    TableId::OpaqueRecord,
    TableId::AuthTransaction,
    TableId::NicknameReservation,
    TableId::RegistrationInvite,
    TableId::Session,
    TableId::Channel,
    TableId::ChannelName,
    TableId::Sanction,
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
    if kind == 1
        && matches!(
            table,
            TableId::Account | TableId::Session | TableId::Channel | TableId::Sanction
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

pub(crate) struct RekeyConstructionFixture {
    pub(crate) _root: TestDirectory,
    pub(crate) output: PathBuf,
    pub(crate) staging: PathBuf,
    pub(crate) output_path_hash: StorageDigest,
    pub(crate) network: NetworkId,
    pub(crate) server: ServerId,
    pub(crate) target_master_bytes: [u8; 32],
    pub(crate) target_guard_bytes: [u8; 32],
    pub(crate) login_key_bytes: [u8; 32],
    pub(crate) source_master_bytes: [u8; 32],
    pub(crate) source_binding: DatabaseBinding,
    pub(crate) account_sealed: Vec<u8>,
    pub(crate) account_record_id: StorageDigest,
    pub(crate) login_state_sealed: Vec<u8>,
    pub(crate) login_state_record_id: StorageDigest,
}

impl RekeyConstructionFixture {
    pub(crate) fn create() -> Result<Self, Box<dyn Error>> {
        let root = TestDirectory::create()?;
        let output = root.path().join("fault-rekeyed-state");
        let directory = ConstructionDirectory::open(&output, false)?;
        let staging = directory.selected_path();
        let output_path_hash = directory.output_path_hash();
        let network = NetworkId::from_bytes([121; 32]);
        let server = ServerId::from_bytes([122; 16]);
        let target_database = DatabaseId::from_bytes([123; 16]);
        let login_key_bytes = [124; 32];
        let login_key = LoginIndexKey::from_bytes(login_key_bytes);
        let login_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
        let login_state_key =
            StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
        let source_master_bytes = [125; 32];
        let target_master_bytes = [126; 32];
        let source_guard_bytes = [127; 32];
        let target_guard_bytes = [128; 32];
        let source_binding = DatabaseBinding::new(
            network,
            server,
            ServerIncarnation::from_bytes([129; 16]),
            DatabaseId::from_bytes([130; 16]),
        );
        let login_state_sealed = StorageSealContext::new(
            &StorageMasterKey::from_bytes(source_master_bytes),
            source_binding,
            1,
        )?
        .seal(
            TableId::LoginIndexKeyState,
            1,
            [131; 24],
            &login_state_key,
            &login_state.encode()?,
        )?
        .encode()?;
        let login_state_record_id = SealedRecord::decode(&login_state_sealed)?.record_id()?;
        let account_key = StoredKey::new(account_key_bytes(3))?;
        let account_plaintext = PersistentRecordValue::new(
            TableId::Account,
            1,
            7,
            9,
            None,
            Vec::new(),
            crate::domain_records::live_body(TableId::Account, 132)?,
        )?
        .encode()?;
        let account_sealed = StorageSealContext::new(
            &StorageMasterKey::from_bytes(source_master_bytes),
            source_binding,
            1,
        )?
        .seal(
            TableId::Account,
            1,
            [133; 24],
            &account_key,
            &account_plaintext,
        )?
        .encode()?;
        let account_record_id = SealedRecord::decode(&account_sealed)?.record_id()?;
        let plan_hash = construction_plan_hash(
            StorageConstructionKind::Rekey,
            &[
                rekey_entry(TableId::Account, &account_key, account_record_id)?,
                rekey_login_state_entry(&login_state_key, login_state_record_id)?,
            ],
            agenc_relay_storage::MAX_CONSTRUCTION_PLAN_BYTES,
        )?;
        let identity = StorageOperationIdentity {
            kind: StorageConstructionKind::Rekey,
            command_version: 1,
            source_database_header_hash: digest(134),
            target_database_header_hash: digest(0),
            source_rollback_guard_hash: digest(135),
            source_stream_digest: None,
            schema_generation: SCHEMA_GENERATION,
            transform_profile_hash: rekey_transform_profile_hash()?,
            target_database_instance_id: target_database,
            source_master_key_id: StorageMasterKey::from_bytes(source_master_bytes)
                .source_operation_key_id()?,
            source_guard_root_key_id: RollbackGuardRootKey::from_bytes(source_guard_bytes)
                .source_operation_key_id()?,
            target_master_key_id: StorageMasterKey::from_bytes(target_master_bytes)
                .target_operation_key_id()?,
            target_guard_root_key_id: RollbackGuardRootKey::from_bytes(target_guard_bytes)
                .target_operation_key_id()?,
            planned_entry_count: 2,
            construction_plan_hash: plan_hash,
        };
        let marker = StorageConstruction {
            identity,
            output_path_hash,
            next_target: StorageConstructionCursor::BeforeFirst,
            target_records_committed: 0,
        };
        let outcome = initialize_storage(StorageInitializationConfig {
            state_directory: StateDirectory::open(&staging)?,
            header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
                network,
                server,
                ServerIncarnation::from_bytes([136; 16]),
                target_database,
                1,
                SCHEMA_GENERATION,
                RecoveryEpoch::from_bytes([137; 16]),
            )?,
            storage_master_key: StorageMasterKey::from_bytes(target_master_bytes),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_bytes),
            mode: StorageInitializationMode::Construction,
            initial_records: vec![InitialStorageRecord::new(
                TableId::StorageConstruction,
                StoredKey::new(agenc_relay_storage::STORAGE_CONSTRUCTION_KEY.to_vec())?,
                1,
                marker.encode()?,
            )?],
            account_service_response_count: 0,
            state_generation: 7,
            predecessor_guard_hash: identity.source_rollback_guard_hash,
            limits: test_limits(),
        })?;
        if !matches!(outcome, StorageInitializationOutcome::Complete { .. }) {
            return Err("fault construction initialization did not complete".into());
        }
        Ok(Self {
            _root: root,
            output,
            staging,
            output_path_hash,
            network,
            server,
            target_master_bytes,
            target_guard_bytes,
            login_key_bytes,
            source_master_bytes,
            source_binding,
            account_sealed,
            account_record_id,
            login_state_sealed,
            login_state_record_id,
        })
    }

    pub(crate) fn open_config_at(
        &self,
        path: &Path,
        faults: StorageFaultInjector,
    ) -> Result<StorageOpenConfig, StorageError> {
        Ok(StorageOpenConfig {
            expected_network_id: self.network,
            expected_server_id: self.server,
            state_directory: StateDirectory::open_with_faults(path, faults)?,
            storage_master_key: StorageMasterKey::from_bytes(self.target_master_bytes),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(self.target_guard_bytes),
            login_index_key: LoginIndexKey::from_bytes(self.login_key_bytes),
            previous_login_index_key: None,
            limits: test_limits(),
        })
    }

    pub(crate) fn target_admission(&self) -> Result<ConstructionAdmission, StorageError> {
        target_admission(&self.staging)
    }

    /// Opens the staging target with every admission sample routed through `observer`.
    pub(crate) fn execution_observed(
        &self,
        observer: std::sync::Arc<dyn ConstructionCapacityObserver>,
        limits: ConstructionLimits,
    ) -> Result<
        (
            ConstructionTarget,
            ConstructionExecutor,
            TestConstructionSource,
        ),
        StorageError,
    > {
        let admission = ConstructionAdmissionPolicy::observed(test_limits(), observer)?
            .bind(fs::File::open(&self.staging).map_err(agenc_relay_storage::filesystem_rejected)?);
        let target = ConstructionTarget::open(
            self.open_config_at(&self.staging, StorageFaultInjector::disabled())?,
            admission,
        )?;
        let marker = target.marker()?;
        let plan = self.plan(&marker.identity)?;
        let source = self.source()?;
        let executor = ConstructionExecutor::resume(marker, plan, limits)?;
        Ok((target, executor, source))
    }

    pub(crate) fn source(&self) -> Result<TestConstructionSource, StorageError> {
        Ok(TestConstructionSource {
            records: vec![
                (
                    TableId::Account,
                    StoredKey::new(account_key_bytes(3))?,
                    self.account_sealed.clone(),
                ),
                (
                    TableId::LoginIndexKeyState,
                    StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
                    self.login_state_sealed.clone(),
                ),
            ],
            master_key: StorageMasterKey::from_bytes(self.source_master_bytes),
            binding: self.source_binding,
        })
    }

    pub(crate) fn plan(
        &self,
        identity: &StorageOperationIdentity,
    ) -> Result<ConstructionPlan, StorageError> {
        let account_key = StoredKey::new(account_key_bytes(3))?;
        let login_state_key =
            StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
        ConstructionPlan::new(
            identity,
            vec![
                rekey_entry(TableId::Account, &account_key, self.account_record_id)?,
                rekey_login_state_entry(&login_state_key, self.login_state_record_id)?,
            ],
            construction_limits(),
        )
    }

    pub(crate) fn execution(
        &self,
        faults: StorageFaultInjector,
    ) -> Result<
        (
            ConstructionTarget,
            ConstructionExecutor,
            TestConstructionSource,
        ),
        StorageError,
    > {
        let target = ConstructionTarget::open(
            self.open_config_at(&self.staging, faults)?,
            self.target_admission()?,
        )?;
        let marker = target.marker()?;
        let plan = self.plan(&marker.identity)?;
        let source = self.source()?;
        let executor = ConstructionExecutor::resume(marker, plan, construction_limits())?;
        Ok((target, executor, source))
    }

    pub(crate) fn finish(
        &self,
        expected_identity: StorageOperationIdentity,
    ) -> Result<StorageDigest, StorageError> {
        match self.execution(StorageFaultInjector::disabled()) {
            Ok((mut target, mut executor, mut source)) => {
                while executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?
                    != 0
                {}
                executor.finalize(&mut target)
            }
            Err(_) => Ok(self
                .verify_completed(expected_identity)?
                .completion()
                .storage_operation_id),
        }
    }

    pub(crate) fn verify_completed(
        &self,
        expected_identity: StorageOperationIdentity,
    ) -> Result<agenc_relay_storage::VerifiedConstructionOutput, StorageError> {
        self.verify_completed_at(&self.staging, expected_identity, self.output_path_hash)
    }

    pub(crate) fn verify_completed_at(
        &self,
        path: &Path,
        expected_identity: StorageOperationIdentity,
        output_path_hash: StorageDigest,
    ) -> Result<agenc_relay_storage::VerifiedConstructionOutput, StorageError> {
        ConstructionTarget::verify_completed(
            self.open_config_at(path, StorageFaultInjector::disabled())?,
            expected_identity,
            output_path_hash,
        )
    }
}

pub(crate) struct TestConstructionSource {
    pub(crate) records: Vec<(TableId, StoredKey, Vec<u8>)>,
    pub(crate) master_key: StorageMasterKey,
    pub(crate) binding: DatabaseBinding,
}

impl ConstructionSourceReader for TestConstructionSource {
    fn read_source(
        &mut self,
        reference: &StorageConstructionSource,
    ) -> Result<ConstructionSourceRecord, StorageError> {
        let sealed = self
            .records
            .iter()
            .find(|(table, key, _)| {
                *table == reference.table() && key.as_bytes() == reference.key().as_bytes()
            })
            .map(|(_, _, sealed)| sealed)
            .ok_or(StorageError::StaleState)?;
        ConstructionSourceRecord::open(reference, sealed, &self.master_key, self.binding, 1)
    }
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

pub(crate) fn rekey_login_state_entry(
    key: &StoredKey,
    source_record_id: StorageDigest,
) -> Result<StorageConstructionPlanEntry, StorageError> {
    rekey_entry(TableId::LoginIndexKeyState, key, source_record_id)
}

pub(crate) fn rekey_entry(
    table: TableId,
    key: &StoredKey,
    source_record_id: StorageDigest,
) -> Result<StorageConstructionPlanEntry, StorageError> {
    StorageConstructionPlanEntry::new(
        StorageConstructionKind::Rekey,
        vec![StorageConstructionSource::new(
            StorageConstructionSourceKind::DatabaseRecord,
            table,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            source_record_id,
            0,
        )?],
        table,
        StoredKey::new(key.as_bytes().to_vec())?,
        1,
        StorageConstructionAction::RekeyCopy,
        0,
    )
}

/// Samples the scratch file's own filesystem under the test reserve.
pub(crate) fn scratch_admission(file: &fs::File) -> Result<ConstructionAdmission, StorageError> {
    Ok(ConstructionAdmissionPolicy::new(test_limits())?.bind(
        file.try_clone()
            .map_err(agenc_relay_storage::filesystem_rejected)?,
    ))
}

/// Samples the staging directory's filesystem under the test reserve.
pub(crate) fn target_admission(staging: &Path) -> Result<ConstructionAdmission, StorageError> {
    Ok(ConstructionAdmissionPolicy::new(test_limits())?
        .bind(fs::File::open(staging).map_err(agenc_relay_storage::filesystem_rejected)?))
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

pub(crate) fn construction_limits() -> ConstructionLimits {
    ConstructionLimits {
        source_database_bytes: 1_073_741_824,
        source_backup_bytes: 1_073_741_824,
        target_database_bytes: 1_073_741_824,
        target_backup_bytes: 1_073_741_824,
        plan_bytes: 1_048_576,
        batch_records: 1_000,
        batch_bytes: 16_777_216,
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
        mode: StorageInitializationMode::Live,
        initial_records,
        account_service_response_count: 0,
        state_generation: 0,
        predecessor_guard_hash: StorageDigest::from_bytes([0; 32]),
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
        TableId::AuthTransaction
        | TableId::RegistrationInvite
        | TableId::Session
        | TableId::Channel => vec![1; 16],
        TableId::NicknameReservation | TableId::ChannelName => vec![2; 32],
        TableId::Sanction => vec![3; 18],
        TableId::FederationPeer => vec![4; 16],
        TableId::FederationOrigin => vec![5; 56],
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

pub(crate) fn digest(byte: u8) -> StorageDigest {
    StorageDigest::from_bytes([byte; 32])
}
