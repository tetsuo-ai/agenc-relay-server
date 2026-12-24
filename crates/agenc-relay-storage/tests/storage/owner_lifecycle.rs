//! One database from initialization through commits, backup, restore and reopening.

use std::error::Error;
use std::fs;
use std::io::Cursor;

use agenc_relay_crypto::{
    DatabaseBinding, Ed25519SecretKey, LoginIndexKey, RollbackGuardRootKey, StorageDigest,
    StorageMasterKey, restore_transform_profile_hash,
};
use agenc_relay_storage::{
    BACKUP_FIXED_STREAM_BYTES, BackupDestination, BackupTrustKey, CommitOutcome,
    ConstructionAdmissionPolicy, ConstructionDirectory, ConstructionExecutor, ConstructionLimits,
    ConstructionTarget, DatabaseHeaderTbs, ExistingRecord, InitialStorageRecord,
    LoginIndexKeyState, PersistentRecordValue, ReadPlan, RecordMutation, RestoreBackupSource,
    RestoreBackupSourceConfig, RestoreTransformer, SCHEMA_GENERATION, SealedRecord, StateDirectory,
    StorageAccountingLimits, StorageConstruction, StorageConstructionCursor,
    StorageConstructionKind, StorageEngineLimits, StorageError, StorageInitializationConfig,
    StorageInitializationMode, StorageInitializationOutcome, StorageMutationBatch,
    StorageMutationHead, StorageOpenConfig, StorageOperationIdentity, StorageOwner, StoredKey,
    TableId, initialize_storage, verify_backup,
};
use agenc_relay_types::{
    DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation, TransactionId,
};

use crate::support::{TestDirectory, account_key_bytes};

/// Backup stream layout in bytes: magic, header length, header, record frames, trailer frame.
const BACKUP_MAGIC_BYTES: usize = 21;

const BACKUP_HEADER_LENGTH_BYTES: usize = 4;

const BACKUP_FORMAT_BYTES: usize = 2;

const BACKUP_HEADER_BYTES: usize = 736;

const BACKUP_TRAILER_FRAME_BYTES: usize = 108;

/// The header ends with created_at (8), backup_id (16), and signing_key_id (32).
const BACKUP_HEADER_TAIL_BYTES: usize = 56;

const _: () = assert!(
    (BACKUP_MAGIC_BYTES
        + BACKUP_HEADER_LENGTH_BYTES
        + BACKUP_HEADER_BYTES
        + BACKUP_TRAILER_FRAME_BYTES) as u64
        == BACKUP_FIXED_STREAM_BYTES
);

/// Exact stream length and record count of the deterministic backup fixture in
/// `initialized_owner_commits_and_reads_one_manifested_mutation`. Fixed keys, a fixed
/// creation time, and a fixed backup id make the stream reproducible; a fixture or
/// framing change must update both values deliberately.
const EXPECTED_BACKUP_STREAM_BYTES: u64 = 2_773;

const EXPECTED_BACKUP_RECORD_COUNT: u64 = 7;

/// Rejections one flipped byte at `offset` of a verified backup may legitimately produce.
fn expected_backup_flip_rejections(offset: usize) -> &'static [StorageError] {
    let format_start = BACKUP_MAGIC_BYTES + BACKUP_HEADER_LENGTH_BYTES;
    let embedded_start = format_start + BACKUP_FORMAT_BYTES;
    let header_end = format_start + BACKUP_HEADER_BYTES;
    let tail_start = header_end - BACKUP_HEADER_TAIL_BYTES;
    if offset < format_start {
        // Magic and the fixed header length are compared exactly before any decoding.
        &[StorageError::InvalidEncoding]
    } else if offset < embedded_start {
        &[StorageError::UnsupportedVersion]
    } else if offset < tail_start {
        // The embedded database header, nonce reservation, and rollback guard validate
        // their own fields before their integrity MAC is checked.
        &[
            StorageError::UnsupportedVersion,
            StorageError::AuthenticationFailed,
            StorageError::StaleState,
            StorageError::LimitExceeded,
            StorageError::InvalidEncoding,
        ]
    } else if offset < header_end {
        // created_at, backup_id, and signing_key_id only feed the signed stream digest
        // and the trust-key match.
        &[StorageError::AuthenticationFailed]
    } else {
        // Record frames and the trailer: a flipped length prefix causes a short read,
        // envelopes validate their fields, and every other flip fails authentication or
        // the StateMeta cross-check.
        &[
            StorageError::FilesystemRejected(agenc_relay_storage::FilesystemCause::IoFailure),
            StorageError::InvalidEncoding,
            StorageError::UnsupportedVersion,
            StorageError::LimitExceeded,
            StorageError::AuthenticationFailed,
            StorageError::StaleState,
        ]
    }
}

#[test]
fn backup_output_rejects_paths_and_cleans_unpublished_files() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    assert!(matches!(
        BackupDestination::new(directory.path(), "../escape").err(),
        Some(StorageError::FilesystemRejected(_))
    ));
    let destination = BackupDestination::new(directory.path(), "unused.backup")?;
    assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    drop(destination);
    assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    Ok(())
}

#[test]
fn initialized_owner_commits_and_reads_one_manifested_mutation() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let limits = StorageEngineLimits {
        redb_cache_bytes: 8 * 1_024 * 1_024,
        fixed_reserve_bytes: 64 * 1_024 * 1_024,
        reserve_percent: 1,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 2_147_483_648,
        integrity_checkpoint_manifests: 100_000,
    };
    let network = NetworkId::from_bytes([13; 32]);
    let server = ServerId::from_bytes([14; 16]);
    let login_key = LoginIndexKey::from_bytes([15; 32]);
    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let initial = InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?;
    let state_directory = StateDirectory::open(directory.path())?;
    let initialization = initialize_storage(StorageInitializationConfig {
        state_directory,
        header_tbs: DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([16; 16]),
            DatabaseId::from_bytes([17; 16]),
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([18; 16]),
        )?,
        storage_master_key: StorageMasterKey::from_bytes([19; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
        mode: StorageInitializationMode::Live,
        initial_records: vec![initial],
        account_service_response_count: 0,
        state_generation: 0,
        predecessor_guard_hash: StorageDigest::from_bytes([0; 32]),
        limits,
    })?;
    let (logical_database_bytes, backup_stream_bytes) = match initialization {
        StorageInitializationOutcome::Complete {
            logical_database_bytes,
            backup_stream_bytes,
            ..
        } => (logical_database_bytes, backup_stream_bytes),
        StorageInitializationOutcome::Indeterminate => {
            return Err(std::io::Error::other("initialization was indeterminate").into());
        }
    };
    let state_directory = StateDirectory::open(directory.path())?;
    let owner = StorageOwner::start(StorageOpenConfig {
        expected_network_id: network,
        expected_server_id: server,
        state_directory,
        storage_master_key: StorageMasterKey::from_bytes([19; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
        login_index_key: LoginIndexKey::from_bytes([15; 32]),
        previous_login_index_key: None,
        limits,
    })?;
    let recovered = owner.recovered_state();
    assert_eq!(recovered.table_record_count(TableId::KeyCheck), 1);
    assert_eq!(recovered.table_record_count(TableId::StateMeta), 1);
    assert_eq!(recovered.state_generation(), 0);
    assert_eq!(recovered.account_service_response_count(), 0);
    assert_eq!(recovered.storage_commit_sequence(), 0);
    assert_eq!(recovered.manifest_sequence(), 0);
    assert_eq!(recovered.nonce_draw_high_water(), 4);
    assert_eq!(recovered.maximum_record_revision(), 0);
    assert!(recovered.capacity().available_bytes > 0);
    let port = owner.port();
    let account_key = StoredKey::new(account_key_bytes(1))?;
    let account_v1 = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        1,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 1)?,
    )?
    .encode()?;
    let mutation = RecordMutation::put(
        TableId::Account,
        StoredKey::new(account_key.as_bytes().to_vec())?,
        1,
        None,
        account_v1,
    )?;
    let batch = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([21; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            resulting_state_generation: 1,
            state_advancing_plan_count: 1,
            expected_account_service_response_count: 0,
            resulting_account_service_response_count: 0,
        },
        1,
        StorageAccountingLimits {
            current_logical_database_bytes: logical_database_bytes,
            current_backup_stream_bytes: backup_stream_bytes,
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        vec![mutation],
    )?;
    let first_logical_bytes = batch.resulting_logical_database_bytes();
    let first_backup_bytes = batch.resulting_backup_stream_bytes();
    let outcome = port.try_commit(batch)?.wait()?;
    match outcome {
        CommitOutcome::Committed(receipt) => {
            assert_eq!(receipt.storage_commit_sequence, 1);
            assert_eq!(receipt.state_generation, 1);
        }
        CommitOutcome::Rejected(error) => return Err(error.into()),
        CommitOutcome::Indeterminate => {
            return Err(std::io::Error::other("commit was indeterminate").into());
        }
    }
    let read = port
        .try_read(ReadPlan::exact(TableId::Account, account_key.clone()))?
        .wait()?;
    assert_eq!(read.storage_commit_sequence, 1);
    assert_eq!(read.records.len(), 1);
    let read_record = read
        .records
        .first()
        .ok_or_else(|| std::io::Error::other("account record is missing"))?;
    let sealed = SealedRecord::decode(&read_record.sealed_record)?;
    let existing = ExistingRecord::new(
        sealed.record_schema(),
        sealed.record_id()?,
        read_record.sealed_record.len(),
    )?;
    let stale = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([25; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            resulting_state_generation: 1,
            state_advancing_plan_count: 1,
            expected_account_service_response_count: 0,
            resulting_account_service_response_count: 0,
        },
        1,
        StorageAccountingLimits {
            current_logical_database_bytes: first_logical_bytes,
            current_backup_stream_bytes: first_backup_bytes,
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        vec![RecordMutation::put(
            TableId::Account,
            StoredKey::new(account_key_bytes(2))?,
            1,
            None,
            PersistentRecordValue::new(
                TableId::Account,
                1,
                1,
                1,
                None,
                Vec::new(),
                crate::domain_records::live_body(TableId::Account, 3)?,
            )?
            .encode()?,
        )?],
    )?;
    assert!(matches!(
        port.try_commit(stale)?.wait()?,
        CommitOutcome::Rejected(StorageError::StaleState)
    ));

    let replacement = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([26; 16]),
            expected_storage_commit_sequence: 1,
            expected_state_generation: 1,
            resulting_state_generation: 2,
            state_advancing_plan_count: 1,
            expected_account_service_response_count: 0,
            resulting_account_service_response_count: 0,
        },
        1,
        StorageAccountingLimits {
            current_logical_database_bytes: first_logical_bytes,
            current_backup_stream_bytes: first_backup_bytes,
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        vec![RecordMutation::put(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
            1,
            Some(existing),
            PersistentRecordValue::new(
                TableId::Account,
                1,
                2,
                1,
                None,
                Vec::new(),
                crate::domain_records::live_body(TableId::Account, 2)?,
            )?
            .encode()?,
        )?],
    )?;
    let second_logical_bytes = replacement.resulting_logical_database_bytes();
    let second_backup_bytes = replacement.resulting_backup_stream_bytes();
    assert!(matches!(
        port.try_commit(replacement)?.wait()?,
        CommitOutcome::Committed(_)
    ));
    let range = port
        .try_read(ReadPlan::range(
            TableId::Account,
            StoredKey::new(b"a".to_vec())?,
            StoredKey::new(b"b".to_vec())?,
            10,
        )?)?
        .wait()?;
    assert_eq!(range.records.len(), 1);
    let replacement_record = range
        .records
        .first()
        .ok_or_else(|| std::io::Error::other("replacement record is missing"))?;
    let replacement_sealed = SealedRecord::decode(&replacement_record.sealed_record)?;
    let replacement_existing = ExistingRecord::new(
        replacement_sealed.record_schema(),
        replacement_sealed.record_id()?,
        replacement_record.sealed_record.len(),
    )?;
    let deletion = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([27; 16]),
            expected_storage_commit_sequence: 2,
            expected_state_generation: 2,
            resulting_state_generation: 3,
            state_advancing_plan_count: 1,
            expected_account_service_response_count: 0,
            resulting_account_service_response_count: 0,
        },
        1,
        StorageAccountingLimits {
            current_logical_database_bytes: second_logical_bytes,
            current_backup_stream_bytes: second_backup_bytes,
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        vec![RecordMutation::delete(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
            replacement_existing,
        )],
    )?;
    assert!(matches!(
        port.try_commit(deletion)?.wait()?,
        CommitOutcome::Committed(_)
    ));
    assert!(
        port.try_read(ReadPlan::exact(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
        ))?
        .wait()?
        .records
        .is_empty()
    );
    let backup_file = BackupDestination::new(directory.path(), "verified.backup")?;
    let backup = port
        .try_backup(
            backup_file,
            Ed25519SecretKey::from_bytes([22; 32]),
            1_800_000_000,
            [23; 16],
        )?
        .wait()?;
    assert_eq!(backup.stream_bytes, EXPECTED_BACKUP_STREAM_BYTES);
    assert_eq!(backup.record_count, EXPECTED_BACKUP_RECORD_COUNT);
    let backup_path = directory.path().join("verified.backup");
    assert!(backup_path.is_file());
    let backup_bytes = fs::read(&backup_path)?;
    let signing_key = Ed25519SecretKey::from_bytes([22; 32]);
    let trusted = BackupTrustKey::new(signing_key.public_key())?;
    let verified = verify_backup(
        backup_bytes.as_slice(),
        &StorageMasterKey::from_bytes([19; 32]),
        &RollbackGuardRootKey::from_bytes([20; 32]),
        &[trusted],
        limits.backup_max_bytes,
    )?;
    assert_eq!(verified.stream_bytes, backup.stream_bytes);
    let bounded_trust = BackupTrustKey::with_validity(
        trusted.key_id,
        signing_key.public_key(),
        1_800_000_000,
        1_800_000_001,
    )?;
    assert!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[bounded_trust],
            limits.backup_max_bytes,
        )
        .is_ok()
    );
    for (not_before, not_after) in [
        (1_800_000_001, 1_800_000_002),
        (1_799_999_999, 1_800_000_000),
    ] {
        let outside = BackupTrustKey::with_validity(
            trusted.key_id,
            signing_key.public_key(),
            not_before,
            not_after,
        )?;
        assert_eq!(
            verify_backup(
                backup_bytes.as_slice(),
                &StorageMasterKey::from_bytes([19; 32]),
                &RollbackGuardRootKey::from_bytes([20; 32]),
                &[outside],
                limits.backup_max_bytes,
            )
            .err(),
            Some(StorageError::AuthenticationFailed)
        );
    }
    // Current-format policy, not a compromise bound: the interval
    // constrains only the signed claim. A backup created now but claiming
    // Unix second 1_500_000_000 (2017) verifies under a key whose interval
    // ended in 2020, because the row is still retained and the claim lies
    // inside it; removing the row is what stops the key from vouching.
    let backdated_file = BackupDestination::new(directory.path(), "backdated.backup")?;
    let backdated = port
        .try_backup(
            backdated_file,
            Ed25519SecretKey::from_bytes([22; 32]),
            1_500_000_000,
            [24; 16],
        )?
        .wait()?;
    assert_eq!(backdated.stream_bytes, backup.stream_bytes);
    let backdated_bytes = fs::read(directory.path().join("backdated.backup"))?;
    let retired_interval = BackupTrustKey::with_validity(
        trusted.key_id,
        signing_key.public_key(),
        1_400_000_000,
        1_600_000_000,
    )?;
    let accepted = verify_backup(
        backdated_bytes.as_slice(),
        &StorageMasterKey::from_bytes([19; 32]),
        &RollbackGuardRootKey::from_bytes([20; 32]),
        &[retired_interval],
        limits.backup_max_bytes,
    )?;
    assert_eq!(accepted.header.created_at(), 1_500_000_000);
    // With that row gone (only an unrelated key retained), the same backup
    // verifies nothing.
    let unrelated = BackupTrustKey::new(Ed25519SecretKey::from_bytes([25; 32]).public_key())?;
    assert_eq!(
        verify_backup(
            backdated_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[unrelated],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    let restore_directory = TestDirectory::create()?;
    let restore_output = restore_directory.path().join("restored-state");
    let construction_directory = ConstructionDirectory::open(&restore_output, false)?;
    let plan_file = construction_directory.rebuild_plan_file()?;
    let target_incarnation = ServerIncarnation::from_bytes([31; 16]);
    let target_database = DatabaseId::from_bytes([32; 16]);
    let target_binding = DatabaseBinding::new(network, server, target_incarnation, target_database);
    let target_recovery_epoch = RecoveryEpoch::from_bytes([33; 16]);
    let target_guard_root = [34; 32];
    let construction_limits = ConstructionLimits {
        source_database_bytes: 1_073_741_824,
        source_backup_bytes: 1_073_741_824,
        target_database_bytes: 1_073_741_824,
        target_backup_bytes: 1_073_741_824,
        plan_bytes: 1_073_741_824,
        batch_records: 1_000,
        batch_bytes: 16_777_216,
    };
    let mut restore_source = RestoreBackupSource::open(
        Cursor::new(backup_bytes.clone()),
        RestoreBackupSourceConfig {
            source_master_key: StorageMasterKey::from_bytes([19; 32]),
            source_guard_root: RollbackGuardRootKey::from_bytes([20; 32]),
            login_index_key: LoginIndexKey::from_bytes([15; 32]),
            previous_login_index_key: None,
            trusted_keys: &[trusted],
            maximum_bytes: limits.backup_max_bytes,
        },
    )?;
    let admission_policy = ConstructionAdmissionPolicy::new(limits)?;
    let restore_plan = restore_source.rebuild_restore_plan(
        plan_file,
        &StorageMasterKey::from_bytes([19; 32]),
        target_binding,
        2,
        construction_limits,
        construction_directory.scratch_admission(&admission_policy)?,
    )?;
    assert_eq!(restore_plan.entry_count(), 1);
    let source_facts = restore_source.facts()?;
    let identity = StorageOperationIdentity {
        kind: StorageConstructionKind::Restore,
        command_version: 1,
        source_database_header_hash: source_facts.header.complete_hash()?,
        target_database_header_hash: StorageDigest::from_bytes([0; 32]),
        source_rollback_guard_hash: source_facts.rollback_guard_hash,
        source_stream_digest: Some(verified.trailer.stream_digest),
        schema_generation: source_facts.header.tbs().schema_generation,
        transform_profile_hash: restore_transform_profile_hash()?,
        target_database_instance_id: target_database,
        source_master_key_id: StorageMasterKey::from_bytes([19; 32]).source_operation_key_id()?,
        source_guard_root_key_id: RollbackGuardRootKey::from_bytes([20; 32])
            .source_operation_key_id()?,
        target_master_key_id: StorageMasterKey::from_bytes([19; 32]).target_operation_key_id()?,
        target_guard_root_key_id: RollbackGuardRootKey::from_bytes(target_guard_root)
            .target_operation_key_id()?,
        planned_entry_count: restore_plan.entry_count(),
        construction_plan_hash: restore_plan.hash(),
    };
    let marker = StorageConstruction {
        identity,
        output_path_hash: construction_directory.output_path_hash(),
        next_target: StorageConstructionCursor::BeforeFirst,
        target_records_committed: 0,
    };
    let target_initialization = initialize_storage(StorageInitializationConfig {
        state_directory: StateDirectory::open(&construction_directory.selected_path())?,
        header_tbs: DatabaseHeaderTbs::new(
            network,
            server,
            target_incarnation,
            target_database,
            2,
            SCHEMA_GENERATION,
            target_recovery_epoch,
        )?,
        storage_master_key: StorageMasterKey::from_bytes([19; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_root),
        mode: StorageInitializationMode::Construction,
        initial_records: vec![InitialStorageRecord::new(
            TableId::StorageConstruction,
            StoredKey::new(agenc_relay_storage::STORAGE_CONSTRUCTION_KEY.to_vec())?,
            1,
            marker.encode()?,
        )?],
        account_service_response_count: 0,
        state_generation: 0,
        predecessor_guard_hash: source_facts.rollback_guard_hash,
        limits,
    })?;
    assert!(matches!(
        target_initialization,
        StorageInitializationOutcome::Complete { .. }
    ));
    let target_config = || -> Result<StorageOpenConfig, StorageError> {
        Ok(StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: StateDirectory::open(&construction_directory.selected_path())?,
            storage_master_key: StorageMasterKey::from_bytes([19; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_root),
            login_index_key: LoginIndexKey::from_bytes([15; 32]),
            previous_login_index_key: None,
            limits,
        })
    };
    let mut target = ConstructionTarget::open(
        target_config()?,
        construction_directory.target_admission(&admission_policy)?,
    )?;
    let final_marker = target.marker()?;
    let expected_identity = final_marker.identity;
    let mut transformer = RestoreTransformer;
    let preflight = restore_plan.preflight(
        &final_marker,
        0,
        0,
        &mut restore_source,
        &mut transformer,
        construction_limits,
    )?;
    let mut executor =
        ConstructionExecutor::resume(final_marker, restore_plan, construction_limits)?;
    assert_eq!(
        executor.service_batch(&mut restore_source, &mut transformer, &mut target)?,
        1
    );
    assert_eq!(
        executor.service_batch(&mut restore_source, &mut transformer, &mut target)?,
        0
    );
    let operation_id = executor.finalize(&mut target)?;
    drop(executor);
    drop(target);
    construction_directory.remove_plan_file()?;
    let verification = ConstructionTarget::verify_completed(
        target_config()?,
        expected_identity,
        construction_directory.output_path_hash(),
    )?;
    assert_eq!(verification.completion().storage_operation_id, operation_id);
    assert_eq!(
        verification.logical_database_bytes(),
        preflight.final_logical_database_bytes
    );
    assert_eq!(
        verification.backup_stream_bytes(),
        preflight.final_backup_stream_bytes
    );
    let installed = construction_directory.install(verification)?;
    assert_eq!(installed, restore_output);
    let restored = StorageOwner::start(StorageOpenConfig {
        expected_network_id: network,
        expected_server_id: server,
        state_directory: StateDirectory::open(&installed)?,
        storage_master_key: StorageMasterKey::from_bytes([19; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_root),
        login_index_key: LoginIndexKey::from_bytes([15; 32]),
        previous_login_index_key: None,
        limits,
    })?;
    restored.shutdown()?;
    assert_eq!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::LimitExceeded)
    );
    assert_eq!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([99; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[trusted],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    assert_eq!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([99; 32]),
            &[trusted],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    assert_eq!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[trusted, trusted],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    let wrong_trust = BackupTrustKey::new(Ed25519SecretKey::from_bytes([98; 32]).public_key())?;
    assert_eq!(
        verify_backup(
            backup_bytes.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[wrong_trust],
            limits.backup_max_bytes,
        )
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    for length in [0, 1, 20, 21, 100, backup_bytes.len() - 1] {
        let candidate = backup_bytes
            .get(..length)
            .ok_or_else(|| std::io::Error::other("backup truncation is out of range"))?;
        assert!(
            matches!(
                verify_backup(
                    candidate,
                    &StorageMasterKey::from_bytes([19; 32]),
                    &RollbackGuardRootKey::from_bytes([20; 32]),
                    &[trusted],
                    limits.backup_max_bytes,
                )
                .err(),
                Some(StorageError::FilesystemRejected(_))
            ),
            "truncation at {length}"
        );
    }
    for offset in 0..backup_bytes.len() {
        let mut corrupted = backup_bytes.clone();
        let byte = corrupted
            .get_mut(offset)
            .ok_or_else(|| std::io::Error::other("backup corruption is out of range"))?;
        *byte ^= 1;
        let rejection = verify_backup(
            corrupted.as_slice(),
            &StorageMasterKey::from_bytes([19; 32]),
            &RollbackGuardRootKey::from_bytes([20; 32]),
            &[trusted],
            limits.backup_max_bytes,
        )
        .err();
        let allowed = expected_backup_flip_rejections(offset);
        assert!(
            rejection.is_some_and(|error| allowed.contains(&error)),
            "flip at {offset} produced {rejection:?}, expected one of {allowed:?}"
        );
    }
    let replacement = BackupDestination::new(directory.path(), "verified.backup")?;
    assert!(matches!(
        port.try_backup(
            replacement,
            Ed25519SecretKey::from_bytes([22; 32]),
            1_800_000_001,
            [24; 16],
        )?
        .wait()
        .err(),
        Some(StorageError::FilesystemRejected(_))
    ));
    assert!(fs::read_dir(directory.path())?.all(|entry| {
        entry
            .ok()
            .and_then(|entry| entry.file_name().into_string().ok())
            .is_some_and(|name| !name.starts_with(".agenc-backup-tmp-v1-"))
    }));
    drop(port);
    owner.shutdown()?;
    let wrong_key_directory = StateDirectory::open(directory.path())?;
    assert_eq!(
        StorageOwner::start(StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: wrong_key_directory,
            storage_master_key: StorageMasterKey::from_bytes([99; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
            login_index_key: LoginIndexKey::from_bytes([15; 32]),
            previous_login_index_key: None,
            limits,
        })
        .err(),
        Some(StorageError::AuthenticationFailed)
    );
    let state_directory = StateDirectory::open(directory.path())?;
    let reopened = StorageOwner::start(StorageOpenConfig {
        expected_network_id: network,
        expected_server_id: server,
        state_directory,
        storage_master_key: StorageMasterKey::from_bytes([19; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
        login_index_key: LoginIndexKey::from_bytes([15; 32]),
        previous_login_index_key: None,
        limits,
    })?;
    let reopened_port = reopened.port();
    let pruned_manifest = reopened_port
        .try_read(ReadPlan::exact(
            TableId::IntegrityManifest,
            StoredKey::new(1_u64.to_be_bytes().to_vec())?,
        ))?
        .wait()?;
    assert_eq!(pruned_manifest.storage_commit_sequence, 4);
    assert!(pruned_manifest.records.is_empty());
    let genesis_checkpoint = reopened_port
        .try_read(ReadPlan::exact(
            TableId::IntegrityCheckpoint,
            StoredKey::new(0_u64.to_be_bytes().to_vec())?,
        ))?
        .wait()?;
    let active_checkpoint = reopened_port
        .try_read(ReadPlan::exact(
            TableId::IntegrityCheckpoint,
            StoredKey::new(3_u64.to_be_bytes().to_vec())?,
        ))?
        .wait()?;
    assert_eq!(genesis_checkpoint.records.len(), 1);
    assert_eq!(active_checkpoint.records.len(), 1);
    drop(reopened_port);
    reopened.shutdown()?;
    Ok(())
}
