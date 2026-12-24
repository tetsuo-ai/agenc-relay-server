//! Rekey construction end to end, and its resumption after every injected fault.

use std::error::Error;

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, RollbackGuardRootKey, StorageMasterKey,
    rekey_transform_profile_hash,
};
use agenc_relay_storage::{
    ConstructionAdmissionPolicy, ConstructionDirectory, ConstructionDirectoryPhase,
    ConstructionExecutor, ConstructionLimits, ConstructionPlan, ConstructionTarget,
    ExactCopyTransformer, InitialStorageRecord, LoginIndexKeyState, PersistentRecordValue,
    SCHEMA_GENERATION, StateDirectory, StorageConstruction, StorageConstructionCursor,
    StorageConstructionKind, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector,
    StorageFaultSite, StorageInitializationConfig, StorageInitializationMode,
    StorageInitializationOutcome, StorageOpenConfig, StorageOperationIdentity, StorageOwner,
    StorageSealContext, StoredKey, TableId, construction_plan_hash, initialize_storage,
};
use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

use crate::support::{
    RekeyConstructionFixture, TestConstructionSource, TestDirectory, account_key_bytes,
    construction_limits, digest, rekey_entry, rekey_login_state_entry, scratch_admission,
    test_limits,
};

#[test]
fn rekey_construction_commits_finalizes_installs_and_reopens() -> Result<(), Box<dyn Error>> {
    let root = TestDirectory::create()?;
    let output = root.path().join("rekeyed-state");
    let directory = ConstructionDirectory::open(&output, false)?;
    let network = NetworkId::from_bytes([21; 32]);
    let server = ServerId::from_bytes([22; 16]);
    let target_database = DatabaseId::from_bytes([23; 16]);
    let login_key = LoginIndexKey::from_bytes([24; 32]);
    let login_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let stored_key = StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let source_master_bytes = [25; 32];
    let target_master_bytes = [26; 32];
    let source_guard_bytes = [27; 32];
    let target_guard_bytes = [28; 32];
    assert!(
        !StorageMasterKey::from_bytes(source_master_bytes)
            .matches(&StorageMasterKey::from_bytes(target_master_bytes))
    );
    assert!(
        !RollbackGuardRootKey::from_bytes(source_guard_bytes)
            .matches(&RollbackGuardRootKey::from_bytes(target_guard_bytes))
    );
    let source_binding = DatabaseBinding::new(
        network,
        server,
        ServerIncarnation::from_bytes([29; 16]),
        DatabaseId::from_bytes([30; 16]),
    );
    let source_sealed = StorageSealContext::new(
        &StorageMasterKey::from_bytes(source_master_bytes),
        source_binding,
        1,
    )?
    .seal(
        TableId::LoginIndexKeyState,
        1,
        [31; 24],
        &stored_key,
        &login_state.encode()?,
    )?
    .encode()?;
    let source_record_id =
        agenc_relay_storage::SealedRecord::decode(&source_sealed)?.record_id()?;
    let account_key = StoredKey::new(account_key_bytes(1))?;
    let account_plaintext = PersistentRecordValue::new(
        TableId::Account,
        1,
        7,
        9,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 41)?,
    )?
    .encode()?;
    let source_account_sealed = StorageSealContext::new(
        &StorageMasterKey::from_bytes(source_master_bytes),
        source_binding,
        1,
    )?
    .seal(
        TableId::Account,
        1,
        [32; 24],
        &account_key,
        &account_plaintext,
    )?
    .encode()?;
    let source_account_id =
        agenc_relay_storage::SealedRecord::decode(&source_account_sealed)?.record_id()?;
    let account_entry_for_hash = rekey_entry(TableId::Account, &account_key, source_account_id)?;
    let login_entry_for_hash = rekey_login_state_entry(&stored_key, source_record_id)?;
    let plan_hash = construction_plan_hash(
        StorageConstructionKind::Rekey,
        &[account_entry_for_hash, login_entry_for_hash],
        agenc_relay_storage::MAX_CONSTRUCTION_PLAN_BYTES,
    )?;
    let identity_template = StorageOperationIdentity {
        kind: StorageConstructionKind::Rekey,
        command_version: 1,
        source_database_header_hash: digest(32),
        target_database_header_hash: digest(0),
        source_rollback_guard_hash: digest(33),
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
        identity: identity_template,
        output_path_hash: directory.output_path_hash(),
        next_target: StorageConstructionCursor::BeforeFirst,
        target_records_committed: 0,
    };
    let limits = test_limits();
    let outcome = initialize_storage(StorageInitializationConfig {
        state_directory: StateDirectory::open(&directory.selected_path())?,
        header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([34; 16]),
            target_database,
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([35; 16]),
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
        predecessor_guard_hash: identity_template.source_rollback_guard_hash,
        limits,
    })?;
    if !matches!(outcome, StorageInitializationOutcome::Complete { .. }) {
        return Err("construction initialization did not complete".into());
    }
    let policy = ConstructionAdmissionPolicy::new(limits)?;
    let mut target = ConstructionTarget::open(
        StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: StateDirectory::open(&directory.selected_path())?,
            storage_master_key: StorageMasterKey::from_bytes(target_master_bytes),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_bytes),
            login_index_key: LoginIndexKey::from_bytes([24; 32]),
            previous_login_index_key: None,
            limits,
        },
        directory.target_admission(&policy)?,
    )?;
    let final_marker = target.marker()?;
    let expected_identity = final_marker.identity;
    assert_ne!(final_marker.identity.target_database_header_hash, digest(0));
    let plan_file = directory.rebuild_plan_file()?;
    let admission = scratch_admission(&plan_file)?;
    let plan = ConstructionPlan::rebuild_disk(
        &final_marker.identity,
        plan_file,
        [
            Ok(rekey_entry(
                TableId::Account,
                &account_key,
                source_account_id,
            )?),
            Ok(rekey_login_state_entry(&stored_key, source_record_id)?),
        ],
        construction_limits(),
        admission,
    )?;
    let mut source = TestConstructionSource {
        records: vec![
            (TableId::Account, account_key, source_account_sealed),
            (TableId::LoginIndexKeyState, stored_key, source_sealed),
        ],
        master_key: StorageMasterKey::from_bytes(source_master_bytes),
        binding: source_binding,
    };
    let preflight = plan.preflight(
        &final_marker,
        7,
        0,
        &mut source,
        &mut ExactCopyTransformer,
        construction_limits(),
    )?;
    assert_eq!(preflight.target_batch_count, 1);
    assert_eq!(preflight.finalization_storage_commit_sequence, 2);
    assert_eq!(preflight.finalization_manifest_sequence, 2);
    assert_eq!(preflight.checkpoint_storage_commit_sequence, 3);
    let mut executor = ConstructionExecutor::resume(final_marker, plan, construction_limits())?;
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        2
    );
    let receipt = executor
        .last_receipt()
        .ok_or("construction batch did not retain its receipt")?;
    assert_eq!(receipt.target_records_committed, 2);
    assert_eq!(receipt.storage_commit_sequence, 1);
    assert_eq!(receipt.manifest_sequence, 1);
    assert_eq!(receipt.state_generation, 7);
    assert_eq!(receipt.account_service_response_count, 0);
    assert_eq!(receipt.nonce_draw_high_water, 9);
    let operation_id = executor.finalize(&mut target)?;
    assert_ne!(operation_id, digest(0));
    drop(executor);
    drop(target);
    directory.remove_plan_file()?;
    let verification = ConstructionTarget::verify_completed(
        StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: StateDirectory::open(&directory.selected_path())?,
            storage_master_key: StorageMasterKey::from_bytes(target_master_bytes),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_bytes),
            login_index_key: LoginIndexKey::from_bytes([24; 32]),
            previous_login_index_key: None,
            limits,
        },
        expected_identity,
        directory.output_path_hash(),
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
    assert_eq!(
        verification
            .completion()
            .finalization_storage_commit_sequence,
        preflight.finalization_storage_commit_sequence
    );
    assert_eq!(
        verification.completion().finalization_manifest_sequence,
        preflight.finalization_manifest_sequence
    );
    assert_eq!(
        verification.completion().finalization_nonce_draw_high_water,
        preflight
            .checkpoint_nonce_draw_high_water
            .checked_sub(2)
            .ok_or("checkpoint nonce high-water underflow")?
    );
    let installed = directory.install(verification)?;
    assert_eq!(installed, output);
    let installed_directory = ConstructionDirectory::open(&installed, true)?;
    assert_eq!(
        installed_directory.phase(),
        ConstructionDirectoryPhase::Installed
    );
    let resumed_verification = ConstructionTarget::verify_completed(
        StorageOpenConfig {
            expected_network_id: network,
            expected_server_id: server,
            state_directory: StateDirectory::open(&installed_directory.selected_path())?,
            storage_master_key: StorageMasterKey::from_bytes(target_master_bytes),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_bytes),
            login_index_key: LoginIndexKey::from_bytes([24; 32]),
            previous_login_index_key: None,
            limits,
        },
        expected_identity,
        installed_directory.output_path_hash(),
    )?;
    assert_eq!(
        resumed_verification.completion().storage_operation_id,
        operation_id
    );
    let owner = StorageOwner::start(StorageOpenConfig {
        expected_network_id: network,
        expected_server_id: server,
        state_directory: StateDirectory::open(&installed)?,
        storage_master_key: StorageMasterKey::from_bytes(target_master_bytes),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(target_guard_bytes),
        login_index_key: LoginIndexKey::from_bytes([24; 32]),
        previous_login_index_key: None,
        limits,
    })?;
    owner.shutdown()?;
    Ok(())
}

#[test]
fn every_construction_commit_fault_resumes_from_the_authenticated_cursor()
-> Result<(), Box<dyn Error>> {
    for site in [
        StorageFaultSite::ConstructionBatch,
        StorageFaultSite::ConstructionCursor,
        StorageFaultSite::ConstructionCompletion,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = RekeyConstructionFixture::create()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let (mut target, mut executor, mut source) = fixture.execution(faults.clone())?;
            if site == StorageFaultSite::ConstructionCompletion {
                assert_eq!(
                    executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target,)?,
                    2,
                );
                assert!(executor.finalize(&mut target).is_err());
            } else {
                assert!(
                    executor
                        .service_batch(&mut source, &mut ExactCopyTransformer, &mut target,)
                        .is_err()
                );
            }
            faults.verify_fired()?;
            let expected_identity = executor.marker().identity;
            drop(executor);
            drop(target);

            let operation_id = fixture.finish(expected_identity)?;
            let verification = fixture.verify_completed(expected_identity)?;
            assert_eq!(verification.completion().storage_operation_id, operation_id,);
        }
    }
    Ok(())
}

#[test]
fn every_construction_checkpoint_fault_resumes_the_committed_completion()
-> Result<(), Box<dyn Error>> {
    for site in [
        StorageFaultSite::CheckpointScan,
        StorageFaultSite::CheckpointInstall,
        StorageFaultSite::CheckpointPrune,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = RekeyConstructionFixture::create()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let (mut target, mut executor, mut source) = fixture.execution(faults.clone())?;
            assert_eq!(
                executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target,)?,
                2,
            );
            let expected_identity = executor.marker().identity;
            assert!(executor.finalize(&mut target).is_err());
            faults.verify_fired()?;
            drop(executor);
            drop(target);

            let operation_id = fixture.finish(expected_identity)?;
            let verification = fixture.verify_completed(expected_identity)?;
            assert_eq!(verification.completion().storage_operation_id, operation_id,);
        }
    }
    Ok(())
}

#[test]
fn construction_directory_rename_fault_resumes_before_or_after_install()
-> Result<(), Box<dyn Error>> {
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let fixture = RekeyConstructionFixture::create()?;
        let (target, executor, source) = fixture.execution(StorageFaultInjector::disabled())?;
        let expected_identity = executor.marker().identity;
        drop(target);
        drop(executor);
        drop(source);
        fixture.finish(expected_identity)?;
        let verification = fixture.verify_completed(expected_identity)?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::ConstructionDirectoryRename,
                boundary,
            },
            1,
        )?;
        let directory =
            ConstructionDirectory::open_with_faults(&fixture.output, true, faults.clone())?;
        assert!(directory.install(verification).is_err());
        faults.verify_fired()?;

        let resumed = ConstructionDirectory::open(&fixture.output, true)?;
        let resumed_verification = fixture.verify_completed_at(
            &resumed.selected_path(),
            expected_identity,
            resumed.output_path_hash(),
        )?;
        match resumed.phase() {
            ConstructionDirectoryPhase::Staging => {
                assert_eq!(resumed.install(resumed_verification)?, fixture.output);
            }
            ConstructionDirectoryPhase::Installed => {
                assert_eq!(resumed.selected_path(), fixture.output);
            }
        }
        let installed = ConstructionDirectory::open(&fixture.output, true)?;
        assert_eq!(installed.phase(), ConstructionDirectoryPhase::Installed);
        let final_verification = fixture.verify_completed_at(
            &installed.selected_path(),
            expected_identity,
            installed.output_path_hash(),
        )?;
        assert_eq!(
            final_verification.completion().storage_operation_id,
            expected_identity.operation_id()?,
        );
    }
    Ok(())
}

#[test]
fn construction_target_validates_an_at_target_successor_between_batches()
-> Result<(), Box<dyn Error>> {
    let fixture = RekeyConstructionFixture::create()?;
    let mut target = ConstructionTarget::open(
        fixture.open_config_at(&fixture.staging, StorageFaultInjector::disabled())?,
        fixture.target_admission()?,
    )?;
    let marker = target.marker()?;
    let plan = fixture.plan(&marker.identity)?;
    let limits = ConstructionLimits {
        batch_records: 1,
        ..construction_limits()
    };
    let mut executor = ConstructionExecutor::resume(marker, plan, limits)?;
    let mut source = fixture.source()?;
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        1
    );
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        1
    );
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        0
    );
    executor.finalize(&mut target)?;
    Ok(())
}
