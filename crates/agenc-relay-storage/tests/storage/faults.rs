//! What a failure of the disk leaves of a new database, a change, a checkpoint and a backup.

use std::error::Error;
use std::fs;

use agenc_relay_crypto::{LoginIndexKey, RollbackGuardRootKey, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    CheckpointOutcome, CommitOutcome, InitialStorageRecord, LoginIndexKeyState,
    PersistentRecordValue, ReadPlan, RecordMutation, SCHEMA_GENERATION, StateDirectory,
    StorageCompletion, StorageError, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector,
    StorageFaultSite, StorageInitializationConfig, StorageInitializationOutcome,
    StorageMutationBatch, StorageMutationHead, StorageOwner, StoredKey, TableId,
    initialize_storage,
};
use agenc_relay_types::{
    DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation, TransactionId,
};

use crate::support::{
    InitializedLiveFixture, TestDirectory, account_key_bytes, directory_names,
    initialized_live_fixture, live_open_config, test_limits, trusted_signer,
};

#[test]
fn a_new_database_whose_disk_fails_is_never_called_complete() -> Result<(), Box<dyn Error>> {
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let directory = TestDirectory::create()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::WriterLock,
                boundary,
            },
            1,
        )?;
        assert!(StateDirectory::open_with_faults(directory.path(), faults.clone(),).is_err());
        faults.verify_fired()?;
    }

    for site in [
        StorageFaultSite::CapacityAdmission,
        StorageFaultSite::Allocation,
        StorageFaultSite::RecordWrite,
        StorageFaultSite::TransactionBegin,
        StorageFaultSite::TransactionFlush,
        StorageFaultSite::DatabaseSync,
        StorageFaultSite::NonceDraw,
        StorageFaultSite::GuardTemporaryCreate,
        StorageFaultSite::GuardWrite,
        StorageFaultSite::GuardFileSync,
        StorageFaultSite::GuardRename,
        StorageFaultSite::GuardDirectorySync,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let outcome = initialize_with_faults(faults.clone())?;
            assert!(
                !matches!(outcome, Ok(StorageInitializationOutcome::Complete { .. })),
                "fault {site:?} {boundary:?} reported certain completion"
            );
            faults.verify_fired()?;
        }
    }
    Ok(())
}

#[test]
fn every_commit_fault_reopens_to_exact_prior_or_successor_state() -> Result<(), Box<dyn Error>> {
    for site in [
        StorageFaultSite::CapacityAdmission,
        StorageFaultSite::Allocation,
        StorageFaultSite::RecordWrite,
        StorageFaultSite::TransactionBegin,
        StorageFaultSite::TransactionFlush,
        StorageFaultSite::DatabaseSync,
        StorageFaultSite::NonceDraw,
        StorageFaultSite::Batch,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = initialized_live_fixture()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let guard = fixture.directory.path().join("rollback.guard");
            let guard_of_start = fs::read(&guard)?;
            faults.arm_after_current(1)?;
            let outcome = owner
                .port()
                .try_commit(first_account_batch(
                    &fixture,
                    site == StorageFaultSite::Allocation,
                )?)?
                .wait()?;
            assert!(
                !matches!(outcome, CommitOutcome::Committed(_)),
                "fault {site:?} {boundary:?} reported certain success"
            );
            faults.verify_fired()?;
            owner.shutdown()?;
            // A storage that ends with a failure leaves the guard to the next start.
            if matches!(outcome, CommitOutcome::Indeterminate) {
                assert_eq!(fs::read(&guard)?, guard_of_start, "{site:?} {boundary:?}");
            }

            let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
                fixture.directory.path(),
            )?))?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(
                    TableId::Account,
                    StoredKey::new(account_key_bytes(2))?,
                ))?
                .wait()?;
            match result.storage_commit_sequence {
                0 => assert!(result.records.is_empty()),
                1 => assert_eq!(result.records.len(), 1),
                sequence => return Err(format!("unexpected recovered commit {sequence}").into()),
            }
            reopened.shutdown()?;
        }
    }
    Ok(())
}

/// A database whose disk has failed takes nothing more until it is opened again. Nobody would open
/// it again if the storage went on and refused every change.
#[test]
fn a_storage_ends_after_a_failure_of_its_disk() -> Result<(), Box<dyn Error>> {
    for site in [StorageFaultSite::RecordRead, StorageFaultSite::Allocation] {
        let fixture = initialized_live_fixture()?;
        let failure = StorageFaultCase {
            site,
            boundary: StorageFaultBoundary::Before,
        };
        let faults = StorageFaultInjector::new(failure, u64::MAX)?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        faults.arm_after_current(1)?;
        let batch = first_account_batch(&fixture, true)?;
        let outcome = owner.port().try_commit(batch)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Indeterminate), "{site:?}");
        faults.verify_fired()?;
        owner.shutdown()?;

        let state_directory = StateDirectory::open(fixture.directory.path())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        let batch = first_account_batch(&fixture, true)?;
        let outcome = owner.port().try_commit(batch)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Committed(_)), "{site:?}");
        owner.shutdown()?;
    }
    Ok(())
}

#[test]
fn a_storage_ends_if_its_disk_fails_during_a_checkpoint() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let failure = StorageFaultCase {
        site: StorageFaultSite::RecordRead,
        boundary: StorageFaultBoundary::Before,
    };
    let faults = StorageFaultInjector::new(failure, u64::MAX)?;
    let state_directory =
        StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
    let owner = StorageOwner::start(live_open_config(state_directory))?;
    // The cache has no room for this row, so the checkpoint reads it from the file.
    let batch = first_account_batch(&fixture, true)?;
    let outcome = owner.port().try_commit(batch)?.wait()?;
    assert!(matches!(outcome, CommitOutcome::Committed(_)));
    faults.arm_after_current(1)?;
    let outcome = owner.port().try_checkpoint()?.wait()?;
    faults.verify_fired()?;
    assert!(
        matches!(outcome, CheckpointOutcome::Indeterminate),
        "{outcome:?}"
    );
    let next = owner.port().try_statistics();
    let next = next.and_then(StorageCompletion::wait);
    assert_eq!(next.err(), Some(StorageError::Unavailable));
    owner.shutdown()?;
    Ok(())
}

#[test]
fn every_checkpoint_fault_reopens_to_a_verified_commit_or_checkpoint() -> Result<(), Box<dyn Error>>
{
    for site in [
        StorageFaultSite::CheckpointScan,
        StorageFaultSite::CheckpointInstall,
        StorageFaultSite::CheckpointPrune,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = initialized_live_fixture()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let outcome = owner
                .port()
                .try_commit(first_account_batch(&fixture, false)?)?
                .wait()?;
            assert!(matches!(outcome, CommitOutcome::Committed(_)));
            let outcome = owner.port().try_checkpoint()?.wait()?;
            faults.verify_fired()?;
            owner.shutdown()?;
            // Behind its transaction the checkpoint is stored, although nobody could say so.
            let commits = match (site, boundary) {
                (StorageFaultSite::CheckpointScan, _) | (_, StorageFaultBoundary::Before) => {
                    assert!(matches!(
                        outcome,
                        CheckpointOutcome::Rejected(StorageError::DatabaseRejected)
                    ));
                    1
                }
                (_, StorageFaultBoundary::After) => {
                    assert!(matches!(outcome, CheckpointOutcome::Indeterminate));
                    2
                }
            };

            let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
                fixture.directory.path(),
            )?))?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(
                    TableId::Account,
                    StoredKey::new(account_key_bytes(2))?,
                ))?
                .wait()?;
            assert_eq!(result.storage_commit_sequence, commits);
            assert_eq!(result.records.len(), 1);
            reopened.shutdown()?;
        }
    }
    Ok(())
}

fn first_account_batch(
    fixture: &InitializedLiveFixture,
    force_allocation: bool,
) -> Result<agenc_relay_storage::StorageMutationBatch, StorageError> {
    // A live account body is bounded; the allocation probe uses a table whose rows take any body.
    let (table, body) = if force_allocation {
        (TableId::SpentInvite, vec![0; 8 * 1_024 * 1_024])
    } else {
        (
            TableId::Account,
            crate::domain_records::live_body(TableId::Account, 1)?,
        )
    };
    StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([239; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            advances_state: true,
        },
        fixture.accounting(),
        vec![RecordMutation::put(
            table,
            StoredKey::new(if force_allocation {
                vec![2; 16]
            } else {
                account_key_bytes(2)
            })?,
            1,
            None,
            PersistentRecordValue::new(table, 1, 1, 1, None, Vec::new(), body)?.encode()?,
        )?],
        Vec::new(),
    )
}

#[test]
fn a_database_that_cannot_be_read_does_not_start() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::RecordRead,
                boundary,
            },
            1,
        )?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        assert!(StorageOwner::start(live_open_config(state_directory)).is_err());
        faults.verify_fired()?;
    }
    Ok(())
}

#[test]
fn a_backup_that_fails_leaves_nothing_and_can_be_made_again() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    for (number, site) in [
        StorageFaultSite::BackupRecord,
        StorageFaultSite::BackupFileSync,
        StorageFaultSite::BackupRename,
        StorageFaultSite::BackupDirectorySync,
    ]
    .into_iter()
    .enumerate()
    {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let backup_directory = TestDirectory::create()?;
            let backup_name = format!("backup-{number}-{boundary:?}.agenc");
            let completion = owner.port().try_backup(
                agenc_relay_storage::BackupDestination::new(backup_directory.path(), &backup_name)?,
                SigningKey::from_seed(&[209; 64]),
                1,
                [210; 16],
            )?;
            assert!(completion.wait().is_err());
            faults.verify_fired()?;
            assert_eq!(
                directory_names(backup_directory.path())?,
                Vec::<String>::new(),
                "{site:?} {boundary:?}"
            );
            let receipt = owner
                .port()
                .try_backup(
                    agenc_relay_storage::BackupDestination::new(
                        backup_directory.path(),
                        &backup_name,
                    )?,
                    SigningKey::from_seed(&[209; 64]),
                    1,
                    [211; 16],
                )?
                .wait()?;
            assert_eq!(
                directory_names(backup_directory.path())?,
                vec![backup_name.clone()],
                "{site:?} {boundary:?}"
            );
            let bytes = fs::read(backup_directory.path().join(&backup_name))?;
            assert_eq!(u64::try_from(bytes.len())?, receipt.stream_bytes);
            let verified = agenc_relay_storage::verify_backup(
                bytes.as_slice(),
                &StorageMasterKey::from_bytes([207; 32]),
                &RollbackGuardRootKey::from_bytes([208; 32]),
                &[trusted_signer(&SigningKey::from_seed(&[209; 64]))?],
                receipt.stream_bytes,
            )?;
            assert_eq!(verified.receipt, receipt);
            owner.shutdown()?;
        }
    }
    Ok(())
}

fn initialize_with_faults(
    faults: StorageFaultInjector,
) -> Result<Result<StorageInitializationOutcome, StorageError>, Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let network = NetworkId::from_bytes([201; 32]);
    let server = ServerId::from_bytes([202; 16]);
    let login_key = LoginIndexKey::from_bytes([203; 32]);
    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let initial = InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?;
    let state_directory = StateDirectory::open_with_faults(directory.path(), faults)?;
    Ok(initialize_storage(StorageInitializationConfig {
        state_directory,
        header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([204; 16]),
            DatabaseId::from_bytes([205; 16]),
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([206; 16]),
        )?,
        storage_master_key: StorageMasterKey::from_bytes([207; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([208; 32]),
        initial_records: vec![initial],
        state_generation: 0,
        limits: test_limits(),
    }))
}
