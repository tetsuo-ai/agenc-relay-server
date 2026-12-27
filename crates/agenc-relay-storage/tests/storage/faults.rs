//! What a failure of the disk leaves of a new database, a change, a checkpoint and a backup.

use std::error::Error;
use std::fs;

use agenc_relay_crypto::{RollbackGuardRootKey, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    CheckpointOutcome, CommitOutcome, PersistentRecordValue, ReadPlan, RecordMutation,
    StateDirectory, StorageCompletion, StorageError, StorageFaultBoundary, StorageFaultCase,
    StorageFaultInjector, StorageFaultSite, StorageMutationBatch, StoragePort, StoredKey, TableId,
    initialize_storage,
};

use crate::support::{
    TestDirectory, account_key, directory_names, initialization, login_key_state, new_account,
    new_database, present_state, start, start_with_faults, trusted_signer,
};

#[test]
fn a_new_database_whose_disk_fails_is_an_error() -> Result<(), Box<dyn Error>> {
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
            let directory = TestDirectory::create()?;
            let state_directory =
                StateDirectory::open_with_faults(directory.path(), faults.clone())?;
            let config = initialization(state_directory, vec![login_key_state()?])?;
            assert_eq!(
                initialize_storage(config),
                Err(StorageError::DatabaseRejected),
                "{site:?} {boundary:?}"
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
            let fixture = new_database()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
            let owner = start_with_faults(&fixture, faults.clone())?;
            let guard = fixture.path().join("rollback.guard");
            let guard_of_start = fs::read(&guard)?;
            let port = owner.port();
            let batch = batch(&port, site == StorageFaultSite::Allocation)?;
            faults.arm_after_current(1)?;
            let outcome = port.try_commit(batch)?.wait()?;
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

            let reopened = start(&fixture)?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(TableId::Account, account_key(2)?))?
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
        let fixture = new_database()?;
        let failure = StorageFaultCase {
            site,
            boundary: StorageFaultBoundary::Before,
        };
        let faults = StorageFaultInjector::new(failure, u64::MAX)?;
        let owner = start_with_faults(&fixture, faults.clone())?;
        let port = owner.port();
        let large = batch(&port, true)?;
        faults.arm_after_current(1)?;
        let outcome = port.try_commit(large)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Indeterminate), "{site:?}");
        faults.verify_fired()?;
        owner.shutdown()?;

        let owner = start(&fixture)?;
        let port = owner.port();
        let outcome = port.try_commit(batch(&port, true)?)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Committed(_)), "{site:?}");
        owner.shutdown()?;
    }
    Ok(())
}

#[test]
fn a_storage_ends_if_its_disk_fails_during_a_checkpoint() -> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let failure = StorageFaultCase {
        site: StorageFaultSite::RecordRead,
        boundary: StorageFaultBoundary::Before,
    };
    let faults = StorageFaultInjector::new(failure, u64::MAX)?;
    let owner = start_with_faults(&fixture, faults.clone())?;
    // The cache has no room for this row, so the checkpoint reads it from the file.
    let port = owner.port();
    let outcome = port.try_commit(batch(&port, true)?)?.wait()?;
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
            let fixture = new_database()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let owner = start_with_faults(&fixture, faults.clone())?;
            let port = owner.port();
            let outcome = port.try_commit(batch(&port, false)?)?.wait()?;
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

            let reopened = start(&fixture)?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(TableId::Account, account_key(2)?))?
                .wait()?;
            assert_eq!(result.storage_commit_sequence, commits);
            assert_eq!(result.records.len(), 1);
            reopened.shutdown()?;
        }
    }
    Ok(())
}

/// A batch with a new account, or with a row for which the file has to grow.
fn batch(port: &StoragePort, is_large: bool) -> Result<StorageMutationBatch, StorageError> {
    let row = if is_large {
        // The rows of this table may hold anything.
        let table = TableId::SpentInvite;
        let body = vec![0; 8 * 1_024 * 1_024];
        let row = PersistentRecordValue::new(table, 1, 1, 1, None, Vec::new(), body)?;
        RecordMutation::put(table, StoredKey::new(vec![2; 16])?, 1, None, row.encode()?)?
    } else {
        new_account(2)?
    };
    let (head, accounting) = present_state(port)?;
    StorageMutationBatch::new(head, accounting, vec![row], Vec::new())
}

#[test]
fn a_database_that_cannot_be_read_does_not_start() -> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::RecordRead,
                boundary,
            },
            1,
        )?;
        assert!(start_with_faults(&fixture, faults.clone()).is_err());
        faults.verify_fired()?;
    }
    Ok(())
}

#[test]
fn a_backup_that_fails_leaves_nothing_and_can_be_made_again() -> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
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
            let owner = start_with_faults(&fixture, faults.clone())?;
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
