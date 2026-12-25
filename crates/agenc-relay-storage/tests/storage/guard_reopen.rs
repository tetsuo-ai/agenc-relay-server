//! A database and its guard after an interrupted step, and after someone put an old file back.
//!
//! Every durable step writes the control record in its database transaction and then replaces
//! the guard file. The guard can therefore only lag the record, never lead it, and only by one
//! step. The first tests abandon a real storage owner at each boundary of a guard replacement,
//! reopen the directory and require the exact state before or after the interrupted step. The
//! others put an older guard or an older database back and require a refusal.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use agenc_relay_storage::{
    CommitOutcome, PersistentRecordValue, RecordMutation, StateDirectory, StorageAccountingLimits,
    StorageError, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StorageMutationBatch, StorageMutationHead, StorageOwner, StoragePort, StoredKey, TableId,
};
use agenc_relay_types::{AccountRandomId, TransactionId};

use crate::support::{
    InitializedLiveFixture, initialized_live_fixture, live_open_config, test_limits,
};

/// The boundaries of one guard replacement in the order they are reached. Abandoning before the
/// rename leaves the previous guard in place, abandoning after it leaves the new one.
const GUARD_BOUNDARIES: [StorageFaultSite; 5] = [
    StorageFaultSite::GuardTemporaryCreate,
    StorageFaultSite::GuardWrite,
    StorageFaultSite::GuardFileSync,
    StorageFaultSite::GuardRename,
    StorageFaultSite::GuardDirectorySync,
];

/// The durable step whose guard replacement is interrupted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// The reservation of nonces that the first commit after a start begins with.
    Reservation,
    /// A commit of rows.
    Commit,
    /// The installation of an integrity checkpoint.
    Checkpoint,
}

/// Submits batches of one new account row and carries the numbers every batch must repeat.
struct CommitDriver {
    port: StoragePort,
    commit_sequence: u64,
    state_generation: u64,
    logical_database_bytes: u64,
    backup_stream_bytes: u64,
    transaction: u8,
}

impl CommitDriver {
    fn new(port: StoragePort, fixture: &InitializedLiveFixture) -> Self {
        Self {
            port,
            commit_sequence: 0,
            state_generation: 0,
            logical_database_bytes: fixture.logical_database_bytes,
            backup_stream_bytes: fixture.backup_stream_bytes,
            transaction: 0,
        }
    }

    fn batch(&mut self) -> Result<StorageMutationBatch, StorageError> {
        self.transaction = self
            .transaction
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let body = crate::domain_records::live_body(TableId::Account, 1)?;
        StorageMutationBatch::new(
            StorageMutationHead {
                transaction_id: TransactionId::from_bytes([self.transaction; 16]),
                expected_storage_commit_sequence: self.commit_sequence,
                expected_state_generation: self.state_generation,
                advances_state: true,
            },
            StorageAccountingLimits {
                current_logical_database_bytes: self.logical_database_bytes,
                current_bulk_database_bytes: 0,
                current_backup_stream_bytes: self.backup_stream_bytes,
                database_max_bytes: test_limits().database_max_bytes,
                backup_max_bytes: test_limits().backup_max_bytes,
            },
            vec![RecordMutation::put(
                TableId::Account,
                StoredKey::new(
                    AccountRandomId::from_bytes([self.transaction; 16])
                        .to_text()
                        .into_bytes(),
                )?,
                1,
                None,
                PersistentRecordValue::new(TableId::Account, 1, 1, 1, None, Vec::new(), body)?
                    .encode()?,
            )?],
            Vec::new(),
        )
    }

    fn commit(&mut self) -> Result<CommitOutcome, Box<dyn Error>> {
        let batch = self.batch()?;
        let outcome = self.port.try_commit(batch)?.wait()?;
        if let CommitOutcome::Committed(receipt) = &outcome {
            self.commit_sequence = receipt.storage_commit_sequence;
            self.state_generation = receipt.state_generation;
            self.logical_database_bytes = receipt.logical_database_bytes;
            self.backup_stream_bytes = receipt.backup_stream_bytes;
        }
        Ok(outcome)
    }

    /// Commits `count` batches that must succeed.
    fn commit_rows(&mut self, count: u8) -> Result<(), Box<dyn Error>> {
        for _ in 0..count {
            assert!(matches!(self.commit()?, CommitOutcome::Committed(_)));
        }
        Ok(())
    }
}

fn start(fixture: &InitializedLiveFixture) -> Result<StorageOwner, StorageError> {
    StorageOwner::start(live_open_config(StateDirectory::open(
        fixture.directory.path(),
    )?))
}

/// Opens and closes the directory and returns the commit sequence it was opened at.
fn reopen(fixture: &InitializedLiveFixture) -> Result<u64, StorageError> {
    let owner = start(fixture)?;
    let sequence = owner.recovered_state().storage_commit_sequence();
    owner.shutdown()?;
    Ok(sequence)
}

fn guard_path(fixture: &InitializedLiveFixture) -> PathBuf {
    fixture.directory.path().join("rollback.guard")
}

/// Abandons one step at a boundary of its guard replacement and returns the closed directory
/// with the commit sequence before the step.
///
/// The owner treats the failure as indeterminate and closes without any further write, so the
/// directory holds what a process killed at that boundary would have left.
fn abandon(
    step: Step,
    site: StorageFaultSite,
    boundary: StorageFaultBoundary,
) -> Result<(InitializedLiveFixture, u64), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open_with_faults(
        fixture.directory.path(),
        faults.clone(),
    )?))?;
    let mut driver = CommitDriver::new(owner.port(), &fixture);
    if step != Step::Reservation {
        driver.commit_rows(2)?;
    }
    faults.arm_after_current(1)?;
    if step == Step::Checkpoint {
        let _outcome = owner.port().try_checkpoint()?.wait()?;
    } else {
        assert!(matches!(driver.commit()?, CommitOutcome::Indeterminate));
    }
    faults.verify_fired()?;
    let _ = owner.shutdown();
    Ok((fixture, driver.commit_sequence))
}

#[test]
fn a_step_interrupted_while_it_replaces_the_guard_is_there_after_a_restart()
-> Result<(), Box<dyn Error>> {
    // The reservation changes no row, so the database is still at the commit before it. The
    // other two steps had reached the database when their guard was interrupted.
    for (step, commits) in [
        (Step::Reservation, 0),
        (Step::Commit, 1),
        (Step::Checkpoint, 1),
    ] {
        for site in GUARD_BOUNDARIES {
            for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
                let (fixture, before) = abandon(step, site, boundary)?;
                assert_eq!(
                    reopen(&fixture),
                    Ok(before + commits),
                    "{step:?} {site:?} {boundary:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn a_restart_replaces_a_guard_that_lags_and_leaves_the_right_one_alone()
-> Result<(), Box<dyn Error>> {
    let (fixture, before) = abandon(
        Step::Commit,
        StorageFaultSite::GuardTemporaryCreate,
        StorageFaultBoundary::Before,
    )?;
    let lagging = fs::read(guard_path(&fixture))?;
    assert_eq!(reopen(&fixture), Ok(before + 1));
    let repaired = fs::read(guard_path(&fixture))?;
    assert_ne!(repaired, lagging);

    let sequence = reopen(&fixture)?;
    let settled = fs::read(guard_path(&fixture))?;
    assert_eq!(reopen(&fixture), Ok(sequence));
    assert_eq!(fs::read(guard_path(&fixture))?, settled);
    Ok(())
}

#[test]
fn a_guard_that_lags_by_two_steps_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let owner = start(&fixture)?;
    let mut driver = CommitDriver::new(owner.port(), &fixture);
    let mut guards = Vec::new();
    for _ in 0..4 {
        driver.commit_rows(1)?;
        guards.push(fs::read(guard_path(&fixture))?);
    }
    // A clean stop writes nothing that the guard would have to follow.
    owner.shutdown()?;
    let [first, second, last, current] = guards.as_slice() else {
        return Err("four commits leave four guards".into());
    };
    assert_eq!(&fs::read(guard_path(&fixture))?, current);
    for older in [first, second] {
        fs::write(guard_path(&fixture), older)?;
        assert_eq!(reopen(&fixture), Err(StorageError::StaleState));
    }
    for accepted in [last, current] {
        fs::write(guard_path(&fixture), accepted)?;
        assert_eq!(reopen(&fixture), Ok(4));
    }
    Ok(())
}

#[test]
fn an_older_copy_of_the_database_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let database = fixture.directory.path().join("database.redb");
    let created = fs::read(&database)?;
    let owner = start(&fixture)?;
    CommitDriver::new(owner.port(), &fixture).commit_rows(1)?;
    owner.shutdown()?;
    let current = fs::read(&database)?;

    fs::write(&database, &created)?;
    assert_eq!(reopen(&fixture), Err(StorageError::StaleState));
    fs::write(&database, &current)?;
    assert_eq!(reopen(&fixture), Ok(1));
    Ok(())
}
