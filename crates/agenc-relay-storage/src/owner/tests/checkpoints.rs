#![forbid(unsafe_code)]

//! What the owner serves beside the scan of a checkpoint, what waits for it, and what a stop does
//! to it.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::tests::{
    Completion, checkpoint_request, commit_account, commit_request, queue, read_request,
};
use super::*;
use crate::engine::tests::EngineFixture;
use crate::{
    CheckpointReceipt, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector,
    StorageFaultSite,
};

/// An owner whose steps a test takes one by one.
struct Owner {
    fixture: EngineFixture,
    sender: SyncSender<StorageRequest>,
    requests: Receiver<StorageRequest>,
    state: OwnerState,
}

impl Owner {
    /// Opens a database with `accounts` accounts, one stored by each batch.
    fn create(accounts: u8, faults: StorageFaultInjector) -> Result<Self, StorageError> {
        let mut fixture = EngineFixture::create_with_faults(faults)?;
        for byte in 1..=accounts {
            commit_account(fixture.engine_mut()?, byte)?;
        }
        let (sender, requests) = sync_channel(STORAGE_REQUEST_QUEUE_CAPACITY);
        Ok(Self {
            fixture,
            sender,
            requests,
            state: OwnerState::new(),
        })
    }

    fn engine(&mut self) -> Result<&mut StorageEngine, StorageError> {
        self.fixture.engine_mut()
    }

    /// Takes one step, which must not end the owner.
    fn step(&mut self) -> Result<(), StorageError> {
        match self.last_step()? {
            OwnerStep::Continue => Ok(()),
            OwnerStep::Stop => Err(StorageError::Unavailable),
        }
    }

    fn last_step(&mut self) -> Result<OwnerStep, StorageError> {
        Ok(owner_step(
            self.fixture.engine_mut()?,
            &self.requests,
            &mut self.state,
        ))
    }

    /// Lets a checkpoint start that reads one row in a slice.
    fn start_due_scan(&mut self) -> Result<(), StorageError> {
        self.engine()?.mark_checkpoint_due();
        self.step()?;
        assert!(self.engine()?.checkpoint_is_scanning());
        self.engine()?.set_checkpoint_slice_rows(1)
    }

    fn finish_scan(&mut self) -> Result<(), StorageError> {
        while self.engine()?.checkpoint_is_scanning() {
            self.step()?;
        }
        Ok(())
    }

    fn queue_read(&self) -> Result<Completion<ReadResult>, StorageError> {
        let (request, completion) = read_request(1)?;
        queue(&self.sender, request)?;
        Ok(completion)
    }

    fn queue_commit(&mut self, byte: u8) -> Result<Completion<CommitOutcome>, StorageError> {
        let batch = EngineFixture::advancing_batch(self.engine()?, byte)?;
        let (request, completion) = commit_request(batch);
        queue(&self.sender, request)?;
        Ok(completion)
    }

    fn queue_checkpoint(&self) -> Result<Completion<CheckpointOutcome>, StorageError> {
        let (request, completion) = checkpoint_request();
        queue(&self.sender, request)?;
        Ok(completion)
    }

    fn queue_backup(
        &self,
        name: &str,
    ) -> Result<(Completion<BackupReceipt>, PathBuf), StorageError> {
        let directory = self.fixture.path().join("backups");
        fs::create_dir_all(&directory).map_err(crate::filesystem_rejected)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .map_err(crate::filesystem_rejected)?;
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        queue(
            &self.sender,
            StorageRequest::Backup {
                destination: BackupDestination::new(&directory, name)?,
                signing_key: SigningKey::from_seed(&[31; 64]),
                created_at: 1,
                backup_id: [32; 16],
                completion,
            },
        )?;
        Ok((receiver, directory.join(name)))
    }

    fn queue_shutdown(&self) -> Result<Completion<()>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        queue(&self.sender, StorageRequest::Shutdown { completion })?;
        Ok(receiver)
    }
}

/// A completion that has its answer already.
fn answered<T>(completion: &Completion<T>) -> Result<T, StorageError> {
    completion
        .try_recv()
        .map_err(|_| StorageError::Unavailable)?
}

fn installed(
    completion: &Completion<CheckpointOutcome>,
) -> Result<CheckpointReceipt, StorageError> {
    match answered(completion)? {
        CheckpointOutcome::Installed(receipt) => Ok(receipt),
        CheckpointOutcome::Rejected(error) => Err(error),
        CheckpointOutcome::NotNeeded | CheckpointOutcome::Indeterminate => {
            Err(StorageError::StaleState)
        }
    }
}

fn fault_at(
    site: StorageFaultSite,
    boundary: StorageFaultBoundary,
) -> Result<StorageFaultInjector, StorageError> {
    StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)
}

#[test]
fn a_due_checkpoint_is_scanned_between_requests_and_installed_when_asked_for()
-> Result<(), StorageError> {
    let mut owner = Owner::create(5, StorageFaultInjector::disabled())?;
    let due_with_a_request = owner.queue_read()?;
    owner.start_due_scan()?;
    assert!(due_with_a_request.try_recv().is_err());

    let mut slices = 0_u64;
    while owner.engine()?.checkpoint_is_scanning() {
        // Whatever waits is served before the next slice.
        let commit = owner.queue_commit(100 + slices as u8)?;
        let reads = [owner.queue_read()?, owner.queue_read()?];
        owner.step()?;
        assert!(matches!(answered(&commit)?, CommitOutcome::Committed(_)));
        for read in reads {
            assert_eq!(answered(&read)?.records.len(), 1);
        }
        slices += 1;
    }
    assert!(slices > 5, "{slices}");
    assert_eq!(answered(&due_with_a_request)?.records.len(), 1);

    // The end of the scan changes nothing, and no other scan starts.
    let head = *owner
        .engine()?
        .statistics()?
        .values()
        .get(8)
        .ok_or(StorageError::Overflow)?;
    assert_eq!(head, 5 + slices);
    for _ in 0..2 {
        let read = owner.queue_read()?;
        owner.step()?;
        assert_eq!(answered(&read)?.storage_commit_sequence, head);
        assert!(owner.engine()?.checkpoint_is_scanned());
    }
    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    let receipt = installed(&checkpoint)?;
    assert_eq!(receipt.cut_manifest_sequence, 5);
    assert_eq!(receipt.installation_manifest_sequence, 5 + slices);
    assert_eq!(receipt.storage_commit_sequence, head + 1);
    assert!(!owner.engine()?.checkpoint_due());

    let (sender, _requests) = sync_channel(1);
    owner.sender = sender;
    assert_eq!(owner.last_step()?, OwnerStep::Stop);
    owner.engine()?.verify_completely()
}

#[test]
fn a_scan_goes_on_however_many_requests_come() -> Result<(), StorageError> {
    let mut owner = Owner::create(3, StorageFaultInjector::disabled())?;
    let more = STORAGE_REQUEST_QUEUE_CAPACITY + 8;
    (owner.sender, owner.requests) = sync_channel(more);
    owner.start_due_scan()?;
    let reads = (0..more)
        .map(|_| owner.queue_read())
        .collect::<Result<Vec<_>, _>>()?;
    owner.step()?;
    let served = reads
        .iter()
        .take_while(|read| answered(read).is_ok())
        .count();
    assert_eq!(served, STORAGE_REQUEST_QUEUE_CAPACITY);
    Ok(())
}

#[test]
fn a_request_without_a_finished_scan_waits_for_one() -> Result<(), StorageError> {
    let mut owner = Owner::create(3, StorageFaultInjector::disabled())?;
    // Nothing is due: the request itself starts the scan.
    let first = owner.queue_checkpoint()?;
    owner.step()?;
    assert!(owner.engine()?.checkpoint_is_scanning());
    owner.engine()?.set_checkpoint_slice_rows(1)?;
    let second = owner.queue_checkpoint()?;
    let commit = owner.queue_commit(50)?;
    owner.step()?;
    assert!(matches!(answered(&commit)?, CommitOutcome::Committed(_)));
    assert_eq!(owner.state.deferred.len(), 1);
    assert!(first.try_recv().is_err());
    owner.finish_scan()?;
    assert_eq!(installed(&first)?.cut_manifest_sequence, 3);

    // The second one covers the batch that came after the cut of the first.
    assert!(second.try_recv().is_err());
    owner.step()?;
    owner.finish_scan()?;
    assert_eq!(installed(&second)?.cut_manifest_sequence, 4);
    let third = owner.queue_checkpoint()?;
    owner.step()?;
    assert!(matches!(answered(&third)?, CheckpointOutcome::NotNeeded));
    Ok(())
}

#[test]
fn a_request_joins_a_scan_that_was_due() -> Result<(), StorageError> {
    let mut owner = Owner::create(3, StorageFaultInjector::disabled())?;
    owner.start_due_scan()?;
    let commit = owner.queue_commit(50)?;
    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    assert!(matches!(answered(&commit)?, CommitOutcome::Committed(_)));
    assert!(owner.state.deferred.is_empty());
    owner.finish_scan()?;
    // The scan goes on with the cut that it had.
    let receipt = installed(&checkpoint)?;
    assert_eq!(receipt.cut_manifest_sequence, 3);
    assert_eq!(receipt.installation_manifest_sequence, 4);
    Ok(())
}

#[test]
fn a_refused_scan_is_answered_and_the_owner_goes_on() -> Result<(), StorageError> {
    let faults = fault_at(
        StorageFaultSite::CheckpointScan,
        StorageFaultBoundary::Before,
    )?;
    let mut owner = Owner::create(2, faults.clone())?;
    faults.arm_after_current(2)?;
    owner.start_due_scan()?;
    owner.finish_scan()?;
    faults.verify_fired()?;

    // Whoever asks learns the error, and batches are stored before and after that.
    let before = owner.queue_commit(10)?;
    owner.step()?;
    assert!(matches!(answered(&before)?, CommitOutcome::Committed(_)));
    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    assert_eq!(
        installed(&checkpoint).err(),
        Some(StorageError::DatabaseRejected)
    );
    let after = owner.queue_commit(11)?;
    owner.step()?;
    assert!(matches!(answered(&after)?, CommitOutcome::Committed(_)));
    assert!(!owner.engine()?.checkpoint_is_scanning());
    assert!(!owner.engine()?.checkpoint_due());

    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    owner.finish_scan()?;
    assert_eq!(installed(&checkpoint)?.cut_manifest_sequence, 4);
    Ok(())
}

#[test]
fn a_backup_waits_for_the_scan_and_the_installation_does_not_wait_for_the_backup()
-> Result<(), StorageError> {
    let mut owner = Owner::create(3, StorageFaultInjector::disabled())?;
    owner.start_due_scan()?;
    let (backup, file) = owner.queue_backup("beside.backup")?;
    owner.step()?;
    assert_eq!(owner.state.deferred.len(), 1);
    assert!(!owner.engine()?.backup_is_active());
    owner.finish_scan()?;
    owner.step()?;
    assert!(owner.engine()?.backup_is_active());

    // The checkpoint is installed between two slices of the backup.
    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    assert_eq!(installed(&checkpoint)?.cut_manifest_sequence, 3);
    assert!(owner.engine()?.backup_is_active());

    // The next one has to wait until the backup has ended, also if it is due.
    let commit = owner.queue_commit(20)?;
    let checkpoint = owner.queue_checkpoint()?;
    owner.step()?;
    assert!(matches!(answered(&commit)?, CommitOutcome::Committed(_)));
    owner.engine()?.mark_checkpoint_due();
    while owner.engine()?.backup_is_active() {
        assert!(!owner.engine()?.checkpoint_is_scanning());
        owner.step()?;
    }
    assert!(answered(&backup)?.record_count > 0);
    assert!(file.exists());
    owner.step()?;
    owner.finish_scan()?;
    assert_eq!(installed(&checkpoint)?.cut_manifest_sequence, 4);
    owner.engine()?.verify_completely()
}

#[test]
fn an_installation_that_ends_in_the_middle_stops_the_owner() -> Result<(), StorageError> {
    let faults = fault_at(
        StorageFaultSite::CheckpointInstall,
        StorageFaultBoundary::After,
    )?;
    let mut owner = Owner::create(1, faults.clone())?;
    let values = owner.engine()?.statistics()?.values();
    let (limits, reader) =
        storage_limit_pair(StorageRuntimeLimits::new(values[3], values[5], 10_000)?);
    owner.engine()?.replace_runtime_limit_reader(reader);
    faults.arm_after_current(1)?;
    owner.start_due_scan()?;
    owner.finish_scan()?;
    let checkpoint = owner.queue_checkpoint()?;
    assert_eq!(owner.last_step()?, OwnerStep::Stop);
    faults.verify_fired()?;
    assert!(matches!(
        answered(&checkpoint)?,
        CheckpointOutcome::Indeterminate
    ));
    assert_eq!(limits.checkpoint_ready(), Err(StorageError::Unavailable));
    Ok(())
}

#[test]
fn a_stop_waits_for_no_scan_and_makes_no_checkpoint() -> Result<(), StorageError> {
    for (due, scanned) in [(false, false), (true, false), (true, true)] {
        let mut owner = Owner::create(4, StorageFaultInjector::disabled())?;
        let mut waiting = None;
        if due {
            owner.start_due_scan()?;
            owner.step()?;
        }
        if scanned {
            owner.finish_scan()?;
        } else if due {
            waiting = Some(owner.queue_checkpoint()?);
        }
        let shutdown = owner.queue_shutdown()?;
        assert_eq!(owner.last_step()?, OwnerStep::Stop);
        answered(&shutdown)?;
        if let Some(checkpoint) = waiting {
            assert!(matches!(
                checkpoint.try_recv(),
                Ok(Err(StorageError::Unavailable))
            ));
        }
        let engine = owner.engine()?;
        assert!(engine.close_handled());
        assert!(!engine.checkpoint_is_scanning());
        assert!(!engine.checkpoint_is_scanned());

        // The start finds the batches and undoes their manifests.
        owner.fixture.reopen()?;
        let engine = owner.engine()?;
        assert!(engine.checkpoint_cut_would_advance());
        let recovered = engine.startup_scan()?;
        assert!(!recovered.database_repaired());
        assert_eq!(recovered.storage_commit_sequence(), 4);
        engine.verify_completely()?;
    }
    Ok(())
}

#[test]
fn new_limits_are_taken_during_a_scan() -> Result<(), StorageError> {
    let mut owner = Owner::create(3, StorageFaultInjector::disabled())?;
    let values = owner.engine()?.statistics()?.values();
    let present = StorageRuntimeLimits::new(values[3], values[5], 10_000)?;
    let (cell, reader) = storage_limit_pair(present);
    owner.engine()?.replace_runtime_limit_reader(reader);
    let writer = StorageLimitWriter {
        limits: cell,
        requests: owner.sender.clone(),
    };
    owner.start_due_scan()?;
    let larger = StorageRuntimeLimits::new(values[3] * 2, values[5] * 2, 20_000)?;
    writer.activate(larger)?;
    let token = TransactionId::from_bytes([88; 16]);
    writer.reserve(token, larger)?;
    owner.step()?;
    owner.step()?;
    assert!(owner.engine()?.checkpoint_is_scanning());
    assert_eq!(
        owner.engine()?.statistics()?.values().get(3),
        Some(&(values[3] * 2))
    );
    writer.finalize(token)?;
    owner.finish_scan()?;
    let checkpoint = owner.queue_checkpoint()?;
    while owner.engine()?.checkpoint_is_scanned() {
        owner.step()?;
    }
    installed(&checkpoint).map(|_| ())
}
