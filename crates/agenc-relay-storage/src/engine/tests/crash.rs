//! An engine that is stopped at every boundary of its durable work.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::BulkWrite;

/// The account that is written after the restart. The work does not write it.
const AFTER_RESTART: u8 = 200;

/// Threads that share the occurrences of one fault.
const WORKERS: u64 = 4;

/// One step of the work that is interrupted.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Inserts one account.
    Insert(u8),
    /// Stores four bulk rows, one of them large.
    Bulk,
    /// Inserts one account, replaces a bulk row, and deletes one and the first of a range.
    InsertWithBulk(u8),
    /// Starts a checkpoint and reads its first row.
    Scan,
    /// Reads the other rows of the checkpoint and installs it.
    Install,
    /// Counts all but one of the reserved nonces as drawn, as thousands of commits would do.
    UseUpBlock,
}

/// Nonces are reserved by the first commit after the start, by a later commit and by a
/// checkpoint; the other steps draw what an earlier one has reserved. The first checkpoint is
/// installed beside a commit that it does not cover.
const WORK: [Step; 12] = [
    Step::Insert(1),
    Step::Bulk,
    Step::Insert(2),
    Step::Scan,
    Step::Insert(3),
    Step::Install,
    Step::UseUpBlock,
    Step::InsertWithBulk(4),
    Step::UseUpBlock,
    Step::Scan,
    Step::Install,
    Step::Insert(5),
];

/// What a reader finds in the database.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Contents {
    commits: u64,
    manifests: u64,
    checkpoint: u64,
    rows: BTreeMap<(u16, Vec<u8>), Vec<u8>>,
}

/// Reads the state, and checks that the authenticated total of the bulk rows is their size.
fn contents(engine: &StorageEngine) -> Result<Contents, StorageError> {
    let mut rows = BTreeMap::new();
    let mut bulk_database_bytes = 0;
    for table in TableId::ALL {
        if !table.is_integrity_tracked() && !table.is_bulk() {
            continue;
        }
        let mut keys = Vec::new();
        engine.store.visit_table(table, u64::MAX, |key, value| {
            keys.push(key.to_vec());
            if table.is_bulk() {
                bulk_database_bytes += logical_record_charge(key.len(), value.len())?;
            }
            Ok(())
        })?;
        for key in keys {
            let (_record, plaintext) = engine
                .open_row(table, &StoredKey::new(key.clone())?)?
                .ok_or(StorageError::StaleState)?;
            rows.insert(
                (table.as_u16(), key),
                plaintext.expose_for_storage_codec().to_vec(),
            );
        }
    }
    let state = engine.state_meta.tbs();
    assert_eq!(state.bulk_database_bytes, bulk_database_bytes);
    Ok(Contents {
        commits: state.storage_commit_sequence,
        manifests: state.manifest_sequence,
        checkpoint: state.checkpoint_manifest_sequence,
        rows,
    })
}

/// Returns the batch of a step that is one.
fn batch(engine: &StorageEngine, step: Step) -> Result<StorageMutationBatch, StorageError> {
    let table = TableId::ConversationData;
    let key = |number| StoredKey::new(vec![number]);
    let (account, bulk_writes) = match step {
        Step::Insert(byte) => return advancing_batch(engine, byte),
        Step::Bulk => (
            None,
            vec![
                BulkWrite::put(table, key(1)?, vec![1; 300])?,
                BulkWrite::put(table, key(2)?, vec![2; 20_000])?,
                BulkWrite::put(table, key(3)?, vec![3; 300])?,
                BulkWrite::put(table, key(4)?, vec![4; 300])?,
            ],
        ),
        Step::InsertWithBulk(byte) => (
            Some(RecordMutation::put(
                TableId::Account,
                account_key_for_test(byte)?,
                1,
                None,
                account_plaintext(1)?,
            )?),
            vec![
                BulkWrite::put(table, key(1)?, vec![5; 5_000])?,
                BulkWrite::delete(table, key(2)?)?,
                BulkWrite::delete_range(table, key(3)?, key(9)?, 1)?,
            ],
        ),
        Step::Scan | Step::Install | Step::UseUpBlock => {
            return Err(StorageError::InvalidEncoding);
        }
    };
    StorageMutationBatch::new(
        current_head(engine),
        engine.accounting(),
        account.into_iter().collect(),
        bulk_writes,
    )
}

fn install(engine: &mut StorageEngine) -> Result<(), EngineCommitFailure> {
    match engine.install_checkpoint() {
        CheckpointOutcome::Installed(_) => Ok(()),
        CheckpointOutcome::NotNeeded => Err(rejected(StorageError::StaleState)),
        CheckpointOutcome::Rejected(error) => Err(rejected(error)),
        CheckpointOutcome::Indeterminate => Err(EngineCommitFailure::Indeterminate),
    }
}

fn run(engine: &mut StorageEngine, step: Step) -> Result<(), EngineCommitFailure> {
    match step {
        Step::Insert(_) | Step::Bulk | Step::InsertWithBulk(_) => {
            let batch = batch(engine, step).map_err(rejected)?;
            match engine.commit(batch) {
                CommitOutcome::Committed(_) => Ok(()),
                CommitOutcome::Rejected(error) => Err(rejected(error)),
                CommitOutcome::Indeterminate => Err(EngineCommitFailure::Indeterminate),
            }
        }
        Step::Scan => {
            engine.start_checkpoint();
            engine.set_checkpoint_slice_rows(1).map_err(rejected)?;
            engine.service_checkpoint();
            if engine.checkpoint_is_scanning() {
                Ok(())
            } else {
                install(engine)
            }
        }
        Step::Install => {
            while engine.checkpoint_is_scanning() {
                engine.service_checkpoint();
            }
            install(engine)
        }
        Step::UseUpBlock => {
            engine.nonces_drawn = engine
                .reservation
                .tbs()
                .nonces_reserved
                .checked_sub(1)
                .ok_or(StorageError::Overflow)
                .map_err(rejected)?;
            Ok(())
        }
    }
}

/// Requires that no two sealed rows of the database share a nonce.
fn assert_distinct_nonces(engine: &StorageEngine) -> Result<(), StorageError> {
    let mut nonces = BTreeSet::new();
    for table in TableId::ALL {
        engine.store.visit_table(table, u64::MAX, |_key, value| {
            let nonce = value.get(12..36).ok_or(StorageError::InvalidEncoding)?;
            assert!(nonces.insert(nonce.to_vec()), "{table:?} reuses a nonce");
            Ok(())
        })?;
    }
    Ok(())
}

/// Stops the work at the next occurrence of a fault and opens the database again. Returns
/// `false` if the work ended before that occurrence.
fn stop_and_reopen(
    case: StorageFaultCase,
    occurrences: &AtomicU64,
    expected: &[Contents],
) -> Result<bool, StorageError> {
    let occurrence = occurrences.fetch_add(1, Ordering::Relaxed) + 1;
    let faults = StorageFaultInjector::new(case, u64::MAX)?;
    let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
    faults.arm_after_current(occurrence)?;
    for (step, around) in WORK.into_iter().zip(expected.windows(2)) {
        let engine = fixture.engine_mut()?;
        let Err(failure) = run(engine, step) else {
            continue;
        };
        faults.verify_fired()?;
        let [before, after] = around else {
            return Err(StorageError::StaleState);
        };
        let context = format!("{case:?} occurrence {occurrence} in {step:?}");
        let drawn = engine.nonces_drawn;
        let determinate = matches!(failure, EngineCommitFailure::Rejected(_));
        if determinate {
            assert_eq!(&contents(engine)?, before, "{context}");
        }

        fixture.reopen()?;
        let engine = fixture.engine_mut()?;
        let found = contents(engine)?;
        assert!(
            found == *before || (!determinate && found == *after),
            "{context}: {found:?}"
        );
        assert!(
            engine.nonces_drawn >= drawn,
            "{context}: {drawn} nonces were drawn, {} are counted",
            engine.nonces_drawn
        );
        run(engine, Step::InsertWithBulk(AFTER_RESTART)).map_err(|_| StorageError::Unavailable)?;
        contents(engine)?;
        engine.verify_completely()?;
        assert_distinct_nonces(engine)?;
        return Ok(true);
    }
    Ok(false)
}

#[test]
fn a_stop_at_any_boundary_leaves_the_state_before_or_after_a_step_and_no_nonce_to_draw_twice()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let mut expected = vec![contents(engine)?];
    for step in WORK {
        run(engine, step).map_err(|_| StorageError::Unavailable)?;
        expected.push(contents(engine)?);
    }

    let campaigns = StorageFaultCase::all()?
        .into_iter()
        .map(|case| (case, AtomicU64::new(0)))
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for (case, occurrences) in &campaigns {
            for _worker in 0..WORKERS {
                let expected = &expected;
                workers.push(scope.spawn(move || {
                    while stop_and_reopen(*case, occurrences, expected)? {}
                    Ok::<_, StorageError>(())
                }));
            }
        }
        workers
            .into_iter()
            .try_for_each(|worker| worker.join().map_err(|_panic| StorageError::StaleState)?)
    })?;
    for (case, occurrences) in campaigns {
        // The last run of each worker finds no more occurrence to stop at.
        let stops = occurrences.into_inner() - WORKERS;
        let reached = !matches!(
            case.site,
            StorageFaultSite::ConstructionBatch
                | StorageFaultSite::ConstructionCompletion
                | StorageFaultSite::ConstructionDirectoryRename
                | StorageFaultSite::BackupRecord
                | StorageFaultSite::BackupFileSync
                | StorageFaultSite::BackupRename
                | StorageFaultSite::BackupDirectorySync
                | StorageFaultSite::LoginIndexRotationStart
                | StorageFaultSite::LoginIndexRotationFinish
                | StorageFaultSite::WriterLock
        );
        assert_eq!(stops > 0, reached, "{case:?}");
    }
    Ok(())
}
