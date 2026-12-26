//! The room on the disk that an operation takes and gives back.
#![forbid(unsafe_code)]

use super::*;
use crate::BulkWrite;
use crate::bounded::MAX_DEFERRED_RECLAIM_RECORDS;

#[test]
fn what_a_batch_and_a_checkpoint_take_is_missing_for_the_collection_behind_them()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    assert!(last_charge(engine)?.is_some_and(|bytes| bytes > 0));
    engine.allowance_left = None;
    engine.checkpoint_now()?;
    assert!(last_charge(engine)?.is_some_and(|bytes| bytes > 0));
    Ok(())
}

/// Runs this many operations, and says which of them have collected freed pages.
fn collections(
    engine: &mut StorageEngine,
    operations: usize,
    mut operate: impl FnMut(&mut StorageEngine) -> Result<(), StorageError>,
) -> Result<Vec<usize>, StorageError> {
    let mut collections = Vec::new();
    for operation in 1..=operations {
        let before = engine.collected_pages;
        operate(engine)?;
        if engine.collected_pages > before {
            collections.push(operation);
        }
    }
    Ok(collections)
}

fn store_bulk_row(engine: &mut StorageEngine) -> Result<(), StorageError> {
    let row = BulkWrite::put(TableId::ConversationData, StoredKey::new(vec![1])?, vec![1])?;
    let head = current_head(engine);
    let batch = StorageMutationBatch::new(head, engine.accounting(), Vec::new(), vec![row])?;
    let outcome = engine.commit(batch);
    assert!(matches!(outcome, CommitOutcome::Committed(_)));
    Ok(())
}

#[test]
fn the_first_and_every_16th_operation_after_it_collect_the_freed_pages() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let mut numbers = 1..;
    let found = collections(engine, 50, |engine| {
        match numbers.next() {
            Some(20) => engine.checkpoint_now()?,
            number => drop(commit_advancing(engine, number.unwrap())?),
        }
        Ok(())
    })?;
    assert_eq!(found, [1, 17, 33, 49]);
    Ok(())
}

#[test]
fn a_large_backlog_is_collected_by_one_operation_after_the_other() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    store_bulk_row(engine)?;
    // Each batch leaves a record that cannot go as long as the reader is there.
    let reader = engine.store.snapshot()?;
    for _ in 0..MAX_DEFERRED_RECLAIM_RECORDS + 16 {
        store_bulk_row(engine)?;
    }
    drop(reader);
    assert_eq!(collections(engine, 40, store_bulk_row)?, [16, 17, 33]);
    Ok(())
}

/// The batch is on the disk, but nothing more can be stored before the next start.
#[test]
fn a_collection_that_fails_ends_the_storage() -> Result<(), StorageError> {
    let case = StorageFaultCase {
        site: StorageFaultSite::DatabaseSync,
        boundary: StorageFaultBoundary::Before,
    };
    let faults = StorageFaultInjector::new(case, u64::MAX)?;
    let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
    let engine = fixture.engine_mut()?;
    // The first flush is for new nonces, the second one for the batch.
    faults.arm_after_current(3)?;
    let outcome = engine.commit(advancing_batch(engine, 1)?);
    assert!(matches!(outcome, CommitOutcome::Indeterminate));
    faults.verify_fired()?;
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
    Ok(())
}

#[test]
fn a_batch_that_would_take_too_much_is_refused_and_its_nonces_stay_used_up()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let charge = last_charge(engine)?.ok_or(StorageError::StaleState)?;

    // It just fits. Nothing is left for the collection, which waits for the next operation.
    let mut exact = EngineFixture::create_with_faults(
        StorageFaultInjector::disabled().with_growth_cap(charge),
    )?;
    let engine = exact.engine_mut()?;
    commit_advancing(engine, 1)?;
    assert_eq!(
        (engine.collected_pages, engine.operations_before_cleanup),
        (0, 0)
    );

    let mut short = EngineFixture::create_with_faults(
        StorageFaultInjector::disabled().with_growth_cap(charge - 1),
    )?;
    let engine = short.engine_mut()?;
    let reserved_at_creation = engine.reservation.tbs().nonces_reserved;
    let batch = EngineFixture::advancing_batch(engine, 1)?;
    let seal_count = u64::from(batch.seal_count());
    assert!(matches!(
        engine.commit(batch),
        CommitOutcome::Rejected(StorageError::GrowthRefused)
    ));
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 0);
    assert_eq!(engine.reservation.tbs().storage_commit_sequence, 0);
    assert_eq!(engine.nonces_drawn, reserved_at_creation + seal_count);
    assert_eq!(
        engine.reservation.tbs().nonces_reserved,
        reserved_at_creation + NONCE_BLOCK
    );
    assert!(
        engine
            .read(&ReadPlan::exact(
                TableId::Account,
                EngineFixture::account_key(1)?
            ))?
            .records
            .is_empty()
    );

    // After a restart nobody knows how much of the block was used, so all of it counts.
    let path = short.path().to_path_buf();
    drop(short.engine.take());
    let mut engine = reopen(&path)?;
    assert_eq!(engine.nonces_drawn, reserved_at_creation + NONCE_BLOCK);
    commit_advancing(&mut engine, 1)?;
    assert_eq!(
        engine.reservation.tbs().nonces_reserved,
        reserved_at_creation + NONCE_BLOCK + NONCE_BLOCK
    );
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
    Ok(())
}

#[test]
fn without_room_for_the_reservation_of_nonces_none_are_used_up() -> Result<(), StorageError> {
    let mut fixture =
        EngineFixture::create_with_faults(StorageFaultInjector::disabled().with_growth_cap(0))?;
    let engine = fixture.engine_mut()?;
    let reservation_before = engine.reservation.encode()?;
    assert!(matches!(
        commit_advancing(engine, 1),
        Err(StorageError::GrowthRefused)
    ));
    assert_eq!(engine.reservation.encode()?, reservation_before);
    assert_eq!(
        engine.store.read_meta(RESERVATION_META_KEY)?,
        Some(reservation_before)
    );
    Ok(())
}

#[test]
fn a_checkpoint_that_would_take_too_much_is_refused_and_changes_nothing() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    commit_advancing(fixture.engine_mut()?, 1)?;
    drop(fixture.engine.take());

    let mut engine = reopen_with_cap(&path, 0)?;
    let checkpoint_before = engine.state_meta.tbs().checkpoint_manifest_sequence;
    assert!(matches!(
        run_checkpoint(&mut engine),
        CheckpointOutcome::Rejected(StorageError::GrowthRefused)
    ));
    assert_eq!(
        engine.state_meta.tbs().checkpoint_manifest_sequence,
        checkpoint_before
    );
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
    Ok(())
}

#[test]
fn pages_that_a_reader_may_still_need_are_collected_later_even_after_a_restart()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let reader = engine.store.snapshot()?;
    assert!(collections(engine, 20, store_bulk_row)?.is_empty());
    drop(reader);

    // Only a clean stop collects them.
    engine.close_bounded(false);
    drop(fixture.engine.take());
    let mut engine = reopen(&path)?;
    store_bulk_row(&mut engine)?;
    assert!(engine.collected_pages >= 20);
    Ok(())
}

#[test]
fn after_a_close_that_fails_the_next_opening_looks_at_every_page() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    engine.close_bounded(true);
    drop(fixture.engine.take());

    let mut engine = reopen(&path)?;
    assert!(!engine.startup_scan()?.database_repaired());
    commit_advancing(&mut engine, 2)?;
    engine.limits.fixed_reserve_bytes = u64::MAX - crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    engine.close_bounded(true);
    drop(engine);

    let case = StorageFaultCase {
        site: StorageFaultSite::DatabaseSync,
        boundary: StorageFaultBoundary::Before,
    };
    let faults = StorageFaultInjector::new(case, u64::MAX)?;
    let mut engine = open_fixture_engine(&path, faults.clone())?;
    assert!(engine.startup_scan()?.database_repaired());
    commit_advancing(&mut engine, 3)?;
    faults.arm_after_current(1)?;
    engine.close_bounded(true);
    faults.verify_fired()?;
    drop(engine);

    let recovered = reopen(&path)?.startup_scan()?;
    assert!(recovered.database_repaired());
    assert_eq!(recovered.storage_commit_sequence(), 3);
    Ok(())
}

/// Every extension of the file counts for the operation that needs it.
#[test]
fn a_file_grows_beyond_what_one_operation_may_take() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    let mut rows = 0_u8;
    while engine.statistics()?.database_file_bytes <= crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH
    {
        rows += 1;
        let body = vec![rows; 8 * 1_048_576];
        let value =
            PersistentRecordValue::new(TableId::SpentInvite, 1, 1, 1, None, Vec::new(), body)?;
        let key = StoredKey::new(vec![rows; 16])?;
        let row = RecordMutation::put(TableId::SpentInvite, key, 1, None, value.encode()?)?;
        let batch = batch_with(engine, row)?;
        assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    }
    engine.close_bounded(true);
    drop(fixture.engine.take());

    let recovered = reopen(&path)?.startup_scan()?;
    assert!(!recovered.database_repaired());
    assert_eq!(
        recovered.table_record_count(TableId::SpentInvite),
        u64::from(rows)
    );
    Ok(())
}

#[test]
fn opening_and_closing_again_and_again_does_not_make_the_file_grow() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    commit_advancing(fixture.engine_mut()?, 1)?;
    fixture.engine_mut()?.close_bounded(true);
    drop(fixture.engine.take());

    let mut lengths = Vec::new();
    for _ in 0..6 {
        let mut engine = reopen(&path)?;
        assert!(!engine.startup_scan()?.database_repaired());
        engine.close_bounded(true);
        drop(engine);
        lengths.push(
            std::fs::metadata(path.join("database.redb"))
                .map_err(crate::filesystem_rejected)?
                .len(),
        );
    }
    // Only the first close may still move something.
    assert!(
        lengths[1..].iter().all(|length| *length == lengths[1]),
        "{lengths:?}"
    );
    Ok(())
}
