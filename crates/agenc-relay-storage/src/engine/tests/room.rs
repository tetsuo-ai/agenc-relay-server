//! The room on the disk that an operation takes and gives back.
#![forbid(unsafe_code)]

use super::*;
use crate::BulkWrite;
use crate::bounded::MAX_DEFERRED_RECLAIM_RECORDS;

/// The redb bytes a fresh engine's first state-advancing commit charges, measured once so
/// the same deterministic commit can be replayed against exactly that cap and one byte less.
fn first_commit_redb_charge() -> Result<u64, StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let guard = crate::bounded::guard_replacement_charge(engine.state_directory.block_size())?;
    engine
        .last_operation_charged_bytes
        .checked_sub(guard)
        .ok_or(StorageError::Overflow)
}

#[test]
fn an_active_backup_rejects_a_second_one() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let backup_directory = fixture.path.join("backups");
    std::fs::create_dir(&backup_directory).map_err(crate::filesystem_rejected)?;
    std::fs::set_permissions(
        &backup_directory,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .map_err(crate::filesystem_rejected)?;
    let engine = fixture.engine_mut()?;
    engine.start_backup(
        BackupDestination::new(&backup_directory, "first.backup")?,
        SigningKey::from_seed(&[101; 64]),
        1,
        [102; 16],
    )?;
    assert_eq!(
        engine.start_backup(
            BackupDestination::new(&backup_directory, "second.backup")?,
            SigningKey::from_seed(&[103; 64]),
            2,
            [104; 16],
        ),
        Err(StorageError::QueueFull),
    );
    Ok(())
}

#[test]
fn a_durable_operation_is_charged_against_one_allowance() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    assert_eq!(engine.statistics()?.last_operation_charged_bytes(), 0);
    let guard = crate::bounded::guard_replacement_charge(engine.state_directory.block_size())?;
    let charges = guard + 1..=crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;

    commit_advancing(engine, 1)?;
    assert!(charges.contains(&engine.statistics()?.last_operation_charged_bytes()));
    engine.last_operation_charged_bytes = 0;
    engine.checkpoint_now()?;
    assert!(charges.contains(&engine.statistics()?.last_operation_charged_bytes()));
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
        let before = engine.statistics()?.reclaimed_pages_since_open();
        operate(engine)?;
        if engine.statistics()?.reclaimed_pages_since_open() > before {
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
fn the_allowance_boundary_is_exact_and_a_refusal_keeps_the_reserved_nonces()
-> Result<(), StorageError> {
    let charge = first_commit_redb_charge()?;

    // Exactly the charge fits; nothing remains for the deferred cleanup, which is refused
    // and waits for a later operation.
    let mut exact = EngineFixture::create_with_faults(
        StorageFaultInjector::disabled().with_growth_cap(charge),
    )?;
    let engine = exact.engine_mut()?;
    commit_advancing(engine, 1)?;
    let statistics = engine.statistics()?;
    assert!(statistics.deferred_cleanup_pending());
    assert_eq!(statistics.reclaimed_pages_since_open(), 0);

    // One byte less refuses during preparation: no row is written, the engine reports no
    // charge for the refused operation, and what it drew stays used up.
    let mut short = EngineFixture::create_with_faults(
        StorageFaultInjector::disabled().with_growth_cap(charge - 1),
    )?;
    let engine = short.engine_mut()?;
    let reserved_at_creation = engine.reservation.tbs().nonces_reserved;
    let batch = EngineFixture::advancing_batch(engine, 1)?;
    let seal_count = u64::from(batch.seal_count());
    assert!(matches!(
        engine.commit(batch),
        CommitOutcome::Rejected(StorageError::AllowanceRefused(AllowancePhase::Preparation))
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
    assert_eq!(engine.statistics()?.last_operation_charged_bytes(), 0);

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
fn an_allowance_that_cannot_hold_the_reservation_burns_nothing() -> Result<(), StorageError> {
    let mut fixture =
        EngineFixture::create_with_faults(StorageFaultInjector::disabled().with_growth_cap(0))?;
    let engine = fixture.engine_mut()?;
    let reservation_before = engine.reservation.encode()?;
    assert!(matches!(
        commit_advancing(engine, 1),
        Err(StorageError::AllowanceRefused(AllowancePhase::Mutation))
    ));
    assert_eq!(engine.reservation.encode()?, reservation_before);
    assert_eq!(
        engine.store.read_meta(RESERVATION_META_KEY)?,
        Some(reservation_before)
    );
    assert_eq!(engine.statistics()?.last_operation_charged_bytes(), 0);
    Ok(())
}

#[test]
fn a_checkpoint_refused_by_its_allowance_installs_nothing() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    commit_advancing(fixture.engine_mut()?, 1)?;
    drop(fixture.engine.take());

    let mut engine = reopen_with_cap(&path, 0)?;
    let checkpoint_before = engine.state_meta.tbs().checkpoint_manifest_sequence;
    assert!(matches!(
        run_checkpoint(&mut engine),
        CheckpointOutcome::Rejected(StorageError::AllowanceRefused(AllowancePhase::Mutation))
    ));
    assert_eq!(
        engine.state_meta.tbs().checkpoint_manifest_sequence,
        checkpoint_before
    );
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
    Ok(())
}

#[test]
fn deferred_cleanup_waits_for_a_live_reader_and_resumes_after_a_reopen() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    assert!(!engine.statistics()?.deferred_cleanup_pending());

    // A reader pins the pages the next operations free: the cleanup reclaims none of them,
    // and they are not eligible, so nothing eligible is reported pending either.
    let reader = engine.store.snapshot()?;
    assert!(collections(engine, 20, store_bulk_row)?.is_empty());
    assert!(!engine.statistics()?.deferred_cleanup_pending());
    drop(reader);

    // An owner that stops without a clean shutdown only persists, so the reopen finds the
    // backlog and the first reclamation drains it.
    engine.close_bounded(false);
    drop(fixture.engine.take());
    let engine = reopen(&path)?;
    assert!(engine.statistics()?.deferred_cleanup_pending());
    let progress = engine
        .store
        .reclaim_deferred(engine.operation_allowance()?.allowance())
        .ok()
        .and_then(MaintenanceOutcome::completed)
        .ok_or(StorageError::StaleState)?;
    assert!(progress.records >= 20);
    assert!(progress.pages >= 20);
    assert!(!progress.remaining);
    Ok(())
}

#[test]
fn a_bounded_close_persists_the_allocator_state_or_leaves_the_repair_to_the_next_open()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    engine.close_bounded(true);
    drop(fixture.engine.take());

    // A close within its allowance leaves the next open clean.
    let engine = reopen(&path)?;
    assert!(!engine.startup_scan()?.database_repaired());
    drop(engine);

    // A close the free-space gate refuses receives no allowance at all, so it persists
    // nothing and the drop path cannot run its own unmetered transaction; the next open
    // repairs exactly as after a crash and finds the committed state intact.
    let mut engine = reopen(&path)?;
    commit_advancing(&mut engine, 2)?;
    engine.limits.fixed_reserve_bytes = u64::MAX - crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    engine.close_bounded(true);
    drop(engine);
    let engine = reopen(&path)?;
    let recovered = engine.startup_scan()?;
    assert!(recovered.database_repaired());
    assert_eq!(recovered.storage_commit_sequence(), 2);
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 2);
    Ok(())
}

#[test]
fn idle_open_and_clean_close_cycles_do_not_grow_the_database() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    commit_advancing(fixture.engine_mut()?, 1)?;
    fixture.engine_mut()?.close_bounded(true);
    drop(fixture.engine.take());

    // Every clean close reclaims what the previous close freed before it persists, so a
    // database nobody writes to keeps its length however often it is opened and closed.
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
    let settled = lengths.get(1).copied().ok_or(StorageError::StaleState)?;
    assert!(
        lengths.iter().skip(1).all(|length| *length == settled),
        "idle cycles changed the database length: {lengths:?}"
    );
    Ok(())
}
