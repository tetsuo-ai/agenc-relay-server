//! Transactions, and what they may take of the disk.
#![forbid(unsafe_code)]

use super::*;

/// Deletes replaced manifests in one transaction. Returns whether more may be there, and the
/// numbers of the manifests that are.
fn delete_replaced(store: &RedbStore, cut: u64) -> Result<(bool, Vec<u64>), StorageError> {
    let transaction = store.begin_batch(full_allowance()).map_err(certain)?;
    let more = transaction
        .delete_replaced_manifests(cut)
        .map_err(certain)?;
    transaction.commit(b"reservation").map_err(certain)?;
    let mut numbers = Vec::new();
    store.visit_table(TableId::IntegrityManifest, u64::MAX, |key, _record| {
        numbers.push(u64::from_be_bytes(
            key.try_into().map_err(|_| StorageError::InvalidEncoding)?,
        ));
        Ok(())
    })?;
    Ok((more, numbers))
}

const CHARGED_KEY: [u8; 32] = [8_u8; 32];

fn charged_write() -> RedbWrite<'static> {
    RedbWrite {
        table: TableId::RequestResult,
        key: &CHARGED_KEY,
        value: Some(b"first"),
    }
}

/// Initializes a fresh store and commits one fixed row under `allowance`, so that the same
/// deterministic transaction can be replayed against different allowances.
fn first_commit(
    label: &str,
    allowance: AllocationAllowance,
) -> Result<(TestDirectory, RedbStore, Result<u64, RedbCommitFailure>), StorageError> {
    let (directory, store) = open_store(label)?;
    initialize(&store, &[])?;
    let outcome = store.commit_records(&[charged_write()], b"reservation-2", allowance);
    Ok((directory, store, outcome))
}

#[test]
fn a_transaction_deletes_replaced_manifests_up_to_a_number_and_a_size() -> Result<(), StorageError>
{
    let (_directory, store) = open_store("replaced-manifests")?;
    initialize(&store, &[])?;
    store_manifests(&store, 1..=600, 100)?;
    for (cut, more, first) in [
        (590, true, 257),
        (590, true, 513),
        (590, false, 591),
        (590, false, 591),
        // The next checkpoint has replaced more of them.
        (598, false, 599),
    ] {
        assert_eq!(
            delete_replaced(&store, cut)?,
            (more, (first..=600).collect())
        );
    }

    // Two small ones and the two that reach the size, then two that reach it.
    store_manifests(&store, 601..=605, REPLACED_BYTES_DELETED / 2)?;
    assert_eq!(delete_replaced(&store, 604)?, (true, vec![603, 604, 605]));
    assert_eq!(delete_replaced(&store, 604)?, (true, vec![605]));
    assert_eq!(delete_replaced(&store, 604)?, (false, vec![605]));
    Ok(())
}

#[test]
fn record_commits_cover_insert_replace_and_delete() -> Result<(), StorageError> {
    let (_directory, store) = open_store("record-commits")?;
    initialize(&store, &[])?;
    let key = [8_u8; 32];
    store
        .commit_records(
            &[RedbWrite {
                table: TableId::RequestResult,
                key: &key,
                value: Some(b"first"),
            }],
            b"reservation-2",
            full_allowance(),
        )
        .map_err(certain)?;
    assert_eq!(
        store.read_record(TableId::RequestResult, &key)?,
        Some(b"first".to_vec())
    );
    store
        .commit_records(
            &[RedbWrite {
                table: TableId::RequestResult,
                key: &key,
                value: None,
            }],
            b"reservation-3",
            full_allowance(),
        )
        .map_err(certain)?;
    assert_eq!(store.read_record(TableId::RequestResult, &key)?, None);
    assert_eq!(
        store.read_meta(RESERVATION_META_KEY)?,
        Some(b"reservation-3".to_vec())
    );
    Ok(())
}

#[test]
fn bounded_commits_are_charged_exactly_and_refused_without_side_effects() -> Result<(), StorageError>
{
    let (_reference_directory, _reference, measured) =
        first_commit("charge-reference", full_allowance())?;
    let charged = measured.map_err(certain)?;
    assert!(charged > 0);
    assert!(charged <= crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH);

    // Exactly the measured charge fits, to the byte.
    let (_exact_directory, exact, outcome) =
        first_commit("charge-exact", AllocationAllowance::new(charged))?;
    assert_eq!(outcome.map_err(certain)?, charged);
    assert_eq!(
        exact.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        Some(b"first".to_vec())
    );

    // One byte less refuses during preparation: nothing is written, the reservation record
    // is untouched, and the next writer on the same store is usable.
    let (_short_directory, short, outcome) =
        first_commit("charge-short", AllocationAllowance::new(charged - 1))?;
    assert!(matches!(
        outcome,
        Err(RedbCommitFailure::Rejected(StorageError::AllowanceRefused(
            AllowancePhase::Preparation
        )))
    ));
    assert_eq!(
        short.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        None
    );
    assert_eq!(
        short.read_meta(RESERVATION_META_KEY)?,
        Some(b"reservation".to_vec())
    );
    short
        .commit_records(&[charged_write()], b"reservation-2", full_allowance())
        .map_err(certain)?;
    assert_eq!(
        short.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        Some(b"first".to_vec())
    );
    assert_eq!(
        short.read_meta(RESERVATION_META_KEY)?,
        Some(b"reservation-2".to_vec())
    );

    // No allowance at all refuses the first mutation, before anything is prepared.
    let (_none_directory, none, outcome) =
        first_commit("charge-none", AllocationAllowance::new(0))?;
    assert!(matches!(
        outcome,
        Err(RedbCommitFailure::Rejected(StorageError::AllowanceRefused(
            AllowancePhase::Mutation
        )))
    ));
    assert_eq!(
        none.read_meta(RESERVATION_META_KEY)?,
        Some(b"reservation".to_vec())
    );
    Ok(())
}

#[test]
fn deferred_cleanup_and_close_stay_inside_their_allowances() -> Result<(), StorageError> {
    let directory = TestDirectory::create("cleanup")?;
    let store = RedbStore::open_with_faults(
        directory.create_file("state.redb")?,
        1_048_576,
        StorageFaultInjector::disabled(),
    )?;
    initialize(&store, &[])?;
    store
        .commit_records(&[charged_write()], b"reservation-2", full_allowance())
        .map_err(certain)?;

    // A reclamation without allowance reclaims nothing and leaves the database usable; a
    // reclamation with allowance returns the pages the commit freed, then finds nothing.
    assert!(matches!(
        store.reclaim_deferred(AllocationAllowance::new(0)),
        Ok(MaintenanceOutcome::Refused(AllowancePhase::Cleanup))
    ));
    let progress = store
        .reclaim_deferred(full_allowance())
        .ok()
        .and_then(MaintenanceOutcome::completed)
        .ok_or(StorageError::StaleState)?;
    assert!(progress.records >= 1);
    assert!(progress.pages >= 1);
    assert!(!progress.remaining);
    let drained = store
        .reclaim_deferred(full_allowance())
        .ok()
        .and_then(MaintenanceOutcome::completed)
        .ok_or(StorageError::StaleState)?;
    assert_eq!((drained.records, drained.remaining), (0, false));

    // A refused close persists nothing, so the next open repairs exactly as after a crash;
    // a close within its allowance leaves the next open clean.
    assert!(matches!(
        store.persist_for_close(AllocationAllowance::new(0)),
        Ok(MaintenanceOutcome::Refused(AllowancePhase::Close))
    ));
    drop(store);
    let repaired = reopen_store(&directory, "state.redb")?;
    assert!(repaired.opened_after_repair());
    assert_eq!(
        repaired.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        Some(b"first".to_vec())
    );
    assert!(matches!(
        repaired.persist_for_close(full_allowance()),
        Ok(MaintenanceOutcome::Completed(()))
    ));
    drop(repaired);
    let clean = reopen_store(&directory, "state.redb")?;
    assert!(!clean.opened_after_repair());
    Ok(())
}

#[test]
fn ascending_rows_below_a_large_value_share_leaves_instead_of_taking_a_page_each()
-> Result<(), StorageError> {
    let (_directory, store) = open_store("large-neighbor")?;
    initialize(&store, &[])?;
    // One value of many pages whose key sorts directly above the rows that follow.
    let large_key = [0x13_u8; 18];
    let large = vec![1_u8; 8 * 1_048_576];
    store
        .commit_records(
            &[RedbWrite {
                table: TableId::EdgeOutbox,
                key: &large_key,
                value: Some(&large),
            }],
            b"reservation-2",
            full_allowance(),
        )
        .map_err(certain)?;

    const ROWS: u64 = 8_192;
    let value = [7_u8; 134];
    let keys = (0..ROWS)
        .map(|index| {
            let mut key = [0x12_u8; 18];
            for (slot, byte) in key.iter_mut().skip(10).zip(index.to_be_bytes()) {
                *slot = byte;
            }
            key
        })
        .collect::<Vec<_>>();
    let writes = keys
        .iter()
        .map(|key| RedbWrite {
            table: TableId::EdgeOutbox,
            key,
            value: Some(&value),
        })
        .collect::<Vec<_>>();
    let charged = store
        .commit_records(&writes, b"reservation-3", full_allowance())
        .map_err(certain)?;
    // A page and a rewritten branch for every row would charge more than 6 KiB a row; rows
    // that share leaves charge well under one page a row.
    assert!(
        charged < ROWS * 2_048,
        "{ROWS} rows below a large value charged {charged} bytes"
    );
    assert_eq!(
        store.table_usage(TableId::EdgeOutbox, u64::MAX)?.0,
        ROWS + 1
    );
    Ok(())
}
