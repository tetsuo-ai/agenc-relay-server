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

/// Stores the same row in a new store each time, so that tests can compare allowances.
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
fn a_commit_writes_and_deletes_rows_and_stores_the_reservation() -> Result<(), StorageError> {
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
fn a_transaction_that_would_take_too_much_is_refused_and_changes_nothing()
-> Result<(), StorageError> {
    let (_directory, _store, measured) = first_commit("measured", full_allowance())?;
    let charged = measured.map_err(certain)?;

    let (_directory, store, outcome) = first_commit("exact", AllocationAllowance::new(charged))?;
    assert_eq!(outcome.map_err(certain)?, charged);
    assert_eq!(
        store.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        Some(b"first".to_vec())
    );

    // The last page does not fit any more, or not even the first one.
    for allowance in [charged - 1, 0] {
        let (_directory, store, outcome) =
            first_commit("too-little", AllocationAllowance::new(allowance))?;
        assert!(matches!(
            outcome,
            Err(RedbCommitFailure::Rejected(StorageError::GrowthRefused))
        ));
        assert_eq!(
            store.read_record(TableId::RequestResult, &CHARGED_KEY)?,
            None
        );
        assert_eq!(
            store.read_meta(RESERVATION_META_KEY)?,
            Some(b"reservation".to_vec())
        );
        store
            .commit_records(&[charged_write()], b"reservation-2", full_allowance())
            .map_err(certain)?;
        assert_eq!(
            store.read_record(TableId::RequestResult, &CHARGED_KEY)?,
            Some(b"first".to_vec())
        );
    }
    Ok(())
}

#[test]
fn without_room_no_pages_are_collected_and_the_next_opening_looks_at_all_of_them()
-> Result<(), StorageError> {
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

    let collect = |allowance| store.reclaim_deferred(allowance).map_err(certain);
    assert!(collect(AllocationAllowance::new(0))?.is_none());
    let collected = collect(full_allowance())?.ok_or(StorageError::StaleState)?;
    assert!(collected.records >= 1);
    assert!(collected.pages >= 1);
    assert!(!collected.remaining);
    let collected = collect(full_allowance())?.ok_or(StorageError::StaleState)?;
    assert_eq!((collected.records, collected.remaining), (0, false));

    store.persist_for_close(AllocationAllowance::new(0));
    drop(store);
    let repaired = reopen_store(&directory, "state.redb")?;
    assert!(repaired.was_repaired());
    assert_eq!(
        repaired.read_record(TableId::RequestResult, &CHARGED_KEY)?,
        Some(b"first".to_vec())
    );
    repaired.persist_for_close(full_allowance());
    drop(repaired);
    let clean = reopen_store(&directory, "state.redb")?;
    assert!(!clean.was_repaired());
    Ok(())
}

#[test]
fn a_collection_of_freed_pages_does_not_read_the_records_that_it_leaves() -> Result<(), StorageError>
{
    const ROWS: u8 = 100;
    let reads = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::RecordRead,
            boundary: StorageFaultBoundary::Before,
        },
        u64::MAX,
    )?;
    // Without room in the cache each page is read from the file.
    let directory = TestDirectory::create("backlog")?;
    let store =
        RedbStore::open_with_faults(directory.create_file("state.redb")?, 1, reads.clone())?;
    initialize(&store, &[])?;
    let keys = (0..ROWS).map(|row| [row; 32]).collect::<Vec<_>>();
    let value = [7; 3_000];
    let rows = keys.iter().map(|key| RedbWrite {
        table: TableId::RequestResult,
        key,
        value: Some(&value),
    });
    let rows = rows.collect::<Vec<_>>();
    // Nothing that they replace becomes free as long as somebody reads.
    let reader = store.snapshot()?;
    for _ in 0..100 {
        store
            .commit_records(&rows, b"reservation", full_allowance())
            .map_err(certain)?;
    }
    drop(reader);

    // Each of the hundred changes left a record that fills most of a page.
    let database = store.database.writable()?;
    for _ in 0..3 {
        let before = reads.reached()?;
        let progress = database
            .reclaim_bounded(full_allowance(), 1)
            .map_err(database_error)?;
        assert_eq!((progress.records, progress.remaining), (1, true));
        assert!(reads.reached()? - before < 20);
    }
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

#[test]
fn forty_megabytes_of_channels_can_be_replaced_at_once() -> Result<(), StorageError> {
    // A page has the next power of two, so rows just above one take the most.
    for (count, bytes) in [
        (4_819_u32, 8_300),
        (304, 131_500),
        (142, 280_000),
        (38, 1_050_000),
        (8, 4_775_000),
    ] {
        let (_directory, store) = open_store("large-channels")?;
        initialize(&store, &[])?;
        let keys: Vec<_> = (0..count).map(u32::to_be_bytes).collect();
        for round in [[0_u8], [1], [2]] {
            let (channel, manifest) = (round.repeat(bytes), round.repeat(122 * keys.len()));
            let mut writes: Vec<_> = keys
                .iter()
                .map(|key| RedbWrite {
                    table: TableId::Channel,
                    key,
                    value: Some(&channel),
                })
                .collect();
            writes.push(RedbWrite {
                table: TableId::IntegrityManifest,
                key: &round,
                value: Some(&manifest),
            });
            store
                .commit_records(&writes, b"reservation", full_allowance())
                .map_err(certain)?;
        }
    }
    Ok(())
}
