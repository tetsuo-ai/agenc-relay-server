//! Reading rows, also from a file that somebody has changed.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn readers_of_manifests_start_behind_those_that_a_checkpoint_has_replaced()
-> Result<(), StorageError> {
    let (_directory, store) = open_store("manifest-readers")?;
    initialize(&store, &[])?;
    store_manifests(&store, 1..=5, 20)?;
    for (cut, expected) in [(0, 5), (3, 2), (5, 0), (6, 0)] {
        assert_eq!(
            store.manifest_usage(cut, u64::MAX)?,
            (expected, expected * 28)
        );
        let mut scan = store.snapshot_scan(cut)?;
        for _ in 0..2 {
            let mut rows = 0;
            loop {
                let slice = scan.next_all_slice(1, usize::MAX)?;
                rows += slice.rows.len();
                if slice.complete {
                    break;
                }
            }
            assert_eq!(rows as u64, expected);
            scan.reset();
        }
    }
    assert_eq!(
        store.manifest_usage(0, 5 * 28 - 1),
        Err(StorageError::LimitExceeded)
    );
    Ok(())
}

#[test]
fn initialization_and_inventory_reject_invalid_database_shapes() -> Result<(), StorageError> {
    let (_directory, store) = open_store("inventory-extra-table")?;
    let rejected = store.initialize_database(
        b"header",
        b"reservation",
        &[RedbWrite {
            table: TableId::RequestResult,
            key: b"key",
            value: None,
        }],
        full_allowance(),
    );
    assert!(matches!(
        rejected,
        Err(RedbCommitFailure::Rejected(StorageError::InvalidEncoding))
    ));
    initialize(&store, &[])?;
    store.validate_inventory()?;
    store.validate_meta_membership()?;
    store
        .write_meta(b"unexpected", b"value", full_allowance())
        .map_err(certain)?;
    assert_eq!(
        store.validate_meta_membership(),
        Err(StorageError::InvalidEncoding)
    );

    let transaction = store
        .database
        .begin_write()
        .map_err(|_| StorageError::DatabaseRejected)?;
    {
        let extra: TableDefinition<'static, &'static [u8], &'static [u8]> =
            TableDefinition::new("unexpected");
        let _table = transaction
            .open_table(extra)
            .map_err(|_| StorageError::DatabaseRejected)?;
    }
    transaction
        .commit()
        .map_err(|_| StorageError::DatabaseRejected)?;
    assert_eq!(
        store.validate_inventory(),
        Err(StorageError::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn inventory_rejects_multimap_tables() -> Result<(), StorageError> {
    let (_directory, store) = open_store("inventory-multimap")?;
    initialize(&store, &[])?;
    let transaction = store
        .database
        .begin_write()
        .map_err(|_| StorageError::DatabaseRejected)?;
    {
        let definition: MultimapTableDefinition<'static, &'static [u8], &'static [u8]> =
            MultimapTableDefinition::new("unexpected-multimap");
        let _table = transaction
            .open_multimap_table(definition)
            .map_err(|_| StorageError::DatabaseRejected)?;
    }
    transaction
        .commit()
        .map_err(|_| StorageError::DatabaseRejected)?;
    assert_eq!(
        store.validate_inventory(),
        Err(StorageError::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn range_reads_stop_at_either_limit_but_always_return_one_row() -> Result<(), StorageError> {
    let (_directory, store) = open_store("range-limits")?;
    initialize(&store, &[])?;
    let row = vec![0_u8; 968];
    let transaction = store
        .database
        .begin_write()
        .map_err(|_| StorageError::DatabaseRejected)?;
    {
        let mut table = transaction
            .open_table(table_definition(TableId::RequestResult))
            .map_err(|_| StorageError::DatabaseRejected)?;
        for index in 1_u8..=3 {
            table
                .insert([index; 32].as_slice(), row.as_slice())
                .map_err(|_| StorageError::DatabaseRejected)?;
        }
    }
    transaction
        .commit()
        .map_err(|_| StorageError::DatabaseRejected)?;

    // Every row has 1,000 bytes with its key. Each case: first byte of the start, row limit,
    // byte limit, the keys that come back and whether more follow.
    for (start, limit, byte_limit, expected, more) in [
        (0_u8, 4, 3_000, [1_u8, 2, 3].as_slice(), false),
        (0, 3, 3_000, &[1, 2, 3], false),
        (0, 2, 3_000, &[1, 2], true),
        (0, 4, 2_999, &[1, 2], true),
        (0, 4, 2_000, &[1, 2], true),
        (0, 4, 1_999, &[1], true),
        (0, 4, 1, &[1], true),
        (3, 4, 1, &[3], false),
        (4, 4, 1, &[], false),
    ] {
        let (rows, truncated) = store.read_range(
            TableId::RequestResult,
            &[start],
            &[255; 32],
            limit,
            byte_limit,
        )?;
        let keys = rows
            .iter()
            .map(|(key, _value)| key.first().copied().unwrap_or_default())
            .collect::<Vec<_>>();
        assert_eq!((keys.as_slice(), truncated), (expected, more));
    }
    // A row beyond the end of the range does not count as a following one.
    let (rows, truncated) = store.read_range(TableId::RequestResult, &[0], &[3; 32], 2, 2_000)?;
    assert_eq!((rows.len(), truncated), (2, false));
    Ok(())
}

#[test]
fn every_key_of_a_range_lies_behind_the_one_before_it() {
    for (previous, key, is_next) in [
        (None, b"a", false),
        (None, b"b", true),
        (Some(b"b".as_slice()), b"b", false),
        (Some(b"b"), b"c", true),
        (Some(b"c"), b"b", false),
    ] {
        assert_eq!(require_next_key(b"b", previous, key).is_ok(), is_next);
    }
}

/// The disk has written the page of the first rows over the one of the last rows. A range that
/// went on from there would come to rows that do not belong to it.
#[test]
fn a_range_ends_with_an_error_at_a_page_that_belongs_elsewhere() -> Result<(), StorageError> {
    const TABLE: TableId = TableId::ConversationData;
    let failed = |_error| StorageError::Unavailable;
    let (directory, store) = open_store("misplaced-page")?;
    initialize(&store, &[])?;
    // Four rows share a page.
    let rows = (1..=24_u8)
        .map(|number| ([number; 8], [number; 500]))
        .collect::<Vec<_>>();
    let write = |(key, value)| RedbWrite {
        table: TABLE,
        key,
        value,
    };
    let writes = rows.iter().map(|(key, value)| write((key, Some(value))));
    store
        .commit_records(&writes.collect::<Vec<_>>(), b"second", full_allowance())
        .map_err(certain)?;
    // A range from the deleted row on begins with the page that is overwritten.
    store
        .commit_records(&[write((&[20; 8], None))], b"third", full_allowance())
        .map_err(certain)?;
    drop(store);
    let path = directory.path().join("state.redb");
    let mut file = fs::read(&path).map_err(failed)?;
    let holds = |page: &[u8], number| page.windows(500).any(|bytes| bytes == [number; 500]);
    let first = file.chunks(4_096).find(|page| holds(page, 1));
    let first = first.ok_or(StorageError::Unavailable)?.to_vec();
    for last in file.chunks_mut(4_096).filter(|page| holds(page, 24)) {
        last.copy_from_slice(&first);
    }
    fs::write(&path, file).map_err(failed)?;

    let store = reopen_store(&directory, "state.redb")?;
    for start in [[13; 8], [20; 8]] {
        let read = store.read_range(TABLE, &start, &[25; 8], 100, usize::MAX);
        assert_eq!(read.err(), Some(StorageError::InvalidEncoding));
        let (start, end) = (start.to_vec(), vec![25; 8]);
        let (start, end) = (StoredKey::new(start)?, StoredKey::new(end)?);
        let deletion = BulkWrite::delete_range(TABLE, start, end, 100)?;
        let batch = store.begin_batch(full_allowance()).map_err(certain)?;
        let deleted = batch.write_bulk(&[deletion], |_, _, _| Ok(Vec::new()));
        assert_eq!(
            deleted.map_err(certain).err(),
            Some(StorageError::InvalidEncoding)
        );
    }
    for number in 1..20 {
        assert!(store.read_record(TABLE, &[number; 8])?.is_some());
    }
    Ok(())
}

#[test]
fn oversized_rows_are_rejected_before_any_read_path_copies_them() -> Result<(), StorageError> {
    let (_directory, store) = open_store("oversized-rows")?;
    initialize(&store, &[])?;
    let key = [9_u8; 32];
    let oversized = vec![0_u8; MAX_SEALED_RECORD_BYTES + 1];
    let transaction = store
        .database
        .begin_write()
        .map_err(|_| StorageError::DatabaseRejected)?;
    {
        let mut table = transaction
            .open_table(table_definition(TableId::RequestResult))
            .map_err(|_| StorageError::DatabaseRejected)?;
        table
            .insert(key.as_slice(), oversized.as_slice())
            .map_err(|_| StorageError::DatabaseRejected)?;
    }
    transaction
        .commit()
        .map_err(|_| StorageError::DatabaseRejected)?;

    assert_eq!(
        store.read_record(TableId::RequestResult, &key),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        store
            .read_range(TableId::RequestResult, &[0; 32], &[255; 32], 4, 1)
            .map(|(rows, _)| rows.len()),
        Err(StorageError::InvalidEncoding)
    );
    let mut scan = store.snapshot_scan(0)?;
    assert_eq!(
        scan.next_all_slice(4, MAX_SEALED_RECORD_BYTES * 2)
            .map(|slice| slice.rows.len()),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        validate_row_shape(&[0; MAX_STORED_KEY_BYTES + 1], &[]),
        Err(StorageError::InvalidEncoding)
    );
    validate_row_shape(&[0; MAX_STORED_KEY_BYTES], &[0; MAX_SEALED_RECORD_BYTES])
}
