//! Reading a whole database in slices.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn a_scan_reads_the_tables_in_slices_and_can_start_again() -> Result<(), StorageError> {
    let (_directory, store) = open_store("snapshot")?;
    let first_key = [1_u8; 32];
    let second_key = [2_u8; 32];
    let writes = [
        RedbWrite {
            table: TableId::KeyCheck,
            key: b"control",
            value: Some(b"value"),
        },
        RedbWrite {
            table: TableId::RequestResult,
            key: &first_key,
            value: Some(b"a"),
        },
        RedbWrite {
            table: TableId::RequestResult,
            key: &second_key,
            value: Some(b"b"),
        },
    ];
    initialize(&store, &writes)?;

    let mut scan = store.snapshot_scan(0)?;
    assert!(matches!(
        scan.next_all_slice(0, 1),
        Err(StorageError::LimitExceeded)
    ));
    assert!(matches!(
        scan.next_all_slice(1, 0),
        Err(StorageError::LimitExceeded)
    ));
    let first = scan.next_tracked_slice(10, 40)?;
    assert_eq!(first.rows.len(), 1);
    assert!(!first.complete);
    let second = scan.next_tracked_slice(10, 40)?;
    assert_eq!(second.rows.len(), 1);
    while !scan.next_tracked_slice(10, 40)?.complete {}
    assert!(scan.next_tracked_slice(10, 40)?.complete);

    scan.reset();
    let control = scan.next_all_slice(1, usize::MAX)?;
    assert_eq!(
        control.rows.first().map(|row| row.0),
        Some(TableId::KeyCheck)
    );
    Ok(())
}

#[test]
fn a_slice_of_a_scan_ends_before_the_row_that_would_be_too_much() -> Result<(), StorageError> {
    let (_directory, store) = open_store("snapshot-byte-boundaries")?;
    let first_key = [1_u8; 32];
    let second_key = [2_u8; 32];
    initialize(
        &store,
        &[
            RedbWrite {
                table: TableId::RequestResult,
                key: &first_key,
                value: Some(b"a"),
            },
            RedbWrite {
                table: TableId::RequestResult,
                key: &second_key,
                value: Some(b"b"),
            },
        ],
    )?;

    let mut exact = store.snapshot_scan(0)?;
    let exact_slice = exact.next_tracked_slice(10, 33)?;
    assert_eq!(exact_slice.rows.len(), 1);
    assert!(!exact_slice.complete);

    let mut next_row = store.snapshot_scan(0)?;
    let next_row_slice = next_row.next_tracked_slice(10, 34)?;
    assert_eq!(next_row_slice.rows.len(), 1);
    assert!(!next_row_slice.complete);
    Ok(())
}

#[test]
fn who_visits_a_table_gets_an_error_at_the_limit_and_can_return_one() -> Result<(), StorageError> {
    let (_directory, store) = open_store("visitors")?;
    let key = [5_u8; 32];
    initialize(
        &store,
        &[RedbWrite {
            table: TableId::RequestResult,
            key: &key,
            value: Some(b"payload"),
        }],
    )?;

    let snapshot = store.snapshot()?;
    assert_eq!(
        snapshot.visit_rows(TableId::RequestResult, Unbounded, 1, |_key, _value| Ok(())),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        store.visit_table(TableId::RequestResult, u64::MAX, |_key, _value| {
            Err(StorageError::StaleState)
        }),
        Err(StorageError::StaleState)
    );
    assert_eq!(
        store.visit_table(TableId::RequestResult, 1, |_key, _value| Ok(())),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        store.table_usage(TableId::RequestResult, u64::MAX)?,
        (1, 39)
    );
    Ok(())
}
