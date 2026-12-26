//! Opening a file, and disks that fail.
#![forbid(unsafe_code)]

use super::*;

/// An operator has to restore a backup if the file is damaged, and otherwise look at the disk.
#[test]
fn a_disk_that_fails_is_no_damage_of_the_file() {
    let damaged = || redb::StorageError::Corrupted("a page".to_owned());
    let failed = || redb::StorageError::Io(IoError::from_raw_os_error(5));
    for (error, name) in [
        (damaged(), StorageError::InvalidEncoding),
        (failed(), StorageError::DatabaseRejected),
        (
            redb::StorageError::PreviousIo,
            StorageError::DatabaseRejected,
        ),
    ] {
        assert_eq!(database_error(error), name);
    }
    let refusals = [
        rejected_storage(damaged()),
        rejected_table(redb::TableError::Storage(damaged())),
    ];
    assert_eq!(refusals.map(certain), [StorageError::InvalidEncoding; 2]);
}

#[test]
fn open_and_transaction_fault_paths_fail_closed() -> Result<(), StorageError> {
    let directory = TestDirectory::create("faults")?;
    let empty = directory.create_file("empty.redb")?;
    assert!(matches!(
        RedbStore::open_with_faults(empty, 0, StorageFaultInjector::disabled()),
        Err(StorageError::LimitExceeded)
    ));

    let file = directory.create_file("faulted.redb")?;
    let injector = StorageFaultInjector::new(
        crate::StorageFaultCase {
            site: StorageFaultSite::TransactionBegin,
            boundary: StorageFaultBoundary::Before,
        },
        1,
    )?;
    let store = RedbStore::open_with_faults(file, 1_048_576, injector)?;
    assert!(matches!(
        store.write_meta(b"key", b"value", full_allowance()),
        Err(RedbCommitFailure::Rejected(StorageError::DatabaseRejected))
    ));
    Ok(())
}

#[test]
fn a_database_laid_out_with_unbounded_regions_is_refused_at_open() -> Result<(), StorageError> {
    let directory = TestDirectory::create("regions")?;
    let file = directory.create_file("unbounded.redb")?;
    // The upstream default region, which the bounded allowance could never extend.
    let mut builder = redb::Builder::new();
    builder.set_cache_size(1_048_576);
    let database = builder
        .create_file(file)
        .map_err(|_| StorageError::DatabaseRejected)?;
    drop(database);
    assert_eq!(
        reopen_store(&directory, "unbounded.redb").err(),
        Some(StorageError::UnboundedRegion(4_294_967_296))
    );

    // A database the adapter created opens again, and an empty file is a creation.
    let (bounded_directory, bounded) = open_store("regions-bounded")?;
    initialize(&bounded, &[])?;
    drop(bounded);
    let reopened = reopen_store(&bounded_directory, "state.redb")?;
    reopened.validate_inventory()?;
    Ok(())
}
