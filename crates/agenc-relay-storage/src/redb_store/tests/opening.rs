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
}

#[test]
fn a_store_needs_a_cache_and_refuses_a_transaction_that_cannot_begin() -> Result<(), StorageError> {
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

/// Both numbers are in the header of the file, which has no checksum for them.
#[test]
fn a_file_with_another_page_or_region_size_is_damaged() -> Result<(), StorageError> {
    let (directory, store) = open_store("regions")?;
    initialize(&store, &[])?;
    drop(store);
    let path = directory.path().join("state.redb");
    let header = fs::read(&path).map_err(crate::filesystem_rejected)?;
    for place in (12..16).chain(20..24) {
        for bit in 0..8 {
            let mut damaged = header.clone();
            damaged[place] ^= 1 << bit;
            fs::write(&path, damaged).map_err(crate::filesystem_rejected)?;
            assert_eq!(
                reopen_store(&directory, "state.redb").err(),
                Some(StorageError::InvalidEncoding),
                "byte {place}, bit {bit}"
            );
        }
    }
    fs::write(&path, header).map_err(crate::filesystem_rejected)?;
    reopen_store(&directory, "state.redb")?.validate_inventory()
}
