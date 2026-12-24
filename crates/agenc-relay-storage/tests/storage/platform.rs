//! State-directory admission: paths, modes, the writer lock, guards and free space.

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use agenc_relay_storage::{StateDirectory, StorageError, StorageFaultInjector};

use crate::support::{TestDirectory, test_limits};

#[test]
fn platform_adapter_rejects_each_path_lock_guard_and_capacity_boundary()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;

    for name in ["", ".", "..", "/absolute", "nested/name"] {
        assert!(
            matches!(
                agenc_relay_storage::BackupDestination::new(directory.path(), name).err(),
                Some(StorageError::FilesystemRejected(_))
            ),
            "unsafe backup name {name:?} was not rejected as a filesystem policy violation"
        );
    }
    let safe_destination =
        agenc_relay_storage::BackupDestination::new(directory.path(), "backup.agenc")?;
    drop(safe_destination);

    let state = StateDirectory::open(directory.path())?;
    assert!(state.block_size().is_power_of_two());
    let capacity = state.capacity(0, 0)?;
    assert!(capacity.available_bytes > 0);
    assert_eq!(capacity.reserve_bytes, 0);
    assert_eq!(state.capacity(0, 101), Err(StorageError::LimitExceeded));
    assert_eq!(
        state.admit_transaction(u64::MAX, 0),
        Err(StorageError::Overflow)
    );
    assert_eq!(
        StateDirectory::open(directory.path()).err(),
        Some(StorageError::WriterLocked)
    );

    assert!(state.open_database_file().is_err());
    let database = state.create_database_file()?;
    assert_eq!(database.metadata()?.permissions().mode() & 0o777, 0o600);
    assert!(state.create_database_file().is_err());
    drop(database);
    drop(state.open_database_file()?);

    assert!(state.read_guard(1).is_err());
    state.replace_guard(b"authenticated-guard")?;
    assert_eq!(state.read_guard(19)?, b"authenticated-guard");
    assert_eq!(state.read_guard(18), Err(StorageError::InvalidEncoding));
    drop(state);

    let invalid_temporary = directory
        .path()
        .join(".agenc-recovery-scratch-v1-not-a-random-name");
    fs::write(&invalid_temporary, [])?;
    fs::set_permissions(&invalid_temporary, fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        StateDirectory::open(directory.path()).err(),
        Some(StorageError::FilesystemRejected(_))
    ));
    fs::remove_file(invalid_temporary)?;

    let valid_temporary = directory
        .path()
        .join(".agenc-recovery-scratch-v1-0123456789abcdef0123456789abcdef");
    fs::write(&valid_temporary, [])?;
    fs::set_permissions(&valid_temporary, fs::Permissions::from_mode(0o600))?;
    let reopened = StateDirectory::open(directory.path())?;
    assert!(!valid_temporary.exists());
    drop(reopened);

    let wrong_mode = TestDirectory::create()?;
    fs::set_permissions(wrong_mode.path(), fs::Permissions::from_mode(0o755))?;
    assert!(matches!(
        StateDirectory::open(wrong_mode.path()),
        Err(StorageError::FilesystemRejected(_))
    ));

    let symlink_parent = TestDirectory::create()?;
    let symlink_path = symlink_parent.path().join("state-link");
    std::os::unix::fs::symlink(directory.path(), &symlink_path)?;
    assert!(StateDirectory::open(&symlink_path).is_err());
    Ok(())
}

#[test]
fn transaction_capacity_admission_observes_minus_equal_and_plus_one_boundaries()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    // The capacity sample is injected: available bytes are the reserve plus the headroom,
    // so `R(F) + G` is exact whatever the other tests do to the shared filesystem.
    let faults = StorageFaultInjector::disabled().with_capacity_headroom(0);
    let state = StateDirectory::open_with_faults(directory.path(), faults.clone())?;
    let growth = agenc_relay_storage::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    for (headroom, admitted) in [(growth - 1, false), (growth, true), (growth + 1, true)] {
        faults.set_capacity_headroom(headroom)?;
        let result = state.admit_transaction(test_limits().fixed_reserve_bytes, 1);
        assert_eq!(result.is_ok(), admitted, "headroom {headroom}");
        if !admitted {
            assert_eq!(
                result.err(),
                Some(StorageError::FilesystemRejected(
                    agenc_relay_storage::FilesystemCause::InsufficientCapacity
                ))
            );
        }
    }
    assert_eq!(
        StorageFaultInjector::disabled().set_capacity_headroom(1),
        Err(StorageError::InvalidEncoding)
    );
    Ok(())
}
