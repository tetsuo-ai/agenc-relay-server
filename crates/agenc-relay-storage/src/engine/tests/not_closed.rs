//! A database that is inspected after its writer was killed.
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::FilesystemCause;

/// The state directory as a process leaves it that is killed now.
fn killed(fixture: &EngineFixture) -> Result<EngineFixture, StorageError> {
    let copy = EngineFixture {
        engine: None,
        path: fixture.path.with_extension("killed"),
    };
    std::fs::create_dir(&copy.path).map_err(crate::filesystem_rejected)?;
    set_mode(&copy.path, 0o700)?;
    for name in ["database.redb", "rollback.guard", "writer.lock"] {
        std::fs::copy(fixture.path.join(name), copy.path.join(name))
            .map_err(crate::filesystem_rejected)?;
    }
    Ok(copy)
}

/// A killed writer that had committed the account [`ACCOUNT`].
fn killed_after_a_commit() -> Result<EngineFixture, StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, ACCOUNT)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    killed(&fixture)
}

const ACCOUNT: u8 = 61;

fn set_mode(path: &Path, mode: u32) -> Result<(), StorageError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(crate::filesystem_rejected)
}

/// Cuts the last byte off the database file.
fn shorten(fixture: &EngineFixture) -> Result<(), StorageError> {
    let file = OpenOptions::new()
        .write(true)
        .open(fixture.path.join("database.redb"))
        .map_err(crate::filesystem_rejected)?;
    let bytes = file.metadata().map_err(crate::filesystem_rejected)?.len();
    file.set_len(bytes - 1).map_err(crate::filesystem_rejected)
}

fn inspected(path: &Path) -> Result<(), StorageError> {
    inspect_storage(inspection_config(path)?).map(|_recovered| ())
}

#[test]
fn an_inspection_leaves_the_repair_of_a_database_that_was_not_closed_to_the_next_start()
-> Result<(), StorageError> {
    let mut fixture = killed_after_a_commit()?;
    let before = directory_fingerprint(&fixture.path)?;
    assert_eq!(
        inspected(&fixture.path),
        Err(StorageError::DatabaseNotClosed)
    );
    assert_eq!(directory_fingerprint(&fixture.path)?, before);

    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    assert!(engine.startup_scan()?.database_repaired());
    let account = EngineFixture::account_key(ACCOUNT)?;
    assert!(engine.open_row(TableId::Account, &account)?.is_some());
    drop(fixture.engine.take());
    inspected(&fixture.path)
}

#[test]
fn an_inspection_checks_the_keys_the_files_and_the_free_space_of_a_database_that_was_not_closed()
-> Result<(), StorageError> {
    let fixture = killed_after_a_commit()?;
    let config = || inspection_config(&fixture.path);
    let mut other_guard_key = config()?;
    other_guard_key.rollback_guard_root_key = RollbackGuardRootKey::from_bytes([99; 32]);
    let mut other_server = config()?;
    other_server.expected_server_id = ServerId::from_bytes([99; 16]);
    // No disk holds this reserve.
    let mut full_disk = config()?;
    full_disk.limits.fixed_reserve_bytes = u64::MAX / 2;
    for (config, error) in [
        (other_guard_key, StorageError::AuthenticationFailed),
        (other_server, StorageError::AuthenticationFailed),
        (
            full_disk,
            StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity),
        ),
    ] {
        assert_eq!(inspect_storage(config).err(), Some(error));
    }

    let guard = fixture.path.join("rollback.guard");
    set_mode(&guard, 0o644)?;
    assert_eq!(
        inspected(&fixture.path),
        Err(StorageError::FilesystemRejected(
            FilesystemCause::PermissionRejected
        ))
    );
    std::fs::remove_file(&guard).map_err(crate::filesystem_rejected)?;
    assert_eq!(
        inspected(&fixture.path),
        Err(StorageError::FilesystemRejected(
            FilesystemCause::MissingState
        ))
    );
    Ok(())
}

#[test]
fn an_inspection_refuses_a_file_that_is_too_short_whether_it_was_closed_or_not()
-> Result<(), StorageError> {
    let mut closed = EngineFixture::create()?;
    let not_closed = killed(&closed)?;
    drop(closed.engine.take());
    for fixture in [closed, not_closed] {
        shorten(&fixture)?;
        assert_eq!(inspected(&fixture.path), Err(StorageError::InvalidEncoding));
    }
    Ok(())
}
