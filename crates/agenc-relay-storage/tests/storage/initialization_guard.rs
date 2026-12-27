//! A new database never takes the place of an old rollback guard.

use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;

use agenc_relay_storage::{StateDirectory, StorageError, initialize_storage};

use crate::support::{TestDirectory, initialization, login_key_state};

fn initialize(directory: &TestDirectory) -> Result<(), StorageError> {
    let state_directory = StateDirectory::open(directory.path())?;
    initialize_storage(initialization(state_directory, vec![login_key_state()?])?)
}

fn require_refusal(directory: &TestDirectory) {
    let refusal = initialize(directory);
    assert!(
        matches!(refusal, Err(StorageError::FilesystemRejected(_))),
        "{refusal:?}"
    );
    assert!(!directory.path().join("database.redb").exists());
}

#[test]
fn a_guard_without_its_database_stays_and_prevents_a_new_one() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    initialize(&directory)?;
    let guard = fs::read(directory.path().join("rollback.guard"))?;
    fs::remove_file(directory.path().join("database.redb"))?;
    require_refusal(&directory);
    assert_eq!(fs::read(directory.path().join("rollback.guard"))?, guard);
    Ok(())
}

#[test]
fn a_damaged_guard_stays_and_prevents_a_new_database() -> Result<(), Box<dyn Error>> {
    for bytes in [b"old guard".as_slice(), b"".as_slice()] {
        let directory = TestDirectory::create()?;
        let guard = directory.path().join("rollback.guard");
        fs::write(&guard, bytes)?;
        fs::set_permissions(&guard, fs::Permissions::from_mode(0o600))?;
        require_refusal(&directory);
        assert_eq!(fs::read(&guard)?, bytes);
    }
    Ok(())
}

#[test]
fn a_link_or_a_directory_in_the_place_of_the_guard_stays_and_prevents_a_new_database()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let guard = directory.path().join("rollback.guard");
    symlink("absent-guard-target", &guard)?;
    require_refusal(&directory);
    assert_eq!(fs::read_link(&guard)?, PathBuf::from("absent-guard-target"));
    fs::remove_file(&guard)?;
    fs::create_dir(&guard)?;
    require_refusal(&directory);
    assert!(guard.is_dir());
    Ok(())
}
