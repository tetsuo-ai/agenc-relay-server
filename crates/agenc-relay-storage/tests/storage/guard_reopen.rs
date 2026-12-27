//! A database next to its rollback guard after someone put an old file back.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use agenc_relay_storage::{StorageError, StorageOwner};

use crate::support::{TestDirectory, commit, new_account, new_database, start};

/// Stores a batch with a new account.
fn commit_one(owner: &StorageOwner, number: u32) -> Result<(), Box<dyn Error>> {
    commit(&owner.port(), vec![new_account(number)?])?;
    Ok(())
}

/// The two files of a database that belong together.
struct Files {
    database: Vec<u8>,
    guard: Vec<u8>,
}

fn database_path(fixture: &TestDirectory) -> PathBuf {
    fixture.path().join("database.redb")
}

fn guard_path(fixture: &TestDirectory) -> PathBuf {
    fixture.path().join("rollback.guard")
}

impl Files {
    /// While a relay uses them, they are as they would be if it was killed now.
    fn read(fixture: &TestDirectory) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            database: fs::read(database_path(fixture))?,
            guard: fs::read(guard_path(fixture))?,
        })
    }
}

/// Starts with these files and returns the number of the commits that are there.
fn start_with(
    fixture: &TestDirectory,
    database: &[u8],
    guard: &[u8],
) -> Result<u64, Box<dyn Error>> {
    fs::write(database_path(fixture), database)?;
    fs::write(guard_path(fixture), guard)?;
    let owner = start(fixture)?;
    let commits = owner.recovered_state().storage_commit_sequence();
    owner.shutdown()?;
    Ok(commits)
}

fn assert_older(started: Result<u64, Box<dyn Error>>) {
    let error = started.err().and_then(|error| error.downcast().ok());
    assert_eq!(error, Some(Box::new(StorageError::StaleState)));
}

#[test]
fn after_an_ordinary_stop_every_older_copy_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let mut copies = vec![Files::read(&fixture)?];
    let owner = start(&fixture)?;
    for number in 1..=3 {
        commit_one(&owner, number)?;
        copies.push(Files::read(&fixture)?);
    }
    commit_one(&owner, 4)?;
    owner.shutdown()?;
    let last = Files::read(&fixture)?;
    for older in copies {
        assert_older(start_with(&fixture, &older.database, &last.guard));
    }
    assert_eq!(start_with(&fixture, &last.database, &last.guard)?, 4);
    Ok(())
}

#[test]
fn after_a_crash_a_copy_is_refused_if_it_is_older_than_the_last_guard() -> Result<(), Box<dyn Error>>
{
    let fixture = new_database()?;
    let owner = start(&fixture)?;
    let mut copies = Vec::new();
    for commits in 1..=70 {
        commit_one(&owner, commits)?;
        if [61, 62, 63, 69, 70].contains(&commits) {
            copies.push((commits, Files::read(&fixture)?.database));
        }
    }
    let guard = Files::read(&fixture)?.guard;
    owner.shutdown()?;
    // The 64th step was the 63rd commit, because the first one went with a reservation of nonces.
    for (commits, database) in copies {
        let started = start_with(&fixture, &database, &guard);
        if commits < 63 {
            assert_older(started);
        } else {
            assert_eq!(started?, u64::from(commits));
        }
    }
    Ok(())
}

#[test]
fn a_copy_that_went_on_by_itself_is_refused_at_the_step_of_the_guard() -> Result<(), Box<dyn Error>>
{
    let fixture = new_database()?;
    let created = Files::read(&fixture)?;
    let mut lives = Vec::new();
    for _ in 0..2 {
        fs::write(database_path(&fixture), &created.database)?;
        fs::write(guard_path(&fixture), &created.guard)?;
        let owner = start(&fixture)?;
        commit_one(&owner, 1)?;
        owner.shutdown()?;
        lives.push(Files::read(&fixture)?);
    }
    let [one, other] = lives.as_slice() else {
        return Err("there are two lives".into());
    };
    assert_older(start_with(&fixture, &one.database, &other.guard));
    assert_eq!(start_with(&fixture, &one.database, &one.guard)?, 1);
    Ok(())
}
