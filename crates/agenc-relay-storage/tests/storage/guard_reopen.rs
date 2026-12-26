//! A database next to its rollback guard after someone put an old file back.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use agenc_relay_storage::{
    CommitOutcome, PersistentRecordValue, RecordMutation, StateDirectory, StorageAccountingLimits,
    StorageError, StorageMutationBatch, StorageMutationHead, StorageOwner, StoragePort, StoredKey,
    TableId,
};
use agenc_relay_types::{AccountRandomId, TransactionId};

use crate::support::{
    InitializedLiveFixture, initialized_live_fixture, live_open_config, test_limits,
};

/// Submits batches of one new account row and carries the numbers every batch must repeat.
struct CommitDriver {
    port: StoragePort,
    commit_sequence: u64,
    state_generation: u64,
    logical_database_bytes: u64,
    backup_stream_bytes: u64,
}

impl CommitDriver {
    fn new(port: StoragePort, fixture: &InitializedLiveFixture) -> Self {
        Self {
            port,
            commit_sequence: 0,
            state_generation: 0,
            logical_database_bytes: fixture.logical_database_bytes,
            backup_stream_bytes: fixture.backup_stream_bytes,
        }
    }

    fn batch(&self) -> Result<StorageMutationBatch, Box<dyn Error>> {
        let body = crate::domain_records::live_body(TableId::Account, 1)?;
        let number = u8::try_from(self.commit_sequence + 1)?;
        Ok(StorageMutationBatch::new(
            StorageMutationHead {
                transaction_id: TransactionId::from_bytes([number; 16]),
                expected_storage_commit_sequence: self.commit_sequence,
                expected_state_generation: self.state_generation,
                advances_state: true,
            },
            StorageAccountingLimits {
                current_logical_database_bytes: self.logical_database_bytes,
                current_bulk_database_bytes: 0,
                current_backup_stream_bytes: self.backup_stream_bytes,
                database_max_bytes: test_limits().database_max_bytes,
                backup_max_bytes: test_limits().backup_max_bytes,
            },
            vec![RecordMutation::put(
                TableId::Account,
                StoredKey::new(
                    AccountRandomId::from_bytes([number; 16])
                        .to_text()
                        .into_bytes(),
                )?,
                1,
                None,
                PersistentRecordValue::new(TableId::Account, 1, 1, 1, None, Vec::new(), body)?
                    .encode()?,
            )?],
            Vec::new(),
        )?)
    }

    fn commit(&mut self) -> Result<(), Box<dyn Error>> {
        let CommitOutcome::Committed(receipt) = self.port.try_commit(self.batch()?)?.wait()? else {
            return Err("the batch is not stored".into());
        };
        self.commit_sequence = receipt.storage_commit_sequence;
        self.state_generation = receipt.state_generation;
        self.logical_database_bytes = receipt.logical_database_bytes;
        self.backup_stream_bytes = receipt.backup_stream_bytes;
        Ok(())
    }
}

/// The two files of a database that belong together.
struct Files {
    database: Vec<u8>,
    guard: Vec<u8>,
}

fn database_path(fixture: &InitializedLiveFixture) -> PathBuf {
    fixture.directory.path().join("database.redb")
}

fn guard_path(fixture: &InitializedLiveFixture) -> PathBuf {
    fixture.directory.path().join("rollback.guard")
}

impl Files {
    /// While a relay uses them, they are as they would be if it was killed now.
    fn read(fixture: &InitializedLiveFixture) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            database: fs::read(database_path(fixture))?,
            guard: fs::read(guard_path(fixture))?,
        })
    }
}

fn start(fixture: &InitializedLiveFixture) -> Result<StorageOwner, StorageError> {
    StorageOwner::start(live_open_config(StateDirectory::open(
        fixture.directory.path(),
    )?))
}

/// Starts with these files and returns the number of the commits that are there.
fn start_with(
    fixture: &InitializedLiveFixture,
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
    let fixture = initialized_live_fixture()?;
    let mut copies = vec![Files::read(&fixture)?];
    let owner = start(&fixture)?;
    let mut driver = CommitDriver::new(owner.port(), &fixture);
    for _ in 0..3 {
        driver.commit()?;
        copies.push(Files::read(&fixture)?);
    }
    driver.commit()?;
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
    let fixture = initialized_live_fixture()?;
    let owner = start(&fixture)?;
    let mut driver = CommitDriver::new(owner.port(), &fixture);
    let mut copies = Vec::new();
    for commits in 1..=70 {
        driver.commit()?;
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
            assert_eq!(started?, commits);
        }
    }
    Ok(())
}

#[test]
fn a_copy_that_went_on_by_itself_is_refused_at_the_step_of_the_guard() -> Result<(), Box<dyn Error>>
{
    let fixture = initialized_live_fixture()?;
    let created = Files::read(&fixture)?;
    let mut lives = Vec::new();
    for _ in 0..2 {
        fs::write(database_path(&fixture), &created.database)?;
        fs::write(guard_path(&fixture), &created.guard)?;
        let owner = start(&fixture)?;
        CommitDriver::new(owner.port(), &fixture).commit()?;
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
