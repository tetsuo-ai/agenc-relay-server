//! A database that is as large as its limits allow, or larger. It takes nothing that makes its rows
//! larger, but everything that lets it become smaller again.
#![forbid(unsafe_code)]

use super::*;
use crate::{MAX_STORED_KEY_BYTES, ProtocolRecordBody, table_schema};
use Change::{Delete, Put};

/// Its rows can have any plaintext.
const ROWS: TableId = TableId::Conversation;
/// What the relay writes down about its own work.
const NOTES: [TableId; 7] = [
    TableId::Audit,
    TableId::AuditCheckpoint,
    TableId::FederationPeer,
    TableId::FederationOrigin,
    TableId::RequestResult,
    TableId::EdgeOutbox,
    TableId::EdgeProjection,
];

#[derive(Clone, Copy, Debug)]
enum Limit {
    Database,
    Backup,
}

/// What a batch does with the row of a number.
#[derive(Clone, Copy)]
enum Change {
    /// Stores that many bytes, whether the row is there or not.
    Put(TableId, u64, usize),
    Delete(TableId, u64),
}

impl Change {
    fn mutation(self, engine: &StorageEngine) -> Result<RecordMutation, StorageError> {
        let (Put(table, number, _) | Delete(table, number)) = self;
        let key = key(table, number)?;
        let existing = existing_record(engine, table, &key);
        let Put(_, _, bytes) = self else {
            return Ok(RecordMutation::delete(table, key, existing?));
        };
        let mut plaintext = vec![1; bytes];
        if table != ROWS {
            // Only the rows of a federation have the inner envelope.
            let envelope = ProtocolRecordBody::new(table, 1, 1, plaintext.clone());
            if let Ok(envelope) = envelope {
                plaintext = envelope.encode()?;
            }
            let value = PersistentRecordValue::new(table, 1, 1, 1, None, Vec::new(), plaintext)?;
            plaintext = value.encode()?;
        }
        RecordMutation::put(table, key, 1, existing.ok(), plaintext)
    }
}

/// The number in as many bytes as a key of the table has.
fn key(table: TableId, number: u64) -> Result<StoredKey, StorageError> {
    let mut key = number.to_be_bytes().to_vec();
    while key.len() < MAX_STORED_KEY_BYTES && table_schema(table).validate_key(&key).is_err() {
        key.push(0);
    }
    StoredKey::new(key)
}

fn commit(engine: &mut StorageEngine, changes: &[Change]) -> Result<(), StorageError> {
    let mutations = changes.iter().map(|change| change.mutation(engine));
    let batch = StorageMutationBatch::new(
        current_head(engine),
        engine.accounting(),
        mutations.collect::<Result<_, _>>()?,
        Vec::new(),
    )?;
    match engine.commit(batch) {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

/// Runs a test with four rows of 100 bytes and a limit that they reach, or exceed.
fn with_full_databases(
    test: impl Fn(&mut StorageEngine) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    for limit in [Limit::Database, Limit::Backup] {
        for excess in [0, 200] {
            let mut fixture = EngineFixture::create()?;
            let engine = fixture.engine_mut()?;
            for number in 1..=4 {
                commit(engine, &[Put(ROWS, number, 100)])?;
            }
            let stored = engine.state_meta.tbs();
            match limit {
                Limit::Database => {
                    engine.limits.database_max_bytes =
                        stored.logical_database_bytes + stored.bulk_database_bytes - excess;
                }
                Limit::Backup => {
                    engine.limits.backup_max_bytes = stored.backup_stream_bytes - excess;
                }
            }
            test(engine).inspect_err(|_| eprintln!("{limit:?}, {excess} bytes too much"))?;
            engine.verify_completely()?;
        }
    }
    Ok(())
}

#[test]
fn a_full_database_refuses_what_makes_its_rows_larger() -> Result<(), StorageError> {
    with_full_databases(|engine| {
        let state = *engine.state_meta.tbs();
        for too_much in [
            &[Put(ROWS, 5, 1)][..],
            &[Put(ROWS, 1, 101)],
            &[Delete(ROWS, 1), Put(ROWS, 5, 101)],
        ] {
            assert_eq!(commit(engine, too_much), Err(StorageError::LimitExceeded));
        }
        assert_eq!(*engine.state_meta.tbs(), state);
        Ok(())
    })
}

/// The manifest of a batch can be larger than the row that the batch deletes.
#[test]
fn a_full_database_takes_what_does_not_make_its_rows_larger() -> Result<(), StorageError> {
    with_full_databases(|engine| {
        commit(engine, &[Put(ROWS, 1, 100)])?;
        commit(engine, &[Put(ROWS, 1, 1)])?;
        let before = engine.state_meta.tbs().logical_database_bytes;
        commit(engine, &[Delete(ROWS, 1)])?;
        assert!(engine.state_meta.tbs().logical_database_bytes > before);
        commit(engine, &[Delete(ROWS, 2), Put(ROWS, 5, 100)])?;
        commit(engine, &[Delete(ROWS, 3), Delete(ROWS, 4)])
    })
}

#[test]
fn a_full_database_takes_what_the_relay_writes_down_about_its_work() -> Result<(), StorageError> {
    with_full_databases(|engine| {
        for table in NOTES {
            let row = commit(engine, &[Put(table, 1, 7_000)]);
            row.inspect_err(|_| eprintln!("a row of {table:?} is refused"))?;
        }
        Ok(())
    })
}

/// It neither helps nor hinders the others.
#[test]
fn a_full_database_looks_only_at_the_rows_that_its_limits_are_for() -> Result<(), StorageError> {
    let [events, others, ..] = NOTES;
    with_full_databases(|engine| {
        commit(engine, &[Put(events, 1, 7_000)])?;
        let new = Put(ROWS, 5, 1);
        for note in [Put(events, 2, 7_000), Delete(events, 1)] {
            assert_eq!(
                commit(engine, &[note, new]),
                Err(StorageError::LimitExceeded)
            );
        }
        commit(engine, &[Delete(ROWS, 1), Put(others, 1, 7_000), new])
    })
}

/// A checkpoint takes the manifests away, and with them what they have used.
#[test]
fn a_full_database_has_room_again_after_deletions_and_a_checkpoint() -> Result<(), StorageError> {
    with_full_databases(|engine| {
        for number in 1..=3 {
            commit(engine, &[Delete(ROWS, number)])?;
        }
        let row = [Put(ROWS, 5, 100)];
        assert_eq!(commit(engine, &row), Err(StorageError::LimitExceeded));
        engine.checkpoint_now()?;
        commit(engine, &row)
    })
}

/// The backup holds these rows, so the restored database has to take them.
#[test]
fn the_rows_of_a_restore_do_not_count_against_the_limits() -> Result<(), StorageError> {
    with_full_databases(|engine| {
        let row = Put(ROWS, 5, 100).mutation(engine)?;
        engine.commit_restored(vec![row], StorageFaultSite::ConstructionBatch)
    })
}
