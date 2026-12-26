//! A damaged database file gives what is right or an error that says so, whoever opens, reads or
//! changes it.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::BulkWrite;

const PAGE: usize = 4_096;
/// The first bytes of the file. The rest of the first page is not used.
const HEADER: usize = 320;
/// Most of the time they wait for the disk.
const THREADS: usize = 24;
const DATA: TableId = TableId::ConversationData;
const STATE: TableId = TableId::ConversationState;

/// What the disk has done to a page.
#[derive(Clone, Copy, Debug)]
enum Damage {
    /// It has changed a bit.
    Bit { offset: usize, bit: usize },
    /// It has lost the content.
    Filled(u8),
    /// It has lost the number of the rows.
    NoRows,
    /// It has stored the next page here too.
    Misplaced,
    /// It has not stored the last change.
    Outdated,
    /// It has lost everything from here on.
    CutOff,
}

/// Table, key and plaintext of rows.
type Rows = BTreeSet<(TableId, Vec<u8>, Vec<u8>)>;

/// A database file with its guard.
#[derive(Clone)]
pub(super) struct Files {
    pub(super) database: Vec<u8>,
    pub(super) guard: Vec<u8>,
}

/// All rows after one of the commits.
#[derive(Clone)]
struct State {
    commits: u64,
    tracked_rows: Rows,
    bulk_rows: Rows,
}

/// A small database that has pages of every kind, as the end of a process leaves it.
struct Sample {
    files: Files,
    /// The database before its last commit.
    older_database: Vec<u8>,
    older_bulk_rows: Rows,
    /// The states in which a start can find it. After a crash it goes back to the state before the
    /// last commit if something of the last one is damaged.
    states: Vec<State>,
}

impl Files {
    pub(super) fn read(path: &Path) -> Result<Self, StorageError> {
        let read = |name| std::fs::read(path.join(name)).map_err(crate::filesystem_rejected);
        Ok(Self {
            database: read("database.redb")?,
            guard: read("rollback.guard")?,
        })
    }

    pub(super) fn write(&self, path: &Path) -> Result<(), StorageError> {
        let write = |name, bytes: &[u8]| std::fs::write(path.join(name), bytes);
        write("database.redb", &self.database).map_err(crate::filesystem_rejected)?;
        write("rollback.guard", &self.guard).map_err(crate::filesystem_rejected)
    }
}

impl State {
    fn of(engine: &StorageEngine) -> Result<Self, StorageError> {
        Ok(Self {
            commits: engine.state_meta.tbs().storage_commit_sequence,
            tracked_rows: stored_rows(engine, TableId::is_integrity_tracked)?,
            bulk_rows: stored_rows(engine, TableId::is_bulk)?,
        })
    }
}

impl Sample {
    /// The process has stopped the storage, or it was killed.
    fn create(is_killed: bool) -> Result<Self, StorageError> {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let large_rows = [put(DATA, 40, 20_000, 1), put(DATA, 41, 5_000, 1)];
        let rows = (0..40)
            .map(|number| put(DATA, number, 300, 1))
            .chain(large_rows)
            .chain((0..30).map(|number| put(STATE, number, 200, 1)));
        committed(commit(engine, 0..40, rows.collect::<Result<_, _>>()?)?)?;
        run_checkpoint(engine);
        committed(commit(engine, 40..60, vec![put(DATA, 3, 310, 2)?])?)?;
        let older = State::of(engine)?;
        let older_database = Files::read(&fixture.path)?.database;

        let engine = fixture.engine_mut()?;
        let replaced = vec![
            put(DATA, 5, 300, 3)?,
            put(DATA, 39, 100, 3)?,
            put(STATE, 7, 200, 3)?,
        ];
        committed(commit(engine, 60..63, replaced)?)?;
        let mut states = vec![State::of(engine)?];
        let older_bulk_rows = older.bulk_rows.clone();
        if is_killed {
            states.push(older);
        } else {
            engine.close_bounded(true);
            drop(fixture.engine.take());
        }
        Ok(Self {
            files: Files::read(&fixture.path)?,
            older_database,
            older_bulk_rows,
            states,
        })
    }

    /// The file with this damage, or nothing if it changes nothing.
    fn damaged(&self, page: usize, damage: Damage) -> Option<Files> {
        let mut database = self.files.database.clone();
        let place = page * PAGE..(page + 1) * PAGE;
        match damage {
            Damage::Bit { offset, bit } => database[place.start + offset] ^= 1 << bit,
            Damage::Filled(byte) => database[place].fill(byte),
            Damage::NoRows => database[place.start + 2..place.start + 4].fill(0),
            Damage::Misplaced => {
                let next = self.files.database.get(place.end..place.end + PAGE)?;
                database[place].copy_from_slice(next);
            }
            Damage::Outdated => {
                let older = self.older_database.get(place.clone())?;
                database[place].copy_from_slice(older);
            }
            Damage::CutOff => database.truncate(place.start),
        }
        (database != self.files.database).then(|| Files {
            database,
            guard: self.files.guard.clone(),
        })
    }

    /// Uses the database once with each of these kinds of damage.
    fn use_with(&self, damages: &[(usize, Damage)]) -> Result<(), StorageError> {
        let next = AtomicUsize::new(0);
        let work = || -> Result<(), StorageError> {
            let mut fixture = EngineFixture::create()?;
            drop(fixture.engine.take());
            while let Some((page, damage)) = damages.get(next.fetch_add(1, Ordering::Relaxed)) {
                let Some(damaged) = self.damaged(*page, *damage) else {
                    continue;
                };
                damaged.write(&fixture.path)?;
                let used = catch_unwind(AssertUnwindSafe(|| {
                    self.use_damaged(&fixture.path, *damage)
                }));
                assert!(matches!(used, Ok(Ok(()))), "{page} {damage:?} {used:?}");
            }
            Ok(())
        };
        std::thread::scope(|scope| {
            let threads = [(); THREADS].map(|()| scope.spawn(work));
            threads
                .into_iter()
                .try_for_each(|thread| thread.join().map_err(|_| StorageError::Unavailable)?)
        })
    }

    /// Does what a relay does: the check before a start, the start, reads and a change. The disk
    /// can also fail later, so what comes after the start is tried in any case.
    fn use_damaged(&self, path: &Path, damage: Damage) -> Result<(), StorageError> {
        let inspected = inspect_storage(inspection_config(path)?)
            .map(|storage| stored_rows(&storage.engine, TableId::is_bulk).is_ok());
        let opened = open_fixture_engine(path, StorageFaultInjector::disabled());
        let started = opened
            .as_ref()
            .is_ok_and(|engine| engine.startup_scan().is_ok());
        match inspected {
            // A debug build of redb looks at all pages when it opens a file for writing. So there the
            // start also finds damage that costs only rows of a bulk table.
            Ok(has_all_bulk_rows) => assert!(started || !has_all_bulk_rows),
            Err(StorageError::DatabaseNotClosed) => {}
            Err(error) => {
                assert!(!started);
                assert_names_damage(error);
            }
        }
        let mut engine = match opened {
            Ok(engine) => engine,
            Err(error) => {
                assert_names_damage(error);
                return Ok(());
            }
        };
        let commits = engine.state_meta.tbs().storage_commit_sequence;
        let state = self.states.iter().find(|state| state.commits == commits);
        let state = state.ok_or(StorageError::StaleState)?;
        if started {
            let tracked_rows = stored_rows(&engine, TableId::is_integrity_tracked)?;
            assert!(tracked_rows == state.tracked_rows);
        }
        state.check_tracked_rows(&engine)?;
        let outdated = matches!(damage, Damage::Outdated).then_some(&self.older_bulk_rows);
        state.check_bulk_rows(&engine, outdated)?;
        let changes = vec![
            put(DATA, 10, 400, 9)?,
            BulkWrite::delete(DATA, bulk_key(11)?)?,
            BulkWrite::delete_range(DATA, bulk_key(20)?, bulk_key(41)?, 100)?,
            put(STATE, 4, 200, 9)?,
        ];
        match commit(&mut engine, 70..72, changes)? {
            CommitOutcome::Committed(_) if started => engine.verify_completely()?,
            CommitOutcome::Rejected(error) => assert_names_damage(error),
            CommitOutcome::Committed(_) => {}
            CommitOutcome::Indeterminate => assert!(!started),
        }
        if let CheckpointOutcome::Rejected(error) = run_checkpoint(&mut engine) {
            assert_names_damage(error);
        }
        Ok(())
    }
}

impl State {
    /// No tracked row is missing: it can be opened or gives an error.
    fn check_tracked_rows(&self, engine: &StorageEngine) -> Result<(), StorageError> {
        for (table, key, plaintext) in &self.tracked_rows {
            if let Ok(row) = engine.open_row(*table, &StoredKey::new(key.clone())?) {
                let found = row.map(|(_, found)| found.expose_for_storage_codec().to_vec());
                assert_eq!(found.as_ref(), Some(plaintext), "{table:?} {key:?}");
            }
        }
        Ok(())
    }

    /// Each bulk row that can be opened has been stored under its key.
    fn check_bulk_rows(
        &self,
        engine: &StorageEngine,
        outdated: Option<&Rows>,
    ) -> Result<(), StorageError> {
        let mut keys = [DATA, STATE]
            .into_iter()
            .flat_map(|table| read_keys(engine, table))
            .collect::<BTreeSet<_>>();
        keys.extend(
            self.bulk_rows
                .iter()
                .map(|(table, key, _)| (*table, key.clone())),
        );
        for (table, key) in keys {
            let Ok(Some((_, found))) = engine.open_row(table, &StoredKey::new(key.clone())?) else {
                continue;
            };
            let row = (table, key, found.expose_for_storage_codec().to_vec());
            let is_outdated = outdated.is_some_and(|rows| rows.contains(&row));
            assert!(self.bulk_rows.contains(&row) || is_outdated, "{row:?}");
        }
        Ok(())
    }
}

/// An operator has to know whether the file is damaged or something else is wrong with the disk.
fn assert_names_damage(error: StorageError) {
    assert_ne!(error, StorageError::DatabaseRejected);
}

/// Several kinds of damage to each page.
fn damages(files: &Files) -> Vec<(usize, Damage)> {
    let pages = 0..files.database.len() / PAGE;
    let on_page = |page: usize| {
        let bits = [0, 2, 4, 9, 100, 1_000, 3_000].map(|offset| Damage::Bit {
            offset: offset + page % 4,
            bit: page % 8,
        });
        let others = [
            Damage::Filled(0),
            Damage::Filled(1),
            Damage::Filled(255),
            Damage::NoRows,
            Damage::Misplaced,
            Damage::Outdated,
            Damage::CutOff,
        ];
        bits.into_iter()
            .chain(others)
            .map(move |damage| (page, damage))
    };
    pages.flat_map(on_page).collect()
}

fn bulk_key(number: u32) -> Result<StoredKey, StorageError> {
    StoredKey::new(format!("bulk/{number:04}").into_bytes())
}

fn put(table: TableId, number: u32, bytes: usize, byte: u8) -> Result<BulkWrite, StorageError> {
    BulkWrite::put(table, bulk_key(number)?, vec![byte; bytes])
}

fn commit(
    engine: &mut StorageEngine,
    accounts: Range<u8>,
    bulk_writes: Vec<BulkWrite>,
) -> Result<CommitOutcome, StorageError> {
    let accounts = accounts.map(|byte| {
        let key = account_key_for_test(byte)?;
        RecordMutation::put(TableId::Account, key, 1, None, account_plaintext(1)?)
    });
    let batch = StorageMutationBatch::new(
        current_head(engine),
        engine.accounting(),
        accounts.collect::<Result<_, _>>()?,
        bulk_writes,
    )?;
    Ok(engine.commit(batch))
}

fn committed(outcome: CommitOutcome) -> Result<(), StorageError> {
    match outcome {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

/// Reads and opens all rows of these tables.
fn stored_rows(
    engine: &StorageEngine,
    is_wanted: fn(TableId) -> bool,
) -> Result<Rows, StorageError> {
    let mut rows = Rows::new();
    for table in TableId::ALL.into_iter().filter(|table| is_wanted(*table)) {
        let mut keys = Vec::new();
        engine.store.visit_table(table, u64::MAX, |key, _row| {
            keys.push(key.to_vec());
            Ok(())
        })?;
        for key in keys {
            let row = engine.open_row(table, &StoredKey::new(key.clone())?)?;
            let (_, plaintext) = row.ok_or(StorageError::StaleState)?;
            rows.insert((table, key, plaintext.expose_for_storage_codec().to_vec()));
        }
    }
    Ok(rows)
}

/// Reads a table a few rows at a time until its end or the first error.
fn read_keys(engine: &StorageEngine, table: TableId) -> Vec<(TableId, Vec<u8>)> {
    let mut keys = Vec::new();
    let mut start = vec![0];
    while let Ok((rows, has_more)) = engine.store.read_range(table, &start, &[255], 7, 100_000) {
        assert!(rows.iter().all(|(key, _)| *key >= start));
        keys.extend(rows.into_iter().map(|(key, _)| (table, key)));
        match keys.last() {
            Some((_, last)) if has_more => start = [last.as_slice(), &[0]].concat(),
            _ => break,
        }
    }
    keys
}

#[test]
fn a_damaged_page_is_an_error_or_does_no_harm() -> Result<(), StorageError> {
    let sample = Sample::create(false)?;
    sample.use_with(&damages(&sample.files))
}

#[test]
fn a_damaged_page_is_an_error_or_does_no_harm_after_a_crash() -> Result<(), StorageError> {
    let sample = Sample::create(true)?;
    sample.use_with(&damages(&sample.files))
}

#[test]
fn a_damaged_header_is_an_error_or_does_no_harm() -> Result<(), StorageError> {
    let bits = std::array::from_fn::<_, HEADER, _>(|offset| {
        let bit = offset % 8;
        (0, Damage::Bit { offset, bit })
    });
    Sample::create(false)?.use_with(&bits)?;
    Sample::create(true)?.use_with(&bits)
}

/// The sealed row with this number as it lies in the file.
fn sealed_row(engine: &StorageEngine, number: u32) -> Result<Vec<u8>, StorageError> {
    let row = engine
        .store
        .read_record(DATA, bulk_key(number)?.as_bytes())?;
    row.ok_or(StorageError::StaleState)
}

/// Changes a bit in every copy of these bytes. Pages that are free now can have some.
fn damage_copies(files: &mut Files, bytes: &[u8], offset: usize) {
    let is_copy = |found: &[u8]| found == bytes;
    while let Some(place) = files.database.windows(bytes.len()).position(is_copy) {
        files.database[place + offset] ^= 1;
    }
}

#[test]
fn a_damaged_bit_in_a_bulk_row_costs_only_this_row() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let rows = vec![
        put(DATA, 1, 300, 1)?,
        put(DATA, 2, 300, 1)?,
        put(DATA, 3, 300, 1)?,
        put(DATA, 4, 20_000, 1)?,
    ];
    committed(commit(engine, 0..1, rows)?)?;
    let (small, large) = (sealed_row(engine, 2)?, sealed_row(engine, 4)?);
    drop(fixture.engine.take());
    let mut files = Files::read(&fixture.path)?;
    damage_copies(&mut files, &small, 200);
    damage_copies(&mut files, &large, 200);
    files.write(&fixture.path)?;

    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    engine.startup_scan()?;
    for (number, is_good) in [(1, true), (2, false), (3, true), (4, false)] {
        assert_eq!(engine.open_row(DATA, &bulk_key(number)?).is_ok(), is_good);
    }
    let repaired = vec![
        put(DATA, 2, 300, 2)?,
        BulkWrite::delete(DATA, bulk_key(4)?)?,
    ];
    committed(commit(engine, 1..2, repaired)?)?;
    assert_eq!(stored_rows(engine, TableId::is_bulk)?.len(), 3);
    Ok(())
}

/// A search that comes to a key out of order would go the wrong way.
#[test]
fn a_damaged_key_does_not_hide_another_row() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let rows = (1..10).map(|number| put(DATA, number, 100, 1));
    committed(commit(engine, 0..1, rows.collect::<Result<_, _>>()?)?)?;
    drop(fixture.engine.take());
    let mut files = Files::read(&fixture.path)?;
    damage_copies(&mut files, bulk_key(5)?.as_bytes(), 0);
    files.write(&fixture.path)?;

    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    for number in (1..10).filter(|number| *number != 5) {
        assert!(!matches!(
            engine.open_row(DATA, &bulk_key(number)?),
            Ok(None)
        ));
    }
    Ok(())
}

/// The disk has lost the change of a page from which rows were deleted, so an older one is there
/// with more rows than the table has counted.
#[test]
fn rows_that_were_not_counted_can_be_deleted() -> Result<(), StorageError> {
    let delete = |number| BulkWrite::delete(DATA, bulk_key(number)?);
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let small_rows = (0..6).map(|number| put(DATA, number, 300, 1));
    let large_rows = (10..13).map(|number| put(DATA, number, 3_000, 1));
    let rows = small_rows.chain(large_rows).collect::<Result<_, _>>()?;
    committed(commit(engine, 0..1, rows)?)?;
    let small_row = sealed_row(engine, 1)?;
    let before = Files::read(&fixture.path)?.database;

    let engine = fixture.engine_mut()?;
    let mut changes = (0..5).map(delete).collect::<Result<Vec<_>, _>>()?;
    changes.push(put(DATA, 5, 3_000, 2)?);
    committed(commit(engine, 1..2, changes)?)?;
    let large_row = sealed_row(engine, 5)?;
    engine.close_bounded(true);
    drop(fixture.engine.take());
    let mut files = Files::read(&fixture.path)?;
    let page_with = |database: &[u8], row: &[u8]| {
        let mut places = database.windows(row.len());
        let page = places.position(|found| found == row).unwrap() / PAGE;
        page * PAGE..(page + 1) * PAGE
    };
    let old = page_with(&before, &small_row);
    let new = page_with(&files.database, &large_row);
    files.database[new].copy_from_slice(&before[old]);

    let one_by_one = (0..13).map(delete).collect::<Result<Vec<_>, _>>()?;
    let at_once = BulkWrite::delete_range(DATA, bulk_key(0)?, bulk_key(13)?, 100)?;
    for changes in [one_by_one, vec![at_once]] {
        files.write(&fixture.path)?;
        fixture.reopen()?;
        let engine = fixture.engine_mut()?;
        assert_eq!(read_keys(engine, DATA).len(), 9);
        committed(commit(engine, 2..3, changes)?)?;
        assert_eq!(read_keys(engine, DATA).len(), 0);
        committed(commit(engine, 3..4, vec![put(DATA, 1, 300, 3)?])?)?;
        assert_eq!(read_keys(engine, DATA).len(), 1);
        drop(fixture.engine.take());
    }
    Ok(())
}

/// The engine looks at all pages then. It cannot tell a damaged page that only the last batch has
/// written from one that did not reach the disk.
#[test]
fn after_a_crash_a_damaged_row_stops_the_start_or_costs_the_last_batch() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    committed(commit(engine, 0..1, vec![put(DATA, 1, 300, 1)?])?)?;
    committed(commit(engine, 1..2, vec![put(DATA, 2, 300, 1)?])?)?;
    let (old, new) = (sealed_row(engine, 1)?, sealed_row(engine, 2)?);
    let files = Files::read(&fixture.path)?;
    drop(fixture.engine.take());

    let mut damaged = files.clone();
    damage_copies(&mut damaged, &old, 200);
    damaged.write(&fixture.path)?;
    assert_eq!(fixture.reopen(), Err(StorageError::InvalidEncoding));

    let mut damaged = files;
    damage_copies(&mut damaged, &new, 200);
    damaged.write(&fixture.path)?;
    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    engine.startup_scan()?;
    assert_eq!(engine.state_meta.tbs().storage_commit_sequence, 1);
    assert_eq!(stored_rows(engine, TableId::is_bulk)?.len(), 1);
    Ok(())
}

#[test]
fn after_a_crash_a_damaged_batch_that_the_guard_names_stops_the_start() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    committed(commit(engine, 0..1, Vec::new())?)?;
    committed(commit(engine, 1..2, vec![put(DATA, 1, 300, 1)?])?)?;
    engine.replace_guard()?;
    let row = sealed_row(engine, 1)?;
    let files = Files::read(&fixture.path)?;
    drop(fixture.engine.take());

    let mut damaged = files.clone();
    damage_copies(&mut damaged, &row, 200);
    damaged.write(&fixture.path)?;
    assert_eq!(fixture.reopen(), Err(StorageError::StaleState));

    files.write(&fixture.path)?;
    fixture.reopen()
}
