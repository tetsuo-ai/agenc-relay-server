//! Bulk tables: what the writes of a batch do, what they leave alone, and who notices damage.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use super::*;
use crate::{BulkWrite, FilesystemCause, MAX_BULK_ROWS, MAX_OPAQUE_KEY_BYTES};

const DATA: TableId = TableId::ConversationData;
const TABLES: [TableId; 3] = [TableId::ConversationState, DATA, TableId::OneTimeKeyPackage];

/// The plaintext of bulk rows by table and number.
type Rows = BTreeMap<(TableId, u32), Vec<u8>>;

fn key(number: u32) -> Result<StoredKey, StorageError> {
    StoredKey::new(number.to_be_bytes().to_vec())
}

fn put(table: TableId, number: u32, plaintext: Vec<u8>) -> Result<BulkWrite, StorageError> {
    BulkWrite::put(table, key(number)?, plaintext)
}

fn delete(table: TableId, number: u32) -> Result<BulkWrite, StorageError> {
    BulkWrite::delete(table, key(number)?)
}

fn delete_range(
    table: TableId,
    start: u32,
    end: u32,
    limit: u16,
) -> Result<BulkWrite, StorageError> {
    BulkWrite::delete_range(table, key(start)?, key(end)?, limit)
}

fn insert_account(byte: u8) -> Result<RecordMutation, StorageError> {
    RecordMutation::put(
        TableId::Account,
        account_key_for_test(byte)?,
        1,
        None,
        account_plaintext(1)?,
    )
}

/// What a row with a key of [`key`] counts.
fn row_bytes(plaintext_bytes: u64) -> u64 {
    10 + 4 + plaintext_bytes + 56
}

/// Commits one batch against the current state.
fn commit(
    engine: &mut StorageEngine,
    mutations: Vec<RecordMutation>,
    bulk_writes: Vec<BulkWrite>,
) -> Result<CommitReceipt, StorageError> {
    let batch = StorageMutationBatch::new(
        current_head(engine),
        engine.accounting(),
        mutations,
        bulk_writes,
    )?;
    match engine.commit(batch) {
        CommitOutcome::Committed(receipt) => Ok(receipt),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

/// Reads and opens every bulk row, after checking that the authenticated total is their size.
fn bulk_rows(engine: &StorageEngine) -> Result<Rows, StorageError> {
    let mut rows = Rows::new();
    let mut total = 0;
    for table in TABLES {
        let mut numbers = Vec::new();
        engine.store.visit_table(table, u64::MAX, |key, value| {
            let number = key.try_into().map_err(|_| StorageError::InvalidEncoding)?;
            numbers.push(u32::from_be_bytes(number));
            total += logical_record_charge(key.len(), value.len())?;
            Ok(())
        })?;
        for number in numbers {
            let (_record, plaintext) = engine
                .open_row(table, &key(number)?)?
                .ok_or(StorageError::StaleState)?;
            rows.insert(
                (table, number),
                plaintext.expose_for_storage_codec().to_vec(),
            );
        }
    }
    assert_eq!(engine.state_meta.tbs().bulk_database_bytes, total);
    Ok(rows)
}

/// Commits many small batches over few keys and does the same to an ordinary map.
#[test]
fn bulk_writes_take_effect_one_after_the_other() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let mut expected = Rows::new();
    let mut state = 1_u64;
    let mut random = |bound: u16| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let [_, high, low, ..] = state.to_be_bytes();
        u16::from_be_bytes([high, low]) % bound
    };
    for batch in 1..=100 {
        let mut writes = Vec::new();
        let mut range_deletions = Vec::new();
        for _ in 0..=random(9) {
            let table = TABLES[usize::from(random(3))];
            let number = u32::from(random(12));
            match random(5) {
                0..=2 => {
                    let plaintext = vec![batch; usize::from(random(9_000))];
                    writes.push(put(table, number, plaintext.clone())?);
                    expected.insert((table, number), plaintext);
                }
                3 => {
                    writes.push(delete(table, number)?);
                    expected.remove(&(table, number));
                }
                _ => {
                    let end = number + 1 + u32::from(random(12));
                    let limit = 1 + random(5);
                    writes.push(delete_range(table, number, end, limit)?);
                    let deleted = expected
                        .range((table, number)..(table, end))
                        .map(|(row, _plaintext)| *row)
                        .take(usize::from(limit))
                        .collect::<Vec<_>>();
                    expected.retain(|row, _plaintext| !deleted.contains(row));
                    range_deletions.push(deleted.len());
                }
            }
        }
        let mutations = if batch % 3 == 0 {
            vec![insert_account(batch)?]
        } else {
            Vec::new()
        };
        let engine = fixture.engine_mut()?;
        let receipt = commit(engine, mutations, writes)?;
        assert_eq!(
            receipt.bulk_database_bytes,
            engine.state_meta.tbs().bulk_database_bytes
        );
        let reported = receipt.range_deletions.into_iter().map(usize::from);
        assert!(reported.eq(range_deletions), "batch {batch}");
        if batch % 20 == 0 {
            fixture.reopen()?;
        }
        assert!(bulk_rows(fixture.engine()?)? == expected, "batch {batch}");
    }
    fixture.engine()?.verify_completely()
}

#[test]
fn a_range_is_deleted_in_steps_from_its_lowest_key() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let rows = (1..=9)
        .map(|number| put(DATA, number, vec![1; 3_000]))
        .collect::<Result<_, _>>()?;
    commit(engine, Vec::new(), rows)?;
    for (deleted, left) in [
        (3, vec![1, 5, 6, 7, 8, 9]),
        (3, vec![1, 8, 9]),
        (1, vec![1, 9]),
        (0, vec![1, 9]),
    ] {
        let receipt = commit(engine, Vec::new(), vec![delete_range(DATA, 2, 9, 3)?])?;
        assert_eq!(receipt.range_deletions, [deleted]);
        assert_eq!(
            receipt.bulk_database_bytes,
            left.len() as u64 * row_bytes(3_000)
        );
        let numbers = bulk_rows(engine)?
            .into_keys()
            .map(|(_table, number)| number);
        assert!(numbers.eq(left));
    }
    Ok(())
}

#[test]
fn bulk_writes_alone_change_only_their_total_and_the_commit_number() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    engine.checkpoint_now()?;
    let before = *engine.state_meta.tbs();
    for number in 1..=5 {
        let receipt = commit(engine, Vec::new(), vec![put(DATA, number, vec![1; 5_000])?])?;
        assert!(receipt.records.is_empty());
    }
    let expected = StateMetaTbs {
        storage_commit_sequence: before.storage_commit_sequence + 5,
        bulk_database_bytes: 5 * row_bytes(5_000),
        ..before
    };
    assert_eq!(*engine.state_meta.tbs(), expected);
    assert!(!engine.checkpoint_cut_would_advance());

    // The manifest of a mixed batch names its tracked row, and the next checkpoint counts it.
    let tracked = active_checkpoint(engine)?.tracked_record_count + 1;
    let receipt = commit(
        engine,
        vec![insert_account(2)?],
        vec![
            put(DATA, 6, vec![1; 10])?,
            put(TableId::ConversationState, 1, vec![1; 10])?,
        ],
    )?;
    assert_eq!(receipt.records.len(), 1);
    let manifest = active_manifest(engine)?;
    assert_eq!(manifest.manifest_sequence, before.manifest_sequence + 1);
    assert_eq!(manifest.mutations().len(), 1);
    engine.checkpoint_now()?;
    assert_eq!(active_checkpoint(engine)?.tracked_record_count, tracked);

    // The commits without a manifest are a gap in the numbers of the ledger.
    commit(engine, Vec::new(), vec![delete(DATA, 1)?])?;
    commit_advancing(engine, 3)?;
    let rows = bulk_rows(engine)?;
    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    engine.verify_completely()?;
    let recovered = engine.startup_scan()?;
    assert_eq!(recovered.table_record_count(DATA), 0);
    assert_eq!(
        recovered.bulk_database_bytes(),
        engine.statistics()?.bulk_database_bytes()
    );
    assert_eq!(bulk_rows(engine)?, rows);
    Ok(())
}

#[test]
fn a_batch_draws_one_nonce_for_every_row_that_it_seals() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let bulk_writes = || -> Result<_, StorageError> {
        Ok(vec![
            put(DATA, 1, Vec::new())?,
            put(DATA, 2, Vec::new())?,
            delete(DATA, 1)?,
            delete_range(DATA, 1, 9, 9)?,
        ])
    };
    // Two bulk rows and the StateMeta; an account comes with a manifest.
    for (mutations, nonces) in [(Vec::new(), 3), (vec![insert_account(1)?], 5)] {
        let drawn = engine.nonces_drawn;
        commit(engine, mutations, bulk_writes()?)?;
        assert_eq!(engine.nonces_drawn, drawn + nonces);
    }
    Ok(())
}

#[test]
fn a_bulk_write_names_a_bulk_table_a_short_key_and_a_bounded_row() -> Result<(), StorageError> {
    let long = |bytes| StoredKey::new(vec![1; bytes]);
    for table in TableId::ALL {
        let expected = if table.is_bulk() {
            Ok(())
        } else {
            Err(StorageError::InvalidEncoding)
        };
        assert_eq!(put(table, 1, Vec::new()).map(|_| ()), expected);
        assert_eq!(delete(table, 1).map(|_| ()), expected);
        assert_eq!(delete_range(table, 1, 2, 1).map(|_| ()), expected);
    }
    let longest = MAX_OPAQUE_KEY_BYTES;
    BulkWrite::put(DATA, long(longest)?, Vec::new())?;
    BulkWrite::delete(DATA, long(longest)?)?;
    BulkWrite::delete_range(DATA, long(1)?, long(longest)?, 1)?;
    for refused in [
        BulkWrite::put(DATA, long(longest + 1)?, Vec::new()),
        BulkWrite::delete(DATA, long(longest + 1)?),
        BulkWrite::delete_range(DATA, long(longest + 1)?, key(u32::MAX)?, 1),
        BulkWrite::delete_range(DATA, long(1)?, long(longest + 1)?, 1),
    ] {
        assert_eq!(refused.map(|_| ()), Err(StorageError::InvalidEncoding));
    }
    let largest = agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES;
    put(DATA, 1, vec![0; largest])?;
    for refused in [
        put(DATA, 1, vec![0; largest + 1]),
        delete_range(DATA, 2, 2, 1),
        delete_range(DATA, 3, 2, 1),
        delete_range(DATA, 1, 2, 0),
    ] {
        assert_eq!(refused.map(|_| ()), Err(StorageError::LimitExceeded));
    }
    Ok(())
}

#[test]
fn a_batch_with_bulk_writes_is_bounded_like_every_other() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let head = current_head(engine);
    let accounting = engine.accounting();
    let build = |head, mutations, bulk_writes| {
        StorageMutationBatch::new(head, accounting, mutations, bulk_writes).map(|_| ())
    };
    let advancing = StorageMutationHead {
        advances_state: true,
        ..head
    };
    assert_eq!(
        build(head, Vec::new(), Vec::new()),
        Err(StorageError::InvalidEncoding)
    );
    build(head, Vec::new(), vec![delete(DATA, 1)?])?;
    build(advancing, vec![insert_account(1)?], vec![delete(DATA, 1)?])?;
    // Nothing would record the new state generation.
    assert_eq!(
        build(advancing, Vec::new(), vec![delete(DATA, 1)?]),
        Err(StorageError::InvalidEncoding)
    );
    // Rows of a bulk table are written in no other way.
    let tracked = RecordMutation::put(DATA, key(1)?, 1, None, Vec::new())?;
    assert_eq!(
        build(head, vec![tracked], Vec::new()),
        Err(StorageError::InvalidEncoding)
    );

    // A range counts as many rows as it may delete.
    let limit = u16::try_from(MAX_BULK_ROWS).map_err(|_| StorageError::Overflow)?;
    build(head, Vec::new(), vec![delete_range(DATA, 1, 2, limit)?])?;
    for too_many in [
        vec![delete_range(DATA, 1, 2, limit + 1)?],
        vec![delete_range(DATA, 1, 2, limit)?, delete(DATA, 1)?],
        vec![delete_range(DATA, 1, 2, limit)?, put(DATA, 1, Vec::new())?],
    ] {
        assert_eq!(
            build(head, Vec::new(), too_many),
            Err(StorageError::LimitExceeded)
        );
    }
    Ok(())
}

/// A batch that writes to many conversations must not copy the largest row of each.
#[test]
fn small_writes_beside_large_rows_do_not_copy_them() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let rows = |number: u32, bytes: usize| {
        (0..8)
            .map(|conversation| put(DATA, 10 * conversation + number, vec![1; bytes]))
            .collect::<Result<Vec<_>, _>>()
    };
    // The small rows share a page before the large ones come between them.
    commit(engine, Vec::new(), rows(1, 100)?)?;
    commit(engine, Vec::new(), rows(9, 100)?)?;
    commit(engine, Vec::new(), rows(5, 1_000_000)?)?;
    for number in [4, 6, 1, 9] {
        commit(engine, Vec::new(), rows(number, 200)?)?;
        let charged = last_charge(engine)?;
        assert!(
            charged.is_some_and(|bytes| bytes < 1_000_000),
            "row {number}: {charged:?} bytes"
        );
    }
    Ok(())
}

/// As many rows as possible, together as large as possible, each in the worst place: before a
/// large row, whose page is never shared.
#[test]
fn the_largest_bulk_batch_fits_the_growth_of_one_transaction() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let long_key = |number: u32| {
        let mut bytes = vec![1; MAX_OPAQUE_KEY_BYTES - 4];
        bytes.extend_from_slice(&number.to_be_bytes());
        StoredKey::new(bytes)
    };
    let rows = u32::try_from(MAX_BULK_ROWS).map_err(|_| StorageError::Overflow)?;
    let large = (1..=rows)
        .step_by(64)
        .map(|number| BulkWrite::put(DATA, long_key(number * 2)?, vec![1; 9_000]))
        .collect::<Result<_, _>>()?;
    commit(engine, Vec::new(), large)?;

    // 16 MiB of keys and sealed records.
    let plaintext_bytes = 4_096 - MAX_OPAQUE_KEY_BYTES - crate::MIN_SEALED_RECORD_BYTES;
    let largest = |last_row_bytes| -> Result<Vec<BulkWrite>, StorageError> {
        (1..=rows)
            .map(|number| {
                let bytes = if number == rows {
                    last_row_bytes
                } else {
                    plaintext_bytes
                };
                BulkWrite::put(DATA, long_key(number * 2 - 1)?, vec![2; bytes])
            })
            .collect()
    };
    assert_eq!(
        commit(engine, Vec::new(), largest(plaintext_bytes + 1)?).err(),
        Some(StorageError::LimitExceeded)
    );
    commit(engine, Vec::new(), largest(plaintext_bytes)?)?;
    let limit = u16::try_from(MAX_BULK_ROWS).map_err(|_| StorageError::Overflow)?;
    let everything = BulkWrite::delete_range(DATA, long_key(0)?, long_key(u32::MAX)?, limit)?;
    let receipt = commit(engine, Vec::new(), vec![everything])?;
    assert_eq!(receipt.range_deletions, [limit]);
    Ok(())
}

#[test]
fn tracked_and_bulk_rows_share_the_limit_of_the_database() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit(engine, Vec::new(), vec![put(DATA, 1, vec![1; 1_000])?])?;
    // Rows that somebody stored earlier leave room for one row of 200 bytes.
    let state = *engine.state_meta.tbs();
    let limit = engine.limits.database_max_bytes;
    let full = StateMetaTbs {
        bulk_database_bytes: limit - state.logical_database_bytes - row_bytes(200),
        ..state
    };
    authenticate_state(engine, full)?;
    let too_large = vec![put(DATA, 2, vec![1; 100])?, put(DATA, 3, vec![1; 100])?];
    assert_eq!(
        commit(engine, Vec::new(), too_large).err(),
        Some(StorageError::LimitExceeded)
    );
    assert_eq!(*engine.state_meta.tbs(), full);
    assert!(engine.open_row(DATA, &key(2)?)?.is_none());
    let receipt = commit(engine, Vec::new(), vec![put(DATA, 2, vec![1; 200])?])?;
    assert_eq!(
        receipt.logical_database_bytes + receipt.bulk_database_bytes,
        limit
    );

    // Now nothing fits, unless the same batch makes room for it. What a batch without bulk
    // writes needs is known when it is built.
    assert_eq!(
        StorageMutationBatch::new(
            current_head(engine),
            engine.accounting(),
            vec![insert_account(1)?],
            Vec::new(),
        )
        .err(),
        Some(StorageError::LimitExceeded)
    );
    assert_eq!(
        commit(
            engine,
            vec![insert_account(1)?],
            vec![put(DATA, 1, vec![1; 1_000])?]
        )
        .err(),
        Some(StorageError::LimitExceeded)
    );
    commit(engine, vec![insert_account(1)?], vec![delete(DATA, 1)?])?;
    Ok(())
}

/// As after a restart with a lower limit.
#[test]
fn a_database_above_its_limit_starts_and_can_be_emptied() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    for number in 1..=3 {
        commit(engine, Vec::new(), vec![put(DATA, number, vec![1; 1_000])?])?;
    }
    let limit = engine.limits.database_max_bytes;
    engine.limits.database_max_bytes = 2 * limit;
    let more_than_the_limit = StateMetaTbs {
        bulk_database_bytes: limit,
        ..*engine.state_meta.tbs()
    };
    authenticate_state(engine, more_than_the_limit)?;
    commit(engine, vec![insert_account(1)?], vec![delete(DATA, 1)?])?;

    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    assert_eq!(engine.limits.database_max_bytes, limit);
    engine.verify_completely()?;
    let before = engine.state_meta.tbs().bulk_database_bytes;
    for too_much in [
        commit(engine, vec![insert_account(2)?], Vec::new()),
        commit(engine, Vec::new(), vec![put(DATA, 4, vec![1; 1_000])?]),
        commit(
            engine,
            Vec::new(),
            vec![delete(DATA, 2)?, put(DATA, 4, vec![1; 1_001])?],
        ),
    ] {
        assert_eq!(too_much.err(), Some(StorageError::LimitExceeded));
    }
    let moved = vec![delete(DATA, 2)?, put(DATA, 4, vec![1; 1_000])?];
    let receipt = commit(engine, Vec::new(), moved)?;
    assert_eq!(receipt.bulk_database_bytes, before);
    let receipt = commit(engine, vec![insert_account(2)?], vec![delete(DATA, 3)?])?;
    assert_eq!(receipt.bulk_database_bytes, before - row_bytes(1_000));
    Ok(())
}

/// Rows that somebody changed in the file: one with another byte, one that belongs to another
/// key, one of another table, one that was cut off and one that never was a row.
#[test]
fn a_damaged_bulk_row_is_an_error_for_its_reader_only() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let mut writes = (1..=6)
        .map(|number| put(DATA, number, vec![1; 100]))
        .collect::<Result<Vec<_>, _>>()?;
    writes.push(put(TableId::ConversationState, 3, vec![1; 100])?);
    commit(engine, Vec::new(), writes)?;
    let stored = |table, number: u32| {
        engine
            .store
            .read_record(table, &number.to_be_bytes())?
            .ok_or(StorageError::StaleState)
    };
    let mut changed = stored(DATA, 1)?;
    *changed.last_mut().ok_or(StorageError::StaleState)? ^= 1;
    let mut cut_off = stored(DATA, 4)?;
    cut_off.truncate(20);
    let damaged = [
        (1_u32, changed),
        (2, stored(DATA, 6)?),
        (3, stored(TableId::ConversationState, 3)?),
        (4, cut_off),
        (5, vec![0; 50_000]),
    ];
    for (number, value) in &damaged {
        commit_rows(
            engine,
            &[RedbWrite {
                table: DATA,
                key: &number.to_be_bytes(),
                value: Some(value),
            }],
        )?;
    }

    // It keeps neither a start nor a checkpoint from its work.
    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    engine.verify_completely()?;
    commit_advancing(engine, 1)?;
    engine.checkpoint_now()?;
    // Whoever reads the range gets every row and finds out which are damaged.
    let range = ReadPlan::range(DATA, key(0)?, key(9)?, 9, crate::MAX_RANGE_READ_BYTES)?;
    let records = engine.read(&range)?.records;
    assert_eq!(records.len(), 6);
    let opened = records
        .iter()
        .map(|record| {
            let sealed = SealedRecord::decode(&record.sealed_record)?;
            let generation = engine.header.tbs().storage_key_generation;
            sealed
                .open(
                    &engine.master_key,
                    engine.binding,
                    DATA,
                    BULK_RECORD_SCHEMA,
                    generation,
                    &record.key,
                )
                .map(|plaintext| plaintext.expose_for_storage_codec().len())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        opened,
        [
            Err(StorageError::AuthenticationFailed),
            Err(StorageError::AuthenticationFailed),
            Err(StorageError::AuthenticationFailed),
            Err(StorageError::InvalidEncoding),
            Err(StorageError::UnsupportedVersion),
            Ok(100),
        ]
    );

    // A damaged row can be replaced and deleted. The one that is larger than everything that
    // was counted takes the total to zero and not below.
    let receipt = commit(
        engine,
        Vec::new(),
        vec![
            put(DATA, 1, vec![2; 100])?,
            delete(DATA, 2)?,
            delete_range(DATA, 3, 6, 9)?,
        ],
    )?;
    assert_eq!(receipt.range_deletions, [3]);
    assert_eq!(receipt.bulk_database_bytes, 0);
    let (_record, plaintext) = engine
        .open_row(DATA, &key(1)?)?
        .ok_or(StorageError::StaleState)?;
    assert_eq!(plaintext.expose_for_storage_codec(), [2; 100]);
    Ok(())
}

#[test]
fn a_bulk_batch_without_disk_space_changes_nothing() -> Result<(), StorageError> {
    let growth = crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    let faults = StorageFaultInjector::disabled().with_capacity_headroom(growth);
    let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
    let engine = fixture.engine_mut()?;
    let rows = (1..=3)
        .map(|number| put(DATA, number, vec![1; 2_000]))
        .collect::<Result<_, _>>()?;
    commit(engine, Vec::new(), rows)?;
    let before = bulk_rows(engine)?;
    let state = *engine.state_meta.tbs();
    faults.set_capacity_headroom(growth - 1)?;
    for write in [put(DATA, 4, vec![1; 10])?, delete_range(DATA, 1, 9, 9)?] {
        assert_eq!(
            commit(engine, Vec::new(), vec![write]).err(),
            Some(StorageError::FilesystemRejected(
                FilesystemCause::InsufficientCapacity
            ))
        );
        assert_eq!(*engine.state_meta.tbs(), state);
        assert_eq!(bulk_rows(engine)?, before);
    }
    faults.set_capacity_headroom(growth)?;
    commit(engine, Vec::new(), vec![delete_range(DATA, 1, 9, 9)?])?;
    assert!(bulk_rows(engine)?.is_empty());
    Ok(())
}

#[test]
fn a_bulk_batch_that_grows_too_much_changes_nothing() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    commit(engine, Vec::new(), vec![put(DATA, 1, vec![1; 2_000])?])?;
    let before = bulk_rows(engine)?;
    drop(fixture.engine.take());

    let mut engine = reopen_with_cap(&path, 1_000_000)?;
    let state = *engine.state_meta.tbs();
    let refused = vec![delete(DATA, 1)?, put(DATA, 2, vec![1; 1_000_000])?];
    assert!(matches!(
        commit(&mut engine, vec![insert_account(1)?], refused),
        Err(StorageError::GrowthRefused)
    ));
    assert_eq!(*engine.state_meta.tbs(), state);
    assert_eq!(bulk_rows(&engine)?, before);
    assert!(
        engine
            .open_row(TableId::Account, &account_key_for_test(1)?)?
            .is_none()
    );
    commit(
        &mut engine,
        vec![insert_account(1)?],
        vec![delete(DATA, 1)?, put(DATA, 2, vec![1; 1_000])?],
    )?;
    assert_eq!(bulk_rows(&engine)?.len(), 1);
    Ok(())
}
