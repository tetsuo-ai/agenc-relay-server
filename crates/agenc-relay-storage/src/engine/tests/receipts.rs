//! What a commit receipt says about the rows of its batch.
#![forbid(unsafe_code)]

use super::*;
use crate::BulkWrite;

/// Commits one batch that is built from nothing but the receipt of the batch before it.
fn commit_after(
    engine: &mut StorageEngine,
    previous: &CommitReceipt,
    mutations: Vec<RecordMutation>,
    bulk_writes: Vec<BulkWrite>,
) -> Result<CommitReceipt, StorageError> {
    let batch = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([61; 16]),
            expected_storage_commit_sequence: previous.storage_commit_sequence,
            expected_state_generation: previous.state_generation,
            advances_state: false,
        },
        StorageAccountingLimits {
            current_logical_database_bytes: previous.logical_database_bytes,
            current_bulk_database_bytes: previous.bulk_database_bytes,
            current_backup_stream_bytes: previous.backup_stream_bytes,
            database_max_bytes: MIN_STORAGE_BYTES,
            backup_max_bytes: MIN_STORAGE_BYTES,
        },
        mutations,
        bulk_writes,
    )?;
    match engine.commit(batch) {
        CommitOutcome::Committed(receipt) => Ok(receipt),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

fn put(byte: u8, before: Option<ExistingRecord>) -> Result<RecordMutation, StorageError> {
    RecordMutation::put(
        TableId::Account,
        account_key_for_test(byte)?,
        1,
        before,
        account_plaintext(1)?,
    )
}

/// Checks that the receipt names exactly these accounts in this order, each as it is stored, and
/// no bulk row.
fn assert_records(
    engine: &StorageEngine,
    receipt: &CommitReceipt,
    accounts: &[u8],
) -> Result<(), StorageError> {
    let mut expected = Vec::new();
    for byte in accounts {
        let key = account_key_for_test(*byte)?;
        let record = engine
            .open_row(TableId::Account, &key)?
            .map(|(stored, _plaintext)| stored);
        expected.push(CommittedRecord {
            table: TableId::Account,
            key,
            record,
        });
    }
    assert!(receipt.records == expected);
    Ok(())
}

#[test]
fn a_receipt_is_enough_to_change_the_same_rows_again() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let state = engine.state_meta.tbs();
    let initial = CommitReceipt {
        transaction_id: TransactionId::from_bytes([60; 16]),
        storage_commit_sequence: state.storage_commit_sequence,
        state_generation: state.state_generation,
        logical_database_bytes: state.logical_database_bytes,
        bulk_database_bytes: state.bulk_database_bytes,
        backup_stream_bytes: state.backup_stream_bytes,
        rollback_guard_hash: engine.guard.complete_hash()?,
        records: Vec::new(),
        range_deletions: Vec::new(),
    };

    // The rows come back in the order of their keys, whatever the order of the caller was.
    let bulk_key = StoredKey::new(vec![1])?;
    let bulk = BulkWrite::put(TableId::ConversationData, bulk_key.clone(), vec![1; 900])?;
    let first = commit_after(
        engine,
        &initial,
        vec![put(3, None)?, put(1, None)?],
        vec![bulk],
    )?;
    assert_eq!(first.transaction_id, TransactionId::from_bytes([61; 16]));
    assert_records(engine, &first, &[1, 3])?;
    let stored = |receipt: &CommitReceipt, index: usize| {
        receipt
            .records
            .get(index)
            .and_then(|record| record.record)
            .ok_or(StorageError::StaleState)
    };

    // An insertion, a replacement and a deletion in one batch, built from the receipt alone.
    let second = commit_after(
        engine,
        &first,
        vec![
            put(2, None)?,
            RecordMutation::delete(
                TableId::Account,
                account_key_for_test(3)?,
                stored(&first, 1)?,
            ),
            put(1, Some(stored(&first, 0)?))?,
        ],
        Vec::new(),
    )?;
    assert_records(engine, &second, &[1, 2, 3])?;
    assert!(stored(&second, 0)? != stored(&first, 0)?);
    assert!(stored(&second, 2).is_err());

    // A receipt that is out of date is noticed.
    let outdated = vec![put(1, Some(stored(&first, 0)?))?];
    assert_eq!(
        commit_after(engine, &second, outdated, Vec::new()).err(),
        Some(StorageError::StaleState)
    );
    let third = commit_after(
        engine,
        &second,
        vec![put(1, Some(stored(&second, 0)?))?],
        vec![BulkWrite::delete(TableId::ConversationData, bulk_key)?],
    )?;
    assert_records(engine, &third, &[1])?;
    let totals = [&first, &second, &third].map(|receipt| receipt.bulk_database_bytes);
    assert_eq!(totals, [967, 967, 0]);
    let state = engine.state_meta.tbs();
    assert_eq!(third.logical_database_bytes, state.logical_database_bytes);
    assert_eq!(third.backup_stream_bytes, state.backup_stream_bytes);
    assert_eq!(third.rollback_guard_hash, engine.guard.complete_hash()?);
    engine.verify_completely()
}
