//! The database that a restore builds.

use std::io::{Read, Seek};

use subtle::ConstantTimeEq as _;

use super::rows::restored_record;
use super::source::{RestoreRow, RestoreSource};
use crate::construction::{STORAGE_CONSTRUCTION_KEY, StorageConstruction, StorageOperation};
use crate::engine::StorageEngine;
use crate::records::hashed_row_key;
use crate::{
    ChannelNameRecordBody, ExistingRecord, MIN_SEALED_RECORD_BYTES, PersistentRecordValue,
    RecordMutation, StorageError, StorageFaultSite, StoredKey, TableId,
};

/// Rows that one transaction writes at most.
pub(super) const BATCH_ROWS: usize = 1_000;
/// Key and sealed bytes that one transaction writes at most, unless a single row is larger.
const BATCH_BYTES: usize = 8 * 1_048_576;

/// Copies the rows that an unfinished target does not hold yet, and ends the restore.
///
/// The marker in the target says where to continue, so this may be stopped anywhere and called
/// again. It does nothing to a target without a marker, whose restore has already ended.
pub(super) fn complete<R: Read + Seek>(
    engine: &mut StorageEngine,
    source: &mut RestoreSource<R>,
    operation: StorageOperation,
    batch_rows: usize,
) -> Result<(), StorageError> {
    let marker_key = StoredKey::new(STORAGE_CONSTRUCTION_KEY.to_vec())?;
    while let Some((marker, stored_marker)) = read_marker(engine, &marker_key)? {
        if marker.operation != operation {
            return Err(StorageError::ResumeMismatch);
        }
        let offset = marker.next_stream_offset;
        let (mut mutations, next_stream_offset) = next_rows(engine, source, offset, batch_rows)?;
        let site = if next_stream_offset == offset {
            mutations.push(RecordMutation::delete(
                TableId::StorageConstruction,
                marker_key.clone(),
                stored_marker,
            ));
            mutations.push(RecordMutation::put(
                TableId::StorageOperation,
                operation.stored_key()?,
                1,
                None,
                operation.encode()?,
            )?);
            StorageFaultSite::ConstructionCompletion
        } else {
            let marker = StorageConstruction {
                operation,
                next_stream_offset,
            };
            mutations.push(RecordMutation::put(
                TableId::StorageConstruction,
                marker_key.clone(),
                1,
                Some(stored_marker),
                marker.encode()?,
            )?);
            StorageFaultSite::ConstructionBatch
        };
        engine.commit_restored(mutations, site)?;
        if engine.checkpoint_due() {
            engine.checkpoint_now()?;
        }
    }
    engine.checkpoint_now()
}

/// Reads the marker of an unfinished restore.
fn read_marker(
    engine: &StorageEngine,
    key: &StoredKey,
) -> Result<Option<(StorageConstruction, ExistingRecord)>, StorageError> {
    engine
        .open_row(TableId::StorageConstruction, key)?
        .map(|(stored, opened)| {
            StorageConstruction::decode(opened.expose_for_storage_codec())
                .map(|marker| (marker, stored))
        })
        .transpose()
}

/// Collects the rows of the next transaction, with the offset behind the last row it covers.
/// The offset stays the same only behind the last row of the backup.
fn next_rows<R: Read + Seek>(
    engine: &StorageEngine,
    source: &mut RestoreSource<R>,
    mut offset: u64,
    batch_rows: usize,
) -> Result<(Vec<RecordMutation>, u64), StorageError> {
    let mut rows = Vec::new();
    let mut bytes = 0_usize;
    while let Some(row) = source.read_row(offset)? {
        if let Some(plaintext) = restored_record(row.table, &row.key, row.plaintext())?
            && !is_name_of_missing_channel(engine, &rows, &row)?
        {
            let row_bytes = row
                .key
                .as_bytes()
                .len()
                .checked_add(plaintext.len())
                .and_then(|bytes| bytes.checked_add(MIN_SEALED_RECORD_BYTES))
                .ok_or(StorageError::Overflow)?;
            bytes = bytes.checked_add(row_bytes).ok_or(StorageError::Overflow)?;
            if !rows.is_empty() && (rows.len() >= batch_rows || bytes > BATCH_BYTES) {
                break;
            }
            rows.push(RecordMutation::put(
                row.table,
                target_key(engine, source, &row)?,
                row.record_schema,
                None,
                plaintext,
            )?);
        }
        offset = row.next_offset;
    }
    Ok((rows, offset))
}

/// Whether the row names a channel that the target does not hold. Channels come before their
/// names in a backup, so a channel is in the target, among the rows of the next transaction, or
/// left out.
fn is_name_of_missing_channel(
    engine: &StorageEngine,
    rows: &[RecordMutation],
    row: &RestoreRow,
) -> Result<bool, StorageError> {
    if row.table != TableId::ChannelName {
        return Ok(false);
    }
    let value = PersistentRecordValue::decode(row.table, row.plaintext())?;
    let channel_id = ChannelNameRecordBody::decode(value.body())?.channel_id;
    let pending = rows.iter().any(|row| {
        row.table() == TableId::Channel && row.key().as_bytes() == channel_id.as_bytes()
    });
    let key = StoredKey::new(channel_id.as_bytes().to_vec())?;
    Ok(!pending && engine.open_row(TableId::Channel, &key)?.is_none())
}

/// Returns the key of a row in the target. It differs from the key in the backup only when it is
/// a keyed hash, which the backup must have computed from the same content.
fn target_key<R: Read + Seek>(
    engine: &StorageEngine,
    source: &RestoreSource<R>,
    row: &RestoreRow,
) -> Result<StoredKey, StorageError> {
    if !matches!(
        row.table,
        TableId::NicknameReservation | TableId::ChannelName
    ) {
        return Ok(row.key.clone());
    }
    let value = PersistentRecordValue::decode(row.table, row.plaintext())?;
    let source_key = hashed_row_key(&value, &source.seal_context()?)?;
    let target_key = hashed_row_key(&value, &engine.seal_context()?)?;
    match (source_key, target_key) {
        (Some(source_key), Some(target_key))
            if bool::from(source_key.as_bytes().ct_eq(row.key.as_bytes())) =>
        {
            Ok(target_key)
        }
        _ => Err(StorageError::AuthenticationFailed),
    }
}
