//! Reading rows, one or many. No row is copied before its size is known to be possible.

use std::collections::BTreeSet;
use std::ops::Bound;
use std::ops::Bound::{Excluded, Unbounded};

use redb::{ReadableTable as _, TableHandle as _};

use super::snapshot::{OwnedRow, SnapshotScan, StorageSnapshot};
use super::{
    HEADER_META_KEY, META_TABLE, RESERVATION_META_KEY, RedbStore, database_error, table_definition,
};
use crate::{MAX_SEALED_RECORD_BYTES, MAX_STORED_KEY_BYTES, StorageError, StoredKey, TableId};

/// Refuses a row of a range that does not lie behind the one before it.
///
/// The disk can put a page of a bulk table in the place of another one. Whoever went on from its
/// last key would read the same rows again and again, or delete rows outside of the range.
pub(super) fn require_next_key(
    start: &[u8],
    previous: Option<&[u8]>,
    key: &[u8],
) -> Result<(), StorageError> {
    if previous.map_or(key >= start, |previous| key > previous) {
        Ok(())
    } else {
        Err(StorageError::InvalidEncoding)
    }
}

/// Rejects a stored row whose key or value exceeds the schema ceilings before it is copied.
///
/// Every legitimate row was bounded when it was written, so an oversized row can only come from
/// a tampered file; copying it first would let that file drive the allocation.
pub(super) fn validate_row_shape(key: &[u8], value: &[u8]) -> Result<(), StorageError> {
    if (
        key.len() > MAX_STORED_KEY_BYTES,
        value.len() > MAX_SEALED_RECORD_BYTES,
    ) != (false, false)
    {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(())
}

impl RedbStore {
    /// Starts a scan of the present state, whose checkpoint has replaced the manifests up to
    /// number `manifest_cut`.
    pub(crate) fn snapshot_scan(&self, manifest_cut: u64) -> Result<SnapshotScan, StorageError> {
        Ok(SnapshotScan {
            transaction: self.database.begin_read()?,
            manifest_cut: manifest_cut.to_be_bytes(),
            next_table: 0,
            previous_key: None,
            complete: false,
        })
    }

    pub(crate) fn snapshot(&self) -> Result<StorageSnapshot, StorageError> {
        Ok(StorageSnapshot {
            transaction: self.database.begin_read()?,
        })
    }

    pub(crate) fn read_meta(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(META_TABLE).map_err(database_error)?;
        let value = table.get(key).map_err(database_error)?;
        Ok(value.map(|guard| guard.value().to_vec()))
    }

    pub(crate) fn validate_meta_membership(&self) -> Result<(), StorageError> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(META_TABLE).map_err(database_error)?;
        let mut header_seen = false;
        let mut reservation_seen = false;
        let mut count = 0_u8;
        for entry in table.iter().map_err(database_error)? {
            let (key, _) = entry.map_err(database_error)?;
            count = count.checked_add(1).ok_or(StorageError::Overflow)?;
            match key.value() {
                HEADER_META_KEY if !header_seen => header_seen = true,
                RESERVATION_META_KEY if !reservation_seen => reservation_seen = true,
                _ => return Err(StorageError::InvalidEncoding),
            }
        }
        if count != 2 || !header_seen || !reservation_seen {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(())
    }

    pub(crate) fn read_record(
        &self,
        table: TableId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let transaction = self.database.begin_read()?;
        let table = transaction
            .open_table(table_definition(table))
            .map_err(database_error)?;
        let value = table.get(key).map_err(database_error)?;
        value
            .map(|guard| {
                validate_row_shape(key, guard.value())?;
                Ok(guard.value().to_vec())
            })
            .transpose()
    }

    /// Copies only named rows from one consistent transaction, without scanning gaps.
    pub(crate) fn read_exact_keys(
        &self,
        table: TableId,
        keys: &[StoredKey],
    ) -> Result<Vec<OwnedRow>, StorageError> {
        let transaction = self.database.begin_read()?;
        let table = transaction
            .open_table(table_definition(table))
            .map_err(database_error)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(keys.len())
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut copied = 0_usize;
        for key in keys {
            let Some(value) = table.get(key.as_bytes()).map_err(database_error)? else {
                continue;
            };
            validate_row_shape(key.as_bytes(), value.value())?;
            copied = copied
                .checked_add(key.as_bytes().len())
                .and_then(|total| total.checked_add(value.value().len()))
                .ok_or(StorageError::Overflow)?;
            if copied > crate::mutation::MAX_RANGE_READ_BYTES {
                return Err(StorageError::LimitExceeded);
            }
            rows.push((key.as_bytes().to_vec(), value.value().to_vec()));
        }
        Ok(rows)
    }

    /// Reads up to `limit` rows in `start..end`, together at most `byte_limit` bytes unless the
    /// first row alone is larger, and reports whether another row follows the last one copied.
    pub(crate) fn read_range(
        &self,
        table: TableId,
        start: &[u8],
        end: &[u8],
        limit: usize,
        byte_limit: usize,
    ) -> Result<(Vec<OwnedRow>, bool), StorageError> {
        let transaction = self.database.begin_read()?;
        let table = transaction
            .open_table(table_definition(table))
            .map_err(database_error)?;
        let mut rows = Vec::new();
        let range = table.range(start..end).map_err(database_error)?;
        let mut copied = 0_usize;
        let mut truncated = false;
        for entry in range {
            let (key, value) = entry.map_err(database_error)?;
            validate_row_shape(key.value(), value.value())?;
            let previous = rows.last().map(|(key, _): &OwnedRow| key.as_slice());
            require_next_key(start, previous, key.value())?;
            let row_bytes = key
                .value()
                .len()
                .checked_add(value.value().len())
                .ok_or(StorageError::Overflow)?;
            let next = copied
                .checked_add(row_bytes)
                .ok_or(StorageError::Overflow)?;
            // The first row always fits, so a page never stalls. A later row beyond one of the
            // limits ends the page and proves that more rows follow.
            if rows.len() >= limit || (!rows.is_empty() && next > byte_limit) {
                truncated = true;
                break;
            }
            copied = next;
            rows.try_reserve(1)
                .map_err(|_| StorageError::AllocationFailed)?;
            rows.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok((rows, truncated))
    }

    pub(crate) fn visit_table<F>(
        &self,
        table: TableId,
        maximum_bytes: u64,
        visitor: F,
    ) -> Result<u64, StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), StorageError>,
    {
        self.visit_rows(table, Unbounded, maximum_bytes, visitor)
    }

    /// Visits the rows of a table from `start` on and returns their bytes.
    pub(crate) fn visit_rows<F>(
        &self,
        table: TableId,
        start: Bound<&[u8]>,
        maximum_bytes: u64,
        visitor: F,
    ) -> Result<u64, StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), StorageError>,
    {
        self.snapshot()?
            .visit_rows(table, start, maximum_bytes, visitor)
    }

    /// Returns the number of rows of a table, and the bytes of their keys and values.
    pub(crate) fn table_usage(
        &self,
        table: TableId,
        maximum_bytes: u64,
    ) -> Result<(u64, u64), StorageError> {
        let mut records = 0_u64;
        let bytes = self.visit_table(table, maximum_bytes, |_key, _value| {
            records = records.checked_add(1).ok_or(StorageError::Overflow)?;
            Ok(())
        })?;
        Ok((records, bytes))
    }

    /// Returns the number and the bytes of the manifests behind number `manifest_cut`.
    pub(crate) fn manifest_usage(
        &self,
        manifest_cut: u64,
        maximum_bytes: u64,
    ) -> Result<(u64, u64), StorageError> {
        let cut = manifest_cut.to_be_bytes();
        let mut manifests = 0_u64;
        let bytes = self.visit_rows(
            TableId::IntegrityManifest,
            Excluded(&cut),
            maximum_bytes,
            |_key, _value| {
                manifests = manifests.checked_add(1).ok_or(StorageError::Overflow)?;
                Ok(())
            },
        )?;
        Ok((manifests, bytes))
    }

    pub(crate) fn validate_inventory(&self) -> Result<(), StorageError> {
        let transaction = self.database.begin_read()?;
        let actual = transaction
            .list_tables()
            .map_err(database_error)?
            .map(|table| table.name().to_owned())
            .collect::<BTreeSet<_>>();
        let mut expected = BTreeSet::new();
        expected.insert("meta".to_owned());
        expected.extend(TableId::ALL.map(|table| table.name().to_owned()));
        if actual != expected {
            return Err(StorageError::InvalidEncoding);
        }
        let multimaps = transaction
            .list_multimap_tables()
            .map_err(database_error)?
            .count();
        if multimaps != 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(())
    }
}
