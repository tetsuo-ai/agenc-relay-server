//! Reading a whole database in slices, while others write.

use std::ops::Bound;
use std::ops::Bound::{Excluded, Unbounded};

use redb::ReadTransaction;

use super::reading::validate_row_shape;
use super::{database_error, table_definition};
use crate::{StorageError, TableId};

pub(super) type OwnedRow = (Vec<u8>, Vec<u8>);

/// Reads the rows of one snapshot slice by slice, but never those of the bulk tables, and no
/// manifest that the checkpoint has replaced.
pub(crate) struct SnapshotScan {
    pub(super) transaction: ReadTransaction,
    /// Key of the last manifest that the checkpoint has replaced.
    pub(super) manifest_cut: [u8; 8],
    /// Position of the next table in [`TableId::ALL`].
    pub(super) next_table: usize,
    pub(super) previous_key: Option<Vec<u8>>,
    pub(super) complete: bool,
}

impl SnapshotScan {
    pub(crate) fn reset(&mut self) {
        self.next_table = 0;
        self.previous_key = None;
        self.complete = false;
    }

    pub(crate) fn next_tracked_slice(
        &mut self,
        maximum_records: usize,
        maximum_bytes: usize,
    ) -> Result<SnapshotSlice, StorageError> {
        self.next_slice(maximum_records, maximum_bytes, true)
    }

    pub(crate) fn next_all_slice(
        &mut self,
        maximum_records: usize,
        maximum_bytes: usize,
    ) -> Result<SnapshotSlice, StorageError> {
        self.next_slice(maximum_records, maximum_bytes, false)
    }

    fn next_slice(
        &mut self,
        maximum_records: usize,
        maximum_bytes: usize,
        tracked_only: bool,
    ) -> Result<SnapshotSlice, StorageError> {
        if maximum_records == 0 || maximum_bytes == 0 {
            return Err(StorageError::LimitExceeded);
        }
        if self.complete {
            return Ok(SnapshotSlice {
                rows: Vec::new(),
                complete: true,
            });
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(maximum_records)
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut bytes = 0_usize;
        while let Some(&table_id) = TableId::ALL.get(self.next_table) {
            if table_id.is_bulk() || (tracked_only && !table_id.is_integrity_tracked()) {
                self.advance_table()?;
                continue;
            }
            let table = self
                .transaction
                .open_table(table_definition(table_id))
                .map_err(database_error)?;
            let mut exhausted = true;
            let start: Bound<&[u8]> = match self.previous_key.as_deref() {
                Some(previous) => Excluded(previous),
                None if table_id == TableId::IntegrityManifest => Excluded(&self.manifest_cut),
                None => Unbounded,
            };
            let range = table
                .range::<&[u8]>((start, Unbounded))
                .map_err(database_error)?;
            for entry in range {
                let (key, value) = entry.map_err(database_error)?;
                let row_bytes = key
                    .value()
                    .len()
                    .checked_add(value.value().len())
                    .ok_or(StorageError::Overflow)?;
                let next_bytes = bytes.checked_add(row_bytes).ok_or(StorageError::Overflow)?;
                if !rows.is_empty() && next_bytes > maximum_bytes {
                    exhausted = false;
                    break;
                }
                validate_row_shape(key.value(), value.value())?;
                let key = key.value().to_vec();
                let value = value.value().to_vec();
                bytes = next_bytes;
                self.previous_key = Some(key.clone());
                rows.push((table_id, key, value));
                if rows.len() == maximum_records || bytes >= maximum_bytes {
                    exhausted = false;
                    break;
                }
            }
            if !exhausted {
                return Ok(SnapshotSlice {
                    rows,
                    complete: false,
                });
            }
            self.advance_table()?;
            if !rows.is_empty() {
                return Ok(SnapshotSlice {
                    rows,
                    complete: false,
                });
            }
        }
        self.complete = true;
        Ok(SnapshotSlice {
            rows,
            complete: true,
        })
    }

    fn advance_table(&mut self) -> Result<(), StorageError> {
        self.next_table = self
            .next_table
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        self.previous_key = None;
        Ok(())
    }
}

pub(crate) struct StorageSnapshot {
    pub(super) transaction: ReadTransaction,
}

impl StorageSnapshot {
    pub(crate) fn visit_rows<F>(
        &self,
        table: TableId,
        start: Bound<&[u8]>,
        maximum_bytes: u64,
        mut visitor: F,
    ) -> Result<u64, StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), StorageError>,
    {
        let table = self
            .transaction
            .open_table(table_definition(table))
            .map_err(database_error)?;
        let rows = table
            .range::<&[u8]>((start, Unbounded))
            .map_err(database_error)?;
        let mut bytes_seen = 0_u64;
        for entry in rows {
            let (key, value) = entry.map_err(database_error)?;
            let row_bytes = key
                .value()
                .len()
                .checked_add(value.value().len())
                .ok_or(StorageError::Overflow)?;
            bytes_seen = bytes_seen
                .checked_add(u64::try_from(row_bytes).map_err(|_| StorageError::Overflow)?)
                .ok_or(StorageError::Overflow)?;
            if bytes_seen > maximum_bytes {
                return Err(StorageError::LimitExceeded);
            }
            visitor(key.value(), value.value())?;
        }
        Ok(bytes_seen)
    }
}

pub(crate) struct SnapshotSlice {
    pub(crate) rows: Vec<(TableId, Vec<u8>, Vec<u8>)>,
    pub(crate) complete: bool,
}
