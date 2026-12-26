//! A temporary database that finds out whether everything that a row names is there.

use redb::TableDefinition;

use super::reversal::scratch_key;
use super::slice_is_full;
use crate::scratch::{RoomCheck, ScratchDatabase, ScratchLocation, ScratchTable, scratch_error};
use crate::{RecordReference, StorageError, StoredKey, TableId};

/// The rows, each under its table and key. The values are empty.
const ROWS_TABLE: ScratchTable = TableDefinition::new("rows");
/// The tables and keys that rows name, under running numbers.
const REFERENCES_TABLE: ScratchTable = TableDefinition::new("references");

/// An index of rows and of what they name. First it takes the rows, then it checks the references.
/// A backup does both in slices, beside other work.
pub(crate) struct ReferenceScratch<'a> {
    pub(super) inner: ScratchDatabase<'a>,
    /// How many references there are.
    references: u64,
}

impl<'a> ReferenceScratch<'a> {
    pub(crate) fn create(
        location: ScratchLocation,
        require_room: RoomCheck<'a>,
    ) -> Result<Self, StorageError> {
        let tables = [ROWS_TABLE, REFERENCES_TABLE];
        Ok(Self {
            inner: ScratchDatabase::create(location, require_room, &tables)?,
            references: 0,
        })
    }

    /// Begins to take rows.
    pub(crate) fn begin(&mut self) -> ReferenceScratchWriter<'_, 'a> {
        ReferenceScratchWriter {
            scratch: self,
            rows: Vec::new(),
            targets: Vec::new(),
            pending_bytes: 0,
        }
    }

    /// Checks that everything that the rows name is there.
    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        self.validate_slice(0, usize::MAX).map(|_next| ())
    }

    /// Checks `count` references from the one with the number `first` on. Returns the number of the
    /// next one, or nothing if there are no more.
    pub(crate) fn validate_slice(
        &self,
        first: u64,
        count: usize,
    ) -> Result<Option<u64>, StorageError> {
        let transaction = self.inner.read()?;
        let rows = transaction.open_table(ROWS_TABLE).map_err(scratch_error)?;
        let references = transaction
            .open_table(REFERENCES_TABLE)
            .map_err(scratch_error)?;
        let slice = references
            .range(first.to_be_bytes().as_slice()..)
            .map_err(scratch_error)?;
        let mut next = first;
        for entry in slice.take(count) {
            let (_number, target) = entry.map_err(scratch_error)?;
            if rows.get(target.value()).map_err(scratch_error)?.is_none() {
                return Err(StorageError::StaleState);
            }
            next = next.checked_add(1).ok_or(StorageError::Overflow)?;
        }
        Ok((next < self.references).then_some(next))
    }
}

/// Takes rows and what they name, slice by slice.
pub(crate) struct ReferenceScratchWriter<'s, 'a> {
    scratch: &'s mut ReferenceScratch<'a>,
    rows: Vec<Vec<u8>>,
    targets: Vec<Vec<u8>>,
    pending_bytes: usize,
}

impl ReferenceScratchWriter<'_, '_> {
    /// Takes one row and what it names.
    pub(crate) fn insert(
        &mut self,
        table: TableId,
        stored_key: &StoredKey,
        references: &[RecordReference],
    ) -> Result<(), StorageError> {
        let row = scratch_key(table, stored_key)?;
        self.make_room(row.len())?;
        self.rows.push(row);
        for reference in references {
            let target = scratch_key(reference.table(), reference.key())?;
            self.make_room(target.len())?;
            self.targets.push(target);
        }
        Ok(())
    }

    /// Stores the slice if it is full, and counts `bytes` for the next one.
    fn make_room(&mut self, bytes: usize) -> Result<(), StorageError> {
        let entries = self.rows.len().saturating_add(self.targets.len());
        if slice_is_full(entries, self.pending_bytes) {
            self.flush()?;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        if self.rows.is_empty() && self.targets.is_empty() {
            return Ok(());
        }
        let transaction = self.scratch.inner.begin()?;
        let mut number = self.scratch.references;
        {
            let empty: &[u8] = &[];
            let mut rows = transaction.open_table(ROWS_TABLE).map_err(scratch_error)?;
            for row in self.rows.drain(..) {
                rows.insert(row.as_slice(), empty).map_err(scratch_error)?;
            }
            let mut references = transaction
                .open_table(REFERENCES_TABLE)
                .map_err(scratch_error)?;
            for target in self.targets.drain(..) {
                references
                    .insert(number.to_be_bytes().as_slice(), target.as_slice())
                    .map_err(scratch_error)?;
                number = number.checked_add(1).ok_or(StorageError::Overflow)?;
            }
        }
        self.pending_bytes = 0;
        self.scratch.inner.publish(transaction)?;
        self.scratch.references = number;
        Ok(())
    }

    /// Stores the last slice.
    pub(crate) fn finish(mut self) -> Result<(), StorageError> {
        self.flush()
    }
}
