//! A temporary database that finds out whether everything that a row names is there.

use redb::ReadableTable as _;
use redb::TableDefinition;

use super::reversal::scratch_key;
use super::slice_is_full;
use super::snapshot::OwnedRow;
use crate::bounded::{map_table_error, map_write_error};
use crate::scratch::{ScratchAdmission, ScratchDatabase, ScratchLocation, ScratchUsage};
use crate::{RecordReference, StorageError, StoredKey, TableId};

const REFERENCE_RECORDS_TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> =
    TableDefinition::new("reference_records");

const REFERENCES_TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> =
    TableDefinition::new("record_references");

/// The record-and-reference index startup validates every cross-reference against, in
/// admitted, bounded slices.
pub(crate) struct ReferenceScratch<'a> {
    inner: ScratchDatabase<'a>,
}

impl<'a> ReferenceScratch<'a> {
    pub(crate) fn create(
        location: ScratchLocation,
        admission: &'a dyn ScratchAdmission,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            inner: ScratchDatabase::create(
                location,
                admission,
                &[REFERENCE_RECORDS_TABLE, REFERENCES_TABLE],
            )?,
        })
    }

    pub(crate) fn begin(&mut self) -> ReferenceScratchWriter<'_, 'a> {
        ReferenceScratchWriter {
            scratch: self,
            records: Vec::new(),
            references: Vec::new(),
            pending_bytes: 0,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        let transaction = self.inner.read()?;
        let records = transaction
            .open_table(REFERENCE_RECORDS_TABLE)
            .map_err(|_| StorageError::DatabaseRejected)?;
        let references = transaction
            .open_table(REFERENCES_TABLE)
            .map_err(|_| StorageError::DatabaseRejected)?;
        for entry in references
            .iter()
            .map_err(|_| StorageError::DatabaseRejected)?
        {
            let (_, target) = entry.map_err(|_| StorageError::DatabaseRejected)?;
            if records
                .get(target.value())
                .map_err(|_| StorageError::DatabaseRejected)?
                .is_none()
            {
                return Err(StorageError::StaleState);
            }
        }
        Ok(())
    }

    /// Closes the scratch, removes its entry, and reports its complete metered usage.
    pub(crate) fn close(self) -> ScratchUsage {
        self.inner.close()
    }
}

/// Buffers records and their references and publishes them one bounded slice at a time. A
/// record's references may span slices: validation reads the complete published index, so no
/// slice boundary changes what it proves.
pub(crate) struct ReferenceScratchWriter<'s, 'a> {
    scratch: &'s mut ReferenceScratch<'a>,
    records: Vec<Vec<u8>>,
    references: Vec<OwnedRow>,
    pending_bytes: usize,
}

impl ReferenceScratchWriter<'_, '_> {
    pub(crate) fn insert(
        &mut self,
        table: TableId,
        stored_key: &StoredKey,
        references: &[RecordReference],
    ) -> Result<(), StorageError> {
        let identity = scratch_key(table, stored_key)?;
        self.records
            .try_reserve(1)
            .map_err(|_| StorageError::AllocationFailed)?;
        self.pending_bytes = self
            .pending_bytes
            .checked_add(identity.len())
            .ok_or(StorageError::Overflow)?;
        self.records.push(identity.clone());
        self.flush_if_full()?;
        for (index, reference) in references.iter().enumerate() {
            let mut reference_key = identity.clone();
            reference_key.extend_from_slice(
                &u32::try_from(index)
                    .map_err(|_| StorageError::Overflow)?
                    .to_be_bytes(),
            );
            let target = scratch_key(reference.table(), reference.key())?;
            self.references
                .try_reserve(1)
                .map_err(|_| StorageError::AllocationFailed)?;
            self.pending_bytes = self
                .pending_bytes
                .checked_add(reference_key.len())
                .and_then(|bytes| bytes.checked_add(target.len()))
                .ok_or(StorageError::Overflow)?;
            self.references.push((reference_key, target));
            self.flush_if_full()?;
        }
        Ok(())
    }

    fn flush_if_full(&mut self) -> Result<(), StorageError> {
        let rows = self
            .records
            .len()
            .checked_add(self.references.len())
            .ok_or(StorageError::Overflow)?;
        if slice_is_full(rows, self.pending_bytes) {
            self.flush()?;
        }
        Ok(())
    }

    /// Publishes the buffered slice: one bounded transaction, each table opened once.
    fn flush(&mut self) -> Result<(), StorageError> {
        if self.records.is_empty() && self.references.is_empty() {
            return Ok(());
        }
        self.scratch
            .inner
            .observe_buffer(u64::try_from(self.pending_bytes).map_err(|_| StorageError::Overflow)?);
        let transaction = self.scratch.inner.begin()?;
        {
            let empty: &[u8] = &[];
            let mut records = transaction
                .open_table(REFERENCE_RECORDS_TABLE)
                .map_err(map_table_error)?;
            for identity in self.records.drain(..) {
                if records
                    .insert(identity.as_slice(), empty)
                    .map_err(map_write_error)?
                    .is_some()
                {
                    return Err(StorageError::StaleState);
                }
            }
            let mut table = transaction
                .open_table(REFERENCES_TABLE)
                .map_err(map_table_error)?;
            for (reference_key, target) in self.references.drain(..) {
                table
                    .insert(reference_key.as_slice(), target.as_slice())
                    .map_err(map_write_error)?;
            }
        }
        self.pending_bytes = 0;
        self.scratch.inner.publish(transaction)
    }

    /// Publishes whatever remains buffered.
    pub(crate) fn finish(mut self) -> Result<(), StorageError> {
        self.flush()
    }
}
