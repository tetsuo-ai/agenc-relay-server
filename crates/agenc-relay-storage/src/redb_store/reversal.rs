//! A temporary database with the versions of all rows, in which manifests are undone one after the
//! other.

use agenc_relay_crypto::{StorageDigest, TrackedStateHasher, tracked_record_commitment};
use redb::ReadableTable as _;
use redb::{AllocationAllowance, TableDefinition};

use super::slice_is_full;
use super::snapshot::OwnedRow;
use crate::bounded::{map_table_error, map_write_error};
use crate::scratch::{
    SCRATCH_TRANSACTION_ALLOWANCE, ScratchAdmission, ScratchDatabase, ScratchLocation, ScratchUsage,
};
use crate::{
    IntegrityManifest, IntegrityRecordMutation, IntegrityRecordVersion, StorageError, StoredKey,
    TableId,
};

pub(super) const RECOVERY_SCRATCH_TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> =
    TableDefinition::new("recovery_versions");

/// The tracked-record index one verification rebuilds from the current records and reverses
/// through the manifests since the checkpoint cut, in admitted, bounded slices.
pub(crate) struct RecoveryScratch<'a> {
    pub(super) inner: ScratchDatabase<'a>,
}

impl<'a> RecoveryScratch<'a> {
    pub(crate) fn create(
        location: ScratchLocation,
        admission: &'a dyn ScratchAdmission,
    ) -> Result<Self, StorageError> {
        Self::create_with_allowance(location, admission, SCRATCH_TRANSACTION_ALLOWANCE)
    }

    /// Creates the index bounding every transaction by `allowance` instead of the fixed one.
    pub(crate) fn create_with_allowance(
        location: ScratchLocation,
        admission: &'a dyn ScratchAdmission,
        allowance: AllocationAllowance,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            inner: ScratchDatabase::create_with_allowance(
                location,
                admission,
                &[RECOVERY_SCRATCH_TABLE],
                allowance,
            )?,
        })
    }

    pub(crate) fn begin_current(&mut self) -> RecoveryScratchWriter<'_, 'a> {
        RecoveryScratchWriter {
            scratch: self,
            pending: Vec::new(),
            pending_bytes: 0,
        }
    }

    pub(crate) fn begin_reversal(&mut self) -> RecoveryScratchReversal<'_, 'a> {
        RecoveryScratchReversal {
            scratch: self,
            pending: Vec::new(),
            pending_bytes: 0,
        }
    }

    pub(crate) fn digest(&self) -> Result<(u64, StorageDigest), StorageError> {
        let transaction = self.inner.read()?;
        let table = transaction
            .open_table(RECOVERY_SCRATCH_TABLE)
            .map_err(|_| StorageError::DatabaseRejected)?;
        let mut hasher = TrackedStateHasher::new();
        for entry in table.iter().map_err(|_| StorageError::DatabaseRejected)? {
            let (key, value) = entry.map_err(|_| StorageError::DatabaseRejected)?;
            let (table_id, stored_key) = decode_scratch_key(key.value())?;
            let version = decode_present_version(value.value())?;
            let IntegrityRecordVersion::Present {
                record_schema,
                sealed_record_id,
            } = version
            else {
                return Err(StorageError::InvalidEncoding);
            };
            let tuple = commitment_tuple(table_id, &stored_key, record_schema, sealed_record_id)?;
            hasher.update(tracked_record_commitment(&tuple)?)?;
        }
        Ok(hasher.finalize())
    }

    /// Closes the scratch, removes its entry, and reports its complete metered usage.
    pub(crate) fn close(self) -> ScratchUsage {
        self.inner.close()
    }
}

/// Buffers current tracked rows and publishes them one bounded slice at a time.
pub(crate) struct RecoveryScratchWriter<'s, 'a> {
    scratch: &'s mut RecoveryScratch<'a>,
    pending: Vec<OwnedRow>,
    pending_bytes: usize,
}

impl RecoveryScratchWriter<'_, '_> {
    pub(crate) fn insert_current(
        &mut self,
        table_id: TableId,
        stored_key: &StoredKey,
        record_schema: u32,
        sealed_record_id: StorageDigest,
    ) -> Result<(), StorageError> {
        let key = scratch_key(table_id, stored_key)?;
        let value = encode_present_version(IntegrityRecordVersion::Present {
            record_schema,
            sealed_record_id,
        })?
        .ok_or(StorageError::InvalidEncoding)?;
        self.pending_bytes = self
            .pending_bytes
            .checked_add(key.len())
            .and_then(|bytes| bytes.checked_add(value.len()))
            .ok_or(StorageError::Overflow)?;
        self.pending
            .try_reserve(1)
            .map_err(|_| StorageError::AllocationFailed)?;
        self.pending.push((key, value.to_vec()));
        if slice_is_full(self.pending.len(), self.pending_bytes) {
            self.flush()?;
        }
        Ok(())
    }

    /// Publishes the buffered slice: one bounded transaction, the table opened once.
    fn flush(&mut self) -> Result<(), StorageError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.scratch
            .inner
            .observe_buffer(u64::try_from(self.pending_bytes).map_err(|_| StorageError::Overflow)?);
        let transaction = self.scratch.inner.begin()?;
        {
            let mut table = transaction
                .open_table(RECOVERY_SCRATCH_TABLE)
                .map_err(map_table_error)?;
            for (key, value) in self.pending.drain(..) {
                if table
                    .insert(key.as_slice(), value.as_slice())
                    .map_err(map_write_error)?
                    .is_some()
                {
                    return Err(StorageError::StaleState);
                }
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

/// Undoes manifests in the scratch and publishes the changes one bounded slice at a time. A slice
/// may hold many manifests, because every publication costs disk syncs of its own.
pub(crate) struct RecoveryScratchReversal<'s, 'a> {
    scratch: &'s mut RecoveryScratch<'a>,
    pending: Vec<IntegrityRecordMutation>,
    pending_bytes: usize,
}

impl RecoveryScratchReversal<'_, '_> {
    /// Undoes one manifest: the version that a mutation left must be the present one of its row, and
    /// the version before it takes its place. Manifests come newest first. The order in a manifest
    /// does not matter, as it names a row only once.
    pub(crate) fn undo(&mut self, manifest: &IntegrityManifest) -> Result<(), StorageError> {
        for mutation in manifest.tbs().mutations() {
            self.pending
                .try_reserve(1)
                .map_err(|_| StorageError::AllocationFailed)?;
            self.pending.push(mutation.clone());
            self.pending_bytes = self
                .pending_bytes
                .checked_add(mutation.stored_key().as_bytes().len())
                .and_then(|bytes| bytes.checked_add(38))
                .ok_or(StorageError::Overflow)?;
            if slice_is_full(self.pending.len(), self.pending_bytes) {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let transaction = self.scratch.inner.begin()?;
        {
            let mut table = transaction
                .open_table(RECOVERY_SCRATCH_TABLE)
                .map_err(map_table_error)?;
            for mutation in self.pending.drain(..) {
                reverse_mutation(&mut table, &mutation)?;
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

fn reverse_mutation(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    mutation: &IntegrityRecordMutation,
) -> Result<(), StorageError> {
    let key = scratch_key(mutation.table(), mutation.stored_key())?;
    let current = table
        .get(key.as_slice())
        .map_err(|_| StorageError::DatabaseRejected)?
        .map(|value| decode_present_version(value.value()))
        .transpose()?;
    let current = current.unwrap_or(IntegrityRecordVersion::Absent);
    if current != mutation.after() {
        return Err(StorageError::StaleState);
    }
    match encode_present_version(mutation.before())? {
        Some(value) => {
            table
                .insert(key.as_slice(), value.as_slice())
                .map_err(map_write_error)?;
        }
        None => {
            table.remove(key.as_slice()).map_err(map_write_error)?;
        }
    }
    Ok(())
}

pub(super) fn scratch_key(table: TableId, stored_key: &StoredKey) -> Result<Vec<u8>, StorageError> {
    let capacity = 2_usize
        .checked_add(stored_key.as_bytes().len())
        .ok_or(StorageError::Overflow)?;
    let mut key = Vec::new();
    key.try_reserve_exact(capacity)
        .map_err(|_| StorageError::AllocationFailed)?;
    key.extend_from_slice(&table.as_u16().to_be_bytes());
    key.extend_from_slice(stored_key.as_bytes());
    Ok(key)
}

pub(super) fn decode_scratch_key(encoded: &[u8]) -> Result<(TableId, StoredKey), StorageError> {
    let table_bytes: [u8; 2] = encoded
        .get(..2)
        .ok_or(StorageError::InvalidEncoding)?
        .try_into()
        .map_err(|_| StorageError::InvalidEncoding)?;
    let table = TableId::from_u16(u16::from_be_bytes(table_bytes))?;
    let key = StoredKey::new(
        encoded
            .get(2..)
            .ok_or(StorageError::InvalidEncoding)?
            .to_vec(),
    )?;
    if !table.is_integrity_tracked() {
        return Err(StorageError::InvalidEncoding);
    }
    Ok((table, key))
}

pub(super) fn encode_present_version(
    version: IntegrityRecordVersion,
) -> Result<Option<[u8; 36]>, StorageError> {
    let IntegrityRecordVersion::Present {
        record_schema,
        sealed_record_id,
    } = version
    else {
        return Ok(None);
    };
    if record_schema == 0 {
        return Err(StorageError::InvalidEncoding);
    }
    let mut encoded = [0_u8; 36];
    encoded
        .get_mut(..4)
        .ok_or(StorageError::InvalidEncoding)?
        .copy_from_slice(&record_schema.to_be_bytes());
    encoded
        .get_mut(4..)
        .ok_or(StorageError::InvalidEncoding)?
        .copy_from_slice(sealed_record_id.as_bytes());
    Ok(Some(encoded))
}

pub(super) fn decode_present_version(
    encoded: &[u8],
) -> Result<IntegrityRecordVersion, StorageError> {
    if encoded.len() != 36 {
        return Err(StorageError::InvalidEncoding);
    }
    let schema = u32::from_be_bytes(
        encoded
            .get(..4)
            .ok_or(StorageError::InvalidEncoding)?
            .try_into()
            .map_err(|_| StorageError::InvalidEncoding)?,
    );
    let identifier = StorageDigest::from_bytes(
        encoded
            .get(4..)
            .ok_or(StorageError::InvalidEncoding)?
            .try_into()
            .map_err(|_| StorageError::InvalidEncoding)?,
    );
    if schema == 0 {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(IntegrityRecordVersion::Present {
        record_schema: schema,
        sealed_record_id: identifier,
    })
}

fn commitment_tuple(
    table: TableId,
    stored_key: &StoredKey,
    record_schema: u32,
    sealed_record_id: StorageDigest,
) -> Result<Vec<u8>, StorageError> {
    let capacity = 42_usize
        .checked_add(stored_key.as_bytes().len())
        .ok_or(StorageError::Overflow)?;
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(capacity)
        .map_err(|_| StorageError::AllocationFailed)?;
    encoded.extend_from_slice(&table.as_u16().to_be_bytes());
    encoded.extend_from_slice(
        &u32::try_from(stored_key.as_bytes().len())
            .map_err(|_| StorageError::Overflow)?
            .to_be_bytes(),
    );
    encoded.extend_from_slice(stored_key.as_bytes());
    encoded.extend_from_slice(&record_schema.to_be_bytes());
    encoded.extend_from_slice(sealed_record_id.as_bytes());
    Ok(encoded)
}
