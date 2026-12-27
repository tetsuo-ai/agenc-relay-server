//! A temporary database with the versions of all rows, in which manifests are undone one after the
//! other.

use agenc_relay_crypto::{StorageDigest, TrackedStateHasher};
use redb::{ReadableTable as _, TableDefinition};

use crate::integrity::tracked_row_hash;
use crate::scratch::{
    RoomCheck, SCRATCH_SLICE_ROWS, ScratchDatabase, ScratchLocation, ScratchTable, scratch_error,
};
use crate::{
    IntegrityManifest, IntegrityRecordMutation, IntegrityRecordVersion, StorageError, StoredKey,
    TableId,
};

/// The version of each row, under its table and key.
pub(super) const VERSIONS_TABLE: ScratchTable = TableDefinition::new("versions");
/// The bytes of a version: the schema of the record and its hash.
const VERSION_BYTES: usize = 4 + 32;

/// The versions of the tracked rows. They begin as those that the database has now, and end as those
/// of the last checkpoint, if the manifests since then are right.
pub(crate) struct RecoveryScratch<'a> {
    pub(super) inner: ScratchDatabase<'a>,
}

impl<'a> RecoveryScratch<'a> {
    pub(crate) fn create(
        location: ScratchLocation,
        require_room: RoomCheck<'a>,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            inner: ScratchDatabase::create(location, require_room, &[VERSIONS_TABLE])?,
        })
    }

    /// Begins to take the versions that the database has now.
    pub(crate) fn begin_current(&mut self) -> RecoveryScratchWriter<'_, 'a> {
        RecoveryScratchWriter {
            scratch: self,
            pending: Vec::new(),
        }
    }

    /// Begins to undo manifests.
    pub(crate) fn begin_reversal(&mut self) -> RecoveryScratchReversal<'_, 'a> {
        RecoveryScratchReversal {
            scratch: self,
            pending: Vec::new(),
        }
    }

    /// Returns the number of rows and the digest of their versions, as in a checkpoint.
    pub(crate) fn digest(&self) -> Result<(u64, StorageDigest), StorageError> {
        let transaction = self.inner.read()?;
        let table = transaction
            .open_table(VERSIONS_TABLE)
            .map_err(scratch_error)?;
        let mut hasher = TrackedStateHasher::new();
        for entry in table.iter().map_err(scratch_error)? {
            let (key, value) = entry.map_err(scratch_error)?;
            let (table_id, stored_key) = decode_scratch_key(key.value())?;
            let (record_schema, sealed_record_id) = decode_version(value.value())?;
            let hash = tracked_row_hash(table_id, &stored_key, record_schema, sealed_record_id)?;
            hasher.update(hash)?;
        }
        Ok(hasher.finalize())
    }
}

/// Takes the versions that the database has now, slice by slice.
pub(crate) struct RecoveryScratchWriter<'s, 'a> {
    scratch: &'s mut RecoveryScratch<'a>,
    pending: Vec<(Vec<u8>, [u8; VERSION_BYTES])>,
}

impl RecoveryScratchWriter<'_, '_> {
    /// Takes the version of one row.
    pub(crate) fn insert_current(
        &mut self,
        table_id: TableId,
        stored_key: &StoredKey,
        record_schema: u32,
        sealed_record_id: StorageDigest,
    ) -> Result<(), StorageError> {
        self.pending.push((
            scratch_key(table_id, stored_key),
            encode_version(record_schema, sealed_record_id),
        ));
        if self.pending.len() >= SCRATCH_SLICE_ROWS {
            self.flush()?;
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
                .open_table(VERSIONS_TABLE)
                .map_err(scratch_error)?;
            for (key, version) in self.pending.drain(..) {
                table
                    .insert(key.as_slice(), version.as_slice())
                    .map_err(scratch_error)?;
            }
        }
        self.scratch.inner.publish(transaction)
    }

    /// Stores the last slice.
    pub(crate) fn finish(mut self) -> Result<(), StorageError> {
        self.flush()
    }
}

/// Undoes manifests, slice by slice. A slice may hold many of them or a part of one.
pub(crate) struct RecoveryScratchReversal<'s, 'a> {
    scratch: &'s mut RecoveryScratch<'a>,
    pending: Vec<IntegrityRecordMutation>,
}

impl RecoveryScratchReversal<'_, '_> {
    /// Undoes one manifest: the version that a mutation left must be the present one of its row, and
    /// the version before it takes its place. Manifests come newest first. The order in a manifest
    /// does not matter, as it names a row only once.
    pub(crate) fn undo(&mut self, manifest: &IntegrityManifest) -> Result<(), StorageError> {
        for mutation in manifest.tbs().mutations() {
            self.pending.push(mutation.clone());
            if self.pending.len() >= SCRATCH_SLICE_ROWS {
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
                .open_table(VERSIONS_TABLE)
                .map_err(scratch_error)?;
            for mutation in self.pending.drain(..) {
                reverse_mutation(&mut table, &mutation)?;
            }
        }
        self.scratch.inner.publish(transaction)
    }

    /// Stores the last slice.
    pub(crate) fn finish(mut self) -> Result<(), StorageError> {
        self.flush()
    }
}

fn reverse_mutation(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    mutation: &IntegrityRecordMutation,
) -> Result<(), StorageError> {
    let key = scratch_key(mutation.table(), mutation.stored_key());
    let present = table
        .get(key.as_slice())
        .map_err(scratch_error)?
        .map(|version| decode_version(version.value()))
        .transpose()?;
    let after = version_of(mutation.after());
    if present != after {
        return Err(StorageError::StaleState);
    }
    match version_of(mutation.before()) {
        Some((record_schema, sealed_record_id)) => {
            let version = encode_version(record_schema, sealed_record_id);
            table.insert(key.as_slice(), version.as_slice())
        }
        None => table.remove(key.as_slice()),
    }
    .map_err(scratch_error)?;
    Ok(())
}

fn version_of(version: IntegrityRecordVersion) -> Option<(u32, StorageDigest)> {
    match version {
        IntegrityRecordVersion::Absent => None,
        IntegrityRecordVersion::Present {
            record_schema,
            sealed_record_id,
        } => Some((record_schema, sealed_record_id)),
    }
}

/// The key of a row in a scratch: its table and its key.
pub(super) fn scratch_key(table: TableId, stored_key: &StoredKey) -> Vec<u8> {
    [&table.as_u16().to_be_bytes(), stored_key.as_bytes()].concat()
}

fn decode_scratch_key(encoded: &[u8]) -> Result<(TableId, StoredKey), StorageError> {
    let (table, key) = encoded
        .split_first_chunk()
        .ok_or(StorageError::InvalidEncoding)?;
    let table = TableId::from_u16(u16::from_be_bytes(*table))?;
    Ok((table, StoredKey::new(key.to_vec())?))
}

fn encode_version(record_schema: u32, sealed_record_id: StorageDigest) -> [u8; VERSION_BYTES] {
    let mut encoded = [0; VERSION_BYTES];
    let (schema, id) = encoded.split_at_mut(4);
    schema.copy_from_slice(&record_schema.to_be_bytes());
    id.copy_from_slice(sealed_record_id.as_bytes());
    encoded
}

fn decode_version(encoded: &[u8]) -> Result<(u32, StorageDigest), StorageError> {
    let (schema, id) = encoded
        .split_first_chunk()
        .ok_or(StorageError::InvalidEncoding)?;
    let id = <[u8; 32]>::try_from(id).map_err(|_| StorageError::InvalidEncoding)?;
    Ok((u32::from_be_bytes(*schema), StorageDigest::from_bytes(id)))
}
