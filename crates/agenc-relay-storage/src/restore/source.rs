//! The signed backup that a restore reads.

use std::io::{Read, Seek, SeekFrom};

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, OpenedStoragePlaintext, RollbackGuardRootKey, StorageDigest,
    StorageMasterKey,
};
use agenc_relay_types::DatabaseId;

use crate::backup::{BACKUP_RECORDS_OFFSET, BACKUP_TRAILER_FRAME_BYTES, MAX_BACKUP_RECORD_BYTES};
use crate::construction::StorageOperation;
use crate::engine::DatabaseBoundary;
use crate::redb_store::RecoveryScratch;
use crate::scratch::{ScratchAdmission, ScratchLocation};
use crate::{
    BackupRecord, BackupTrustKey, IntegrityCheckpoint, IntegrityManifest, LoginIndexKeyState,
    SealedRecord, StorageError, StorageSealContext, StoredKey, TableId, VerifiedBackup,
};

/// A backup whose signature, records and control chain are verified, read row by row.
pub(super) struct RestoreSource<R> {
    input: R,
    master_key: StorageMasterKey,
    binding: DatabaseBinding,
    key_generation: u32,
    verified: VerifiedBackup,
    /// Offset behind the last row.
    rows_end: u64,
}

/// One opened row of the backup.
pub(super) struct RestoreRow {
    pub(super) table: TableId,
    pub(super) key: StoredKey,
    pub(super) record_schema: u32,
    sealed_record_id: StorageDigest,
    opened: OpenedStoragePlaintext,
    /// Offset of the row behind this one.
    pub(super) next_offset: u64,
}

impl RestoreRow {
    pub(super) fn plaintext(&self) -> &[u8] {
        self.opened.expose_for_storage_codec()
    }
}

impl<R: Read + Seek> RestoreSource<R> {
    /// Verifies the complete signed stream.
    pub(super) fn open(
        mut input: R,
        master_key: StorageMasterKey,
        guard_root_key: &RollbackGuardRootKey,
        trusted_keys: &[BackupTrustKey],
        maximum_bytes: u64,
    ) -> Result<Self, StorageError> {
        input
            .seek(SeekFrom::Start(0))
            .map_err(crate::filesystem_rejected)?;
        let verified = crate::verify_backup(
            &mut input,
            &master_key,
            guard_root_key,
            trusted_keys,
            maximum_bytes,
        )?;
        let header = *verified.header.source_header().tbs();
        let rows_end = verified
            .receipt
            .stream_bytes
            .checked_sub(BACKUP_TRAILER_FRAME_BYTES)
            .ok_or(StorageError::InvalidEncoding)?;
        Ok(Self {
            input,
            master_key,
            binding: DatabaseBinding::new(
                header.network_id,
                header.server_id,
                header.server_incarnation,
                header.database_instance_id,
            ),
            key_generation: header.storage_key_generation,
            verified,
            rows_end,
        })
    }

    /// The record of a restore of this backup into the database with this ID.
    pub(super) const fn operation(&self, database_instance_id: DatabaseId) -> StorageOperation {
        StorageOperation {
            backup_stream_digest: self.verified.receipt.stream_digest,
            backup_created_at: self.verified.header.created_at(),
            database_instance_id,
        }
    }

    /// The state of the source database that the backup holds.
    pub(super) fn boundary(&self) -> Result<DatabaseBoundary, StorageError> {
        Ok(DatabaseBoundary {
            header: *self.verified.header.source_header(),
            state_generation: self.verified.state_meta.tbs().state_generation,
            control_record_hash: self
                .verified
                .header
                .source_nonce_reservation()
                .complete_hash()?,
        })
    }

    /// The keys under which the rows of the source database are sealed.
    pub(super) fn seal_context(&self) -> Result<StorageSealContext<'_>, StorageError> {
        StorageSealContext::new(&self.master_key, self.binding, self.key_generation)
    }

    /// Reads and opens the row at `offset`, or returns `None` behind the last row.
    pub(super) fn read_row(&mut self, offset: u64) -> Result<Option<RestoreRow>, StorageError> {
        if offset == self.rows_end {
            return Ok(None);
        }
        let (record, next_offset) = read_frame_at(&mut self.input, offset, self.rows_end)?;
        let sealed = SealedRecord::decode(record.sealed_record())?;
        let opened = sealed.open(
            &self.master_key,
            self.binding,
            record.table(),
            record.record_schema(),
            self.key_generation,
            record.stored_key(),
        )?;
        Ok(Some(RestoreRow {
            table: record.table(),
            key: StoredKey::new(record.stored_key().as_bytes().to_vec())?,
            record_schema: record.record_schema(),
            sealed_record_id: sealed.record_id()?,
            opened,
            next_offset,
        }))
    }

    /// Proves that the rows are the ones that the source database committed, and that the
    /// configured login keys are the ones it used.
    ///
    /// The signature says who made the backup, not that the database file was intact when it
    /// was read. The integrity ledger in the backup says that: the rows, with every change after
    /// the last checkpoint undone, must have the count and the digest of that checkpoint.
    pub(super) fn verify_rows(
        &mut self,
        scratch: ScratchLocation,
        admission: &dyn ScratchAdmission,
        login_index_key: &LoginIndexKey,
        previous_login_index_key: Option<&LoginIndexKey>,
    ) -> Result<(), StorageError> {
        let network_id = self.verified.header.source_header().tbs().network_id;
        let checkpoint_hash = self.verified.state_meta.tbs().checkpoint_hash;
        let mut scratch = RecoveryScratch::create(scratch, admission)?;
        let mut current = scratch.begin_current();
        let mut manifest_offsets = Vec::new();
        let mut checkpoint = None;
        let mut offset = BACKUP_RECORDS_OFFSET;
        while let Some(row) = self.read_row(offset)? {
            match row.table {
                TableId::IntegrityManifest => manifest_offsets.push(offset),
                TableId::IntegrityCheckpoint => {
                    let candidate = IntegrityCheckpoint::decode(row.plaintext())?;
                    if candidate.checkpoint_hash() == checkpoint_hash {
                        checkpoint = Some(candidate);
                    }
                }
                TableId::LoginIndexKeyState => LoginIndexKeyState::decode(row.plaintext())?
                    .validate_configured_keys(
                        network_id,
                        login_index_key,
                        previous_login_index_key,
                    )?,
                _ => {}
            }
            if row.table.is_integrity_tracked() {
                current.insert_current(
                    row.table,
                    &row.key,
                    row.record_schema,
                    row.sealed_record_id,
                )?;
            }
            offset = row.next_offset;
        }
        current.finish()?;
        let mut reversal = scratch.begin_reversal();
        for offset in manifest_offsets.into_iter().rev() {
            let row = self.read_row(offset)?.ok_or(StorageError::StaleState)?;
            reversal.undo(&IntegrityManifest::decode(row.plaintext())?)?;
        }
        reversal.finish()?;
        let checkpoint = checkpoint.ok_or(StorageError::StaleState)?;
        if scratch.digest()?
            != (
                checkpoint.tbs().tracked_record_count,
                checkpoint.tbs().tracked_state_digest,
            )
        {
            return Err(StorageError::StaleState);
        }
        let _usage = scratch.close();
        Ok(())
    }
}

/// Reads the row whose frame starts at `offset`, with the offset behind the frame. The frame
/// must lie between the header and `rows_end`.
pub(super) fn read_frame_at<R: Read + Seek>(
    input: &mut R,
    offset: u64,
    rows_end: u64,
) -> Result<(BackupRecord, u64), StorageError> {
    if !(BACKUP_RECORDS_OFFSET..rows_end).contains(&offset) {
        return Err(StorageError::InvalidEncoding);
    }
    input
        .seek(SeekFrom::Start(offset))
        .map_err(crate::filesystem_rejected)?;
    let mut length_bytes = [0_u8; 4];
    input
        .read_exact(&mut length_bytes)
        .map_err(crate::filesystem_rejected)?;
    let length =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| StorageError::Overflow)?;
    let next_offset = offset
        .checked_add(4)
        .and_then(|value| value.checked_add(u64::try_from(length).ok()?))
        .ok_or(StorageError::Overflow)?;
    if length > MAX_BACKUP_RECORD_BYTES || next_offset > rows_end {
        return Err(StorageError::InvalidEncoding);
    }
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(length)
        .map_err(|_| StorageError::AllocationFailed)?;
    encoded.resize(length, 0);
    input
        .read_exact(&mut encoded)
        .map_err(crate::filesystem_rejected)?;
    Ok((BackupRecord::decode(&encoded)?, next_offset))
}
