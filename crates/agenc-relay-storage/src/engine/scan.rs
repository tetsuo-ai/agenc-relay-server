//! The look at every row when a database is opened: each has to be readable, and everything that a
//! row names has to be there.

use std::ops::Bound::{Excluded, Unbounded};

use subtle::ConstantTimeEq as _;

use super::StorageEngine;
use super::figures::RecoveredStorageState;
use super::limits::MAX_STORAGE_BYTES;
use super::steps::scratch_unadmitted;
use crate::construction::StorageOperation;
use crate::mutation::StoredBytes;
use crate::records::hashed_row_key;
use crate::redb_store::{META_ROWS_CHARGE, ReferenceScratch};
use crate::{
    BACKUP_FIXED_STREAM_BYTES, LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValue,
    LoginIndexValueKind, PersistentRecordValue, RecordCodecKind, RecordReference, SealedRecord,
    StorageError, StorageSealContext, StoredKey, TableId,
};

/// Returns what a row names. Refuses a row that names something that its table has no use for, and
/// one that is stored under another key than the hash of its content, where keys are such hashes.
pub(super) fn row_references(
    table: TableId,
    stored_key: &StoredKey,
    plaintext: &[u8],
    context: &StorageSealContext<'_>,
) -> Result<Vec<RecordReference>, StorageError> {
    match crate::table_schema(table).codec() {
        RecordCodecKind::LoginIndex => login_references(stored_key, plaintext),
        RecordCodecKind::Domain => {
            let value = PersistentRecordValue::decode(table, plaintext)?;
            validate_references(&value)?;
            verify_hashed_key(stored_key, &value, context)?;
            Ok(value.references().to_vec())
        }
        RecordCodecKind::Control | RecordCodecKind::Opaque => Ok(Vec::new()),
    }
}

/// A login names its account and the password record of the account, until it is deleted.
fn login_references(
    stored_key: &StoredKey,
    plaintext: &[u8],
) -> Result<Vec<RecordReference>, StorageError> {
    let login_key = LoginIndexStoredKey::decode(stored_key.as_bytes())?;
    let value = LoginIndexValue::decode(plaintext, &login_key)?;
    let LoginIndexValueKind::Live { account_id, .. } = value.kind() else {
        return Ok(Vec::new());
    };
    let account = StoredKey::new(account_id.to_text().into_bytes())?;
    Ok(vec![
        RecordReference::new(TableId::Account, account.clone())?,
        RecordReference::new(TableId::OpaqueRecord, account)?,
    ])
}

fn validate_references(value: &PersistentRecordValue) -> Result<(), StorageError> {
    let mut targets = value.references().iter().map(RecordReference::table);
    let is_right = match value.table() {
        TableId::NicknameReservation => targets.eq([TableId::Account]),
        TableId::ChannelName => targets.eq([TableId::Channel]),
        TableId::OpaqueRecord => targets.all(|target| target == TableId::Account),
        TableId::Session => {
            targets.all(|target| matches!(target, TableId::Account | TableId::Channel))
        }
        _ => targets.next().is_none(),
    };
    if is_right {
        Ok(())
    } else {
        Err(StorageError::StaleState)
    }
}

/// Verifies that a row whose key is a keyed hash of its content is stored under that hash.
fn verify_hashed_key(
    stored_key: &StoredKey,
    value: &PersistentRecordValue,
    context: &StorageSealContext<'_>,
) -> Result<(), StorageError> {
    match hashed_row_key(value, context)? {
        Some(expected) if !bool::from(expected.as_bytes().ct_eq(stored_key.as_bytes())) => {
            Err(StorageError::AuthenticationFailed)
        }
        _ => Ok(()),
    }
}

impl StorageEngine {
    /// Checks the whole database but the bulk rows, and returns what it says about itself.
    ///
    /// Two of the checks need a scratch: that of the ledger and that of the references. If a relay
    /// that starts has no room for them on the disk, it starts all the same and makes up for them
    /// before it stores anything, see [`Self::ensure_verified`].
    pub(crate) fn startup_scan(&self) -> Result<RecoveredStorageState, StorageError> {
        self.store.validate_inventory()?;
        self.store.validate_meta_membership()?;
        let require_room = || self.require_room();
        let mut reference_scratch = None;
        if self
            .unless_deferred(self.verify_integrity_ledger())?
            .is_some()
        {
            let created = self
                .state_directory
                .scratch_location()
                .and_then(|location| ReferenceScratch::create(location, &require_room));
            reference_scratch = self.unless_deferred(created)?;
        }
        // It is there as long as there was room for everything.
        let mut reference_writer = reference_scratch.as_mut().map(ReferenceScratch::begin);
        let mut stored = StoredBytes {
            database: META_ROWS_CHARGE,
            backup: BACKUP_FIXED_STREAM_BYTES,
        };
        let login_key_state = self.read_login_index_key_state()?;
        login_key_state.validate_configured_keys(
            self.header.tbs().network_id,
            &self.login_index_key,
            self.previous_login_index_key.as_ref(),
        )?;
        let current_login_generation = login_key_state.current_generation();
        let previous_login_generation = login_key_state.previous();
        let mut previous_login_entries = 0_u64;
        let mut table_record_counts = [0_u64; TableId::ALL.len()];
        let mut restored_backup_time = None;
        let mut history_inventory = crate::history_records::HistoryInventory::default();
        let seal_context = self.seal_context()?;
        let manifest_cut = self
            .state_meta
            .tbs()
            .checkpoint_manifest_sequence
            .to_be_bytes();
        for table in TableId::ALL {
            // A damaged bulk row must not keep the store from starting.
            if table.is_bulk() {
                continue;
            }
            // The manifests that the checkpoint has replaced only wait for their deletion.
            let start = match table {
                TableId::IntegrityManifest => Excluded(manifest_cut.as_slice()),
                _ => Unbounded,
            };
            self.store
                .visit_rows(table, start, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    let plaintext = self.open_record(table, &stored_key, &sealed)?;
                    crate::validate_record_plaintext(
                        table,
                        &stored_key,
                        sealed.record_schema(),
                        plaintext.expose_for_storage_codec(),
                    )?;
                    history_inventory.observe(
                        table,
                        &stored_key,
                        encoded.len(),
                        plaintext.expose_for_storage_codec(),
                    )?;
                    let count = table_record_counts
                        .get_mut(usize::from(table.as_u16()))
                        .ok_or(StorageError::InvalidEncoding)?;
                    *count = count.checked_add(1).ok_or(StorageError::Overflow)?;
                    let references = row_references(
                        table,
                        &stored_key,
                        plaintext.expose_for_storage_codec(),
                        &seal_context,
                    )?;
                    if let Some(writer) = &mut reference_writer
                        && table.is_integrity_tracked()
                    {
                        let inserted = writer.insert(table, &stored_key, &references);
                        if self.unless_deferred(inserted)?.is_none() {
                            reference_writer = None;
                        }
                    }
                    stored = stored.plus(StoredBytes::of_row(key.len(), encoded.len())?)?;
                    match table {
                        TableId::LoginIndex => {
                            let login_key = LoginIndexStoredKey::decode(key)?;
                            if login_key.generation() != current_login_generation {
                                if previous_login_generation.is_some_and(|(generation, _)| {
                                    generation == login_key.generation()
                                }) {
                                    previous_login_entries = previous_login_entries
                                        .checked_add(1)
                                        .ok_or(StorageError::Overflow)?;
                                } else {
                                    return Err(StorageError::StaleState);
                                }
                            }
                        }
                        TableId::StorageOperation => {
                            let restore =
                                StorageOperation::decode(plaintext.expose_for_storage_codec())?;
                            // The others are the restores of the databases before this one.
                            let database = self.header.tbs().database_instance_id;
                            if restore.database_instance_id == database {
                                restored_backup_time = Some(restore.backup_created_at);
                            }
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
        }
        history_inventory.finish()?;
        let has_all_references = match reference_writer {
            Some(writer) => self.unless_deferred(writer.finish())?.is_some(),
            None => false,
        };
        match reference_scratch {
            Some(scratch) if has_all_references => scratch.validate()?,
            _ => self.verification_deferred.set(true),
        }
        let recovered = RecoveredStorageState {
            table_record_counts,
            state_generation: self.state_meta.tbs().state_generation,
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            logical_database_bytes: self.state_meta.tbs().logical_database_bytes,
            bulk_database_bytes: self.state_meta.tbs().bulk_database_bytes,
            backup_stream_bytes: self.state_meta.tbs().backup_stream_bytes,
            database_binding: self.header.tbs().binding(),
            storage_key_generation: self.header.tbs().storage_key_generation,
            recovery_epoch: self.header.tbs().recovery_epoch,
            restored_backup_time,
        };
        let has_single_rows = recovered.table_record_count(TableId::KeyCheck) == 1
            && recovered.table_record_count(TableId::StateMeta) == 1
            && recovered.table_record_count(TableId::LoginIndexKeyState) == 1
            && recovered.table_record_count(TableId::StorageConstruction) == 0;
        let has_right_sums = stored == self.accounting().records()
            && previous_login_entries == previous_login_generation.map_or(0, |(_, count)| count);
        if has_single_rows && has_right_sums {
            Ok(recovered)
        } else {
            Err(StorageError::StaleState)
        }
    }

    /// Passes on what came of a check, or nothing if the disk has no room for it and a change can
    /// make up for it later. Without the right to write there is no later change.
    fn unless_deferred<T>(
        &self,
        check: Result<T, StorageError>,
    ) -> Result<Option<T>, StorageError> {
        match check {
            Ok(value) => Ok(Some(value)),
            Err(error) if scratch_unadmitted(error) && self.state_directory.writable().is_ok() => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn read_login_index_key_state(&self) -> Result<LoginIndexKeyState, StorageError> {
        let key = StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
        let plaintext = self.open_needed_row(TableId::LoginIndexKeyState, &key)?;
        LoginIndexKeyState::decode(plaintext.expose_for_storage_codec())
    }

    /// Checks that everything that a row names is there, as a start does when it has the room.
    pub(super) fn verify_references(&self) -> Result<(), StorageError> {
        let require_room = || self.require_room();
        let mut scratch =
            ReferenceScratch::create(self.state_directory.scratch_location()?, &require_room)?;
        let mut writer = scratch.begin();
        let seal_context = self.seal_context()?;
        for table in TableId::ALL {
            if !table.is_integrity_tracked() {
                continue;
            }
            self.store
                .visit_table(table, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    let plaintext = self.open_record(table, &stored_key, &sealed)?;
                    let references = row_references(
                        table,
                        &stored_key,
                        plaintext.expose_for_storage_codec(),
                        &seal_context,
                    )?;
                    writer.insert(table, &stored_key, &references)
                })?;
        }
        writer.finish()?;
        scratch.validate()
    }
}
