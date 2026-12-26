//! The look at every row when a database is opened: each has to be readable, and everything that a
//! row names has to be there.

use std::ops::Bound::{Excluded, Unbounded};
use std::sync::atomic::Ordering;

use subtle::ConstantTimeEq as _;

use super::StorageEngine;
use super::commit::meta_records_charge;
use super::figures::RecoveredStorageState;
use super::limits::MAX_STORAGE_BYTES;
use super::steps::scratch_unadmitted;
use crate::construction::StorageOperation;
use crate::records::hashed_row_key;
use crate::redb_store::ReferenceScratch;
use crate::scratch::ScratchUsage;
use crate::{
    BACKUP_FIXED_STREAM_BYTES, IntegrityCheckpoint, IntegrityManifest, LoginIndexKeyState,
    LoginIndexStoredKey, LoginIndexValueKind, RecordReference, SealedRecord, StorageError,
    StorageSealContext, StoredKey, TableId, logical_record_charge,
};

pub(super) fn record_references(
    table: TableId,
    stored_key: &StoredKey,
    plaintext: &[u8],
) -> Result<Vec<RecordReference>, StorageError> {
    if table == TableId::LoginIndex {
        let login_key = LoginIndexStoredKey::decode(stored_key.as_bytes())?;
        let value = crate::LoginIndexValue::decode(plaintext, &login_key)?;
        return match value.kind() {
            LoginIndexValueKind::Live { account_id, .. } => Ok(vec![
                RecordReference::new(
                    TableId::Account,
                    StoredKey::new(account_id.to_text().as_bytes().to_vec())?,
                )?,
                RecordReference::new(
                    TableId::OpaqueRecord,
                    StoredKey::new(account_id.to_text().as_bytes().to_vec())?,
                )?,
            ]),
            LoginIndexValueKind::Deleted { .. } => Ok(Vec::new()),
        };
    }
    if crate::table_schema(table).codec() == crate::RecordCodecKind::Domain {
        return Ok(crate::PersistentRecordValue::decode(table, plaintext)?
            .references()
            .to_vec());
    }
    Ok(Vec::new())
}

/// Verifies that a row whose key is a keyed hash of its content is stored under that hash.
pub(super) fn verify_hashed_key(
    stored_key: &StoredKey,
    value: &crate::PersistentRecordValue,
    context: &StorageSealContext<'_>,
) -> Result<(), StorageError> {
    match hashed_row_key(value, context)? {
        Some(expected) if !bool::from(expected.as_bytes().ct_eq(stored_key.as_bytes())) => {
            Err(StorageError::AuthenticationFailed)
        }
        _ => Ok(()),
    }
}

pub(super) fn validate_recovered_domain_record(
    table: TableId,
    value: &crate::PersistentRecordValue,
) -> Result<(), StorageError> {
    if (
        value.table() != table,
        value
            .references()
            .iter()
            .any(|reference| !reference_is_legal(table, reference.table())),
    ) != (false, false)
    {
        return Err(StorageError::StaleState);
    }
    let required_reference = match (table, value.record_kind()) {
        (TableId::NicknameReservation, 1) => Some(TableId::Account),
        (TableId::ChannelName, 1) => Some(TableId::Channel),
        _ => None,
    };
    if let Some(required) = required_reference {
        let matching_count = value
            .references()
            .iter()
            .filter(|reference| reference.table() == required)
            .count();
        if matching_count != 1 {
            return Err(StorageError::StaleState);
        }
    }
    Ok(())
}

pub(super) const fn reference_is_legal(source: TableId, target: TableId) -> bool {
    match source {
        TableId::Account => matches!(target, TableId::OpaqueRecord),
        TableId::OpaqueRecord | TableId::NicknameReservation => {
            matches!(target, TableId::Account)
        }
        TableId::Session => matches!(target, TableId::Account | TableId::Channel),
        TableId::Channel => matches!(target, TableId::Account | TableId::Session),
        TableId::ChannelName => matches!(target, TableId::Channel),
        TableId::FederationOrigin => matches!(target, TableId::FederationPeer),
        TableId::RequestResult => matches!(
            target,
            TableId::FederationPeer | TableId::FederationOrigin | TableId::EdgeOutbox
        ),
        TableId::EdgeOutbox => {
            matches!(target, TableId::FederationPeer | TableId::RequestResult)
        }
        TableId::EdgeProjection => matches!(
            target,
            TableId::FederationPeer | TableId::Account | TableId::Session | TableId::Channel
        ),
        TableId::Audit => matches!(
            target,
            TableId::Account | TableId::Session | TableId::Channel | TableId::FederationPeer
        ),
        TableId::AuditCheckpoint => matches!(target, TableId::Audit),
        TableId::KeyCheck
        | TableId::LoginIndex
        | TableId::SpentInvite
        | TableId::History
        | TableId::StateMeta
        | TableId::IntegrityManifest
        | TableId::IntegrityCheckpoint
        | TableId::LoginIndexKeyState
        | TableId::StorageConstruction
        | TableId::StorageOperation
        | TableId::FederationPeer
        | TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => false,
    }
}

impl StorageEngine {
    pub(crate) fn startup_scan(&self) -> Result<RecoveredStorageState, StorageError> {
        self.store.validate_inventory()?;
        self.store.validate_meta_membership()?;
        // Below the reserve durable mutation is disabled, the node is not. A
        // scratch the filesystem cannot admit never refuses the open of a writer: the control
        // chain and the complete domain scan below still run, the scratch half is owed, and
        // `ensure_verified` pays it before the first durable write is accepted. An inspection
        // has no later write to gate, so it is refused instead of skipping verification.
        let may_defer = self.state_directory.installs_repairable_guard();
        let mut deferred = false;
        let verification_scratch = match self.verify_integrity_ledger_metered() {
            Ok(usage) => usage,
            Err(error) if may_defer && scratch_unadmitted(error) => {
                deferred = true;
                ScratchUsage::default()
            }
            Err(error) => return Err(error),
        };
        let gate = self.scratch_gate();
        let mut reference_scratch = if deferred {
            None
        } else {
            match ReferenceScratch::create(self.state_directory.scratch_location()?, &gate) {
                Ok(scratch) => Some(scratch),
                Err(error) if may_defer && scratch_unadmitted(error) => {
                    deferred = true;
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let mut reference_writer = reference_scratch.as_mut().map(ReferenceScratch::begin);
        let mut logical_bytes = meta_records_charge()?;
        let mut backup_bytes = BACKUP_FIXED_STREAM_BYTES;
        let mut key_check_count = 0_u64;
        let mut state_meta_count = 0_u64;
        let mut login_key_state_count = 0_u64;
        let mut construction_count = 0_u64;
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
                    let plaintext = sealed.open(
                        &self.master_key,
                        self.binding,
                        table,
                        sealed.record_schema(),
                        self.header.tbs().storage_key_generation,
                        &stored_key,
                    )?;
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
                    if crate::table_schema(table).codec() == crate::RecordCodecKind::Domain {
                        let value = crate::PersistentRecordValue::decode(
                            table,
                            plaintext.expose_for_storage_codec(),
                        )?;
                        validate_recovered_domain_record(table, &value)?;
                        verify_hashed_key(&stored_key, &value, &seal_context)?;
                    }
                    if table.is_integrity_tracked() {
                        let references = record_references(
                            table,
                            &stored_key,
                            plaintext.expose_for_storage_codec(),
                        )?;
                        let inserted = reference_writer.as_mut().map_or(Ok(()), |writer| {
                            writer.insert(table, &stored_key, &references)
                        });
                        match inserted {
                            Ok(()) => {}
                            Err(error) if may_defer && scratch_unadmitted(error) => {
                                reference_writer = None;
                                deferred = true;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    logical_bytes = logical_bytes
                        .checked_add(logical_record_charge(key.len(), encoded.len())?)
                        .ok_or(StorageError::Overflow)?;
                    backup_bytes = backup_bytes
                        .checked_add(
                            logical_record_charge(key.len(), encoded.len())?
                                .checked_add(8)
                                .ok_or(StorageError::Overflow)?,
                        )
                        .ok_or(StorageError::Overflow)?;
                    match table {
                        TableId::KeyCheck => {
                            key_check_count = key_check_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                        }
                        TableId::StateMeta => {
                            state_meta_count = state_meta_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                        }
                        TableId::IntegrityManifest => {
                            let _manifest =
                                IntegrityManifest::decode(plaintext.expose_for_storage_codec())?;
                        }
                        TableId::IntegrityCheckpoint => {
                            let _checkpoint =
                                IntegrityCheckpoint::decode(plaintext.expose_for_storage_codec())?;
                        }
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
                            let _value = crate::LoginIndexValue::decode(
                                plaintext.expose_for_storage_codec(),
                                &login_key,
                            )?;
                        }
                        TableId::LoginIndexKeyState => {
                            login_key_state_count = login_key_state_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
                            let _key_state =
                                LoginIndexKeyState::decode(plaintext.expose_for_storage_codec())?;
                        }
                        TableId::StorageConstruction => {
                            construction_count = construction_count
                                .checked_add(1)
                                .ok_or(StorageError::Overflow)?;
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
        match reference_writer
            .take()
            .map_or(Ok(()), |writer| writer.finish())
        {
            Ok(()) => {}
            Err(error) if may_defer && scratch_unadmitted(error) => deferred = true,
            Err(error) => return Err(error),
        }
        let reference_scratch = match reference_scratch {
            Some(scratch) if !deferred => {
                scratch.validate()?;
                scratch.close()
            }
            _ => ScratchUsage::default(),
        };
        if deferred {
            self.verification_deferred.store(true, Ordering::Release);
        }
        let expected_previous_login_entries =
            previous_login_generation.map_or(0, |(_, count)| count);
        if (
            key_check_count,
            state_meta_count,
            login_key_state_count,
            construction_count,
            previous_login_entries,
            logical_bytes,
            backup_bytes,
        ) != (
            1,
            1,
            1,
            0,
            expected_previous_login_entries,
            self.state_meta.tbs().logical_database_bytes,
            self.state_meta.tbs().backup_stream_bytes,
        ) {
            return Err(StorageError::StaleState);
        }
        let capacity = self
            .state_directory
            .capacity(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)?;
        Ok(RecoveredStorageState {
            table_record_counts,
            state_generation: self.state_meta.tbs().state_generation,
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            manifest_sequence: self.state_meta.tbs().manifest_sequence,
            logical_database_bytes: self.state_meta.tbs().logical_database_bytes,
            bulk_database_bytes: self.state_meta.tbs().bulk_database_bytes,
            backup_stream_bytes: self.state_meta.tbs().backup_stream_bytes,
            database_binding: self.binding,
            storage_key_generation: self.header.tbs().storage_key_generation,
            recovery_epoch: self.header.tbs().recovery_epoch,
            restored_backup_time,
            capacity,
            database_repaired: self.store.opened_after_repair(),
            verification_scratch,
            reference_scratch,
        })
    }

    fn read_login_index_key_state(&self) -> Result<LoginIndexKeyState, StorageError> {
        let key = StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
        let encoded = self
            .store
            .read_record(TableId::LoginIndexKeyState, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &self.master_key,
            self.binding,
            TableId::LoginIndexKeyState,
            1,
            self.header.tbs().storage_key_generation,
            &key,
        )?;
        LoginIndexKeyState::decode(plaintext.expose_for_storage_codec())
    }

    /// Validates every record reference in a bounded scratch of its own, as the startup scan
    /// does while it walks the tables.
    pub(super) fn verify_references(&self) -> Result<ScratchUsage, StorageError> {
        let gate = self.scratch_gate();
        let mut scratch =
            ReferenceScratch::create(self.state_directory.scratch_location()?, &gate)?;
        let mut writer = scratch.begin();
        for table in TableId::ALL {
            if !table.is_integrity_tracked() {
                continue;
            }
            self.store
                .visit_table(table, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    let plaintext = sealed.open(
                        &self.master_key,
                        self.binding,
                        table,
                        sealed.record_schema(),
                        self.header.tbs().storage_key_generation,
                        &stored_key,
                    )?;
                    let references = record_references(
                        table,
                        &stored_key,
                        plaintext.expose_for_storage_codec(),
                    )?;
                    writer.insert(table, &stored_key, &references)
                })?;
        }
        writer.finish()?;
        scratch.validate()?;
        Ok(scratch.close())
    }
}
