//! The database of a relay, in the hands of one thread.
//!
//! A start checks the whole database before it trusts anything in it ([`opening`], [`scan`] and
//! [`ledger`]). After that every change is one batch ([`commit`]), which either is there completely
//! after a crash or not at all. Checkpoints and backups are made in slices between the batches.

use std::sync::atomic::AtomicBool;

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, OpenedStoragePlaintext, RollbackGuardRootKey, StorageDigest,
    StorageIntegrityKeys, StorageMasterKey,
};

use crate::mutation::ReadPlanKind;
use crate::redb_store::RedbStore;
use crate::{
    DatabaseHeader, ExistingRecord, NonceReservationState, ReadPlan, ReadRecord, ReadResult,
    SealedRecord, StateMeta, StorageError, StorageSealContext, StoredKey, TableId,
};

pub(crate) mod backup_job;
mod checkpoint_job;
mod commit;
mod directory;
mod figures;
mod ledger;
mod limits;
mod opening;
mod scan;
mod steps;

use directory::EngineStateDirectory;
pub use figures::{CheckpointOutcome, CheckpointReceipt, RecoveredStorageState, StorageStatistics};
pub(crate) use limits::EngineControl;
pub use limits::{StorageEngineLimits, StorageRuntimeLimits};
pub use opening::{InspectedStorage, StorageInspectionConfig, StorageOpenConfig, inspect_storage};
use steps::DeferredCleanup;
pub(crate) use steps::draw_nonces_with_faults;

const KEY_CHECK_KEY: &[u8] = b"agenc-chat/key-check/v1";
const STATE_META_KEY: &[u8] = b"agenc-chat/state-meta/v1";

/// Length prefix the backup stream adds ahead of every logical record charge.
const BACKUP_RECORD_LENGTH_PREFIX_BYTES: u64 = 8;

/// Names the exact state of one database. The control record changes with every batch, so equal
/// boundaries mean the same rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DatabaseBoundary {
    pub(crate) header: DatabaseHeader,
    pub(crate) state_generation: u64,
    pub(crate) control_record_hash: StorageDigest,
}

/// An open database.
pub(crate) struct StorageEngine {
    store: RedbStore,
    state_directory: EngineStateDirectory,
    master_key: StorageMasterKey,
    guard_root_key: RollbackGuardRootKey,
    login_index_key: LoginIndexKey,
    previous_login_index_key: Option<LoginIndexKey>,
    integrity_keys: StorageIntegrityKeys,
    header: DatabaseHeader,
    binding: DatabaseBinding,
    state_meta: StateMeta,
    state_meta_record_id: StorageDigest,
    reservation: NonceReservationState,
    /// Steps that the database has taken since the one that the guard names.
    steps_since_guard: u64,
    /// Nonces drawn so far, never more than the control record has reserved. After a start this
    /// is everything that was reserved before: nobody knows how much of it was used.
    nonces_drawn: u64,
    limits: StorageEngineLimits,
    control: EngineControl,
    /// Number and bytes of the manifests that no checkpoint has replaced.
    retained_manifest_count: u64,
    retained_manifest_bytes: u64,
    /// Whether manifests that the checkpoint has replaced may still be stored.
    replaced_manifests_left: bool,
    /// Number and bytes of the manifests with which the next checkpoint starts.
    checkpoint_due_at: (u64, u64),
    checkpoint_job: Option<checkpoint_job::CheckpointJob>,
    backup_job: Option<backup_job::BackupJob>,
    /// Whether the scratch half of the startup verification is still owed: the filesystem could
    /// not admit it when the owner opened, so the owner opened with every durable write refused
    /// until a write finds the space to run it first.
    verification_deferred: AtomicBool,
    cleanup: DeferredCleanup,
    last_operation_charged_bytes: u64,
    close_handled: bool,
}

impl StorageEngine {
    /// What the state owner needs to change the limits while the engine runs.
    pub(crate) fn control(&self) -> EngineControl {
        self.control.clone()
    }

    /// Takes over the limits that the state owner has set. A checkpoint that was refused under the
    /// old ones is tried again.
    pub(crate) fn refresh_limits(&mut self) {
        let limits = self.control.limits();
        if limits.install_into(&mut self.limits) {
            self.schedule_checkpoint();
        }
    }

    pub(crate) fn statistics(&self) -> Result<StorageStatistics, StorageError> {
        let database_file_bytes = self
            .state_directory
            .open_database_file()?
            .metadata()
            .map_err(crate::filesystem_rejected)?
            .len();
        let capacity = self
            .state_directory
            .capacity(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)?;
        Ok(StorageStatistics {
            logical_database_bytes: self.state_meta.tbs().logical_database_bytes,
            bulk_database_bytes: self.state_meta.tbs().bulk_database_bytes,
            database_file_bytes,
            database_max_bytes: self.limits.database_max_bytes,
            backup_stream_bytes: self.state_meta.tbs().backup_stream_bytes,
            backup_max_bytes: self.limits.backup_max_bytes,
            state_generation: self.state_meta.tbs().state_generation,
            manifest_sequence: self.state_meta.tbs().manifest_sequence,
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            nonces_reserved: self.reservation.tbs().nonces_reserved,
            checkpoint_manifest_sequence: self.state_meta.tbs().checkpoint_manifest_sequence,
            filesystem_available_bytes: capacity.available_bytes,
            filesystem_reserve_bytes: capacity.reserve_bytes,
            pending_storage_constructions: self.state_directory.pending_construction()?,
            last_operation_charged_bytes: self.last_operation_charged_bytes,
            deferred_cleanup_pending: self.cleanup.operations_before == 0,
            reclaimed_pages_since_open: self.cleanup.reclaimed_pages,
        })
    }

    pub(crate) fn read(&self, plan: &ReadPlan) -> Result<ReadResult, StorageError> {
        let (table, rows, truncated) = match plan.kind() {
            ReadPlanKind::Exact { table, key } => {
                let value = self.store.read_record(*table, key.as_bytes())?;
                let rows = value.map(|value| vec![(key.as_bytes().to_vec(), value)]);
                (*table, rows.unwrap_or_default(), false)
            }
            ReadPlanKind::ExactKeys { table, keys } => {
                (*table, self.store.read_exact_keys(*table, keys)?, false)
            }
            ReadPlanKind::Range {
                table,
                start,
                end,
                limit,
                byte_limit,
            } => {
                let (rows, truncated) = self.store.read_range(
                    *table,
                    start.as_bytes(),
                    end.as_bytes(),
                    usize::from(*limit),
                    *byte_limit,
                )?;
                (*table, rows, truncated)
            }
        };
        let records = rows
            .into_iter()
            .map(|(key, sealed_record)| {
                Ok(ReadRecord {
                    table,
                    key: StoredKey::new(key)?,
                    sealed_record,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        Ok(ReadResult {
            storage_commit_sequence: self.state_meta.tbs().storage_commit_sequence,
            records,
            truncated,
        })
    }

    /// Returns what names the exact state of this database.
    pub(crate) fn boundary(&self) -> Result<DatabaseBoundary, StorageError> {
        Ok(DatabaseBoundary {
            header: self.header,
            state_generation: self.state_meta.tbs().state_generation,
            control_record_hash: self.reservation.complete_hash()?,
        })
    }

    /// The keys under which the rows of this database are sealed.
    pub(crate) fn seal_context(&self) -> Result<StorageSealContext<'_>, StorageError> {
        StorageSealContext::new(
            &self.master_key,
            self.binding,
            self.header.tbs().storage_key_generation,
        )
    }

    /// Reads and opens the row under one key, with the identity of its sealed record.
    pub(crate) fn open_row(
        &self,
        table: TableId,
        key: &StoredKey,
    ) -> Result<Option<(ExistingRecord, OpenedStoragePlaintext)>, StorageError> {
        let Some(encoded) = self.store.read_record(table, key.as_bytes())? else {
            return Ok(None);
        };
        let sealed = SealedRecord::decode(&encoded)?;
        let opened = sealed.open(
            &self.master_key,
            self.binding,
            table,
            sealed.record_schema(),
            self.header.tbs().storage_key_generation,
            key,
        )?;
        let existing =
            ExistingRecord::new(sealed.record_schema(), sealed.record_id()?, encoded.len())?;
        Ok(Some((existing, opened)))
    }
}

#[cfg(test)]
pub(crate) mod tests;
