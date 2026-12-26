//! Storing a batch: its head and its rows are compared with the database, and rows, manifest and
//! state go into one transaction.

use agenc_relay_crypto::{OsEntropy, StorageDigest};
use agenc_relay_types::TransactionId;

use super::ledger::verification_failure;
use super::limits::{MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS};
use super::steps::{EngineCommitFailure, indeterminate, rejected};
use super::{BACKUP_RECORD_LENGTH_PREFIX_BYTES, STATE_META_KEY, StorageEngine};
use crate::mutation::StoredBytes;
use crate::redb_store::{BulkChange, HEADER_META_KEY, RESERVATION_META_KEY, RedbWrite};
use crate::{
    BULK_RECORD_SCHEMA, CommitOutcome, CommitReceipt, CommittedRecord, ExistingRecord,
    IntegrityManifest, IntegrityManifestTbs, IntegrityRecordMutation, IntegrityRecordVersion,
    NonceReservationState, RecordMutation, SealedRecord, StateMeta, StateMetaTbs,
    StorageAccountingLimits, StorageError, StorageFaultBoundary, StorageFaultSite,
    StorageMutationBatch, StorageMutationHead, StoredKey, TableId, logical_meta_charge,
    logical_record_charge,
};

/// The sealed tracked rows of one batch.
pub(super) struct PreparedRows {
    /// What the receipt says about each row.
    records: Vec<CommittedRecord>,
    /// The sealed record of each of these rows; `None` deletes the row.
    values: Vec<Option<Vec<u8>>>,
    /// The manifest of these rows, unless there are none.
    pub(super) manifest: Option<PreparedManifest>,
}

impl PreparedRows {
    /// Returns the rows in the order of table and key, and then their manifest.
    fn writes(&self) -> Vec<RedbWrite<'_>> {
        let rows = self
            .records
            .iter()
            .zip(&self.values)
            .map(|(record, value)| RedbWrite {
                table: record.table,
                key: record.key.as_bytes(),
                value: value.as_deref(),
            });
        let manifest = self.manifest.iter().map(|manifest| RedbWrite {
            table: TableId::IntegrityManifest,
            key: &manifest.key,
            value: Some(&manifest.record),
        });
        rows.chain(manifest).collect()
    }
}

pub(super) struct PreparedManifest {
    sequence: u64,
    hash: StorageDigest,
    key: [u8; 8],
    pub(super) record: Vec<u8>,
}

/// The next StateMeta, its sealed record, and the control record of the step that leads to it.
pub(super) struct PreparedState {
    state_meta: StateMeta,
    pub(super) record: Vec<u8>,
    record_id: StorageDigest,
    pub(super) reservation: NonceReservationState,
}

/// Converts one logical record charge into its backup stream charge.
pub(super) fn backup_charge(logical_charge: u64) -> Result<u64, StorageError> {
    logical_charge
        .checked_add(BACKUP_RECORD_LENGTH_PREFIX_BYTES)
        .ok_or(StorageError::Overflow)
}

/// Returns what rows count against the limits of the database and of a backup, given their number
/// and the bytes of their keys and sealed records.
pub(super) fn row_charges(rows: u64, bytes: u64) -> Result<(u64, u64), StorageError> {
    let overhead = u64::try_from(crate::ROW_OVERHEAD_BYTES).map_err(|_| StorageError::Overflow)?;
    let logical = rows
        .checked_mul(overhead)
        .and_then(|overhead| overhead.checked_add(bytes))
        .ok_or(StorageError::Overflow)?;
    let backup = rows
        .checked_mul(BACKUP_RECORD_LENGTH_PREFIX_BYTES)
        .and_then(|prefixes| prefixes.checked_add(logical))
        .ok_or(StorageError::Overflow)?;
    Ok((logical, backup))
}

/// Returns what the two control records count against the database limit.
pub(super) fn meta_records_charge() -> Result<u64, StorageError> {
    let header = logical_meta_charge(HEADER_META_KEY.len(), crate::DATABASE_HEADER_BYTES)?;
    let reservation =
        logical_meta_charge(RESERVATION_META_KEY.len(), crate::NONCE_RESERVATION_BYTES)?;
    header
        .checked_add(reservation)
        .ok_or(StorageError::Overflow)
}

/// Rejects prepared rows whose exact sealed bytes disagree with the batch estimate.
///
/// `StorageMutationBatch` predicts the successor accounting from the envelope and manifest
/// layouts before anything is sealed. Startup and backup later require byte-exact equality
/// between StateMeta and the stored rows, so a wrong prediction must fail here instead of
/// producing an authenticated StateMeta that no later open can reconcile.
pub(super) fn verify_prepared_accounting(
    batch: &StorageMutationBatch,
    rows: &PreparedRows,
) -> Result<(), StorageError> {
    let mut logical = batch.expected_logical_database_bytes();
    let mut backup = batch.expected_backup_stream_bytes();
    for (mutation, value) in batch.mutations().iter().zip(&rows.values) {
        let key_bytes = mutation.key().as_bytes().len();
        if let Some(before) = mutation.before() {
            let before_bytes = usize::try_from(before.sealed_record_bytes())
                .map_err(|_| StorageError::Overflow)?;
            let charge = logical_record_charge(key_bytes, before_bytes)?;
            logical = logical
                .checked_sub(charge)
                .ok_or(StorageError::StaleState)?;
            backup = backup
                .checked_sub(backup_charge(charge)?)
                .ok_or(StorageError::StaleState)?;
        }
        if let Some(value) = value {
            let charge = logical_record_charge(key_bytes, value.len())?;
            logical = logical.checked_add(charge).ok_or(StorageError::Overflow)?;
            backup = backup
                .checked_add(backup_charge(charge)?)
                .ok_or(StorageError::Overflow)?;
        }
    }
    if let Some(manifest) = &rows.manifest {
        let charge = logical_record_charge(manifest.key.len(), manifest.record.len())?;
        logical = logical.checked_add(charge).ok_or(StorageError::Overflow)?;
        backup = backup
            .checked_add(backup_charge(charge)?)
            .ok_or(StorageError::Overflow)?;
    }
    if (logical, backup)
        != (
            batch.resulting_logical_database_bytes(),
            batch.resulting_backup_stream_bytes(),
        )
    {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

pub(super) fn verify_existing(
    expected: ExistingRecord,
    encoded: &[u8],
) -> Result<(), StorageError> {
    if usize::try_from(expected.sealed_record_bytes()).map_err(|_| StorageError::Overflow)?
        != encoded.len()
    {
        return Err(StorageError::StaleState);
    }
    let sealed = SealedRecord::decode(encoded)?;
    if sealed.record_schema() != expected.record_schema()
        || sealed.record_id()? != expected.sealed_record_id()
    {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

impl StorageEngine {
    pub(crate) fn commit(&mut self, batch: StorageMutationBatch) -> CommitOutcome {
        match self.commit_inner(&batch) {
            Ok(receipt) => CommitOutcome::Committed(receipt),
            // The relay has to end, because only a start opens the database again.
            Err(_) if self.store.has_failed() => CommitOutcome::Indeterminate,
            Err(EngineCommitFailure::Rejected(error)) => CommitOutcome::Rejected(error),
            Err(EngineCommitFailure::Indeterminate) => CommitOutcome::Indeterminate,
        }
    }

    /// Commits rows of a restore, which do not advance the state generation.
    pub(crate) fn commit_restored(
        &mut self,
        mutations: Vec<RecordMutation>,
        site: StorageFaultSite,
    ) -> Result<(), StorageError> {
        let mut transaction_id = [0_u8; 16];
        OsEntropy::fill(&mut transaction_id)?;
        let state = *self.state_meta.tbs();
        let batch = StorageMutationBatch::new_restored(
            StorageMutationHead {
                transaction_id: TransactionId::from_bytes(transaction_id),
                expected_storage_commit_sequence: state.storage_commit_sequence,
                expected_state_generation: state.state_generation,
                advances_state: false,
            },
            self.accounting(),
            mutations,
        )?
        .with_fault_site(site);
        match self.commit(batch) {
            CommitOutcome::Committed(_) => Ok(()),
            CommitOutcome::Rejected(error) => Err(error),
            CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
    }

    fn commit_inner(
        &mut self,
        batch: &StorageMutationBatch,
    ) -> Result<CommitReceipt, EngineCommitFailure> {
        self.validate_batch_head(batch).map_err(rejected)?;
        if let Some(site) = batch.fault_site() {
            self.state_directory
                .faults()
                .check(site, StorageFaultBoundary::Before)
                .map_err(rejected)?;
        }
        self.ensure_verified().map_err(verification_failure)?;
        let _capacity = self
            .state_directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .map_err(rejected)?;
        let mut allowance = self.operation_allowance().map_err(rejected)?;
        self.validate_existing_records(batch).map_err(rejected)?;
        let mut nonces = self
            .draw_nonces(batch.seal_count(), &mut allowance)?
            .into_iter();
        let mut next_nonce = || nonces.next().ok_or(StorageError::InvalidEncoding);
        self.state_directory
            .faults()
            .check(StorageFaultSite::Batch, StorageFaultBoundary::Before)
            .map_err(rejected)?;
        let rows = self
            .prepare_rows(batch, &mut next_nonce)
            .map_err(rejected)?;
        verify_prepared_accounting(batch, &rows).map_err(rejected)?;
        let (retained_manifest_count, retained_manifest_bytes) =
            match self.manifests_retained_with(&rows) {
                Ok(retained) => retained,
                Err(error) => {
                    // Nothing more can be stored before the next checkpoint, so it does not wait.
                    self.schedule_checkpoint();
                    return Err(rejected(error));
                }
            };
        let transaction = self.store.begin_batch(allowance.allowance())?;
        transaction.write(&rows.writes())?;
        let seal_context = self.seal_context().map_err(rejected)?;
        let bulk_change =
            transaction.write_bulk(batch.bulk_writes(), |table, key, plaintext| {
                seal_context
                    .seal(table, BULK_RECORD_SCHEMA, next_nonce()?, key, plaintext)?
                    .encode()
            })?;
        // The state counts the bulk rows, so it is known only now. If it exceeds a limit, the
        // transaction is dropped and has changed nothing.
        let next = self
            .state_after(batch, &rows, &bulk_change)
            .and_then(|state| self.prepare_state(state, next_nonce()?))
            .map_err(rejected)?;
        transaction.write(&[RedbWrite {
            table: TableId::StateMeta,
            key: STATE_META_KEY,
            value: Some(&next.record),
        }])?;
        let replaced_manifests_left = self.replaced_manifests_left
            && transaction
                .delete_replaced_manifests(next.state_meta.tbs().checkpoint_manifest_sequence)?;
        let charged = transaction.commit(&next.reservation.encode().map_err(rejected)?)?;
        self.install_state(next)?;
        self.replaced_manifests_left = replaced_manifests_left;
        self.retained_manifest_count = retained_manifest_count;
        self.retained_manifest_bytes = retained_manifest_bytes;
        allowance.charge(charged).map_err(indeterminate)?;
        self.finish_operation(allowance)?;
        self.state_directory
            .faults()
            .check(StorageFaultSite::Batch, StorageFaultBoundary::After)
            .map_err(indeterminate)?;
        if let Some(site) = batch.fault_site() {
            self.state_directory
                .faults()
                .check(site, StorageFaultBoundary::After)
                .map_err(indeterminate)?;
        }
        let state = self.state_meta.tbs();
        Ok(CommitReceipt {
            transaction_id: batch.transaction_id(),
            storage_commit_sequence: state.storage_commit_sequence,
            state_generation: state.state_generation,
            logical_database_bytes: state.logical_database_bytes,
            bulk_database_bytes: state.bulk_database_bytes,
            backup_stream_bytes: state.backup_stream_bytes,
            records: rows.records,
            range_deletions: bulk_change.range_deletions,
        })
    }

    pub(super) fn validate_batch_head(
        &self,
        batch: &StorageMutationBatch,
    ) -> Result<(), StorageError> {
        let state = self.state_meta.tbs();
        if batch.expected_storage_commit_sequence() != state.storage_commit_sequence
            || batch.expected_state_generation() != state.state_generation
            || batch.expected_logical_database_bytes() != state.logical_database_bytes
            || batch.expected_bulk_database_bytes() != state.bulk_database_bytes
            || batch.expected_backup_stream_bytes() != state.backup_stream_bytes
        {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }

    /// Returns the number and the bytes of the retained manifests once the manifest of these
    /// rows is one of them, and refuses more than a start could verify.
    fn manifests_retained_with(&self, rows: &PreparedRows) -> Result<(u64, u64), StorageError> {
        let Some(manifest) = &rows.manifest else {
            return Ok((self.retained_manifest_count, self.retained_manifest_bytes));
        };
        let row_bytes = manifest
            .key
            .len()
            .checked_add(manifest.record.len())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(StorageError::Overflow)?;
        let count = self
            .retained_manifest_count
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let bytes = self
            .retained_manifest_bytes
            .checked_add(row_bytes)
            .ok_or(StorageError::Overflow)?;
        if count > MAX_RETAINED_MANIFESTS || bytes > MAX_RETAINED_MANIFEST_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok((count, bytes))
    }

    /// Returns the state that a batch leads to, given what its bulk writes did, and checks it
    /// against the limits.
    fn state_after(
        &self,
        batch: &StorageMutationBatch,
        rows: &PreparedRows,
        bulk_change: &BulkChange,
    ) -> Result<StateMetaTbs, StorageError> {
        let state = *self.state_meta.tbs();
        let (manifest_sequence, latest_manifest_hash) = match &rows.manifest {
            Some(manifest) => (manifest.sequence, manifest.hash),
            None => (state.manifest_sequence, state.latest_manifest_hash),
        };
        let next = StateMetaTbs {
            storage_commit_sequence: state
                .storage_commit_sequence
                .checked_add(1)
                .ok_or(StorageError::Overflow)?,
            manifest_sequence,
            state_generation: batch.resulting_state_generation(),
            logical_database_bytes: batch.resulting_logical_database_bytes(),
            // The rows that are removed were counted when they were stored. They cannot come to
            // more than the total, unless somebody changed them in the file.
            bulk_database_bytes: state
                .bulk_database_bytes
                .saturating_add(bulk_change.stored_bytes)
                .saturating_sub(bulk_change.removed_bytes),
            backup_stream_bytes: batch.resulting_backup_stream_bytes(),
            latest_manifest_hash,
            ..state
        };
        let bulk = StoredBytes::of_bulk_rows(next.bulk_database_bytes);
        self.accounting().require_room(batch.resulting(), bulk)?;
        Ok(next)
    }

    /// Returns what there is and what the limits allow, as the next batch has to know it.
    pub(crate) const fn accounting(&self) -> StorageAccountingLimits {
        let state = self.state_meta.tbs();
        StorageAccountingLimits {
            current_logical_database_bytes: state.logical_database_bytes,
            current_bulk_database_bytes: state.bulk_database_bytes,
            current_backup_stream_bytes: state.backup_stream_bytes,
            database_max_bytes: self.limits.database_max_bytes,
            backup_max_bytes: self.limits.backup_max_bytes,
        }
    }

    pub(super) fn validate_existing_records(
        &self,
        batch: &StorageMutationBatch,
    ) -> Result<(), StorageError> {
        for mutation in batch.mutations() {
            let current = self
                .store
                .read_record(mutation.table(), mutation.key().as_bytes())?;
            match (mutation.before(), current) {
                (None, None) => {}
                (Some(expected), Some(encoded)) => verify_existing(expected, &encoded)?,
                _ => return Err(StorageError::StaleState),
            }
        }
        let next_manifest = self
            .state_meta
            .tbs()
            .manifest_sequence
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        if self
            .store
            .read_record(TableId::IntegrityManifest, &next_manifest.to_be_bytes())?
            .is_some()
        {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }

    /// Seals the tracked rows of a batch and their manifest.
    pub(super) fn prepare_rows(
        &self,
        batch: &StorageMutationBatch,
        mut next_nonce: impl FnMut() -> Result<[u8; 24], StorageError>,
    ) -> Result<PreparedRows, StorageError> {
        let seal_context = self.seal_context()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        let mut integrity_mutations = Vec::new();
        integrity_mutations
            .try_reserve_exact(batch.mutations().len())
            .map_err(|_| StorageError::AllocationFailed)?;
        for mutation in batch.mutations() {
            let (value, record) = if let Some(plaintext) = mutation.plaintext() {
                crate::validate_record_plaintext(
                    mutation.table(),
                    mutation.key(),
                    mutation.record_schema(),
                    plaintext,
                )?;
                let sealed = seal_context.seal(
                    mutation.table(),
                    mutation.record_schema(),
                    next_nonce()?,
                    mutation.key(),
                    plaintext,
                )?;
                let encoded = sealed.encode()?;
                let record = ExistingRecord::new(
                    mutation.record_schema(),
                    sealed.record_id()?,
                    encoded.len(),
                )?;
                (Some(encoded), Some(record))
            } else {
                (None, None)
            };
            integrity_mutations.push(IntegrityRecordMutation::new(
                mutation.table(),
                mutation.key().clone(),
                IntegrityRecordVersion::of(mutation.before()),
                IntegrityRecordVersion::of(record),
            )?);
            values.push(value);
            records.push(CommittedRecord {
                table: mutation.table(),
                key: mutation.key().clone(),
                record,
            });
        }
        let manifest = if integrity_mutations.is_empty() {
            None
        } else {
            Some(self.prepare_manifest(batch, integrity_mutations, next_nonce()?)?)
        };
        Ok(PreparedRows {
            records,
            values,
            manifest,
        })
    }

    /// Seals the manifest that names every tracked row of a batch.
    fn prepare_manifest(
        &self,
        batch: &StorageMutationBatch,
        mutations: Vec<IntegrityRecordMutation>,
        nonce: [u8; 24],
    ) -> Result<PreparedManifest, StorageError> {
        let state = self.state_meta.tbs();
        let sequence = state
            .manifest_sequence
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let manifest = IntegrityManifest::new(IntegrityManifestTbs::new(
            self.header.tbs().database_instance_id,
            sequence,
            state
                .storage_commit_sequence
                .checked_add(1)
                .ok_or(StorageError::Overflow)?,
            state.state_generation,
            batch.resulting_state_generation(),
            state.latest_manifest_hash,
            mutations,
        )?)?;
        let key = sequence.to_be_bytes();
        let record = self
            .seal_context()?
            .seal(
                TableId::IntegrityManifest,
                1,
                nonce,
                &StoredKey::new(key.to_vec())?,
                &manifest.encode()?,
            )?
            .encode()?;
        Ok(PreparedManifest {
            sequence,
            hash: manifest.manifest_hash(),
            key,
            record,
        })
    }

    /// Seals the record of the next StateMeta and prepares the control record of its step.
    pub(super) fn prepare_state(
        &self,
        next: StateMetaTbs,
        nonce: [u8; 24],
    ) -> Result<PreparedState, StorageError> {
        let state_meta =
            StateMeta::authenticate(next, self.header.complete_hash()?, &self.integrity_keys)?;
        let sealed = self.seal_context()?.seal(
            TableId::StateMeta,
            1,
            nonce,
            &StoredKey::new(STATE_META_KEY.to_vec())?,
            &state_meta.encode()?,
        )?;
        let record_id = sealed.record_id()?;
        let reservation = self.control_record(
            &state_meta,
            record_id,
            self.reservation.tbs().nonces_reserved,
        )?;
        Ok(PreparedState {
            state_meta,
            record: sealed.encode()?,
            record_id,
            reservation,
        })
    }

    /// Takes over a state once the transaction that stored it is durable.
    pub(super) fn install_state(
        &mut self,
        state: PreparedState,
    ) -> Result<(), EngineCommitFailure> {
        self.state_meta = state.state_meta;
        self.state_meta_record_id = state.record_id;
        self.finish_step(state.reservation)
    }
}
