//! Integrity checkpoints: the number and the digest of all tracked rows at one state, the cut.
//!
//! Every batch that changes tracked rows leaves a manifest. A start undoes the manifests behind
//! the last checkpoint and compares the rows with it, so a checkpoint bounds both the manifests
//! that are kept and the time that a start takes. It is made in two parts:
//!
//! 1. The scan reads the tracked rows of the cut in one redb snapshot, opens each of them and
//!    hashes them, one bounded slice at a time. The storage owner serves everything else between
//!    two slices. A batch that is stored meanwhile changes rows, but not the snapshot.
//! 2. The installation stores the checkpoint and the state that names it in one transaction, as
//!    fast as a small batch whatever the size of the database. It advances the head like a batch,
//!    so whoever submits batches asks for it when none of them is on its way.
//!
//! The installation replaces the manifests up to the cut. From then on they count against no limit,
//! and a start and a backup pass over them. The installation deletes the first of them, and every
//! batch behind it deletes some more.

use agenc_relay_crypto::{
    DatabaseBinding, StorageDigest, StorageMasterKey, TrackedStateHasher, tracked_record_commitment,
};

use super::{
    CheckpointOutcome, CheckpointReceipt, EngineCommitFailure, MAX_STORAGE_BYTES,
    MIN_CHECKPOINT_MANIFESTS, PreparedState, STATE_META_KEY, StorageEngine, backup_charge,
    indeterminate, meta_records_charge, rejected, row_charges, tracked_commitment_tuple,
    verification_failure,
};
use crate::bounded::OperationAllowance;
use crate::redb_store::{RedbWrite, SnapshotScan};
use crate::{
    IntegrityCheckpoint, IntegrityCheckpointTbs, SealedRecord, StateMetaTbs, StorageError,
    StorageFaultBoundary, StorageFaultSite, StoredKey, TableId, logical_record_charge,
};

/// Rows and bytes of one slice of the scan. A request waits for one slice at the most, which takes
/// a few milliseconds.
const SLICE_ROWS: usize = 1_024;
const SLICE_BYTES: usize = 1_048_576;
/// A checkpoint starts with this many manifests, or bytes of them, at the latest, whatever the
/// configuration says. The batches that are stored beside it add to them and must not reach the
/// hard limits.
const MAX_DUE_MANIFESTS: u64 = 750_000;
const MAX_DUE_MANIFEST_BYTES: u64 = 3_221_225_472;
/// What gathers after a refused checkpoint before the next one starts, so that an error that stays
/// does not cost one scan after the other. A batch that is refused at a hard limit ends this pause.
const RETRY_MANIFESTS: u64 = MIN_CHECKPOINT_MANIFESTS;
const RETRY_MANIFEST_BYTES: u64 = 268_435_456;

/// A checkpoint between its cut and its installation.
pub(super) struct CheckpointJob {
    cut: CheckpointCut,
    stage: CheckpointStage,
}

/// The state that a checkpoint covers, with the manifests that it replaces.
#[derive(Clone, Copy)]
struct CheckpointCut {
    state: StateMetaTbs,
    manifest_count: u64,
    manifest_bytes: u64,
}

enum CheckpointStage {
    Scanning(Box<CheckpointScan>),
    /// The scan has ended, with an error or with what it found.
    Scanned(Result<TrackedRows, StorageError>),
}

/// What a checkpoint says about the tracked rows.
#[derive(Clone, Copy)]
struct TrackedRows {
    count: u64,
    digest: StorageDigest,
}

struct CheckpointScan {
    rows: SnapshotScan,
    slice_rows: usize,
    hasher: TrackedStateHasher,
    /// What the rows count against the database limit, as far as they are read.
    charge: u64,
    /// What all of them have to count, by the state of the cut.
    expected_charge: u64,
}

struct PreparedCheckpoint {
    key: [u8; 8],
    record: Vec<u8>,
    next: PreparedState,
}

impl StorageEngine {
    /// Reports whether so many manifests have gathered that the next checkpoint should start.
    pub(crate) fn checkpoint_due(&self) -> bool {
        let (count, bytes) = self.checkpoint_due_at;
        self.checkpoint_job.is_none()
            && (self.retained_manifest_count >= count || self.retained_manifest_bytes >= bytes)
    }

    /// Lets the next checkpoint start as soon as the configured number of manifests is there.
    pub(super) fn schedule_checkpoint(&mut self) {
        self.checkpoint_due_at = (self.due_manifests(), self.due_manifest_bytes());
    }

    fn due_manifests(&self) -> u64 {
        self.state_directory
            .faults()
            .checkpoint_manifests()
            .unwrap_or(self.limits.integrity_checkpoint_manifests)
            .min(MAX_DUE_MANIFESTS)
    }

    /// Manifests count against the limit of the database. If they had much of it, a full database
    /// would refuse new rows although a checkpoint would make room for them.
    fn due_manifest_bytes(&self) -> u64 {
        (self.limits.database_max_bytes / 64).min(MAX_DUE_MANIFEST_BYTES)
    }

    /// Reports whether a manifest has been stored since the cut of the last checkpoint.
    pub(crate) fn checkpoint_cut_would_advance(&self) -> bool {
        let state = self.state_meta.tbs();
        state.manifest_sequence != state.checkpoint_manifest_sequence
    }

    /// Reports whether the rows of a checkpoint are being read.
    pub(crate) fn checkpoint_is_scanning(&self) -> bool {
        self.checkpoint_job
            .as_ref()
            .is_some_and(|job| matches!(job.stage, CheckpointStage::Scanning(_)))
    }

    /// Reports whether the scan of a checkpoint has ended, so that it can be installed.
    pub(crate) fn checkpoint_is_scanned(&self) -> bool {
        self.checkpoint_job
            .as_ref()
            .is_some_and(|job| matches!(job.stage, CheckpointStage::Scanned(_)))
    }

    /// Starts the scan of a checkpoint for the present state, in place of any other. A scan that
    /// cannot start has ended with an error.
    pub(crate) fn start_checkpoint(&mut self) {
        let cut = CheckpointCut {
            state: *self.state_meta.tbs(),
            manifest_count: self.retained_manifest_count,
            manifest_bytes: self.retained_manifest_bytes,
        };
        let stage = match self.begin_scan() {
            Ok(scan) => CheckpointStage::Scanning(Box::new(scan)),
            Err(error) => CheckpointStage::Scanned(Err(error)),
        };
        self.checkpoint_job = Some(CheckpointJob { cut, stage });
        self.publish_runtime_facts();
    }

    fn begin_scan(&self) -> Result<CheckpointScan, StorageError> {
        Ok(CheckpointScan {
            rows: self
                .store
                .snapshot_scan(self.state_meta.tbs().checkpoint_manifest_sequence)?,
            slice_rows: SLICE_ROWS,
            hasher: TrackedStateHasher::new(),
            charge: 0,
            expected_charge: self.tracked_rows_charge()?,
        })
    }

    /// Returns what the tracked rows count against the database limit, by the authenticated state:
    /// what the control records, the control rows and the manifests leave of the whole.
    fn tracked_rows_charge(&self) -> Result<u64, StorageError> {
        let mut rows = self.retained_manifest_count;
        let mut bytes = self.retained_manifest_bytes;
        for table in [
            TableId::KeyCheck,
            TableId::StateMeta,
            TableId::IntegrityCheckpoint,
        ] {
            let usage = self.store.table_usage(table, MAX_STORAGE_BYTES)?;
            rows = rows.checked_add(usage.0).ok_or(StorageError::Overflow)?;
            bytes = bytes.checked_add(usage.1).ok_or(StorageError::Overflow)?;
        }
        let (control_rows, _) = row_charges(rows, bytes)?;
        self.state_meta
            .tbs()
            .logical_database_bytes
            .checked_sub(meta_records_charge()?)
            .and_then(|charge| charge.checked_sub(control_rows))
            .ok_or(StorageError::StaleState)
    }

    /// Reads one slice of the rows of a checkpoint.
    pub(crate) fn service_checkpoint(&mut self) {
        let faults = self.state_directory.faults();
        let key_generation = self.header.tbs().storage_key_generation;
        let Some(job) = &mut self.checkpoint_job else {
            return;
        };
        let CheckpointStage::Scanning(scan) = &mut job.stage else {
            return;
        };
        if faults.holds_checkpoint_scan() {
            return;
        }
        let scanned = faults.run(StorageFaultSite::CheckpointScan, || {
            scan.read_slice(&self.master_key, self.binding, key_generation)
        });
        if let Some(scanned) = scanned.transpose() {
            job.stage = CheckpointStage::Scanned(scanned);
            self.publish_runtime_facts();
        }
    }

    /// Gives a checkpoint up that is not installed yet.
    pub(crate) fn abandon_checkpoint(&mut self) {
        self.checkpoint_job = None;
        self.publish_runtime_facts();
    }

    /// Installs a checkpoint for the present state, unless the last one covers it.
    pub(crate) fn checkpoint_now(&mut self) -> Result<(), StorageError> {
        if !self.checkpoint_cut_would_advance() {
            return Ok(());
        }
        self.start_checkpoint();
        while self.checkpoint_is_scanning() {
            self.service_checkpoint();
        }
        match self.install_checkpoint() {
            CheckpointOutcome::NotNeeded | CheckpointOutcome::Installed(_) => Ok(()),
            CheckpointOutcome::Rejected(error) => Err(error),
            CheckpointOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
    }

    /// Installs the checkpoint whose scan has ended, or gives it up with the error that refuses it.
    ///
    /// Nonces that were drawn for a refused installation are used up, as after a refused batch.
    pub(crate) fn install_checkpoint(&mut self) -> CheckpointOutcome {
        let installed = match self.checkpoint_job.take() {
            Some(CheckpointJob {
                cut,
                stage: CheckpointStage::Scanned(rows),
            }) => rows
                .map_err(rejected)
                .and_then(|rows| self.install_scanned_checkpoint(cut, rows)),
            _ => Err(rejected(StorageError::StaleState)),
        };
        let outcome = match installed {
            Ok(receipt) => {
                self.schedule_checkpoint();
                CheckpointOutcome::Installed(receipt)
            }
            Err(EngineCommitFailure::Rejected(error)) => {
                self.postpone_checkpoint();
                CheckpointOutcome::Rejected(error)
            }
            Err(EngineCommitFailure::Indeterminate) => {
                self.runtime_limits.poison_checkpoint();
                CheckpointOutcome::Indeterminate
            }
        };
        self.publish_runtime_facts();
        self.runtime_limits.finish_checkpoint();
        outcome
    }

    /// Lets some more manifests gather before the next checkpoint starts.
    fn postpone_checkpoint(&mut self) {
        self.checkpoint_due_at = (
            self.retained_manifest_count
                .saturating_add(self.due_manifests().min(RETRY_MANIFESTS)),
            self.retained_manifest_bytes
                .saturating_add(RETRY_MANIFEST_BYTES),
        );
    }

    fn install_scanned_checkpoint(
        &mut self,
        cut: CheckpointCut,
        rows: TrackedRows,
    ) -> Result<CheckpointReceipt, EngineCommitFailure> {
        self.runtime_limits.begin_checkpoint().map_err(rejected)?;
        let faults = self.state_directory.faults();
        faults
            .check(
                StorageFaultSite::CheckpointInstall,
                StorageFaultBoundary::Before,
            )
            .map_err(rejected)?;
        self.verify_checkpoint_cut(&cut.state).map_err(rejected)?;
        self.ensure_verified().map_err(verification_failure)?;
        let _capacity = self
            .state_directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .map_err(rejected)?;
        let mut allowance = self.operation_allowance(2).map_err(rejected)?;
        let nonces = self
            .draw_nonces(2, &mut allowance)?
            .try_into()
            .map_err(|_| rejected(StorageError::InvalidEncoding))?;
        let installation = *self.state_meta.tbs();
        let prepared = self
            .prepare_checkpoint(cut, rows, nonces)
            .map_err(rejected)?;
        self.commit_checkpoint(cut, prepared, allowance)?;
        faults
            .check(
                StorageFaultSite::CheckpointInstall,
                StorageFaultBoundary::After,
            )
            .map_err(indeterminate)?;
        let state = self.state_meta.tbs();
        Ok(CheckpointReceipt {
            cut_manifest_sequence: cut.state.manifest_sequence,
            installation_manifest_sequence: installation.manifest_sequence,
            storage_commit_sequence: state.storage_commit_sequence,
            state_generation: state.state_generation,
            logical_database_bytes: state.logical_database_bytes,
            backup_stream_bytes: state.backup_stream_bytes,
            rollback_guard_hash: self.guard.complete_hash().map_err(indeterminate)?,
        })
    }

    /// Checks that no other checkpoint was installed since the cut, and that the cut is part of the
    /// chain of manifests. The record of a checkpoint cannot name a cut that is newer than the
    /// present state.
    fn verify_checkpoint_cut(&self, cut: &StateMetaTbs) -> Result<(), StorageError> {
        let state = self.state_meta.tbs();
        if cut.checkpoint_manifest_sequence != state.checkpoint_manifest_sequence
            || cut.checkpoint_hash != state.checkpoint_hash
        {
            return Err(StorageError::StaleState);
        }
        let manifest = self.read_manifest(cut.manifest_sequence)?;
        if manifest.manifest_hash() == cut.latest_manifest_hash {
            Ok(())
        } else {
            Err(StorageError::StaleState)
        }
    }

    fn prepare_checkpoint(
        &self,
        cut: CheckpointCut,
        rows: TrackedRows,
        nonces: [[u8; 24]; 2],
    ) -> Result<PreparedCheckpoint, StorageError> {
        let [checkpoint_nonce, state_meta_nonce] = nonces;
        let installation = *self.state_meta.tbs();
        let checkpoint = IntegrityCheckpoint::new(IntegrityCheckpointTbs {
            database_instance_id: self.header.tbs().database_instance_id,
            cut_storage_commit_sequence: cut.state.storage_commit_sequence,
            cut_manifest_sequence: cut.state.manifest_sequence,
            cut_state_generation: cut.state.state_generation,
            cut_manifest_hash: cut.state.latest_manifest_hash,
            tracked_record_count: rows.count,
            tracked_state_digest: rows.digest,
            previous_checkpoint_hash: cut.state.checkpoint_hash,
            installation_storage_commit_sequence: installation
                .storage_commit_sequence
                .checked_add(1)
                .ok_or(StorageError::Overflow)?,
            installation_manifest_sequence: installation.manifest_sequence,
        })?;
        let key = cut.state.manifest_sequence.to_be_bytes();
        let record = self
            .seal_context()?
            .seal(
                TableId::IntegrityCheckpoint,
                1,
                checkpoint_nonce,
                &StoredKey::new(key.to_vec())?,
                &checkpoint.encode()?,
            )?
            .encode()?;
        let next = self.prepare_state(
            StateMetaTbs {
                storage_commit_sequence: checkpoint.tbs().installation_storage_commit_sequence,
                checkpoint_manifest_sequence: cut.state.manifest_sequence,
                checkpoint_hash: checkpoint.checkpoint_hash(),
                ..self.state_with_sums_after(cut, record.len())?
            },
            state_meta_nonce,
        )?;
        Ok(PreparedCheckpoint { key, record, next })
    }

    /// Returns the state with the byte sums that it has with a checkpoint record of this size in
    /// the place of the manifests up to the cut and of all checkpoints but the last.
    fn state_with_sums_after(
        &self,
        cut: CheckpointCut,
        checkpoint_record_bytes: usize,
    ) -> Result<StateMetaTbs, StorageError> {
        let state = self.state_meta.tbs();
        let last_checkpoint = state.checkpoint_manifest_sequence.to_be_bytes();
        let mut rows = cut.manifest_count;
        let mut bytes = cut.manifest_bytes;
        self.store.visit_table(
            TableId::IntegrityCheckpoint,
            MAX_STORAGE_BYTES,
            |key, record| {
                if key != last_checkpoint {
                    rows = rows.checked_add(1).ok_or(StorageError::Overflow)?;
                    bytes = u64::try_from(key.len().saturating_add(record.len()))
                        .ok()
                        .and_then(|row| bytes.checked_add(row))
                        .ok_or(StorageError::Overflow)?;
                }
                Ok(())
            },
        )?;
        let (replaced, replaced_backup) = row_charges(rows, bytes)?;
        let stored = logical_record_charge(last_checkpoint.len(), checkpoint_record_bytes)?;
        let stored_backup = backup_charge(stored)?;
        Ok(StateMetaTbs {
            logical_database_bytes: state
                .logical_database_bytes
                .checked_add(stored)
                .and_then(|bytes| bytes.checked_sub(replaced))
                .ok_or(StorageError::Overflow)?,
            backup_stream_bytes: state
                .backup_stream_bytes
                .checked_add(stored_backup)
                .and_then(|bytes| bytes.checked_sub(replaced_backup))
                .ok_or(StorageError::Overflow)?,
            ..*state
        })
    }

    fn commit_checkpoint(
        &mut self,
        cut: CheckpointCut,
        checkpoint: PreparedCheckpoint,
        mut allowance: OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        let faults = self.state_directory.faults();
        let previous_key = self
            .state_meta
            .tbs()
            .checkpoint_manifest_sequence
            .to_be_bytes();
        let next = checkpoint.next;
        faults
            .check(
                StorageFaultSite::CheckpointPrune,
                StorageFaultBoundary::Before,
            )
            .map_err(rejected)?;
        let transaction = self.store.begin_batch(allowance.allowance())?;
        transaction.write_checkpoint(&checkpoint.key, &checkpoint.record, &previous_key)?;
        let replaced_manifests_left =
            transaction.delete_replaced_manifests(cut.state.manifest_sequence)?;
        transaction.write(&[RedbWrite {
            table: TableId::StateMeta,
            key: STATE_META_KEY,
            value: Some(&next.record),
        }])?;
        let charged = transaction.commit(&next.step.reservation.encode().map_err(rejected)?)?;
        faults
            .check(
                StorageFaultSite::CheckpointPrune,
                StorageFaultBoundary::After,
            )
            .map_err(indeterminate)?;
        self.install_state(next)?;
        self.replaced_manifests_left = replaced_manifests_left;
        self.retained_manifest_count = self
            .retained_manifest_count
            .checked_sub(cut.manifest_count)
            .ok_or(EngineCommitFailure::Indeterminate)?;
        self.retained_manifest_bytes = self
            .retained_manifest_bytes
            .checked_sub(cut.manifest_bytes)
            .ok_or(EngineCommitFailure::Indeterminate)?;
        allowance.charge(charged).map_err(indeterminate)?;
        self.finish_operation(allowance)
    }
}

#[cfg(test)]
impl StorageEngine {
    /// Makes a checkpoint due without ten thousand batches.
    pub(crate) fn mark_checkpoint_due(&mut self) {
        self.checkpoint_due_at = (1, 1);
    }

    /// Shrinks the slices of the running scan, so that a few rows take several of them.
    pub(crate) fn set_checkpoint_slice_rows(&mut self, rows: usize) -> Result<(), StorageError> {
        match &mut self.checkpoint_job {
            Some(CheckpointJob {
                stage: CheckpointStage::Scanning(scan),
                ..
            }) => {
                scan.slice_rows = rows;
                Ok(())
            }
            _ => Err(StorageError::StaleState),
        }
    }
}

impl CheckpointScan {
    /// Opens and hashes the next slice of the rows. Returns what the scan found once there are no
    /// more.
    fn read_slice(
        &mut self,
        master_key: &StorageMasterKey,
        binding: DatabaseBinding,
        key_generation: u32,
    ) -> Result<Option<TrackedRows>, StorageError> {
        let slice = self.rows.next_tracked_slice(self.slice_rows, SLICE_BYTES)?;
        for (table, key, encoded) in slice.rows {
            let key = StoredKey::new(key)?;
            let sealed = SealedRecord::decode(&encoded)?;
            let schema = sealed.record_schema();
            let plaintext =
                sealed.open(master_key, binding, table, schema, key_generation, &key)?;
            crate::validate_record_plaintext(
                table,
                &key,
                schema,
                plaintext.expose_for_storage_codec(),
            )?;
            let tuple = tracked_commitment_tuple(table, &key, schema, sealed.record_id()?)?;
            self.hasher.update(tracked_record_commitment(&tuple)?)?;
            self.charge = self
                .charge
                .checked_add(logical_record_charge(key.as_bytes().len(), encoded.len())?)
                .ok_or(StorageError::Overflow)?;
        }
        if !slice.complete {
            return Ok(None);
        }
        if self.charge != self.expected_charge {
            return Err(StorageError::StaleState);
        }
        let (count, digest) = std::mem::take(&mut self.hasher).finalize();
        Ok(Some(TrackedRows { count, digest }))
    }
}
