//! The check of the integrity checkpoint: undoing the manifests behind it leads from the rows that
//! are there to the number and the digest that it holds.

use std::sync::atomic::Ordering;

use agenc_relay_crypto::StorageDigest;

use super::StorageEngine;
use super::limits::{MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS, MAX_STORAGE_BYTES};
use super::steps::EngineCommitFailure;
use crate::redb_store::RecoveryScratch;
use crate::scratch::ScratchUsage;
use crate::{
    IntegrityCheckpoint, IntegrityManifest, SealedRecord, StorageError, StoredKey, TableId,
};

/// The read-only half of the ledger verification: what the control chain proves without any
/// scratch, and which manifests the record-set reconstruction has to reverse.
struct LedgerChain {
    tracked_record_count: u64,
    tracked_state_digest: StorageDigest,
    replay: Option<std::ops::RangeInclusive<u64>>,
}

/// One tracked-state reconstruction from the current records back to a cut, with the metered
/// scratch that produced it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TrackedStateReconstruction {
    pub(super) record_count: u64,
    pub(super) digest: StorageDigest,
    scratch: ScratchUsage,
}

pub(super) fn tracked_commitment_tuple(
    table: TableId,
    stored_key: &StoredKey,
    record_schema: u32,
    sealed_record_id: StorageDigest,
) -> Result<Vec<u8>, StorageError> {
    let mut encoded = Vec::new();
    let capacity = 42_usize
        .checked_add(stored_key.as_bytes().len())
        .ok_or(StorageError::Overflow)?;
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

/// Classifies a failure of the verification that a start has put off. A resource refusal is a
/// determinate rejection: the scratch was refused its admission or its allowance, or it failed,
/// and the caller may retry once the resource is back. Anything else means that the rows are not
/// the ones that the ledger names, a state this owner cannot vouch for, and closes it.
pub(super) fn verification_failure(error: StorageError) -> EngineCommitFailure {
    match error {
        StorageError::AllocationFailed
        | StorageError::AllowanceRefused(_)
        | StorageError::UnboundedRegion(_)
        | StorageError::FilesystemRejected(_)
        | StorageError::DatabaseRejected
        | StorageError::QueueFull
        | StorageError::Unavailable => EngineCommitFailure::Rejected(error),
        StorageError::InvalidEncoding
        | StorageError::UnsupportedVersion
        | StorageError::LimitExceeded
        | StorageError::Overflow
        | StorageError::AuthenticationFailed
        | StorageError::StaleState
        | StorageError::WriterLocked
        | StorageError::DatabaseNotClosed
        | StorageError::ResumeMismatch => EngineCommitFailure::Indeterminate,
    }
}

impl StorageEngine {
    #[cfg(test)]
    pub(super) fn verify_integrity_ledger(&self) -> Result<(), StorageError> {
        self.verify_integrity_ledger_metered().map(|_usage| ())
    }

    /// Whether the scratch half of the startup verification is still owed.
    pub(crate) fn verification_is_deferred(&self) -> bool {
        self.verification_deferred.load(Ordering::Acquire)
    }

    /// Pays a deferred startup verification before a durable write is accepted: the bounded
    /// ledger reconstruction and the complete reference validation, exactly what the open would
    /// have run. While the filesystem still cannot admit the scratch this refuses with the same
    /// capacity rejection the write itself would get; a verification that fails is the fatal
    /// ledger mismatch it would have been at startup. Nothing is ever written on unverified
    /// state and nothing is skipped.
    pub(super) fn ensure_verified(&self) -> Result<(), StorageError> {
        if !self.verification_is_deferred() {
            return Ok(());
        }
        let _ledger = self.verify_integrity_ledger_metered()?;
        let _references = self.verify_references()?;
        self.verification_deferred.store(false, Ordering::Release);
        Ok(())
    }

    /// Verifies the whole database, also when an ordinary start would put a part of that off
    /// for want of disk space.
    pub(crate) fn verify_completely(&self) -> Result<(), StorageError> {
        self.startup_scan()?;
        self.ensure_verified()
    }

    /// Verifies the complete ledger: the control chain, then the tracked record set
    /// reconstructed in bounded scratch back to the checkpoint cut. Reports the metered scratch
    /// that the reconstruction used.
    pub(super) fn verify_integrity_ledger_metered(&self) -> Result<ScratchUsage, StorageError> {
        let chain = self.verify_integrity_chain()?;
        let reconstruction = self.reconstruct_tracked_state(chain.replay)?;
        if (reconstruction.record_count, reconstruction.digest)
            != (chain.tracked_record_count, chain.tracked_state_digest)
        {
            return Err(StorageError::StaleState);
        }
        Ok(reconstruction.scratch)
    }

    /// Rebuilds the tracked record set in bounded scratch: every current tracked row in
    /// admitted slices, then every manifest of `replay` reversed newest first, then the
    /// canonical count and digest. The scratch is removed before this returns; nothing of it
    /// is trusted afterwards except the count, the digest and the metered usage.
    pub(super) fn reconstruct_tracked_state(
        &self,
        replay: Option<std::ops::RangeInclusive<u64>>,
    ) -> Result<TrackedStateReconstruction, StorageError> {
        let gate = self.scratch_gate();
        let mut scratch = RecoveryScratch::create(self.state_directory.scratch_location()?, &gate)?;
        self.index_current_tracked_records(&mut scratch)?;
        if let Some(replay) = replay {
            let mut reversal = scratch.begin_reversal();
            for sequence in replay.rev() {
                reversal.undo(&self.read_manifest(sequence)?)?;
            }
            reversal.finish()?;
        }
        let (record_count, digest) = scratch.digest()?;
        Ok(TrackedStateReconstruction {
            record_count,
            digest,
            scratch: scratch.close(),
        })
    }

    /// Indexes every current tracked row: table by table in canonical order, published in
    /// bounded slices as the writer fills.
    fn index_current_tracked_records(
        &self,
        scratch: &mut RecoveryScratch<'_>,
    ) -> Result<(), StorageError> {
        let mut writer = scratch.begin_current();
        for table in TableId::ALL {
            if !table.is_integrity_tracked() {
                continue;
            }
            self.store
                .visit_table(table, MAX_STORAGE_BYTES, |key, encoded| {
                    let stored_key = StoredKey::new(key.to_vec())?;
                    let sealed = SealedRecord::decode(encoded)?;
                    writer.insert_current(
                        table,
                        &stored_key,
                        sealed.record_schema(),
                        sealed.record_id()?,
                    )
                })?;
        }
        writer.finish()
    }

    fn verify_integrity_chain(&self) -> Result<LedgerChain, StorageError> {
        let state = self.state_meta.tbs();
        let checkpoint_key =
            StoredKey::new(state.checkpoint_manifest_sequence.to_be_bytes().to_vec())?;
        let checkpoint_encoded = self
            .store
            .read_record(TableId::IntegrityCheckpoint, checkpoint_key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let checkpoint_sealed = SealedRecord::decode(&checkpoint_encoded)?;
        let checkpoint_plaintext = checkpoint_sealed.open(
            &self.master_key,
            self.binding,
            TableId::IntegrityCheckpoint,
            1,
            self.header.tbs().storage_key_generation,
            &checkpoint_key,
        )?;
        let checkpoint =
            IntegrityCheckpoint::decode(checkpoint_plaintext.expose_for_storage_codec())?;
        if (
            checkpoint.checkpoint_hash(),
            checkpoint.tbs().cut_manifest_sequence,
            checkpoint.tbs().cut_manifest_sequence > state.manifest_sequence,
            checkpoint.tbs().installation_manifest_sequence > state.manifest_sequence,
        ) != (
            state.checkpoint_hash,
            state.checkpoint_manifest_sequence,
            false,
            false,
        ) {
            return Err(StorageError::StaleState);
        }
        let zero = StorageDigest::from_bytes([0_u8; 32]);
        let genesis = (
            checkpoint.tbs().cut_manifest_sequence,
            checkpoint.tbs().installation_manifest_sequence,
            checkpoint.tbs().cut_storage_commit_sequence,
            checkpoint.tbs().installation_storage_commit_sequence,
        ) == (0, 0, 0, 0);
        if genesis {
            if (
                checkpoint.tbs().previous_checkpoint_hash,
                checkpoint.tbs().cut_manifest_hash,
            ) != (zero, zero)
            {
                return Err(StorageError::StaleState);
            }
        } else if (
            checkpoint.tbs().cut_manifest_sequence == 0,
            checkpoint.tbs().installation_storage_commit_sequence == 0,
            checkpoint.tbs().previous_checkpoint_hash == zero,
        ) != (false, false, false)
        {
            return Err(StorageError::StaleState);
        }
        let mut checkpoint_count = 0_u64;
        self.store.visit_table(
            TableId::IntegrityCheckpoint,
            MAX_STORAGE_BYTES,
            |_key, _value| {
                checkpoint_count = checkpoint_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
                if checkpoint_count > 2 {
                    return Err(StorageError::LimitExceeded);
                }
                Ok(())
            },
        )?;
        let expected_manifest_count = state
            .manifest_sequence
            .checked_sub(state.checkpoint_manifest_sequence)
            .ok_or(StorageError::StaleState)?;
        if expected_manifest_count > MAX_RETAINED_MANIFESTS {
            return Err(StorageError::LimitExceeded);
        }
        let (actual_manifest_count, _) = self.store.manifest_usage(
            state.checkpoint_manifest_sequence,
            MAX_RETAINED_MANIFEST_BYTES,
        )?;
        if actual_manifest_count != expected_manifest_count {
            return Err(StorageError::StaleState);
        }
        let mut previous_hash = checkpoint.tbs().cut_manifest_hash;
        let mut last_state_generation = checkpoint.tbs().cut_state_generation;
        // Commit numbers grow, but not by one: a batch of bulk writes alone has a number and no
        // manifest.
        let mut last_commit = checkpoint.tbs().cut_storage_commit_sequence;
        let cut = state.checkpoint_manifest_sequence;
        for sequence in cut..=state.manifest_sequence {
            if sequence > cut {
                let manifest = self.read_manifest(sequence)?;
                let fields = manifest.tbs();
                let advance = fields
                    .resulting_state_generation
                    .checked_sub(fields.previous_state_generation);
                if fields.database_instance_id != self.header.tbs().database_instance_id
                    || fields.manifest_sequence != sequence
                    || fields.previous_manifest_hash != previous_hash
                    || fields.previous_state_generation != last_state_generation
                    || fields.storage_commit_sequence <= last_commit
                    || !matches!(advance, Some(0 | 1))
                {
                    return Err(StorageError::StaleState);
                }
                previous_hash = manifest.manifest_hash();
                last_state_generation = fields.resulting_state_generation;
                last_commit = fields.storage_commit_sequence;
            }
            // The checkpoint was installed by a commit of its own, after this manifest.
            if sequence == checkpoint.tbs().installation_manifest_sequence && !genesis {
                let installation = checkpoint.tbs().installation_storage_commit_sequence;
                if installation <= last_commit {
                    return Err(StorageError::StaleState);
                }
                last_commit = installation;
            }
        }
        if (previous_hash, last_state_generation)
            != (state.latest_manifest_hash, state.state_generation)
            || last_commit > state.storage_commit_sequence
        {
            return Err(StorageError::StaleState);
        }
        let first_manifest = cut.checked_add(1).ok_or(StorageError::Overflow)?;
        Ok(LedgerChain {
            tracked_record_count: checkpoint.tbs().tracked_record_count,
            tracked_state_digest: checkpoint.tbs().tracked_state_digest,
            replay: (expected_manifest_count > 0)
                .then_some(first_manifest..=state.manifest_sequence),
        })
    }

    pub(super) fn read_manifest(&self, sequence: u64) -> Result<IntegrityManifest, StorageError> {
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let encoded = self
            .store
            .read_record(TableId::IntegrityManifest, key.as_bytes())?
            .ok_or(StorageError::InvalidEncoding)?;
        let sealed = SealedRecord::decode(&encoded)?;
        let plaintext = sealed.open(
            &self.master_key,
            self.binding,
            TableId::IntegrityManifest,
            1,
            self.header.tbs().storage_key_generation,
            &key,
        )?;
        IntegrityManifest::decode(plaintext.expose_for_storage_codec())
    }
}
