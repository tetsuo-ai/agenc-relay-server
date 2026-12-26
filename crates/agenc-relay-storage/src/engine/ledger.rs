//! The check of the integrity checkpoint: undoing the manifests behind it leads from the rows that
//! are there to the number and the digest that it holds.

use agenc_relay_crypto::StorageDigest;

use super::StorageEngine;
use super::limits::{MAX_RETAINED_MANIFEST_BYTES, MAX_RETAINED_MANIFESTS, MAX_STORAGE_BYTES};
use super::steps::EngineCommitFailure;
use crate::redb_store::RecoveryScratch;
use crate::{
    IntegrityCheckpoint, IntegrityManifest, SealedRecord, StorageError, StoredKey, TableId,
};

/// What the checkpoint says about the tracked rows, and the manifests that have to be undone to get
/// there.
struct LedgerChain {
    tracked_rows: (u64, StorageDigest),
    replay: std::ops::RangeInclusive<u64>,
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

/// Sorts a failure of the verification that a start has put off. If the scratch files got no room,
/// the change is refused, and the next one tries again. Any other failure means that the rows are
/// not the ones that the ledger names, and ends the owner.
pub(super) fn verification_failure(error: StorageError) -> EngineCommitFailure {
    match error {
        StorageError::AllocationFailed
        | StorageError::GrowthRefused
        | StorageError::FilesystemRejected(_)
        | StorageError::DatabaseRejected
        | StorageError::Unavailable => EngineCommitFailure::Rejected(error),
        _ => EngineCommitFailure::Indeterminate,
    }
}

impl StorageEngine {
    /// Reports whether a start had too little room on the disk for a part of its checks.
    pub(crate) fn verification_is_deferred(&self) -> bool {
        self.verification_deferred.get()
    }

    /// Makes up for the checks that the start has left out. Every change comes here first, so
    /// nothing is stored in a database that has not been checked completely. As long as there is
    /// too little room, the change is refused.
    pub(super) fn ensure_verified(&self) -> Result<(), StorageError> {
        if !self.verification_is_deferred() {
            return Ok(());
        }
        self.verify_integrity_ledger()?;
        self.verify_references()?;
        self.verification_deferred.set(false);
        Ok(())
    }

    /// Verifies the whole database, also when an ordinary start would put a part of that off
    /// for want of disk space.
    pub(crate) fn verify_completely(&self) -> Result<(), StorageError> {
        self.startup_scan()?;
        self.ensure_verified()
    }

    /// Checks that the manifests follow each other up to the present state, and that they lead from
    /// the checkpoint to the rows that are there.
    pub(super) fn verify_integrity_ledger(&self) -> Result<(), StorageError> {
        let chain = self.verify_integrity_chain()?;
        if self.tracked_rows_before(chain.replay)? == chain.tracked_rows {
            Ok(())
        } else {
            Err(StorageError::StaleState)
        }
    }

    /// Returns the number and the digest of the tracked rows as they were before these manifests.
    pub(super) fn tracked_rows_before(
        &self,
        manifests: std::ops::RangeInclusive<u64>,
    ) -> Result<(u64, StorageDigest), StorageError> {
        let require_room = || self.require_room();
        let mut scratch =
            RecoveryScratch::create(self.state_directory.scratch_location()?, &require_room)?;
        self.index_current_tracked_records(&mut scratch)?;
        let mut reversal = scratch.begin_reversal();
        for sequence in manifests.rev() {
            reversal.undo(&self.read_manifest(sequence)?)?;
        }
        reversal.finish()?;
        scratch.digest()
    }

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
            tracked_rows: (
                checkpoint.tbs().tracked_record_count,
                checkpoint.tbs().tracked_state_digest,
            ),
            replay: first_manifest..=state.manifest_sequence,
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
