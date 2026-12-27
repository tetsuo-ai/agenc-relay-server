//! The check of the integrity checkpoint: undoing the manifests behind it leads from the rows that
//! are there to the number and the digest that it holds.

use agenc_relay_crypto::StorageDigest;

use super::StorageEngine;
use super::limits::MAX_STORAGE_BYTES;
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
        let cut = state.checkpoint_manifest_sequence;
        let key = StoredKey::new(cut.to_be_bytes().to_vec())?;
        let plaintext = self.open_needed_row(TableId::IntegrityCheckpoint, &key)?;
        let checkpoint = IntegrityCheckpoint::decode(plaintext.expose_for_storage_codec())?;
        let fields = checkpoint.tbs();
        if checkpoint.checkpoint_hash() != state.checkpoint_hash
            || fields.cut_manifest_sequence != cut
            || fields.installation_manifest_sequence > state.manifest_sequence
        {
            return Err(StorageError::StaleState);
        }
        // The first checkpoint was made with the database, before every commit and manifest.
        let is_first = cut == 0
            && fields.installation_manifest_sequence == 0
            && fields.cut_storage_commit_sequence == 0
            && fields.installation_storage_commit_sequence == 0;
        let nothing = StorageDigest::from_bytes([0_u8; 32]);
        let has_right_predecessors = if is_first {
            fields.previous_checkpoint_hash == nothing && fields.cut_manifest_hash == nothing
        } else {
            cut != 0
                && fields.installation_storage_commit_sequence != 0
                && fields.previous_checkpoint_hash != nothing
        };
        if !has_right_predecessors {
            return Err(StorageError::StaleState);
        }
        let mut previous_hash = fields.cut_manifest_hash;
        let mut last_state_generation = fields.cut_state_generation;
        // Commit numbers grow, but not by one: a batch of bulk writes alone has a number and no
        // manifest.
        let mut last_commit = fields.cut_storage_commit_sequence;
        for sequence in cut..=state.manifest_sequence {
            if sequence > cut {
                let manifest = self.read_manifest(sequence)?;
                let change = manifest.tbs();
                let advance = change
                    .resulting_state_generation
                    .checked_sub(change.previous_state_generation);
                if change.database_instance_id != self.header.tbs().database_instance_id
                    || change.manifest_sequence != sequence
                    || change.previous_manifest_hash != previous_hash
                    || change.previous_state_generation != last_state_generation
                    || change.storage_commit_sequence <= last_commit
                    || !matches!(advance, Some(0 | 1))
                {
                    return Err(StorageError::StaleState);
                }
                previous_hash = manifest.manifest_hash();
                last_state_generation = change.resulting_state_generation;
                last_commit = change.storage_commit_sequence;
            }
            // The checkpoint was installed by a commit of its own, after this manifest.
            if sequence == fields.installation_manifest_sequence && !is_first {
                let installation = fields.installation_storage_commit_sequence;
                if installation <= last_commit {
                    return Err(StorageError::StaleState);
                }
                last_commit = installation;
            }
        }
        if previous_hash != state.latest_manifest_hash
            || last_state_generation != state.state_generation
            || last_commit > state.storage_commit_sequence
        {
            return Err(StorageError::StaleState);
        }
        let first_manifest = cut.checked_add(1).ok_or(StorageError::Overflow)?;
        Ok(LedgerChain {
            tracked_rows: (fields.tracked_record_count, fields.tracked_state_digest),
            replay: first_manifest..=state.manifest_sequence,
        })
    }

    pub(super) fn read_manifest(&self, sequence: u64) -> Result<IntegrityManifest, StorageError> {
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let plaintext = self.open_needed_row(TableId::IntegrityManifest, &key)?;
        IntegrityManifest::decode(plaintext.expose_for_storage_codec())
    }
}
