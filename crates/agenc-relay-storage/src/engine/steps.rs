//! What surrounds every change of the file: the nonces, the control record and the rollback guard,
//! the room that it may take, and the pages that become free.

use agenc_relay_crypto::{OsEntropy, StorageDigest};

use super::StorageEngine;
use crate::bounded::OperationAllowance;
use crate::redb_store::{RESERVATION_META_KEY, RedbCommitFailure};
use crate::{
    MAX_NONCE_DRAWS, NonceReservationState, NonceReservationTbs, RollbackGuard, RollbackGuardTbs,
    StateMeta, StorageError, StorageFaultBoundary, StorageFaultInjector, StorageFaultSite,
};

/// Nonces that one step reserves. The step costs a flush of the disk of its own, so it covers
/// thousands of small batches. What is left of a block when the database is closed or the process
/// dies is never used; the supply of 2^40 nonces still lasts for 16 million starts.
pub(super) const NONCE_BLOCK: u64 = 65_536;

/// Steps from one guard to the next. A guard costs two flushes of the disk, which is little for so
/// many steps. The price is that after a crash nobody notices an older copy of the database that
/// lacks no more steps than this.
pub(super) const STEPS_PER_GUARD: u64 = 64;

/// Operations from one collection of the freed pages to the next. A collection costs a flush of the
/// disk of its own. In between the file grows by the pages that these few operations replace.
pub(super) const OPERATIONS_PER_CLEANUP: u32 = 16;

/// Why an operation has not been done, or may not have been.
pub(crate) enum EngineCommitFailure {
    /// It has changed nothing.
    Rejected(StorageError),
    /// Nobody knows what of it is on the disk. The next start finds out.
    Indeterminate,
}

impl From<RedbCommitFailure> for EngineCommitFailure {
    fn from(failure: RedbCommitFailure) -> Self {
        match failure {
            RedbCommitFailure::Rejected(error) => Self::Rejected(error),
            RedbCommitFailure::Indeterminate => Self::Indeterminate,
        }
    }
}

pub(super) fn rejected(error: StorageError) -> EngineCommitFailure {
    EngineCommitFailure::Rejected(error)
}

pub(super) fn indeterminate(_error: StorageError) -> EngineCommitFailure {
    EngineCommitFailure::Indeterminate
}

/// Whether a check could not be made only because the disk has too little room for it. Then the
/// relay starts all the same, and stores nothing before the check is made up for.
pub(super) fn scratch_unadmitted(error: StorageError) -> bool {
    error == StorageError::FilesystemRejected(crate::FilesystemCause::InsufficientCapacity)
}

pub(crate) fn draw_nonces_with_faults(
    count: u32,
    faults: &StorageFaultInjector,
) -> Result<Vec<[u8; 24]>, StorageError> {
    let count = usize::try_from(count).map_err(|_| StorageError::Overflow)?;
    let mut nonces = Vec::new();
    nonces
        .try_reserve_exact(count)
        .map_err(|_| StorageError::AllocationFailed)?;
    for _ in 0..count {
        let mut nonce = [0_u8; 24];
        faults.check(StorageFaultSite::NonceDraw, StorageFaultBoundary::Before)?;
        OsEntropy::fill(&mut nonce)?;
        faults.check(StorageFaultSite::NonceDraw, StorageFaultBoundary::After)?;
        nonces.push(nonce);
    }
    Ok(nonces)
}

impl StorageEngine {
    /// Draws the nonces of `count` seals from the reserved ones, after reserving more if needed.
    pub(super) fn draw_nonces(
        &mut self,
        count: u32,
        allowance: &mut OperationAllowance,
    ) -> Result<Vec<[u8; 24]>, EngineCommitFailure> {
        let drawn = self
            .nonces_drawn
            .checked_add(u64::from(count))
            .ok_or_else(|| rejected(StorageError::Overflow))?;
        if drawn > self.reservation.tbs().nonces_reserved {
            self.reserve_nonces(drawn, allowance)?;
        }
        // Counted before the first draw: what a failed batch drew is never drawn again.
        self.nonces_drawn = drawn;
        draw_nonces_with_faults(count, &self.state_directory.faults()).map_err(rejected)
    }

    /// Reserves another block, or more if `needed` nonces in total are more than that, in a
    /// durable step of its own.
    pub(super) fn reserve_nonces(
        &mut self,
        needed: u64,
        allowance: &mut OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        if needed > MAX_NONCE_DRAWS {
            return Err(rejected(StorageError::LimitExceeded));
        }
        let nonces_reserved = self
            .reservation
            .tbs()
            .nonces_reserved
            .saturating_add(NONCE_BLOCK)
            .max(needed)
            .min(MAX_NONCE_DRAWS);
        let reservation = self
            .control_record(&self.state_meta, self.state_meta_record_id, nonces_reserved)
            .map_err(rejected)?;
        let charged = self.store.write_meta(
            RESERVATION_META_KEY,
            &reservation.encode().map_err(rejected)?,
            allowance.allowance(),
        )?;
        self.finish_step(reservation)?;
        allowance.charge(charged).map_err(rejected)
    }

    /// Prepares the control record of the step that leads to this StateMeta record.
    pub(super) fn control_record(
        &self,
        state_meta: &StateMeta,
        state_meta_record_id: StorageDigest,
        nonces_reserved: u64,
    ) -> Result<NonceReservationState, StorageError> {
        NonceReservationState::authenticate(
            NonceReservationTbs {
                database_instance_id: self.header.tbs().database_instance_id,
                nonces_reserved,
                storage_commit_sequence: state_meta.tbs().storage_commit_sequence,
                database_header_hash: self.header.complete_hash()?,
                state_meta_record_id,
            },
            &self.integrity_keys,
        )
    }

    /// Takes over the control record of a step that is on the disk. After enough steps the guard is
    /// replaced too. It never comes before the step, because then a crash between the two would
    /// leave a database that looks like an older copy.
    pub(super) fn finish_step(
        &mut self,
        reservation: NonceReservationState,
    ) -> Result<(), EngineCommitFailure> {
        self.reservation = reservation;
        self.steps_since_guard += 1;
        if self.steps_since_guard < STEPS_PER_GUARD {
            return Ok(());
        }
        self.replace_guard().map_err(indeterminate)
    }

    /// Makes the guard name the step at which the database is.
    pub(super) fn replace_guard(&mut self) -> Result<(), StorageError> {
        let guard = RollbackGuard::authenticate(
            RollbackGuardTbs::new(&self.header, &self.reservation)?,
            &self.integrity_keys,
        )?;
        let directory = self.state_directory.writable()?;
        directory.replace_guard(&guard.encode()?)?;
        self.steps_since_guard = 0;
        Ok(())
    }

    /// Returns what one operation may take. It has two steps at the most, so at most one of them
    /// comes to a new guard.
    pub(super) fn operation_allowance(&self) -> Result<OperationAllowance, StorageError> {
        let directory = self.state_directory.writable()?;
        Ok(
            OperationAllowance::new(directory.block_size())?
                .capped(directory.faults().growth_cap()),
        )
    }

    /// Ends an operation that is on the disk. If it is time for it, freed pages are collected with
    /// what the operation has left of its allowance. If that does not suffice, the next operation
    /// tries it again.
    pub(super) fn finish_operation(
        &mut self,
        allowance: OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        #[cfg(test)]
        {
            self.allowance_left = Some(allowance.allowance().bytes());
        }
        if self.operations_before_cleanup > 0 {
            self.operations_before_cleanup -= 1;
            return Ok(());
        }
        let collected = self
            .store
            .reclaim_deferred(allowance.allowance())
            .map_err(|_| EngineCommitFailure::Indeterminate)?;
        if let Some(progress) = collected {
            // The next operation goes on if there is more to collect.
            if !progress.remaining {
                self.operations_before_cleanup = OPERATIONS_PER_CLEANUP - 1;
            }
            #[cfg(test)]
            {
                self.collected_pages += progress.pages;
            }
        }
        Ok(())
    }

    /// Reports whether [`Self::close_bounded`] has run.
    pub(crate) const fn close_handled(&self) -> bool {
        self.close_handled
    }

    /// Prepares the file for its close: stores which pages are free, so that the next opening need
    /// not look at all of them. That is an operation like others and needs room on the disk. If it
    /// fails, the next opening is like the one after a crash; it never makes a stop fail.
    ///
    /// A clean stop first makes the guard name the last step, so that no older copy of the
    /// database goes unnoticed afterwards. If that fails, the next start does it. Then it collects
    /// freed pages. Without that, each opening and close would make the file a few pages longer: the
    /// pages of the list before would stay taken. The collection and the storing get half of the
    /// allowance each, because redb does not say what a collection has taken.
    pub(crate) fn close_bounded(&mut self, is_clean: bool) {
        self.close_handled = true;
        let allowance = self
            .require_room()
            .and_then(|()| self.operation_allowance());
        let bytes = allowance.map_or(0, |allowance| allowance.allowance().bytes());
        let half = redb::AllocationAllowance::new(bytes / 2);
        if is_clean {
            if self.steps_since_guard != 0 {
                let _replaced = self.replace_guard();
            }
            let _reclaimed = self.store.reclaim_deferred(half);
        }
        self.store.persist_for_close(half);
    }
}
