//! What surrounds every change of the file: the nonces, the control record and the rollback guard,
//! the room that it may take, and the pages that become free.

use agenc_relay_crypto::{OsEntropy, StorageDigest};

use super::StorageEngine;
use crate::bounded::{MaintenanceOutcome, OperationAllowance};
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

/// Progress of the deferred freed-page reclamation across the operations of one open.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct DeferredCleanup {
    /// Operations that still come before the one that cleans up. After an open there are none,
    /// because the last run may have left freed pages.
    pub(super) operations_before: u32,
    /// Pages returned to the allocator since the open.
    pub(super) reclaimed_pages: u64,
}

pub(crate) enum EngineCommitFailure {
    Rejected(StorageError),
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

/// Whether a scratch was refused because the filesystem is below `R(F)` plus its allowance:
/// the one condition answered with disabled durable mutation rather than a closed
/// owner. A failed sample, a refused allowance or a scratch I/O failure is not low disk.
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
        self.state_directory.replace_guard(&guard.encode()?)?;
        self.steps_since_guard = 0;
        Ok(())
    }

    /// Derives one durable operation's allowance from `G`, with a new guard charged first and any
    /// test cap applied. An operation takes at most two steps, so at most one of them comes to a
    /// new guard.
    pub(super) fn operation_allowance(&self) -> Result<OperationAllowance, StorageError> {
        Ok(OperationAllowance::new(self.state_directory.block_size())?
            .capped(self.state_directory.faults().growth_cap()))
    }

    /// Completes one durable operation: records the bytes it charged against `G` and, if a cleanup
    /// is due, runs it with what remains.
    ///
    /// The operation is already durable here, so nothing determinate can be reported any more:
    /// a refused cleanup is left to the next operation, and an uncertain one is indeterminate.
    pub(super) fn finish_operation(
        &mut self,
        allowance: OperationAllowance,
    ) -> Result<(), EngineCommitFailure> {
        self.last_operation_charged_bytes = allowance.charged();
        if self.cleanup.operations_before > 0 {
            self.cleanup.operations_before -= 1;
            return Ok(());
        }
        match self.store.reclaim_deferred(allowance.allowance()) {
            Ok(MaintenanceOutcome::Completed(progress)) => {
                // The next operation goes on if eligible records are left.
                if !progress.remaining {
                    self.cleanup.operations_before = OPERATIONS_PER_CLEANUP - 1;
                }
                self.cleanup.reclaimed_pages = self
                    .cleanup
                    .reclaimed_pages
                    .saturating_add(u64::try_from(progress.pages).unwrap_or(u64::MAX));
                Ok(())
            }
            Ok(MaintenanceOutcome::Refused(_)) => Ok(()),
            Err(_) => Err(EngineCommitFailure::Indeterminate),
        }
    }

    /// Reports whether the bounded close already ran for this engine.
    pub(crate) const fn close_handled(&self) -> bool {
        self.close_handled
    }

    /// Persists the allocator state within one admitted allowance and takes the close duty
    /// from the drop path, so that no database close allocates outside `G`.
    ///
    /// Whatever the outcome, the next open repairs exactly as after a crash: a refused
    /// admission or allowance persists nothing, and a refused admission still hands the close
    /// an empty allowance so the drop path cannot run its own unmetered transaction. A database
    /// already latched by an earlier uncertain failure cannot persist either, and that failure
    /// was reported when it happened, so the close itself never fails a shutdown.
    ///
    /// A clean stop first makes the guard name the last step, so that no older copy of the
    /// database goes unnoticed afterwards. If that fails, the next start does it. Then the stop
    /// reclaims. The persisting transaction frees the pages of the state it replaces and, being
    /// bounded, never reclaims them itself, so a close that only persisted grew an idle database
    /// by six pages at every open and close. The reclamation and the persistence each receive
    /// half of the close's one allowance, because the fork does not report what a reclamation
    /// charged. An owner stopped by an uncertain outcome only persists; the guard and the freed
    /// pages wait for the next start and its first operation.
    pub(crate) fn close_bounded(&mut self, is_clean: bool) {
        self.close_handled = true;
        let admitted = self
            .state_directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .is_ok();
        let bytes = match self.operation_allowance() {
            Ok(allowance) if admitted => allowance.allowance().bytes(),
            _ => 0,
        };
        let half = redb::AllocationAllowance::new(bytes / 2);
        if is_clean {
            if self.steps_since_guard != 0 {
                let _replaced = self.replace_guard();
            }
            let _reclaimed = self.store.reclaim_deferred(half);
        }
        let _persisted = self.store.persist_for_close(half);
    }
}
