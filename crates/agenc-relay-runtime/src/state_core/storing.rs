//! The one batch that is with storage, and what follows from its answer. Only what is stored gets
//! into the state in memory, and only then people read of it.

use agenc_relay_domain::{ApplyReceipt, DomainError, MutationPlan};
use agenc_relay_storage::{
    CheckpointOutcome, CheckpointReceipt, CommitOutcome, CommitReceipt, StorageError,
};
use agenc_relay_types::{EntropySource, MonotonicTick, TransactionId};

use super::exit::{CorruptionCause, IndeterminateCause, StateCoreExit};
use super::staging::ended_sessions;
use super::{StagedOrigin, StateCore, StateCoreContext};
use crate::RuntimeError;
use crate::bridge::{StorageCheckpointCompletionMessage, StorageCompletionMessage};
use crate::observe::metrics::ResultClass;
use crate::state_core::durable::{HeadCounters, ProjectedBatch, project_batch};
use crate::state_core::pending::{PendingBatch, StagedPlan};
use crate::state_core::projector::PendingProjection;

/// How long the relay's own work waits after storage has refused some of it.
const TIDYING_PAUSE_MILLIS: u64 = 1_000;

/// One rejected staged plan, reported to the router.
pub(super) struct Rejection {
    pub(super) origin: Option<StagedOrigin>,
    pub(super) error: StorageError,
}

pub(super) fn next_transaction_id(
    entropy: &mut dyn EntropySource,
) -> Result<TransactionId, RuntimeError> {
    let mut bytes = [0_u8; 16];
    entropy
        .fill_exact(&mut bytes)
        .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
    Ok(TransactionId::from_bytes(bytes))
}

pub(super) const fn storage_rejection_result(error: StorageError) -> ResultClass {
    match error {
        StorageError::LimitExceeded
        | StorageError::StaleState
        | StorageError::AllowanceRefused(_) => ResultClass::Rejected,
        StorageError::AllocationFailed | StorageError::QueueFull => ResultClass::Busy,
        StorageError::InvalidEncoding
        | StorageError::UnsupportedVersion
        | StorageError::Overflow
        | StorageError::AuthenticationFailed
        | StorageError::Unavailable
        | StorageError::FilesystemRejected(_)
        | StorageError::WriterLocked
        | StorageError::DatabaseRejected
        | StorageError::DatabaseNotClosed
        | StorageError::ResumeMismatch
        | StorageError::UnboundedRegion(_) => ResultClass::Error,
    }
}

impl StateCoreContext {
    /// Whether a change is staged or with storage. Nothing else can be staged
    /// until storage has decided.
    #[must_use]
    pub const fn is_storing(&self) -> bool {
        self.admin_commit.is_some() || self.pending.is_some()
    }

    /// Runs `work`, which stores something that no client waits for, if
    /// storage is free. When storage refuses it, all work of this kind pauses.
    /// It would otherwise come again at once, and the clients, whose lines
    /// wait while a batch is pending, would never have their turn.
    pub(crate) fn tidy_up<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.is_storing() || self.is_tidying_paused() {
            return None;
        }
        let result = work(self);
        if let Some(batch) = &mut self.pending {
            batch.tidies_up = true;
        }
        Some(result)
    }

    /// Whether the pause lasts that [`Self::tidy_up`] makes after a refusal.
    pub(crate) const fn is_tidying_paused(&self) -> bool {
        self.tidying_from.is_some()
    }

    /// Whether the pause is over that [`Self::tidy_up`] makes after a refusal.
    pub(super) fn ends_tidying_pause(&mut self, now: MonotonicTick) -> bool {
        self.tidying_from.take_if(|from| *from <= now).is_some()
    }

    /// Whether a batch is staged that storage does not have yet.
    pub(super) fn has_staged_batch(&self) -> bool {
        let batch = self.pending.as_ref();
        batch.is_some_and(|batch| !batch.is_submitted())
    }

    /// Whether storage has a batch and has not answered yet.
    pub(super) fn has_submitted_batch(&self) -> bool {
        self.is_storing() && !self.has_staged_batch()
    }

    /// Projects the staged batch, if there is one, and hands it to storage.
    /// Returns it when storage does not take it.
    pub(super) fn submit_batch(&mut self) -> Result<Option<Rejection>, StateCoreExit> {
        let Some(mut batch) = self.pending.take_if(|batch| !batch.is_submitted()) else {
            return Ok(None);
        };
        let Ok(transaction_id) = next_transaction_id(self.entropy.as_mut()) else {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
        };
        let projected = project_batch(
            transaction_id,
            batch.projection(),
            &self.index,
            &self.keys,
            self.head,
            self.ceilings,
        );
        match projected {
            Ok(projected) => Ok(self.submit_projected(batch, projected)),
            Err(RuntimeError::Storage(error @ StorageError::LimitExceeded)) => {
                Ok(Some(self.reject_batch(batch, error)))
            }
            Err(_) => {
                self.complete_batch_observation(batch, ResultClass::Error);
                Err(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed))
            }
        }
    }

    fn submit_projected(
        &mut self,
        batch: PendingBatch,
        projected: ProjectedBatch,
    ) -> Option<Rejection> {
        let ProjectedBatch {
            batch: storage_batch,
            updates,
        } = projected;
        match self.bridge.submit(storage_batch) {
            Ok(transaction_id) => {
                self.pending = Some(batch.submitted(transaction_id, updates));
                None
            }
            Err(error) => Some(self.reject_batch(batch, error)),
        }
    }

    /// The storage has refused a change.
    pub(super) fn change_refused(&mut self, error: StorageError) {
        let now = self.now();
        if let Some(observer) = &self.observer {
            self.refusals.record(error, now, observer);
        }
    }

    /// The storage has stored something, and this is what it holds now.
    pub(super) fn head_stored(&mut self, head: HeadCounters) {
        self.head = head;
        if let Some(observer) = &self.observer {
            self.refusals.end(observer);
            observer.batch_stored();
        }
    }

    pub(super) fn reject_batch(&mut self, batch: PendingBatch, error: StorageError) -> Rejection {
        if batch.tidies_up {
            self.tidying_from = self.now().checked_add(TIDYING_PAUSE_MILLIS).ok();
        }
        let (staged, _updates) = batch.finish();
        let (plan, _fanout, origin) = staged.into_parts();
        // Sessions that are too many for one batch end with several, so nothing is lost.
        let is_divided = error == StorageError::LimitExceeded && ended_sessions(&plan) > 1;
        if !is_divided {
            self.change_refused(error);
        }
        Rejection { origin, error }
    }

    /// Applies the batch that storage has taken. Returns the one that it has
    /// refused.
    pub(super) fn consume_completion(
        &mut self,
        message: StorageCompletionMessage,
    ) -> Result<Option<Rejection>, StateCoreExit> {
        let Some(batch) = self.pending.take() else {
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::UnexpectedCompletion,
            ));
        };
        if batch.transaction_id() != Some(message.transaction_id) {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        match message.outcome {
            CommitOutcome::Committed(receipt) => self
                .apply_committed(batch, message.transaction_id, receipt)
                .map(|()| None),
            CommitOutcome::Rejected(error) => Ok(Some(self.reject_batch(batch, error))),
            CommitOutcome::Indeterminate => {
                self.complete_batch_observation(batch, ResultClass::Error);
                Err(StateCoreExit::Indeterminate(
                    IndeterminateCause::StorageIndeterminate,
                ))
            }
        }
    }

    fn apply_committed(
        &mut self,
        batch: PendingBatch,
        transaction_id: TransactionId,
        receipt: CommitReceipt,
    ) -> Result<(), StateCoreExit> {
        if receipt.transaction_id != transaction_id {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        let (staged, updates) = batch.finish();
        self.apply_staged(staged, &receipt.range_deletions)?;
        self.head_stored(HeadCounters::from_receipt(&receipt));
        self.index.commit(receipt.records, updates);
        Ok(())
    }

    /// `deleted_rows`: how many rows each range had that the batch deleted.
    fn apply_staged(
        &mut self,
        mut staged: StagedPlan,
        deleted_rows: &[u16],
    ) -> Result<(), StateCoreExit> {
        let observation = staged.take_observation();
        let projection = staged.take_projection();
        let history = staged.take_history();
        let conversations = staged.take_conversations();
        let (plan, fanout, _origin) = staged.into_parts();
        let Ok(receipt) = self.apply_plan(plan) else {
            if let Some(observation) = observation {
                self.complete_command_observation(observation, ResultClass::Error);
            }
            return Err(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
        };
        if let Some(mutation) = history {
            self.history
                .as_mut()
                .ok_or(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?
                .committed(mutation)
                .map_err(|_| StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
        }
        self.conversations.apply(conversations, deleted_rows);
        self.commit_fanout(fanout);
        self.close_ended_sessions(&receipt);
        self.commit_projection(projection);
        if let Some(observation) = observation {
            self.complete_command_observation(observation, ResultClass::Ok);
        }
        Ok(())
    }

    pub(super) fn apply_plan(&mut self, plan: MutationPlan) -> Result<ApplyReceipt, DomainError> {
        let historical = self.whowas.prepare(
            &self.domain,
            &plan,
            self.now(),
            self.utc_now().ok(),
            self.budget.as_ref(),
        );
        let receipt = self.domain.apply(plan)?;
        self.local_joins.committed(receipt.revision());
        self.whowas.committed(historical);
        Ok(receipt)
    }

    fn commit_projection(&mut self, projection: Option<PendingProjection>) {
        if let (Some(projection), Some(projector)) = (projection, self.federation.as_mut()) {
            self.outbound_events.extend(projector.committed(projection));
        }
    }

    fn complete_batch_observation(&self, batch: PendingBatch, result: ResultClass) {
        let (mut staged, _updates) = batch.finish();
        if let Some(observation) = staged.take_observation() {
            self.complete_command_observation(observation, result);
        }
    }
}

impl StateCore {
    /// Whether storage is at work, or will be with a batch that is staged.
    pub(super) const fn storage_is_busy(&self) -> bool {
        self.context.is_storing() || self.checkpoint_pending.is_some()
    }

    /// Asks storage to install an integrity checkpoint if it has read all rows for one. The
    /// installation advances the head, so no batch may be with storage.
    pub(super) fn install_ready_checkpoint(&mut self) -> Option<StateCoreExit> {
        let storage_works = self.context.has_submitted_batch() || self.checkpoint_pending.is_some();
        if storage_works || self.context.quiescing || !self.storage_control.checkpoint_ready() {
            return None;
        }
        match self.context.bridge.submit_checkpoint() {
            Ok(checkpoint_id) => {
                self.checkpoint_pending = Some(checkpoint_id);
                None
            }
            Err(StorageError::QueueFull) => None,
            Err(_) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::StorageIndeterminate,
            )),
        }
    }

    pub(super) fn step_checkpoint_completion(
        &mut self,
        message: StorageCheckpointCompletionMessage,
    ) -> Option<StateCoreExit> {
        let cause = match (self.checkpoint_pending.take(), message.outcome) {
            (None, _) => IndeterminateCause::UnexpectedCompletion,
            (Some(pending), _) if pending != message.checkpoint_id => {
                IndeterminateCause::TransactionMismatch
            }
            (_, CheckpointOutcome::NotNeeded) => return None,
            (_, CheckpointOutcome::Installed(receipt)) => {
                if self.apply_checkpoint_receipt(receipt) {
                    return None;
                }
                IndeterminateCause::TransactionMismatch
            }
            (_, CheckpointOutcome::Rejected(error)) => {
                if let Some(observer) = &self.context.observer {
                    observer.integrity_checkpoint_refused(error);
                }
                return None;
            }
            (_, CheckpointOutcome::Indeterminate) => IndeterminateCause::StorageIndeterminate,
        };
        Some(StateCoreExit::Indeterminate(cause))
    }

    fn apply_checkpoint_receipt(&mut self, receipt: CheckpointReceipt) -> bool {
        let head = self.context.head;
        let Some(expected_commit) = head.storage_commit_sequence.checked_add(1) else {
            return false;
        };
        if receipt.storage_commit_sequence != expected_commit
            || receipt.state_generation != head.state_generation
            || receipt.cut_manifest_sequence > receipt.installation_manifest_sequence
        {
            return false;
        }
        self.context.head_stored(HeadCounters {
            state_generation: receipt.state_generation,
            storage_commit_sequence: receipt.storage_commit_sequence,
            logical_database_bytes: receipt.logical_database_bytes,
            bulk_database_bytes: head.bulk_database_bytes,
            backup_stream_bytes: receipt.backup_stream_bytes,
        });
        true
    }
}
