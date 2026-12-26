//! The one batch that StateCore may have staged or with storage.
//!
//! A `PendingBatch` never leaves the state owner: it holds the domain's plan
//! together with the reserved output and the command that it comes from. None
//! of these may cross the storage boundary.

use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::MutationPlan;
use agenc_relay_storage::BulkWrite;
use agenc_relay_types::TransactionId;

use crate::connection::sink::ConnectionGeneration;
use crate::conversations::Update;
use crate::state_core::CommandObservation;
use crate::state_core::durable::{IndexUpdate, PlanProjection, RecordWrite};
use crate::state_core::fanout::FanoutReservation;
use crate::state_core::projector::PendingProjection;

/// The connection whose command produced a staged plan, kept so a rejected
/// batch can render its bounded failure to the right sink.
pub struct StagedOrigin {
    /// The originating connection's queue generation.
    generation: ConnectionGeneration,
    rejection_frames: Vec<WireMessage>,
    observation: Option<CommandObservation>,
}

impl StagedOrigin {
    /// Marks an internal durable operation whose coordinator owns rejection.
    #[must_use]
    pub(crate) const fn silent(generation: ConnectionGeneration) -> Self {
        Self {
            generation,
            rejection_frames: Vec::new(),
            observation: None,
        }
    }

    /// Retains an already rendered public failure until the durable outcome.
    #[must_use]
    pub(crate) const fn with_rejection_frames(
        generation: ConnectionGeneration,
        rejection_frames: Vec<WireMessage>,
    ) -> Self {
        Self {
            generation,
            rejection_frames,
            observation: None,
        }
    }

    /// Attaches the input-free observation token for this client command.
    #[must_use]
    pub(crate) fn with_observation(mut self, observation: Option<CommandObservation>) -> Self {
        self.observation = observation;
        self
    }

    /// Moves the observation token to the durable completion boundary.
    pub(crate) fn take_observation(&mut self) -> Option<CommandObservation> {
        self.observation.take()
    }

    /// Moves the retained failure frames to the rejection router.
    pub(crate) fn into_rejection(self) -> (ConnectionGeneration, Vec<WireMessage>) {
        (self.generation, self.rejection_frames)
    }
}

/// One plan waiting on the durable outcome.
pub(super) struct StagedPlan {
    plan: MutationPlan,
    fanout: FanoutReservation,
    origin: Option<StagedOrigin>,
    record_writes: Vec<RecordWrite>,
    bulk_writes: Vec<BulkWrite>,
    conversations: Update,
    projection: Option<PendingProjection>,
    history: Option<super::history::HistoryMutation>,
}

impl StagedPlan {
    pub(super) fn with_history(mut self, history: Option<super::history::HistoryMutation>) -> Self {
        self.history = history;
        self
    }

    pub(super) fn take_history(&mut self) -> Option<super::history::HistoryMutation> {
        self.history.take()
    }

    /// Binds already encoded rows to the plan that authorizes them.
    #[must_use]
    pub(super) fn with_record_writes(
        plan: MutationPlan,
        fanout: FanoutReservation,
        origin: Option<StagedOrigin>,
        record_writes: Vec<RecordWrite>,
    ) -> Self {
        Self {
            plan,
            fanout,
            origin,
            record_writes,
            bulk_writes: Vec::new(),
            conversations: Update::default(),
            projection: None,
            history: None,
        }
    }

    /// Adds what changes in the conversations, and the rows of it that go into bulk tables.
    #[must_use]
    pub(super) fn with_conversations(
        mut self,
        conversations: Update,
        bulk_writes: Vec<BulkWrite>,
    ) -> Self {
        self.conversations = conversations;
        self.bulk_writes = bulk_writes;
        self
    }

    /// Moves the change of the conversations out once it is stored.
    pub(super) fn take_conversations(&mut self) -> Update {
        std::mem::take(&mut self.conversations)
    }

    /// Attaches the federation projection reserved with this plan.
    #[must_use]
    pub(super) fn with_projection(mut self, projection: Option<PendingProjection>) -> Self {
        self.projection = projection;
        self
    }

    /// Moves the reserved projection out at the durable boundary.
    pub(super) fn take_projection(&mut self) -> Option<PendingProjection> {
        self.projection.take()
    }

    /// Moves the client command observation to its final durable boundary.
    pub(super) fn take_observation(&mut self) -> Option<CommandObservation> {
        self.origin
            .as_mut()
            .and_then(StagedOrigin::take_observation)
    }

    /// Splits the staged plan into its domain plan and fanout reservation.
    pub(super) fn into_parts(self) -> (MutationPlan, FanoutReservation, Option<StagedOrigin>) {
        (self.plan, self.fanout, self.origin)
    }
}

/// One plan and all that was reserved for it, until storage has decided.
pub(super) struct PendingBatch {
    staged: StagedPlan,
    /// `None` while storage does not have it yet.
    submitted: Option<Submitted>,
    /// Whether it is work that no client waits for.
    pub(super) tidies_up: bool,
}

struct Submitted {
    /// The transaction identity that the receipt has to carry.
    transaction_id: TransactionId,
    /// The name rows that change once the batch is stored.
    updates: Vec<IndexUpdate>,
}

impl PendingBatch {
    pub(super) const fn new(staged: StagedPlan) -> Self {
        Self {
            staged,
            submitted: None,
            tidies_up: false,
        }
    }

    /// What storage has to do for the plan. The rows of bulk tables can be long, so they are
    /// handed over and not copied.
    pub(super) fn projection(&mut self) -> PlanProjection<'_> {
        PlanProjection {
            plan: &self.staged.plan,
            record_writes: &self.staged.record_writes,
            bulk_writes: std::mem::take(&mut self.staged.bulk_writes),
        }
    }

    /// Whether storage has the batch.
    pub(super) const fn is_submitted(&self) -> bool {
        self.submitted.is_some()
    }

    /// The transaction identity, once storage has the batch.
    pub(super) fn transaction_id(&self) -> Option<TransactionId> {
        let submitted = self.submitted.as_ref();
        submitted.map(|submitted| submitted.transaction_id)
    }

    /// Storage has the batch now.
    pub(super) fn submitted(
        self,
        transaction_id: TransactionId,
        updates: Vec<IndexUpdate>,
    ) -> Self {
        Self {
            submitted: Some(Submitted {
                transaction_id,
                updates,
            }),
            ..self
        }
    }

    /// What changes in the conversations.
    #[cfg(test)]
    pub(super) const fn conversations(&self) -> &Update {
        &self.staged.conversations
    }

    /// The plan, and the name rows that change if it is stored.
    pub(super) fn finish(self) -> (StagedPlan, Vec<IndexUpdate>) {
        let updates = self.submitted.map(|submitted| submitted.updates);
        (self.staged, updates.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RuntimeError;
    use agenc_relay_client_wire::numeric_reply;

    #[test]
    fn staged_origin_moves_retained_rejection_frames() -> Result<(), RuntimeError> {
        let generation = ConnectionGeneration::new(41);
        let frame = numeric_reply("server", 481, "requester", &[], Some("Server is busy"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let origin = StagedOrigin::with_rejection_frames(generation, vec![frame]);
        assert_eq!(origin.generation, generation);
        let (retained_generation, frames) = origin.into_rejection();
        assert_eq!(retained_generation, generation);
        assert_eq!(frames.len(), 1);
        Ok(())
    }

    #[test]
    fn silent_staged_origin_retains_no_public_failure() {
        let generation = ConnectionGeneration::new(42);
        let (retained_generation, frames) = StagedOrigin::silent(generation).into_rejection();
        assert_eq!(retained_generation, generation);
        assert!(frames.is_empty());
    }

    #[test]
    fn staged_observation_can_move_to_only_one_completion_boundary() {
        let mut origin = StagedOrigin::silent(ConnectionGeneration::new(43))
            .with_observation(Some(CommandObservation::command()));
        assert!(origin.take_observation().is_some());
        assert!(origin.take_observation().is_none());
    }
}
