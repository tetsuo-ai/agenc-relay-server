//! The one batch that is staged or with storage. Storage gets only the rows. The plan, the lines
//! about it and the command that it comes from stay here until storage has decided.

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

/// The client whose command is being stored, and what it hears if storage refuses that.
pub struct StagedOrigin {
    generation: ConnectionGeneration,
    rejection_frames: Vec<WireMessage>,
    observation: Option<CommandObservation>,
}

impl StagedOrigin {
    /// Whoever has staged the change tells the client if it is refused.
    #[must_use]
    pub(crate) const fn silent(generation: ConnectionGeneration) -> Self {
        Self {
            generation,
            rejection_frames: Vec::new(),
            observation: None,
        }
    }

    /// The client hears this if the change is refused.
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

    /// Counts the command when it is stored or refused.
    #[must_use]
    pub(crate) fn with_observation(mut self, observation: Option<CommandObservation>) -> Self {
        self.observation = observation;
        self
    }

    /// Takes what counts the command.
    pub(crate) fn take_observation(&mut self) -> Option<CommandObservation> {
        self.observation.take()
    }

    /// Who hears what about a refusal.
    pub(crate) fn into_rejection(self) -> (ConnectionGeneration, Vec<WireMessage>) {
        (self.generation, self.rejection_frames)
    }
}

/// A plan and all that belongs to it.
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
    /// Adds what changes in the message history.
    #[must_use]
    pub(super) fn with_history(mut self, history: Option<super::history::HistoryMutation>) -> Self {
        self.history = history;
        self
    }

    /// Takes the change of the message history once it is stored.
    pub(super) fn take_history(&mut self) -> Option<super::history::HistoryMutation> {
        self.history.take()
    }

    /// A plan with its lines, whom it comes from, and rows that belong to it.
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

    /// Takes the change of the conversations once it is stored.
    pub(super) fn take_conversations(&mut self) -> Update {
        std::mem::take(&mut self.conversations)
    }

    /// Adds what the edges hear of it.
    #[must_use]
    pub(super) fn with_projection(mut self, projection: Option<PendingProjection>) -> Self {
        self.projection = projection;
        self
    }

    /// Takes what the edges hear of it once it is stored.
    pub(super) fn take_projection(&mut self) -> Option<PendingProjection> {
        self.projection.take()
    }

    /// Takes what counts the command.
    pub(super) fn take_observation(&mut self) -> Option<CommandObservation> {
        self.origin
            .as_mut()
            .and_then(StagedOrigin::take_observation)
    }

    /// The plan, its lines, and whom it comes from.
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
    /// The receipt has to have the same.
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

    /// The name of the transaction, once storage has the batch.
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
    fn a_client_hears_of_a_refusal_what_was_prepared_for_it() -> Result<(), RuntimeError> {
        let client = ConnectionGeneration::new(41);
        let frame = numeric_reply("server", 481, "requester", &[], Some("Server is busy"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let origin = StagedOrigin::with_rejection_frames(client, vec![frame]);
        let (generation, frames) = origin.into_rejection();
        assert_eq!((generation, frames.len()), (client, 1));
        let (generation, frames) = StagedOrigin::silent(client).into_rejection();
        assert_eq!((generation, frames.len()), (client, 0));
        Ok(())
    }

    #[test]
    fn a_command_is_counted_once() {
        let mut origin = StagedOrigin::silent(ConnectionGeneration::new(43))
            .with_observation(Some(CommandObservation::command()));
        assert!(origin.take_observation().is_some());
        assert!(origin.take_observation().is_none());
    }
}
