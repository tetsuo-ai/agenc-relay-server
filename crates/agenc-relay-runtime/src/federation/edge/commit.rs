//! What the edge stores, and what follows when it is stored.

use agenc_relay_types::EventId;

use super::request::EdgeCompletion;
use super::{EdgeFederation, Violation, arrivals, events, ordinary_batch, outgoing, sync};
use crate::federation::generations;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;
use crate::state_core::fanout::FanoutRequest;

/// The batch that the edge waits for.
pub(super) enum PendingCommit {
    /// An event with this number and name was applied; ACK follows the commit.
    Event {
        cursor: (u64, EventId),
        ended: Option<events::EndedSession>,
    },
    /// Several events share one exclusive storage receipt.
    OrdinaryBatch(Box<ordinary_batch::Pending>),
    /// Rows of the pending snapshot generation; READY follows the last ones.
    SnapshotInstalled,
    /// Matching ACTIVE is authorized only after the durable generation swap.
    SnapshotActivated,
    /// Rows of earlier generations are deleted.
    OldRows,
}

impl EdgeFederation {
    /// Finishes the batch that just committed.
    pub fn batch_applied(&mut self, context: &mut StateCoreContext) -> Vec<EdgeCompletion> {
        if self.receipt_pending(context) {
            return Vec::new();
        }
        match self.commit.take() {
            Some(PendingCommit::OrdinaryBatch(pending)) => {
                ordinary_batch::committed(self, context, &pending)
            }
            Some(PendingCommit::Event { cursor, ended }) => {
                self.replica.keep();
                self.counters.events_applied = self.counters.events_applied.saturating_add(1);
                self.cursor = Some(cursor);
                outgoing::acknowledge(self);
                Vec::from_iter(ended.map(EdgeCompletion::from))
            }
            Some(PendingCommit::SnapshotInstalled) => {
                sync::installed(self);
                Vec::new()
            }
            Some(PendingCommit::SnapshotActivated) => {
                sync::activated(self);
                Vec::new()
            }
            Some(PendingCommit::OldRows) | None => Vec::new(),
        }
    }

    fn receipt_pending(&self, context: &StateCoreContext) -> bool {
        matches!(&self.commit, Some(PendingCommit::OrdinaryBatch(pending))
            if context.head().storage_commit_sequence <= pending.staged_after)
    }

    /// Whether something that the link has brought waits to be stored.
    #[must_use]
    pub fn has_work(&self) -> bool {
        self.commit.is_none() && (!self.arrivals.is_empty() || sync::is_installing(self))
    }

    /// Takes up what the link has brought, and goes on with the install of a
    /// snapshot. A relay that shuts down stores neither: the coordinator sends
    /// both again.
    pub(crate) fn continue_work(&mut self, context: &mut StateCoreContext) -> Vec<EdgeCompletion> {
        if context.is_quiescing() {
            self.arrivals.clear();
        }
        let completions = arrivals::take_up(self, context);
        sync::continue_install(self, context);
        outgoing::continue_sending(self);
        completions
    }

    /// Whether there may be rows that nobody needs any more.
    pub(crate) const fn has_idle_work(&self) -> bool {
        self.has_old_rows && self.commit.is_none()
    }

    /// Deletes the next rows of the generations before the last snapshot.
    pub(crate) fn continue_idle_work(&mut self, context: &mut StateCoreContext) {
        let generation = self.replica.projection_generation();
        let deletions = generations::old_rows(context.index(), self.config.server_id, generation);
        let deletions = deletions.unwrap_or_default();
        self.has_old_rows = !deletions.is_empty() && self.delete(context, deletions).is_ok();
    }

    fn delete(
        &mut self,
        context: &mut StateCoreContext,
        deletions: Vec<RecordWrite>,
    ) -> Result<(), Violation> {
        let fanout = FanoutRequest::empty();
        let rows = |_: &Self, _: &StateCoreContext, _| Ok(deletions);
        events::stage_rows(self, context, None, PendingCommit::OldRows, fanout, rows)
    }

    /// Drops the work behind a rejected batch; the coordinator re-delivers.
    pub fn batch_rejected(&mut self, context: &mut StateCoreContext) {
        // Rejection callbacks drain after the old StateCore batch was
        // removed. A live exclusive batch belongs to a newer receipt.
        let is_newer =
            matches!(self.commit, Some(PendingCommit::OrdinaryBatch(_))) && context.is_storing();
        if is_newer {
            return;
        }
        match self.commit.take() {
            None => return,
            Some(PendingCommit::OldRows) => {
                // They wait until the next snapshot or start.
                self.has_old_rows = false;
                return;
            }
            Some(PendingCommit::Event { .. } | PendingCommit::OrdinaryBatch(_)) => {
                // Resume starts at the previous committed projection and cursor.
                self.replica.take_back();
            }
            Some(PendingCommit::SnapshotInstalled | PendingCommit::SnapshotActivated) => {
                sync::rejected_install(self);
                // No failed install may resume from its in-memory cut. A new
                // authenticated link must negotiate another verified snapshot.
                self.installed = None;
            }
        }
        self.fail_link(Violation::Ceiling);
    }
}
