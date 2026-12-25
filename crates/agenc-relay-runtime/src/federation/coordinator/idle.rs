//! What the coordinator does when nobody waits for the storage: it deletes the rows that no edge
//! asks for again. These are the events that an edge has stored, and all entries and events from
//! before its last snapshot.

use agenc_relay_types::ServerId;

use super::{FederationCoordinator, PendingCommit, gathered};
use crate::federation::generations;
use crate::state_core::StateCoreContext;

impl FederationCoordinator {
    /// Whether there may be something to delete.
    pub(crate) fn has_idle_work(&self) -> bool {
        let mut states = self.peers.values();
        states.any(|state| state.has_old_rows || state.outbox.deletable().is_some())
    }

    /// Deletes the next rows.
    pub(crate) fn continue_idle_work(&mut self, context: &mut StateCoreContext) {
        gathered::store_all(self, context);
        let edges = self.peers.iter().filter(|(_, state)| state.has_old_rows);
        let edges: Vec<ServerId> = edges.map(|(edge, _)| *edge).collect();
        for edge in edges {
            if self.holds_traffic(context) {
                return;
            }
            let has_more = delete_old_rows(self, context, edge);
            set_has_old_rows(self, edge, has_more);
        }
    }
}

/// Hands the storage the deletions of the next old rows. The row of the edge goes with them, for
/// it names the generation that stays. Returns `false` if nothing is left or if the storage does
/// not take them now.
fn delete_old_rows(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    edge: ServerId,
) -> bool {
    let Some(state) = coordinator.peers.get(&edge) else {
        return false;
    };
    let generation = state.projection_generation;
    let deletions = generations::old_rows(context.index(), edge, generation).unwrap_or_default();
    let pending = PendingCommit::OldRows { edge };
    !deletions.is_empty()
        && coordinator
            .stage_rows(context, deletions, pending, Some(edge))
            .is_ok()
}

/// The storage has refused the deletions. They wait until the next snapshot or start.
pub(super) fn rejected(coordinator: &mut FederationCoordinator, edge: ServerId) {
    set_has_old_rows(coordinator, edge, false);
}

fn set_has_old_rows(coordinator: &mut FederationCoordinator, edge: ServerId, has_old_rows: bool) {
    if let Some(state) = coordinator.peers.get_mut(&edge) {
        state.has_old_rows = has_old_rows;
    }
}
