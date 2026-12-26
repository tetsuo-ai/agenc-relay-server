//! How long the coordinator keeps the connections of an edge whose link is lost.

use agenc_relay_storage::federation_records::PeerPhase;
use agenc_relay_types::{ORIGIN_DISCONNECT_GRACE_SECONDS, ServerId};

use super::FederationCoordinator;
use crate::state_core::StateCoreContext;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};

const GRACE_MILLISECONDS: u64 = ORIGIN_DISCONNECT_GRACE_SECONDS * 1_000;

/// The link of an edge is lost. Its requests wait, and the time begins until it has to be back. An
/// edge that loses one link after the other has the whole time each time.
pub(super) fn link_lost(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let Some(incarnation) = state.incarnation else {
        return;
    };
    if coordinator.origins.link_lost(peer, incarnation).is_err() {
        return;
    }
    context.suspend_federation_peer(peer);
    state.phase = PeerPhase::Suspended;
    let Ok(deadline) = context.now().checked_add(GRACE_MILLISECONDS) else {
        return;
    };
    let _scheduled =
        context
            .timers_mut()
            .schedule(deadline, TimerKind::FederationGrace, TimedId::Peer(peer));
}

/// Does not wait any longer for an edge to come back. It ends as soon as no batch is open.
pub(super) fn end(coordinator: &mut FederationCoordinator, peer: ServerId) {
    let state = coordinator.peers.get_mut(&peer);
    if let Some(state) = state.filter(|state| state.is_open()) {
        state.fence_pending = true;
    }
}

/// At the start, the time begins for every edge that the last run has not ended. What that run
/// has begun to end goes on ending.
pub(super) fn restored(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    let restored: Vec<(ServerId, PeerPhase)> = coordinator
        .peers
        .iter()
        .filter(|(_, state)| state.incarnation.is_some() && !state.fence_pending)
        .map(|(peer, state)| (*peer, state.phase))
        .collect();
    for (peer, phase) in restored {
        match phase {
            PeerPhase::Ready | PeerPhase::Suspended => link_lost(coordinator, context, peer),
            PeerPhase::Expired => {
                let fenced = coordinator.origins.fence_edge(peer);
                if let Some(state) = coordinator.peers.get_mut(&peer) {
                    state.ending_origins.extend(fenced);
                }
            }
            PeerPhase::Clean => {}
        }
    }
}

/// The time is over. If the edge is still away, it ends.
pub(super) fn timer_fired(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    entry: TimerEntry,
) -> bool {
    let (TimerKind::FederationGrace, TimedId::Peer(peer)) = (entry.kind, entry.id) else {
        return false;
    };
    let state = coordinator.peers.get(&peer);
    if state.is_some_and(|state| state.live.is_none()) {
        end(coordinator, peer);
        coordinator.continue_work(context);
    }
    true
}
