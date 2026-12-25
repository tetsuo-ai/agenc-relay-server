//! Link loss and the fixed grace interval.

use agenc_relay_storage::federation_records::PeerPhase;
use agenc_relay_types::ServerId;

use super::FederationCoordinator;
use crate::state_core::StateCoreContext;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};

/// Records link loss: requests wait and the grace timer starts.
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
    if state.fence_pending {
        return;
    }
    let now = context.now();
    let Ok(deadline) = coordinator.origins.link_lost(peer, incarnation, now) else {
        return;
    };
    context.suspend_federation_peer(peer);
    state.phase = PeerPhase::Suspended;
    let _scheduled =
        context
            .timers_mut()
            .schedule(deadline, TimerKind::FederationGrace, TimedId::Peer(peer));
}

/// Does not wait any longer for an edge to come back. It ends as soon as no batch is open.
pub(super) fn end(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    if state.is_open() {
        state.fence_pending = true;
        cancel_grace(context, peer);
    }
}

/// Applies link loss to every peer the reload restored without a live link.
/// The grace timer does not survive a restart, so the interval restarts
/// here; what the last run has begun to end goes on ending.
pub(super) fn restored(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    let restored: Vec<(ServerId, PeerPhase)> = coordinator
        .peers
        .iter()
        .filter(|(_, state)| state.live.is_none() && state.incarnation.is_some())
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

/// Cancels a pending grace timer when the edge reconnects in time.
pub(super) fn cancel_grace(context: &mut StateCoreContext, peer: ServerId) {
    let _cancelled = context
        .timers_mut()
        .cancel(TimerKind::FederationGrace, TimedId::Peer(peer));
}

/// Handles the grace timer: the edge has stayed away for too long and ends.
pub(super) fn timer_fired(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    entry: TimerEntry,
) -> bool {
    let (TimerKind::FederationGrace, TimedId::Peer(peer)) = (entry.kind, entry.id) else {
        return false;
    };
    // The heap only pops a due entry, so the deadline itself is the instant
    // the grace interval ended; using it keeps expiry exact under any clock.
    if coordinator.origins.grace_is_over(peer, entry.deadline) {
        if let Some(state) = coordinator.peers.get_mut(&peer) {
            state.fence_pending = true;
        }
        coordinator.continue_work(context);
    }
    true
}
