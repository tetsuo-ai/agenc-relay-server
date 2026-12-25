//! The end of connections and of edges.
//!
//! An edge that stays away for too long, or that another incarnation replaces, first loses its
//! authority, by a single row. Then its connections and their sessions end, many with each batch.
//! When nothing of it is left, the edge can start again.

use std::collections::BTreeSet;

use agenc_relay_domain::federation::{MutationContext, SessionHideKind};
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_storage::{StorageError, TableId};
use agenc_relay_types::{ServerId, UserId};

use super::origin::{OriginChange, sessions_of};
use super::{Delivery, FederationCoordinator, OutboxState, PendingCommit, Violation, request};
use crate::mutation_render::render_ended_sessions;
use crate::state_core::StateCoreContext;
use crate::state_core::projector::EdgeDelivery;
use crate::state_core::session::MAX_ENDED;

/// What one batch has ended.
pub(super) struct Ended {
    pub(super) peer: ServerId,
    origins: Vec<OriginChange>,
    /// How many sessions of the queue it has taken.
    taken: usize,
    sessions: usize,
}

/// Takes the authority of an edge away, once no batch is open.
pub(super) fn continue_fence(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get(&peer) else {
        return;
    };
    let Some(generation) = state.projection_generation.checked_add(1) else {
        return;
    };
    if state.fence_pending {
        let _staged = stage_phase(coordinator, context, peer, PeerPhase::Expired, generation);
    }
}

/// Stores that an edge is being ended, under the next projection generation, or that it has ended.
fn stage_phase(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    phase: PeerPhase,
    generation: u64,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get(&peer)
        .ok_or(Violation::Misaddressed)?;
    let mut record = coordinator
        .peer_record_at(peer, state.outbox.cursor)
        .map_err(|_| Violation::Codec)?;
    record.phase = phase;
    let pending = if phase == PeerPhase::Expired {
        record.projection_generation = generation;
        record.next_delivery_sequence = 0;
        record.cursor = None;
        record.snapshot_required = true;
        PendingCommit::EdgeFenced { peer, generation }
    } else {
        PendingCommit::EdgeEnded { peer }
    };
    stage_record(coordinator, context, peer, &record, pending)
}

/// Stores the row of an edge as it is to be afterwards.
pub(super) fn stage_record(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    record: &FederationPeerRecord,
    pending: PendingCommit,
) -> Result<(), Violation> {
    let revision = context
        .domain()
        .revision()
        .get()
        .checked_add(1)
        .ok_or(Violation::Ceiling)?;
    let row = peer_key(peer)
        .and_then(|key| record.encode().map(|body| (key, body)))
        .map_err(|_: StorageError| Violation::Codec)
        .and_then(|(key, body)| {
            let table = TableId::FederationPeer;
            request::row(table, PEER_RECORD_KIND, key, revision, body)
        })?;
    coordinator
        .stage_rows(context, vec![row], pending, None)
        .map_err(|_| Violation::Ceiling)
}

/// The edge has no authority any more. Its connections and sessions end from now on.
pub(super) fn fence_committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    generation: u64,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    state.phase = PeerPhase::Expired;
    state.fence_pending = false;
    state.projection_generation = generation;
    state.has_old_rows = true;
    state.outbox = OutboxState {
        snapshot_required: true,
        ..OutboxState::default()
    };
    state.delivery = Delivery::Stopped;
    state.snapshot = None;
    state
        .ending_origins
        .extend(coordinator.origins.fence_edge(peer));
    context.fence_federation_peer(peer);
    if let Some(projector) = context.federation_mut() {
        projector.set_edge(
            peer,
            EdgeDelivery {
                projection_generation: generation,
                next_delivery_sequence: 0,
            },
        );
        projector.require_snapshot(peer);
    }
}

/// Ends the next connections and sessions of an edge. After the last ones of an edge that has no
/// authority, the edge itself has ended.
pub(super) fn continue_ending(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    if state.fence_pending {
        return;
    }
    let is_fenced = state.phase == PeerPhase::Expired;
    if is_fenced && state.ending_origins.is_empty() && state.ending_sessions.is_empty() {
        let hosted = context.domain().retained_peer_sessions(peer);
        state.ending_sessions.extend(hosted.map(|(_, user)| user));
    }
    let generation = state.projection_generation;
    let mut size = state.ended_at_once;
    while size > 0 {
        match stage(coordinator, context, peer, size) {
            Ok(true) => return,
            Ok(false) if is_fenced => {
                let _staged = stage_phase(coordinator, context, peer, PeerPhase::Clean, generation);
                return;
            }
            Ok(false) => return,
            // Sessions with many neighbours need more room than a batch has.
            Err(_) => size /= 2,
        }
    }
}

/// Hands one batch to the storage, or returns that nothing is left to end.
fn stage(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    size: usize,
) -> Result<bool, Violation> {
    let state = coordinator
        .peers
        .get(&peer)
        .ok_or(Violation::Misaddressed)?;
    let origins = state
        .ending_origins
        .iter()
        .take(size)
        .map(|key| OriginChange::fenced(coordinator, context, *key))
        .collect::<Result<Vec<_>, _>>()?;
    let is_open = |user: &UserId| context.domain().retained_session(*user).is_some();
    let mut users: BTreeSet<UserId> = origins
        .iter()
        .flat_map(|origin| sessions_of(coordinator, &origin.key))
        .filter(is_open)
        .collect();
    let mut taken = 0;
    for user in &state.ending_sessions {
        if users.len() >= size {
            break;
        }
        taken += 1;
        users.extend(Some(*user).filter(is_open));
    }
    if origins.is_empty() && users.is_empty() {
        if let Some(state) = coordinator.peers.get_mut(&peer) {
            state.ending_sessions.clear();
        }
        return Ok(false);
    }
    let plan = if users.is_empty() {
        context.domain().plan_account_service_checkpoint()
    } else {
        let users = users.iter().copied();
        context.domain().plan_sessions_disconnected(users)
    }
    .map_err(|_| Violation::Ceiling)?;
    let kind = SessionHideKind::OriginExpired;
    let fanout = render_ended_sessions(context, &plan, kind).map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let writes = origins
        .iter()
        .map(|origin| origin.row(coordinator, revision))
        .collect::<Result<Vec<_>, _>>()?;
    context.set_mutation_context(MutationContext {
        hide_kind: Some(kind),
        ..MutationContext::default()
    });
    context
        .stage_durable_with_records(plan, fanout, None, writes)
        .map_err(|_| Violation::Ceiling)?;
    coordinator.pending = Some(PendingCommit::Ended(Ended {
        peer,
        origins,
        taken,
        sessions: users.len(),
    }));
    Ok(true)
}

/// The batch is stored.
pub(super) fn committed(
    coordinator: &mut FederationCoordinator,
    context: &StateCoreContext,
    ended: Ended,
) {
    if let Some(state) = coordinator.peers.get_mut(&ended.peer) {
        state.ending_origins.drain(..ended.origins.len());
        state.ending_sessions.drain(..ended.taken);
        state.ended_at_once = state.ended_at_once.saturating_mul(2).min(MAX_ENDED);
    }
    for origin in ended.origins {
        origin.commit(coordinator, context);
    }
    let sessions = u64::try_from(ended.sessions).unwrap_or(u64::MAX);
    let expired = &mut coordinator.counters.sessions_expired;
    *expired = expired.saturating_add(sessions);
}

/// The storage has refused the batch. The next one is smaller, in case it was too large.
pub(super) fn rejected(coordinator: &mut FederationCoordinator, ended: &Ended) {
    if let Some(state) = coordinator.peers.get_mut(&ended.peer) {
        let tried = ended.origins.len().max(ended.sessions);
        state.ended_at_once = (state.ended_at_once.min(tried) / 2).max(1);
    }
}

/// Nothing of the edge is left. It can come back.
pub(super) fn edge_ended(coordinator: &mut FederationCoordinator, peer: ServerId) {
    coordinator.origins.edge_ended(peer);
    if let Some(state) = coordinator.peers.get_mut(&peer) {
        state.phase = PeerPhase::Clean;
    }
}
