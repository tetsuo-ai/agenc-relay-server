//! The connections that an edge declares: FORIGIN RESET, ADD, UPDATE, END, DEL and READY.

mod change;
pub(super) use change::{OriginChange, advanced_row};

use std::collections::BTreeSet;

use agenc_relay_domain::federation::{OriginDeclaration, OriginKey, OriginStatus};
use agenc_relay_federation_wire::{
    AssembledObject, DecodeBudget, FederationFrame, OriginAccount, OriginDescriptor, OriginRecord,
    OriginSession, SchemaObject,
};
use agenc_relay_storage::federation_records::PeerPhase;
use agenc_relay_types::{ServerId, ServerIncarnation, UserId};

use super::{Delivery, FederationCoordinator, PendingCommit, Violation, gathered};
use crate::federation::{IngressCharge, LinkId};
use crate::state_core::StateCoreContext;

pub(super) const ORIGIN_DECODE_BYTES: usize = 4_096;
pub(super) const ORIGIN_DECODE_VALUES: usize = 64;

/// What the coordinator keeps of an origin beside its entry in the table.
#[derive(Default)]
pub(super) struct HeldOrigin {
    /// Its last declaration, as its row holds it.
    pub(super) declaration: Vec<u8>,
    /// Its session, from the moment it was opened. The edge names it only in its next
    /// declaration.
    pub(super) session: Option<UserId>,
    /// The second at which its rows go, once it has ended.
    pub(super) expires_at: Option<u64>,
}

/// Accepts FORIGIN RESET, once over each link and after the edge has got its copy.
pub(super) fn reset(
    coordinator: &mut FederationCoordinator,
    peer: ServerId,
    incarnation: ServerIncarnation,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    let live = state.live.as_ref().ok_or(Violation::Phase)?;
    if live.incarnation != incarnation {
        return Err(Violation::Misaddressed);
    }
    if matches!(state.delivery, Delivery::Stopped) {
        return Err(Violation::Phase);
    }
    coordinator
        .origins
        .reset(peer, incarnation)
        .map_err(|_| Violation::Phase)?;
    state.incarnation = Some(incarnation);
    state.phase = PeerPhase::Suspended;
    Ok(())
}

/// Accepts one FORIGIN ADD or UPDATE object. One that is stored already is answered at once.
#[allow(clippy::too_many_arguments)]
pub(super) fn declare(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    descriptor: OriginDescriptor,
    object: &AssembledObject,
    charge: Option<IngressCharge>,
    update: bool,
) -> Result<(), Violation> {
    let mut budget = DecodeBudget::new(ORIGIN_DECODE_BYTES, ORIGIN_DECODE_VALUES);
    let record = SchemaObject::decode_exact("FederationOrigin", object.as_slice(), &mut budget)
        .and_then(|object| OriginRecord::from_object(&object))
        .map_err(|_| Violation::Codec)?;
    let key = OriginKey {
        home_server_id: peer,
        server_incarnation: record.server_incarnation,
        origin_id: record.origin_id,
    };
    check_descriptor(coordinator, peer, &descriptor, &record, object)?;
    check_order(coordinator, key, &record, object, update)?;
    if let Some(session) = record.session
        && !is_open(context, peer, session, record.account)?
    {
        return refuse(coordinator, context, link, key, charge);
    }
    let declaration = OriginDeclaration {
        origin: key,
        generation: record.generation,
        session: record.session.map(|session| session.user_id),
        object_id: *object.object_id().as_bytes(),
    };
    let proposed = if update {
        coordinator.origins.proposed_update(&declaration)
    } else {
        coordinator.origins.proposed_addition(&declaration)
    };
    let answer = FederationFrame::OriginAck {
        edge_server_id: peer,
        server_incarnation: record.server_incarnation,
        origin_id: record.origin_id,
        generation: record.generation,
        object_id: Some(object.object_id()),
    };
    match proposed.map_err(|_| Violation::Origin)? {
        Some(entry) => {
            let change = OriginChange::declared(key, entry, object.as_slice().to_vec());
            gathered::add_origin(coordinator, link, change, Some(answer), charge);
        }
        None => {
            coordinator.origins.declared_again(&key);
            let _sent = coordinator.send_frame(context, link, peer, &answer);
        }
    }
    Ok(())
}

/// Refuses a declaration of a session that has ended here before the
/// declaration came: nothing is acknowledged, and the origin closes at the
/// generation and next sequence it holds, durably, as a deletion at that point
/// would. The link stays up, and the edge hears of the end of the session.
fn refuse(
    coordinator: &mut FederationCoordinator,
    context: &StateCoreContext,
    link: LinkId,
    key: OriginKey,
    charge: Option<IngressCharge>,
) -> Result<(), Violation> {
    let entry = coordinator.origins.origin(&key).ok_or(Violation::Origin)?;
    let closed = coordinator
        .origins
        .proposed_deletion(key, entry.generation, entry.next_sequence)
        .map_err(|_| Violation::Origin)?;
    if let Some(closed) = closed {
        let change = OriginChange::ended(context, key, closed);
        gathered::add_origin(coordinator, link, change, None, charge);
    }
    Ok(())
}

/// Accepts FORIGIN END. The connections that the edge has not declared again are gone, and all
/// that is left of them ends before the edge is ready.
pub(super) fn declarations_ended(
    coordinator: &mut FederationCoordinator,
    peer: ServerId,
    incarnation: ServerIncarnation,
) -> Result<(), Violation> {
    let gone = coordinator
        .origins
        .declarations_ended(peer, incarnation)
        .map_err(|_| Violation::Origin)?;
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    state.ending_origins.extend(gone);
    Ok(())
}

/// The sessions of an origin: the one that its declaration names and the one that was opened
/// over it.
pub(super) fn sessions_of(
    coordinator: &FederationCoordinator,
    key: &OriginKey,
) -> BTreeSet<UserId> {
    let named = coordinator
        .origins
        .origin(key)
        .and_then(|entry| entry.session);
    let opened = coordinator
        .held_origins
        .get(key)
        .and_then(|held| held.session);
    named.into_iter().chain(opened).collect()
}

/// A session was opened over a connection. The edge names it only in its next declaration. If the
/// connection has ended since, the session ends as well.
pub(super) fn session_opened(
    coordinator: &mut FederationCoordinator,
    key: OriginKey,
    user: UserId,
) {
    let held = coordinator.held_origins.entry(key).or_default();
    held.session = Some(user);
    let entry = coordinator.origins.origin(&key);
    if entry.is_some_and(|entry| entry.status != OriginStatus::Live)
        && let Some(state) = coordinator.peers.get_mut(&key.home_server_id)
    {
        state.ending_sessions.push_back(user);
    }
}

/// Lets the sessions of a closed origin end.
fn close_sessions(
    coordinator: &mut FederationCoordinator,
    context: &StateCoreContext,
    key: &OriginKey,
) {
    let sessions = sessions_of(coordinator, key);
    if let Some(state) = coordinator.peers.get_mut(&key.home_server_id) {
        let open = |user: &UserId| {
            let session = context.domain().retained_session(*user);
            session.is_some_and(|session| session.home_server_id() == key.home_server_id)
        };
        state
            .ending_sessions
            .extend(sessions.into_iter().filter(open));
    }
}

fn check_descriptor(
    coordinator: &FederationCoordinator,
    peer: ServerId,
    descriptor: &OriginDescriptor,
    record: &OriginRecord,
    object: &AssembledObject,
) -> Result<(), Violation> {
    let live_incarnation = coordinator
        .peers
        .get(&peer)
        .and_then(|state| state.live.as_ref())
        .map(|live| live.incarnation)
        .ok_or(Violation::Phase)?;
    let matches = record.network_id == coordinator.config.network_id
        && record.home_server_id == peer
        && record.server_incarnation == live_incarnation
        && descriptor.coordinator_server_id == coordinator.config.server_id
        && descriptor.server_incarnation == record.server_incarnation
        && descriptor.origin_id == record.origin_id
        && descriptor.generation == record.generation
        && descriptor.object_id == object.object_id();
    if matches {
        Ok(())
    } else {
        Err(Violation::Misaddressed)
    }
}

/// Whether an ADD declares a connection without a session, and an UPDATE the
/// session of a known one or the same session again. This is checked before the
/// session is looked up, so that a declaration out of order is a violation
/// whatever session it names. The origin's status is left to the table and to
/// the refusal of a removed session.
fn check_order(
    coordinator: &FederationCoordinator,
    key: OriginKey,
    record: &OriginRecord,
    object: &AssembledObject,
    update: bool,
) -> Result<(), Violation> {
    let held = coordinator.origins.origin(&key);
    let object_id = *object.object_id().as_bytes();
    let is_in_order = match (update, record.generation) {
        (false, 0) => true,
        (true, 1) => held.is_some_and(|held| held.generation == 0 || held.object_id == object_id),
        _ => false,
    };
    if is_in_order {
        Ok(())
    } else {
        Err(Violation::Origin)
    }
}

/// Whether a session that an edge declares is still open. If it is, it has to be a session of this
/// edge with this user and this account.
fn is_open(
    context: &StateCoreContext,
    peer: ServerId,
    declared: OriginSession,
    account: Option<OriginAccount>,
) -> Result<bool, Violation> {
    let domain = context.domain();
    let user = domain.user_for_session(declared.session_id);
    let Some(session) = user.and_then(|user| domain.session(user)) else {
        return Ok(false);
    };
    let its_account = session.account_id().map(|account_id| OriginAccount {
        account_id,
        account_session_generation: session.account_session_generation().get(),
    });
    let is_right = session.home_server_id() == peer
        && session.user_id() == declared.user_id
        && its_account == account;
    if is_right {
        Ok(true)
    } else {
        Err(Violation::Origin)
    }
}

/// Accepts FORIGIN DEL. The deletion of an origin that has ended already, or that this
/// coordinator has forgotten since, changes nothing and is answered at once.
pub(super) fn delete(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    key: OriginKey,
    generation: u64,
    next_sequence: u64,
) -> Result<(), Violation> {
    let peer = key.home_server_id;
    let answer = FederationFrame::OriginAck {
        edge_server_id: peer,
        server_incarnation: key.server_incarnation,
        origin_id: key.origin_id,
        generation,
        object_id: None,
    };
    let deletion = coordinator
        .origins
        .proposed_deletion(key, generation, next_sequence)
        .map_err(|_| Violation::Origin)?;
    if let Some(entry) = deletion {
        let change = OriginChange::ended(context, key, entry);
        gathered::add_origin(coordinator, link, change, Some(answer), None);
    } else {
        let _sent = coordinator.send_frame(context, link, peer, &answer);
    }
    Ok(())
}

/// Tells an edge that it is ready once it has declared all of its origins and nothing is left of
/// the others. Sessions that belong to no origin end.
pub(super) fn continue_ready(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let settled = coordinator
        .peers
        .get(&peer)
        .filter(|state| state.ending_origins.is_empty());
    let live = settled.and_then(|state| {
        let live = state.live.as_ref()?;
        Some((live.incarnation, live.link))
    });
    let Some((incarnation, link)) = live else {
        return;
    };
    if coordinator.holds_traffic(context) || !coordinator.origins.awaits_ready(peer, incarnation) {
        return;
    }
    if let Err(violation) = ready(coordinator, context, peer, incarnation, link) {
        coordinator.fail_link(context, link, peer, violation);
    }
}

fn ready(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    incarnation: ServerIncarnation,
    link: LinkId,
) -> Result<(), Violation> {
    coordinator
        .origins
        .ready(peer, incarnation)
        .map_err(|_| Violation::Origin)?;
    let bound: BTreeSet<UserId> = coordinator
        .origins
        .origins_of(peer, incarnation)
        .filter(|(_, entry)| entry.status == OriginStatus::Live)
        .flat_map(|(key, _)| sessions_of(coordinator, &key))
        .collect();
    let orphans: Vec<UserId> = context
        .domain()
        .retained_peer_sessions(peer)
        .map(|(_, user)| user)
        .filter(|user| !bound.contains(user))
        .collect();
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    state.phase = PeerPhase::Ready;
    state.ending_sessions.extend(orphans);
    coordinator
        .stage_rows(
            context,
            Vec::new(),
            PendingCommit::OriginReady { peer, link },
            Some(peer),
        )
        .map_err(|_| Violation::Ceiling)
}
