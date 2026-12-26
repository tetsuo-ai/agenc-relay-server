//! Which request the coordinator takes next.
//!
//! It takes one at a time, and none while a batch is open: a request plans
//! against the current state and stages its own batch, or reads the rows that
//! its answer needs. The others wait in the order of their arrival. They stay
//! charged to the ingress budget of their link, so a busy coordinator refuses
//! none of them.

use std::ops::Bound;

use agenc_relay_federation_wire::{AssembledObject, OperationDescriptor};
use agenc_relay_types::ServerId;

use super::request::{self, FreshRequest};
use super::{FederationCoordinator, PeerState, Violation, command, login};
use crate::accounts::LoginReply;
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{CryptoCompletionMessage, CryptoJobId};
use crate::channels::{RemoteCommand, RemoteKeys};
use crate::federation::{IngressCharge, LinkId};
use crate::state_core::StateCoreContext;

/// One request of a link that waits for its turn.
pub(super) struct QueuedRequest {
    pub(super) link: LinkId,
    pub(super) descriptor: OperationDescriptor,
    pub(super) object: AssembledObject,
    pub(super) charge: Option<IngressCharge>,
}

/// A request that waits for work done elsewhere. Those behind it on the link
/// wait as well, so that the operations of each origin keep their order.
pub(super) struct Waiting {
    pub(super) link: LinkId,
    pub(super) request: FreshRequest,
    pub(super) work: Work,
}

/// What a request waits for.
pub(super) enum Work {
    /// A channel key.
    Key(CryptoJobId, Box<AwaitedKeys>),
    /// The account service, which has answered once this holds a reply.
    Login(Option<LoginReply>),
}

/// A command whose keys are being worked on.
pub(super) struct AwaitedKeys {
    pub(super) command: RemoteCommand,
    pub(super) keys: Box<RemoteKeys>,
}

/// What an edge is served with when its turn comes.
pub(super) enum Turn {
    Request(QueuedRequest),
    /// The reply to the request that waited for the account service.
    Login(LinkId, Box<FreshRequest>, LoginReply),
}

impl PeerState {
    /// Forgets the requests of a link that ended. The edge sends them again
    /// over its next one.
    pub(super) fn forget_requests(&mut self, context: &mut StateCoreContext) {
        self.queued.clear();
        if let Some(Waiting {
            work: Work::Key(job, _),
            ..
        }) = self.waiting.take()
        {
            context.crypto_mut().cancel(job);
        }
    }

    /// The key that a request of the live link waits for.
    pub(super) fn awaited_key(&self) -> Option<CryptoJobId> {
        match self.waiting.as_ref()?.work {
            Work::Key(job, _) => Some(job),
            Work::Login(_) => None,
        }
    }

    /// Whether a request can be served. The result of the last one has to leave first.
    pub(super) fn has_turn(&self) -> bool {
        let is_next = self
            .waiting
            .as_ref()
            .map_or(!self.queued.is_empty(), |waiting| {
                matches!(waiting.work, Work::Login(Some(_)))
            });
        is_next && self.held_result.is_none()
    }

    /// Whether a request can be served and the link has room for its answer.
    fn can_be_served(&self) -> bool {
        self.has_turn() && self.link_has_room()
    }

    /// Takes the request that is next.
    fn next_turn(&mut self) -> Option<Turn> {
        if !self.can_be_served() {
            return None;
        }
        let answered = self
            .waiting
            .take_if(|waiting| matches!(waiting.work, Work::Login(Some(_))));
        match answered {
            Some(Waiting {
                link,
                request,
                work: Work::Login(Some(reply)),
            }) => Some(Turn::Login(link, Box::new(request), reply)),
            _ => self.queued.pop_front().map(Turn::Request),
        }
    }
}

/// Receives one complete request object from a live link.
pub(super) fn receive(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    request: QueuedRequest,
) -> Result<(), Violation> {
    coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?
        .queued
        .push_back(request);
    drain_queued(coordinator, context);
    Ok(())
}

/// Takes requests until one stages a batch or reads rows, or until those that
/// are left wait for something. Gathered changes are stored first, because
/// they can be about the connection of a request.
pub(super) fn drain_queued(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
) {
    while !coordinator.holds_traffic(context)
        && !awaits_rows(coordinator)
        && coordinator.gathered.is_empty()
    {
        let Some((peer, turn)) = next_turn(coordinator) else {
            return;
        };
        coordinator.drain_cursor = Some(peer);
        let (link, outcome) = match turn {
            Turn::Request(queued) => (
                queued.link,
                request::execute(coordinator, context, peer, queued),
            ),
            Turn::Login(link, request, reply) => (
                link,
                login::finish(coordinator, context, link, peer, *request, reply),
            ),
        };
        if let Err(violation) = outcome {
            coordinator.fail_link(context, link, peer, violation);
        }
    }
}

/// Whether the request taken last reads the rows that its answer needs.
pub(super) fn awaits_rows(coordinator: &FederationCoordinator) -> bool {
    coordinator.replay.is_some() || coordinator.history.busy()
}

/// Whether there is a request to serve, once no batch is open.
pub(super) fn has_request(coordinator: &FederationCoordinator) -> bool {
    !awaits_rows(coordinator) && coordinator.peers.values().any(PeerState::can_be_served)
}

/// Takes what is next. Edges take turns, starting after the one that was
/// served last, so a busy one cannot starve another.
pub(super) fn next_turn(coordinator: &mut FederationCoordinator) -> Option<(ServerId, Turn)> {
    let served_last = coordinator.drain_cursor;
    let after = served_last.map_or(Bound::Unbounded, Bound::Excluded);
    let turn_of = |(peer, state): (&ServerId, &mut PeerState)| Some((*peer, state.next_turn()?));
    let mut later = coordinator.peers.range_mut((after, Bound::Unbounded));
    if let Some(next) = later.find_map(turn_of) {
        return Some(next);
    }
    let mut earlier = coordinator.peers.range_mut(..=served_last?);
    earlier.find_map(turn_of)
}

/// Derives the next channel key that a command needs, or finishes the command once it has them all.
pub(super) fn derive_keys(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    request: FreshRequest,
    mut awaited: Box<AwaitedKeys>,
) -> Result<(), Violation> {
    let next = awaited.keys.work.submit_next(context);
    if let Ok(Some(job)) = next {
        let state = coordinator.peers.get_mut(&peer);
        state.ok_or(Violation::Misaddressed)?.waiting = Some(Waiting {
            link,
            request,
            work: Work::Key(job, awaited),
        });
        return Ok(());
    }
    let AwaitedKeys { command, keys } = *awaited;
    let decision = match next {
        Err(error) => command.refused(context, error),
        Ok(_) => command.finish(context, *keys),
    };
    command::finish(
        coordinator,
        context,
        link,
        peer,
        request,
        &command,
        decision,
    )
}

/// Goes on with the request that waited for this key.
pub(super) fn key_derived(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    message: CryptoCompletionMessage<CryptoJobOutput>,
) {
    let waiting = coordinator.peers.iter_mut().find_map(|(peer, state)| {
        if state.awaited_key() != Some(message.job_id) {
            return None;
        }
        Some((*peer, state.waiting.take()?))
    });
    let Some((
        peer,
        Waiting {
            link,
            request,
            work: Work::Key(_, mut awaited),
        },
    )) = waiting
    else {
        return;
    };
    let outcome = match awaited.keys.work.complete(message.output) {
        Ok(()) => derive_keys(coordinator, context, link, peer, request, awaited),
        Err(error) => {
            let command = &awaited.command;
            let decision = command.refused(context, error);
            command::finish(coordinator, context, link, peer, request, command, decision)
        }
    };
    if let Err(violation) = outcome {
        coordinator.fail_link(context, link, peer, violation);
    }
    drain_queued(coordinator, context);
}
