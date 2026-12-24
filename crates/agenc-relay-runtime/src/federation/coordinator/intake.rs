//! Which request the coordinator takes next.
//!
//! It takes one at a time, and none while a batch is open: a request plans
//! against the current state and stages its own batch, or reads the rows that
//! its answer needs. The others wait in the order of their arrival. They stay
//! charged to the ingress budget of their link, so a busy coordinator refuses
//! none of them.

use std::ops::Bound;

use agenc_relay_domain::DomainError;
use agenc_relay_federation_wire::{AssembledObject, OperationDescriptor};
use agenc_relay_types::ServerId;

use super::request::{self, FreshRequest};
use super::{FederationCoordinator, PeerState, Violation};
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{CryptoCompletionMessage, CryptoJobId};
use crate::channels::{FederatedDeferred, FederatedRefusal};
use crate::federation::{IngressCharge, LinkId};
use crate::state_core::StateCoreContext;

/// One request of a link that waits for its turn.
pub(super) struct QueuedRequest {
    pub(super) link: LinkId,
    pub(super) descriptor: OperationDescriptor,
    pub(super) object: AssembledObject,
    pub(super) charge: Option<IngressCharge>,
}

/// A request that waits for a channel key. Those behind it on the link wait
/// as well, so that the operations of each origin keep their order.
pub(super) struct KeyDerivation {
    pub(super) job: CryptoJobId,
    link: LinkId,
    request: FreshRequest,
    deferred: FederatedDeferred,
}

impl PeerState {
    /// Forgets the requests of a link that ended. The edge sends them again
    /// over its next one.
    pub(super) fn forget_requests(&mut self, context: &mut StateCoreContext) {
        self.queued.clear();
        if let Some(derivation) = self.derivation.take() {
            let _cancelled = context.crypto_mut().cancel(derivation.job);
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
/// are left wait for a key.
pub(super) fn drain_queued(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
) {
    while !coordinator.holds_traffic(context) && !awaits_rows(coordinator) {
        let Some((peer, queued)) = next_queued(coordinator) else {
            return;
        };
        coordinator.drain_cursor = Some(peer);
        let link = queued.link;
        if let Err(violation) = request::execute(coordinator, context, peer, queued) {
            coordinator.fail_link(context, link, peer, violation);
        }
    }
}

/// Whether the request taken last reads the rows that its answer needs.
pub(super) fn awaits_rows(coordinator: &FederationCoordinator) -> bool {
    coordinator.replay.is_some() || coordinator.history.busy()
}

/// Takes the next queued request. Edges take turns, starting after the one
/// that was served last, so a busy one cannot starve another.
pub(super) fn next_queued(
    coordinator: &mut FederationCoordinator,
) -> Option<(ServerId, QueuedRequest)> {
    let served_last = coordinator.drain_cursor;
    let after = served_last.map_or(Bound::Unbounded, Bound::Excluded);
    let mut later = coordinator.peers.range_mut((after, Bound::Unbounded));
    if let Some(next) = later.find_map(first_queued) {
        return Some(next);
    }
    let mut earlier = coordinator.peers.range_mut(..=served_last?);
    earlier.find_map(first_queued)
}

fn first_queued((peer, state): (&ServerId, &mut PeerState)) -> Option<(ServerId, QueuedRequest)> {
    if state.derivation.is_some() {
        return None;
    }
    state.queued.pop_front().map(|request| (*peer, request))
}

/// Derives the next channel key that a request needs, or answers the request
/// once it has them all.
pub(super) fn derive_keys(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    request: FreshRequest,
    mut deferred: FederatedDeferred,
) -> Result<(), Violation> {
    let decision = match deferred.submit_next(context) {
        Ok(Some(job)) => {
            let state = coordinator.peers.get_mut(&peer);
            state.ok_or(Violation::Misaddressed)?.derivation = Some(KeyDerivation {
                job,
                link,
                request,
                deferred,
            });
            return Ok(());
        }
        Ok(None) => deferred.finish(context),
        Err(_) => Err(FederatedRefusal::Public(DomainError::ServerBusy)),
    };
    request::finish_planned(coordinator, context, link, peer, request, decision)
}

/// Goes on with the request that waited for this key.
pub(super) fn key_derived(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    message: CryptoCompletionMessage<CryptoJobOutput>,
) {
    let waiting = coordinator.peers.iter_mut().find_map(|(peer, state)| {
        let derivation = state
            .derivation
            .take_if(|derivation| derivation.job == message.job_id)?;
        Some((*peer, derivation))
    });
    let Some((peer, derivation)) = waiting else {
        return;
    };
    let KeyDerivation {
        link,
        request,
        mut deferred,
        ..
    } = derivation;
    let outcome = match deferred.complete(message.output) {
        Ok(()) => derive_keys(coordinator, context, link, peer, request, deferred),
        Err(refusal) => {
            request::finish_planned(coordinator, context, link, peer, request, Err(refusal))
        }
    };
    if let Err(violation) = outcome {
        coordinator.fail_link(context, link, peer, violation);
    }
    drain_queued(coordinator, context);
}
