//! The results of the requests.
//!
//! A result leaves after all events that its edge was to get when the request was carried out. So
//! the edge knows what has changed before its client hears of it. While these events wait for
//! room on the link, the result waits at its place between them and the later ones. The next
//! request of the edge waits as well, so one result is held at most.

use agenc_relay_federation_wire::{FederationFrame, OperationDescriptor, federation_object_id};
use agenc_relay_types::ServerId;

use super::outbox::Delivery;
use super::{FederationCoordinator, send_object};
use crate::federation::LinkId;
use crate::state_core::StateCoreContext;

/// A result that waits for the events ahead of it.
pub(super) struct HeldResult {
    /// The number of the first event after it.
    next_event: u64,
    /// That of the request.
    descriptor: OperationDescriptor,
    encoded: Vec<u8>,
}

/// Sends the result of a request that has come over this link, once its turn has come.
pub(super) fn send(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    (link, peer): (LinkId, ServerId),
    descriptor: OperationDescriptor,
    encoded: Vec<u8>,
) {
    if !coordinator.link_is_live(link, peer) {
        return;
    }
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let result = HeldResult {
        next_event: state.outbox.reserved_next,
        descriptor,
        encoded,
    };
    if matches!(state.delivery, Delivery::Live) {
        send_now(coordinator, context, peer, &result);
    } else {
        state.held_result = Some(result);
    }
}

/// Sends the result that has its place before this event, if there is one.
pub(super) fn send_held(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    next_event: u64,
) {
    let held = coordinator.peers.get_mut(&peer).and_then(|state| {
        let held = &mut state.held_result;
        held.take_if(|result| result.next_event <= next_event)
    });
    if let Some(result) = held {
        send_now(coordinator, context, peer, &result);
    }
}

fn send_now(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    result: &HeldResult,
) {
    let state = coordinator.peers.get(&peer);
    let Some(live) = state.and_then(|state| state.live.as_ref()) else {
        return;
    };
    let link = live.link;
    let descriptor = OperationDescriptor {
        addressed_server_id: peer,
        object_id: federation_object_id(&result.encoded),
        ..result.descriptor
    };
    let name = &coordinator.config.server_name;
    let sent = send_object(&live.handle, name, &result.encoded, |fragment| {
        FederationFrame::Result {
            descriptor,
            fragment,
        }
    });
    if let Err(failure) = sent {
        coordinator.send_failed(context, link, peer, failure);
    }
}
