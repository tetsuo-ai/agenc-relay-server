//! What an edge still has to send over its link.
//!
//! A new link carries the declaration of every connection and then every
//! request without a result. Both can be more than the queue of the link
//! holds, so they are sent while it has room. Each of them is answered, and
//! what the coordinator sends is the occasion to go on.

use std::collections::{BTreeSet, VecDeque};

use agenc_relay_types::RequestId;

use super::{EdgeFederation, Phase, request, sync};
use crate::connection::ConnectionGeneration;
use crate::state_core::StateCoreContext;

/// What waits for room, in the order it is sent.
#[derive(Default)]
pub(super) struct Outgoing {
    /// Connections that the link has not carried the declaration of.
    pub(super) declarations: BTreeSet<ConnectionGeneration>,
    requests: VecDeque<RequestId>,
}

/// Declares every connection over a new link.
pub(super) fn declare_all(edge: &mut EdgeFederation, context: &mut StateCoreContext) {
    edge.outgoing.declarations = edge.origins.keys().copied().collect();
    continue_sending(edge, context);
}

/// Sends requests over an active link. Before that they wait for the next
/// resume, which sends the same bytes.
pub(super) fn send_requests(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    requests: impl IntoIterator<Item = RequestId>,
) {
    if edge.phase == Phase::Active {
        edge.outgoing.requests.extend(requests);
        continue_sending(edge, context);
    }
}

/// Sends what waits while the link has room.
pub(super) fn continue_sending(edge: &mut EdgeFederation, context: &mut StateCoreContext) {
    while edge.has_room() {
        if let Some(connection) = edge.outgoing.declarations.pop_first() {
            request::replay_origin(edge, context, connection);
            if edge.outgoing.declarations.is_empty() {
                sync::activate_origins(edge, context);
            }
        } else if let Some(request_id) = edge.outgoing.requests.pop_front() {
            request::transmit(edge, context, request_id);
        } else {
            return;
        }
    }
}
