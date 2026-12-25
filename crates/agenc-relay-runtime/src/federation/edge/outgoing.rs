//! What an edge still has to send over its link.
//!
//! A new link carries the declaration of every connection and then every
//! request without a result. That can be any amount, so it is sent while the
//! link has room.

use std::collections::{BTreeSet, VecDeque};

use agenc_relay_federation_wire::FederationFrame;
use agenc_relay_types::{EventId, RequestId};

use super::{EdgeFederation, Phase, origin, request};
use crate::connection::ConnectionGeneration;

/// What waits for room, in the order it is sent.
#[derive(Default)]
pub(super) struct Outgoing {
    /// The last event that is stored. Its acknowledgement covers all before it.
    acknowledgement: Option<(u64, EventId)>,
    declarations: BTreeSet<ConnectionGeneration>,
    /// Whether the coordinator has yet to hear that every connection is declared.
    end: bool,
    /// One for each connection that has closed since this link declared it.
    deletions: VecDeque<FederationFrame>,
    requests: VecDeque<RequestId>,
}

impl Outgoing {
    pub(super) fn declare(&mut self, connections: impl IntoIterator<Item = ConnectionGeneration>) {
        self.declarations.extend(connections);
    }

    pub(super) fn withdraw(&mut self, connection: ConnectionGeneration) {
        self.declarations.remove(&connection);
    }

    pub(super) fn delete(&mut self, deletion: FederationFrame) {
        self.deletions.push_back(deletion);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.acknowledgement.is_none()
            && self.declarations.is_empty()
            && !self.end
            && self.deletions.is_empty()
            && self.requests.is_empty()
    }

    /// Whether the link has carried the declarations of all connections and their end.
    pub(super) const fn has_ended_declarations(&self) -> bool {
        !self.end
    }
}

/// Declares every connection over a new link, and that these are all.
pub(super) fn declare_all(edge: &mut EdgeFederation) {
    edge.outgoing.declare(edge.origins.keys().copied());
    edge.outgoing.end = true;
    continue_sending(edge);
}

/// Tells the coordinator which events are stored. A link that has not resumed
/// says that itself.
pub(super) fn acknowledge(edge: &mut EdgeFederation) {
    if matches!(edge.phase, Phase::Origins | Phase::Active) {
        edge.outgoing.acknowledgement = edge.cursor;
        continue_sending(edge);
    }
}

/// Sends requests over an active link. Before that they wait for the next
/// resume, which sends the same bytes.
pub(super) fn send_requests(
    edge: &mut EdgeFederation,
    requests: impl IntoIterator<Item = RequestId>,
) {
    if edge.phase == Phase::Active {
        edge.outgoing.requests.extend(requests);
        continue_sending(edge);
    }
}

/// Sends what waits while the link has room.
pub(super) fn continue_sending(edge: &mut EdgeFederation) {
    while edge.has_room() && send_next(edge) {}
}

/// Sends one thing. Returns `false` if nothing waits.
fn send_next(edge: &mut EdgeFederation) -> bool {
    let waiting = &mut edge.outgoing;
    if let Some((delivery_sequence, event_id)) = waiting.acknowledgement.take() {
        let stored = FederationFrame::Ack {
            coordinator_server_id: edge.config.coordinator.server_id(),
            delivery_sequence,
            event_id,
        };
        edge.send_frame(&stored);
    } else if let Some(connection) = waiting.declarations.pop_first() {
        origin::send_declaration(edge, connection);
    } else if std::mem::take(&mut waiting.end) {
        let end = FederationFrame::OriginEnd {
            coordinator_server_id: edge.config.coordinator.server_id(),
            server_incarnation: edge.config.incarnation,
        };
        edge.send_frame(&end);
    } else if let Some(deletion) = waiting.deletions.pop_front() {
        edge.send_frame(&deletion);
    } else if let Some(request_id) = waiting.requests.pop_front() {
        request::transmit(edge, request_id);
    } else {
        return false;
    }
    true
}
