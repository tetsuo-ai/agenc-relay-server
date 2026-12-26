//! What clients of edges ask for their encrypted conversations (section 12 of that protocol).
//!
//! An edge sends a client's request as a call. The coordinator knows the session, so it knows the
//! account and the device. The answer goes back with the number of the call, unless the link or
//! the session has ended by then. Nothing of this is stored, and it needs no turn among the frames.

use std::collections::BTreeMap;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::Kind;
use agenc_relay_conversations::service::{Call, Notify};
use agenc_relay_storage::federation_records::PeerPhase;
use agenc_relay_types::{ServerId, UserId};

use super::{FederationCoordinator, LinkId, LiveLink, Violation};
use crate::connection::{Joined, ServiceObject};
use crate::conversations::{Asker, BUSY, refusal};
use crate::federation::LinkCloseReason;
use crate::federation::link::link_memory;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// How many sessions one notice names.
const NOTIFIED_SESSIONS: usize = 1_024;

/// A request of a client of an edge.
pub(crate) struct ClientCall {
    pub(crate) asker: Asker,
    pub(crate) user: UserId,
    pub(crate) request: ServiceObject,
}

impl FederationCoordinator {
    /// Reads a call. Nobody waits for the answer if the session or the link has ended.
    pub(super) fn take_call(
        &mut self,
        context: &mut StateCoreContext,
        (link, peer): (LinkId, ServerId),
        joined: Joined,
    ) -> Option<ClientCall> {
        if !self.link_is_live(link, peer) {
            return None;
        }
        // Without the link, the edge answers its client at once.
        if context.is_quiescing() {
            self.end_link(context, link, peer, LinkCloseReason::Cancelled);
            return None;
        }
        let phase = self.peers.get(&peer).map(|state| state.phase);
        if phase != Some(PeerPhase::Ready) {
            self.fail_link(context, link, peer, Violation::Phase);
            return None;
        }
        let call = joined.id;
        let Some(object) = joined.object else {
            self.answer_call(link, call, refusal(&BUSY));
            return None;
        };
        let (bytes, memory) = object.into_parts();
        let Ok(Call { user, request }) = Call::decode(&bytes) else {
            self.fail_link(context, link, peer, Violation::Codec);
            return None;
        };
        let session = context.domain().session(user)?;
        if session.home_server_id() != peer {
            self.fail_link(context, link, peer, Violation::Origin);
            return None;
        }
        Some(ClientCall {
            asker: Asker::Edge { link, call },
            user,
            request: ServiceObject::new(request, memory),
        })
    }

    /// Returns the answer to a call, if its link is still there.
    pub(crate) fn answer_call(&self, link: LinkId, call: u32, answer: ServiceObject) {
        let peer = self.links.get(&link);
        if let Some(live) = peer.and_then(|peer| self.live_link(*peer)) {
            live.handle.send_object(Kind::Return, call, answer);
        }
    }

    /// Passes a notice on to the edges on which these sessions are.
    pub(crate) fn notify(
        &self,
        context: &StateCoreContext,
        users: Vec<UserId>,
        notice: &Arc<[u8]>,
    ) {
        let mut edges: BTreeMap<ServerId, Vec<UserId>> = BTreeMap::new();
        for user in users {
            if let Some(session) = context.domain().session(user) {
                let edge = edges.entry(session.home_server_id()).or_default();
                edge.push(user);
            }
        }
        let memory = link_memory(context.backing_reservations());
        for (edge, users) in edges {
            let Some(live) = self.live_link(edge) else {
                // When the link is back, the edge tells its clients that something has changed.
                continue;
            };
            for users in users.chunks(NOTIFIED_SESSIONS) {
                let notify = Notify {
                    users: users.to_vec(),
                    notice: notice.to_vec(),
                };
                let notify = notify.encode().ok().and_then(|notify| {
                    let memory = memory.reserve(notify.len()).ok()?;
                    Some(ServiceObject::new(notify, Some(memory)))
                });
                live.handle.notify(notify);
            }
        }
    }

    fn live_link(&self, peer: ServerId) -> Option<&LiveLink> {
        self.peers.get(&peer)?.live.as_ref()
    }
}
