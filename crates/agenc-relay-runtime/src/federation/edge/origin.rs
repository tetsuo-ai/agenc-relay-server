//! What the edge tells the coordinator about its connections.
//!
//! Every connection is an origin of requests. The edge declares it before it sends the first of
//! them, and a second time when the connection has a session. A new link carries the declarations
//! of all open connections, and then that there are no others: the coordinator ends what is
//! missing.

use agenc_relay_federation_wire::{
    CanonicalEncode, CodecError, FederationFrame, FederationHash32, OriginAccount,
    OriginDescriptor, OriginRecord, OriginSession, federation_object_id,
};
use agenc_relay_types::{AccountId, OriginId, SessionId, UserId};

use super::indexed::Entry;
use super::request::{self, EdgeCompletion, PendingKind};
use super::{EdgeConfig, EdgeFederation, Phase, Violation, history, outgoing};
use crate::connection::ConnectionGeneration;
use crate::federation::LinkId;
use crate::state_core::StateCoreContext;

/// One open connection.
pub(super) struct ConnectionOrigin {
    origin_id: OriginId,
    /// The session that the coordinator has opened for it.
    pub(super) session: Option<(SessionId, UserId)>,
    /// The account of the session, and the generation of the account's sessions.
    pub(super) account: Option<(AccountId, u64)>,
    /// Whether the client has its session. The second declaration names it.
    is_registered: bool,
    /// The last declaration that a link has carried.
    declared: Option<Declared>,
    /// The number of requests since the first declaration of this generation.
    pub(super) sequence: u64,
}

struct Declared {
    link: LinkId,
    /// 0 without a session, 1 with it.
    generation: u64,
    object_id: FederationHash32,
    is_acknowledged: bool,
}

impl Entry for ConnectionOrigin {
    type Second = OriginId;

    fn second(&self) -> OriginId {
        self.origin_id
    }
}

impl ConnectionOrigin {
    fn new(origin_id: OriginId) -> Self {
        Self {
            origin_id,
            session: None,
            account: None,
            is_registered: false,
            declared: None,
            sequence: 0,
        }
    }

    pub(super) const fn id(&self) -> OriginId {
        self.origin_id
    }

    /// The generation that its requests name.
    pub(super) fn generation(&self) -> u64 {
        self.declared
            .as_ref()
            .map_or(0, |declared| declared.generation)
    }

    /// Whether this link has carried its declaration, and the coordinator has stored it.
    pub(super) fn is_acknowledged_over(&self, link: Option<LinkId>) -> bool {
        self.declared
            .as_ref()
            .is_some_and(|declared| Some(declared.link) == link && declared.is_acknowledged)
    }

    /// Whether the coordinator has yet to hear of its session.
    pub(super) fn awaits_update(&self, link: Option<LinkId>) -> bool {
        self.is_registered && !(self.generation() == 1 && self.is_acknowledged_over(link))
    }
}

/// The declaration of a connection as it is now, and its generation.
fn declaration(
    config: &EdgeConfig,
    origin: &ConnectionOrigin,
) -> Result<(u64, Vec<u8>), CodecError> {
    let session = origin.session.filter(|_| origin.is_registered);
    let account = origin.account.filter(|_| origin.is_registered);
    let generation = u64::from(session.is_some());
    let record = OriginRecord {
        network_id: config.network_id,
        home_server_id: config.server_id,
        server_incarnation: config.incarnation,
        origin_id: origin.origin_id,
        generation,
        session: session.map(|(session_id, user_id)| OriginSession {
            session_id,
            user_id,
        }),
        account: account.map(|(account_id, account_session_generation)| OriginAccount {
            account_id,
            account_session_generation,
        }),
    };
    let object = record.to_object()?.encode_canonical()?;
    Ok((generation, object.as_slice().to_vec()))
}

/// A client has connected.
pub(super) fn opened(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    connection: ConnectionGeneration,
) {
    let Ok(origin_id) = context.random() else {
        return;
    };
    let origin = ConnectionOrigin::new(OriginId::from_bytes(origin_id));
    edge.origins.insert(connection, origin);
    declare(edge, connection);
}

/// The client has the session that the coordinator has opened for it.
pub(super) fn registered(edge: &mut EdgeFederation, connection: ConnectionGeneration) {
    let link = edge.link();
    let Some(origin) = edge.origins.get_mut(&connection) else {
        return;
    };
    origin.is_registered = true;
    // The first declaration is acknowledged before the second one is sent.
    if origin.is_acknowledged_over(link) {
        declare(edge, connection);
    }
}

fn declare(edge: &mut EdgeFederation, connection: ConnectionGeneration) {
    if matches!(edge.phase, Phase::Origins | Phase::Active) {
        edge.outgoing.declare([connection]);
        outgoing::continue_sending(edge);
    }
}

/// Sends the declaration of a connection.
pub(super) fn send_declaration(edge: &mut EdgeFederation, connection: ConnectionGeneration) {
    let Some(link) = edge.link() else {
        return;
    };
    let Some(origin) = edge.origins.get(&connection) else {
        return;
    };
    let Ok((generation, object)) = declaration(&edge.config, origin) else {
        return edge.fail_link(Violation::Codec);
    };
    let descriptor = OriginDescriptor {
        coordinator_server_id: edge.config.coordinator.server_id(),
        server_incarnation: edge.config.incarnation,
        origin_id: origin.origin_id,
        generation,
        object_id: federation_object_id(&object),
    };
    let is_sent = edge.send_object(&object, |fragment| {
        if generation == 0 {
            FederationFrame::OriginAdd {
                descriptor,
                fragment,
            }
        } else {
            FederationFrame::OriginUpdate {
                descriptor,
                fragment,
            }
        }
    });
    if is_sent && let Some(origin) = edge.origins.get_mut(&connection) {
        if origin.generation() != generation {
            origin.sequence = 0;
        }
        origin.declared = Some(Declared {
            link,
            generation,
            object_id: descriptor.object_id,
            is_acknowledged: false,
        });
    }
}

/// Takes the coordinator's answer to a declaration. Nobody waits for the answer to a deletion, or
/// for one about a connection that is deleted.
pub(super) fn acknowledged(
    edge: &mut EdgeFederation,
    origin_id: OriginId,
    generation: u64,
    object_id: Option<FederationHash32>,
) -> Result<Vec<EdgeCompletion>, Violation> {
    let Some(connection) = edge.origins.keys_with(origin_id).next() else {
        return Ok(Vec::new());
    };
    let live = edge.link();
    let origin = edge.origins.get_mut(&connection).ok_or(Violation::Phase)?;
    let is_registered = origin.is_registered;
    let declared = origin
        .declared
        .as_mut()
        .filter(|declared| {
            Some(declared.link) == live
                && declared.generation == generation
                && Some(declared.object_id) == object_id
        })
        .ok_or(Violation::Origin)?;
    declared.is_acknowledged = true;
    if is_registered && generation == 0 {
        declare(edge, connection);
        return Ok(Vec::new());
    }
    request::resend_pending_of(edge, connection);
    Ok(vec![EdgeCompletion::Ready {
        generation: connection,
    }])
}

/// A client has gone. Its session ends with its last words, and then the connection is deleted.
/// Without a link, or if the coordinator has ended the session already, it is deleted at once.
pub(super) fn closed(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    connection: ConnectionGeneration,
    last_words: &str,
) {
    history::forget(edge, connection);
    request::abandon(edge, connection);
    let origin = edge.origins.get(&connection);
    let session = origin.and_then(|origin| origin.session);
    let session = session.filter(|(_, user)| edge.replica.session(*user).is_some());
    let is_closing = session.is_some_and(|(session, _)| {
        request::send_session_close(edge, context, connection, session, last_words).is_ok()
    });
    if !is_closing {
        delete(edge, connection);
    }
}

/// Deletes the connections of clients that have left and whose sessions had ended before this link
/// was there. The coordinator has not confirmed them, so it takes no request for them.
pub(super) fn delete_ended(edge: &mut EdgeFederation) {
    let link = edge.link();
    let is_ended = |connection: &ConnectionGeneration| {
        let origin = edge.origins.get(connection);
        origin.is_some_and(|origin| !origin.is_acknowledged_over(link))
    };
    let requests = edge.pending.iter().map(|(_, request)| request);
    let closing = requests.filter(|request| matches!(request.kind, PendingKind::SessionClose));
    let connections = closing.map(|request| request.generation);
    let ended: Vec<ConnectionGeneration> = connections.filter(is_ended).collect();
    for connection in ended {
        delete(edge, connection);
    }
}

/// Deletes a connection. The coordinator ends a session that it still has.
pub(super) fn delete(edge: &mut EdgeFederation, connection: ConnectionGeneration) {
    let Some(origin) = forget(edge, connection) else {
        return;
    };
    // The next link does not declare it, which says the same.
    let Some(declared) = origin.declared.filter(|last| edge.link_is(last.link)) else {
        return;
    };
    edge.outgoing.delete(FederationFrame::OriginDel {
        coordinator_server_id: edge.config.coordinator.server_id(),
        server_incarnation: edge.config.incarnation,
        origin_id: origin.origin_id,
        generation: declared.generation,
        next_operation_sequence: origin.sequence,
    });
    outgoing::continue_sending(edge);
}

/// Ends every connection that the coordinator has ever heard of: it has ended them on its side.
pub(super) fn end_declared(edge: &mut EdgeFederation) -> Vec<EdgeCompletion> {
    let declared: Vec<ConnectionGeneration> = edge
        .origins
        .iter()
        .filter(|(_, origin)| origin.declared.is_some())
        .map(|(connection, _)| *connection)
        .collect();
    let end = |generation| {
        forget(edge, generation);
        EdgeCompletion::Resync { generation }
    };
    declared.into_iter().map(end).collect()
}

/// Removes a connection with all that waits for it.
fn forget(edge: &mut EdgeFederation, connection: ConnectionGeneration) -> Option<ConnectionOrigin> {
    let origin = edge.origins.remove(&connection)?;
    let requests: Vec<_> = edge.pending.keys_with(connection).collect();
    for request in requests {
        edge.pending.remove(&request);
    }
    history::forget(edge, connection);
    edge.outgoing.withdraw(connection);
    Some(origin)
}
