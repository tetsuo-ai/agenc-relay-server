//! Requests that an edge sends to the coordinator for its clients.
//!
//! Until the result of a request is there, the edge sends it again over every new link, and the
//! coordinator carries it out once.

use agenc_relay_client_wire::{LoginAnswer, ParsedMessage, WireMessage};
use agenc_relay_domain::DomainError;
use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_federation_wire::{
    CanonicalEncode, CodecError, FederationFrame, OperationDescriptor, ReplayKey, RequestHeader,
    federation_object_id,
};
use agenc_relay_types::{FederationOpcode, RequestId, SessionId, UserId};

use super::echo::Echo;
use super::indexed::Entry;
use super::{EdgeFederation, Phase, Violation, outgoing};
use crate::accounts::Question;
use crate::budget::MemoryPermit;
use crate::client_render::Unanswered;
use crate::connection::{ClientRequest, ConnectionGeneration, ServiceObject};
use crate::federation::codec::operations::FederatedOperation;
use crate::federation::codec::results::{ResultArm, ResultObject};
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// What the router does when a request finishes.
pub enum EdgeCompletion {
    /// The relay ended the session of this client.
    SessionEnded {
        /// The client connection.
        generation: ConnectionGeneration,
        /// Why it ended.
        kind: SessionHideKind,
    },
    /// The coordinator answered a message of a login, or cannot be asked.
    LoginAnswered {
        /// The client connection.
        generation: ConnectionGeneration,
        /// Which of the client's attempts the answer belongs to.
        attempt: u8,
        /// The answer for the client.
        answer: LoginAnswer,
    },
    /// The coordinator registered the session: bind it and run the welcome.
    SessionRegistered {
        /// The client connection.
        generation: ConnectionGeneration,
        /// The accepted session identity.
        session_id: SessionId,
        /// The per-connection user identity.
        user_id: UserId,
        /// The registration event generation the state machine expects.
        event_generation: u64,
        /// The registered nickname.
        nickname: String,
    },
    /// Registration was refused.
    RegistrationRefused {
        /// The client connection.
        generation: ConnectionGeneration,
        /// The registration event generation the state machine expects.
        event_generation: u64,
        /// Whether the client may try again with another nickname.
        nickname_in_use: bool,
    },
    /// The link broke while the client waited for its session.
    RegistrationLost {
        /// The client connection.
        generation: ConnectionGeneration,
        /// The registration event generation the state machine expects.
        event_generation: u64,
    },
    /// The answer to a command, or the last part of a longer one.
    Answered(EdgeAnswer),
    /// A part of an answer that goes on.
    PartAnswered {
        /// The part.
        answer: EdgeAnswer,
        /// Where the next part starts.
        next: [u8; 32],
    },
    /// The coordinator does not answer a command, or not to its end.
    Unanswered {
        /// What the client gets before the reason.
        answer: EdgeAnswer,
        /// Why there is no more.
        reason: Unanswered,
    },
    /// The coordinator has not carried out a command.
    Refused {
        /// The client connection.
        generation: ConnectionGeneration,
        /// The client's line.
        message: Box<ParsedMessage>,
        /// The reason.
        error: DomainError,
    },
    /// Nothing that the client sent is on its way any more, so its next line can run.
    Ready {
        /// The client connection.
        generation: ConnectionGeneration,
    },
    /// The link lost synchronization; the registered client must reconnect.
    Resync {
        /// The client connection.
        generation: ConnectionGeneration,
    },
    /// The answer to a request for the encrypted conversations of a client.
    ServiceAnswered {
        /// The request.
        request: ClientRequest,
        /// The answer, as the client gets it.
        answer: ServiceObject,
    },
    /// Something has changed in the encrypted conversations of these clients.
    ServiceNotice {
        /// Their sessions. An empty list means all sessions of devices.
        users: Vec<UserId>,
        /// The notice, as the clients get it.
        notice: Arc<[u8]>,
    },
}

/// What a client gets for a command.
pub struct EdgeAnswer {
    /// The client connection.
    pub generation: ConnectionGeneration,
    /// The client's line.
    pub message: Box<ParsedMessage>,
    /// The lines of the answer, as the client reads them.
    pub lines: Vec<WireMessage>,
    /// The memory of lines that were kept for the answer.
    pub backing: Vec<MemoryPermit>,
}

/// Why a request was sent.
pub(crate) enum PendingKind {
    /// A client registers.
    SessionOpen {
        event_generation: u64,
        nickname: agenc_relay_domain::NicknameValue,
    },
    /// A message of the client's login.
    Login { attempt: u8 },
    /// The line of a client that waits for the answer.
    Command { message: Box<ParsedMessage> },
    /// The line of a client that reads history.
    History { message: Box<ParsedMessage> },
    /// The client has left. Its session ends, and then its connection is deleted.
    SessionClose,
    /// Nobody waits for the result.
    Unattended,
}

/// A request whose result has not had its turn yet.
pub(super) struct PendingRequest {
    pub(super) generation: ConnectionGeneration,
    pub(super) kind: PendingKind,
    pub(super) header: RequestHeader,
    pub(super) bytes: Vec<u8>,
    pub(super) sent: bool,
    pub(super) echoes: Vec<Echo>,
}

impl Entry for PendingRequest {
    type Second = ConnectionGeneration;

    fn second(&self) -> ConnectionGeneration {
        self.generation
    }
}

impl PendingRequest {
    /// The answer to `message` as far as events have it.
    pub(super) fn begin_answer(&mut self, message: Box<ParsedMessage>) -> EdgeAnswer {
        let echoes = std::mem::take(&mut self.echoes);
        let (lines, backing) = echoes
            .into_iter()
            .map(|echo| (echo.line, echo.backing))
            .unzip();
        EdgeAnswer {
            generation: self.generation,
            message,
            lines,
            backing,
        }
    }

    /// Whether the answer to `message` has nothing for the client.
    fn is_silent(&self, message: &ParsedMessage, result: &ResultObject) -> bool {
        matches!(result.arm, ResultArm::Answered)
            && result.replies().is_ok_and(<[_]>::is_empty)
            && !message.answer().is_labelled()
    }
}

/// Encodes one request for the connection's origin, consuming the next
/// operation sequence.
pub(super) fn prepare_request(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    operation: &FederatedOperation,
) -> Result<(RequestId, RequestHeader, Vec<u8>), Violation> {
    prepare_encoded(edge, context, generation, operation.opcode(), |header| {
        let arm = operation.to_object()?;
        Ok(header.build(&arm)?.encode_canonical()?.as_slice().to_vec())
    })
}

pub(super) fn prepare_encoded(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    opcode: FederationOpcode,
    encode: impl FnOnce(&RequestHeader) -> Result<Vec<u8>, CodecError>,
) -> Result<(RequestId, RequestHeader, Vec<u8>), Violation> {
    let random = context.random()?;
    let link = edge.link();
    let unanswered = edge.pending.with(generation);
    let first_unanswered = unanswered
        .map(|(_, pending)| pending.header.replay_key.operation_sequence)
        .min();
    let origin = edge.origins.get_mut(&generation).ok_or(Violation::Phase)?;
    if origin.awaits_update(link) {
        return Err(Violation::Phase);
    }
    let request_id = RequestId::from_bytes(random);
    let header = RequestHeader {
        network_id: edge.config.network_id,
        replay_key: ReplayKey {
            home_server_id: edge.config.server_id,
            server_incarnation: edge.config.incarnation,
            origin_id: origin.id(),
            origin_generation: origin.generation(),
            operation_sequence: origin.sequence,
        },
        first_unanswered: first_unanswered.unwrap_or(origin.sequence),
        request_id,
        opcode,
    };
    let bytes = encode(&header).map_err(|_| Violation::Codec)?;
    origin.sequence = origin.sequence.checked_add(1).ok_or(Violation::Ceiling)?;
    Ok((request_id, header, bytes))
}

/// Registers a prepared request as pending and transmits it.
pub(super) fn register_request(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    prepared: (RequestId, RequestHeader, Vec<u8>),
    kind: PendingKind,
) {
    let (request_id, header, bytes) = prepared;
    // What a client sent before it left is carried out. Nobody waits for an answer any more, but
    // the lines behind a registration need its session.
    let is_awaited = context.sessions().sink_for_generation(generation).is_some()
        || matches!(
            kind,
            PendingKind::SessionOpen { .. } | PendingKind::SessionClose
        );
    let request = PendingRequest {
        generation,
        kind: if is_awaited {
            kind
        } else {
            PendingKind::Unattended
        },
        header,
        bytes,
        sent: false,
        echoes: Vec::new(),
    };
    edge.pending.insert(request_id, request);
    edge.counters.requests_sent = edge.counters.requests_sent.saturating_add(1);
    outgoing::send_requests(edge, [request_id]);
}

/// Transmits one pending request, unless it was sent or the coordinator has
/// yet to hear of its connection.
pub(super) fn transmit(edge: &mut EdgeFederation, request_id: RequestId) {
    let Some(pending) = edge
        .pending
        .get(&request_id)
        .filter(|pending| !pending.sent)
    else {
        return;
    };
    let key = pending.header.replay_key;
    let is_declared = edge.origins.get(&pending.generation).is_some_and(|origin| {
        origin.generation() == key.origin_generation && origin.is_acknowledged_over(edge.link())
    });
    if !is_declared {
        return;
    }
    let descriptor = OperationDescriptor {
        addressed_server_id: edge.config.coordinator.server_id(),
        server_incarnation: key.server_incarnation,
        origin_id: key.origin_id,
        origin_generation: key.origin_generation,
        operation_sequence: key.operation_sequence,
        request_id,
        object_id: federation_object_id(&pending.bytes),
    };
    let bytes = pending.bytes.clone();
    let sent = edge.send_object(&bytes, |fragment| FederationFrame::Request {
        descriptor,
        fragment,
    });
    if sent && let Some(pending) = edge.pending.get_mut(&request_id) {
        pending.sent = true;
    }
}

/// Sends every unanswered request over a new link.
pub(super) fn resend_pending(edge: &mut EdgeFederation) {
    let requests = in_order(edge.pending.iter().map(|(id, pending)| (*id, pending)));
    outgoing::send_requests(edge, requests);
}

/// Sends the requests that have waited for the declaration of their connection.
pub(super) fn resend_pending_of(edge: &mut EdgeFederation, generation: ConnectionGeneration) {
    let requests = in_order(edge.pending.with(generation));
    outgoing::send_requests(edge, requests);
}

/// The requests by connection, and for each connection in the order of their numbers.
fn in_order<'a>(requests: impl Iterator<Item = (RequestId, &'a PendingRequest)>) -> Vec<RequestId> {
    let mut order: Vec<_> = requests
        .map(|(id, pending)| (pending.header.replay_key.to_bytes(), id))
        .collect();
    order.sort_unstable();
    order.into_iter().map(|(_, id)| id).collect()
}

/// Nobody waits any more for what a client has asked for. The requests stay, because the
/// coordinator counts the requests of a connection.
pub(super) fn abandon(edge: &mut EdgeFederation, generation: ConnectionGeneration) {
    let requests: Vec<_> = edge.pending.keys_with(generation).collect();
    for request_id in requests {
        if let Some(pending) = edge.pending.get_mut(&request_id) {
            pending.kind = PendingKind::Unattended;
            pending.echoes.clear();
        }
    }
}

/// The user whose client is told something by this result.
pub(super) fn answered_user(edge: &EdgeFederation, result: &ResultObject) -> Option<UserId> {
    if let ResultArm::SessionRegistered(registered) = &result.arm {
        return Some(registered.user_id);
    }
    let pending = edge.pending.get(&result.header.request_id)?;
    let is_silent = match &pending.kind {
        PendingKind::Command { message } => pending.is_silent(message, result),
        _ => false,
    };
    let origin = edge.origins.get(&pending.generation)?;
    let session = origin.session.filter(|_| !is_silent);
    session.map(|(_, user_id)| user_id)
}

/// Requests a session for a connection that completed local registration.
pub(super) fn send_session_open(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    event_generation: u64,
    nickname: &str,
    realname: &str,
    logged_in: bool,
) -> Result<(), Violation> {
    let parsed =
        agenc_relay_domain::NicknameValue::parse(nickname).map_err(|_| Violation::Codec)?;
    let operation = FederatedOperation::SessionOpen {
        logged_in,
        nickname: nickname.to_owned(),
        realname: realname.to_owned(),
    };
    let prepared = prepare_request(edge, context, generation, &operation)?;
    register_request(
        edge,
        context,
        generation,
        prepared,
        PendingKind::SessionOpen {
            event_generation,
            nickname: parsed,
        },
    );
    Ok(())
}

/// Asks the coordinator about one message of a client's login.
pub(super) fn send_login(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    attempt: u8,
    question: Question,
) -> Result<(), Violation> {
    let Question {
        mechanism,
        first,
        message,
        channel_binding,
        ..
    } = question;
    let operation = FederatedOperation::Login {
        mechanism,
        first,
        message,
        channel_binding,
    };
    let prepared = prepare_request(edge, context, generation, &operation)?;
    register_request(
        edge,
        context,
        generation,
        prepared,
        PendingKind::Login { attempt },
    );
    Ok(())
}

/// Closes the session of a client that has left, with its last words.
pub(super) fn send_session_close(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    session_id: SessionId,
    reason: &str,
) -> Result<(), Violation> {
    // A relay that shuts down does not wait for the answer.
    if edge.phase != Phase::Active || context.is_quiescing() {
        return Err(Violation::Phase);
    }
    let operation = FederatedOperation::SessionClose {
        session_id,
        reason: reason.to_owned(),
    };
    let prepared = prepare_request(edge, context, generation, &operation)?;
    register_request(
        edge,
        context,
        generation,
        prepared,
        PendingKind::SessionClose,
    );
    Ok(())
}
