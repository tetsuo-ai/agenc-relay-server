//! What the coordinator answers, and what the clients get of it.

use agenc_relay_client_wire::{LoginAnswer, WireMessage};
use agenc_relay_domain::DomainError;
use agenc_relay_federation_wire::{federation_object_id, result_kind_permitted};
use agenc_relay_types::{LoginOutcome, PublicErrorCode, RequestId};

use super::arrivals::ReceivedResult;
use super::request::{EdgeAnswer, EdgeCompletion, PendingKind, PendingRequest};
use super::{EdgeFederation, Violation, history, origin};
use crate::client_render::Unanswered;
use crate::connection::ConnectionGeneration;
use crate::federation::codec::results::{ResultArm, ResultObject, reply_line, result_budget};
use crate::registration::session::NoSession;
use crate::state_core::StateCoreContext;

/// Reads a result and checks that it belongs to its request. There is none if nobody waits for it:
/// the edge has forgotten the request with its connection, or it has answered the client when a
/// link ended. A result that ends a link is not looked at again over the next one.
pub(super) fn read(
    edge: &EdgeFederation,
    received: &ReceivedResult,
) -> Result<Option<ResultObject>, Violation> {
    let ReceivedResult {
        descriptor, object, ..
    } = received;
    let request = edge.pending.get(&descriptor.request_id);
    if request.is_some_and(|request| matches!(request.kind, PendingKind::Unattended)) {
        return Ok(None);
    }
    let result = ResultObject::read(object.as_slice(), &mut result_budget())
        .map_err(|_| Violation::Codec)?;
    let header = &result.header;
    let is_addressed = header.network_id == edge.config.network_id
        && header.replay_key.home_server_id == edge.config.server_id
        && descriptor.addressed_server_id == edge.config.server_id
        && descriptor.describes(&header.replay_key, header.request_id, object.object_id());
    if !is_addressed {
        return Err(Violation::Misaddressed);
    }
    let Some(pending) = edge.pending.get(&header.request_id) else {
        return Ok(None);
    };
    let is_answer = pending.header.replay_key == header.replay_key
        && header.request_object_id == federation_object_id(&pending.bytes)
        && result_kind_permitted(pending.header.opcode, header.result_kind);
    if is_answer {
        Ok(Some(result))
    } else {
        Err(Violation::Consistency)
    }
}

/// Tells the client that waits for a result what it says. The events ahead of it are stored.
pub(super) fn complete(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    received: &ReceivedResult,
) -> Result<Vec<EdgeCompletion>, Violation> {
    let id = received.descriptor.request_id;
    let Some(result) = read(edge, received)? else {
        let request = take_request(edge, id);
        return Ok(Vec::from_iter(request.map(|request| ready(&request))));
    };
    let mut lines = lines_of(&result, &edge.config.server_name)?;
    let mut arm = result.arm;
    let request = edge.pending.get(&id);
    if request.is_some_and(|request| matches!(request.kind, PendingKind::History { .. })) {
        (arm, lines) = history::receive(edge, context, id, (arm, lines))?;
    }
    let request = take_request(edge, id).ok_or(Violation::Consistency)?;
    let ready = ready(&request);
    let mut completions = Vec::from_iter(outcome(edge, request, arm, lines));
    completions.push(ready);
    Ok(completions)
}

/// Takes the request that has its answer.
fn take_request(edge: &mut EdgeFederation, id: RequestId) -> Option<PendingRequest> {
    let request = edge.pending.remove(&id)?;
    edge.counters.results_applied = edge.counters.results_applied.saturating_add(1);
    Some(request)
}

/// The next line of the client can run.
const fn ready(request: &PendingRequest) -> EdgeCompletion {
    EdgeCompletion::Ready {
        generation: request.generation,
    }
}

/// The lines of a result, as a client of `relay` reads them.
fn lines_of(result: &ResultObject, relay: &str) -> Result<Vec<WireMessage>, Violation> {
    let replies = result.replies().map_err(|_| Violation::Codec)?;
    replies
        .iter()
        .map(|reply| reply_line(reply, relay).map_err(|_| Violation::Codec))
        .collect()
}

/// What the client is told of a finished request.
fn outcome(
    edge: &mut EdgeFederation,
    mut request: PendingRequest,
    result: ResultArm,
    mut lines: Vec<WireMessage>,
) -> Option<EdgeCompletion> {
    let generation = request.generation;
    match std::mem::replace(&mut request.kind, PendingKind::Unattended) {
        PendingKind::SessionOpen {
            event_generation,
            nickname,
        } => Some(session_opened(
            edge,
            generation,
            (event_generation, nickname.presentation()),
            result,
        )),
        PendingKind::Login { attempt } => Some(EdgeCompletion::LoginAnswered {
            generation,
            attempt,
            answer: login_answer(result),
        }),
        PendingKind::Command { message } | PendingKind::History { message } => {
            request.held.retain(|held| !held.is_repeated);
            let mut answer = request.begin_answer(message);
            answer.lines.append(&mut lines);
            Some(answered(answer, result))
        }
        PendingKind::SessionClose => {
            origin::delete(edge, generation);
            None
        }
        PendingKind::Unattended => None,
    }
}

fn session_opened(
    edge: &mut EdgeFederation,
    generation: ConnectionGeneration,
    (event_generation, nickname): (u64, &str),
    result: ResultArm,
) -> EdgeCompletion {
    let registered = match result {
        ResultArm::SessionRegistered(registered) => registered,
        result => {
            return EdgeCompletion::RegistrationRefused {
                generation,
                event_generation,
                why: match result {
                    ResultArm::Failed(PublicErrorCode::BADSTATE) => NoSession::NicknameInUse,
                    ResultArm::Failed(PublicErrorCode::NOTALLOWED) => NoSession::NotAllowed,
                    _ => NoSession::Unanswered(Unanswered::Busy),
                },
            };
        }
    };
    if let Some(origin) = edge.origins.get_mut(&generation) {
        origin.session = Some((registered.session_id, registered.user_id));
        origin.account = registered.account;
    }
    EdgeCompletion::SessionRegistered {
        generation,
        session_id: registered.session_id,
        user_id: registered.user_id,
        event_generation,
        nickname: nickname.to_owned(),
    }
}

/// What the client of a login is told. A request that failed was not judged.
fn login_answer(result: ResultArm) -> LoginAnswer {
    let ResultArm::LoginAnswered { outcome, answer } = result else {
        return LoginAnswer::Unavailable;
    };
    match outcome {
        LoginOutcome::Continue => LoginAnswer::Continue(answer),
        LoginOutcome::Accepted => LoginAnswer::Accepted(answer),
        LoginOutcome::Refused => LoginAnswer::Refused(answer),
    }
}

fn answered(answer: EdgeAnswer, result: ResultArm) -> EdgeCompletion {
    match result {
        ResultArm::ReplyPage {
            next_cursor: Some(next),
            ..
        } => EdgeCompletion::PartAnswered { answer, next },
        ResultArm::Answered | ResultArm::ReplyPage { .. } => EdgeCompletion::Answered(answer),
        ResultArm::Failed(PublicErrorCode::QUERYEXPIRED) => {
            let reason = Unanswered::QueryExpired;
            EdgeCompletion::Unanswered { answer, reason }
        }
        result => EdgeCompletion::Refused {
            generation: answer.generation,
            message: answer.message,
            error: match result {
                ResultArm::Failed(PublicErrorCode::UNAVAILABLE) => DomainError::InvariantViolation,
                _ => DomainError::ServerBusy,
            },
        },
    }
}
