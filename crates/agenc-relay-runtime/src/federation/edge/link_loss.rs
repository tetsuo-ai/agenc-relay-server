//! Answers to the clients that wait for the coordinator when the link to it ends.

use agenc_relay_client_wire::LoginAnswer;
use agenc_relay_types::RequestId;

use super::request::{EdgeCompletion, PendingKind};
use super::{EdgeFederation, history};
use crate::client_render::Unanswered;
use crate::connection::ConnectionGeneration;
use crate::registration::session::NoSession;

/// Answers every login, registration, command and request that waits for the coordinator. A client
/// reads what events have told of its command so far, and that the outcome is not known.
///
/// The requests stay and are sent again over the next link, because the
/// coordinator counts the requests of a connection. Nobody waits for their
/// results any more; what they change arrives in events.
pub(super) fn answer_waiting(edge: &mut EdgeFederation) -> Vec<EdgeCompletion> {
    if edge.live.is_some() {
        return Vec::new();
    }
    let requests: Vec<RequestId> = edge.pending.keys().copied().collect();
    let answers = requests.into_iter().filter_map(|id| answer(edge, id));
    let mut completions: Vec<EdgeCompletion> = answers.collect();
    completions.extend(edge.calls.give_up());
    // Without a link nothing is on its way any more, so the next lines can run.
    let ready = |generation: &ConnectionGeneration| EdgeCompletion::Ready {
        generation: *generation,
    };
    completions.extend(edge.origins.keys().map(ready));
    completions
}

fn answer(edge: &mut EdgeFederation, id: RequestId) -> Option<EdgeCompletion> {
    let pending = edge.pending.get_mut(&id)?;
    let generation = pending.generation;
    // The session of a client that has left is closed over the next link.
    if matches!(pending.kind, PendingKind::SessionClose) {
        return None;
    }
    match std::mem::replace(&mut pending.kind, PendingKind::Unattended) {
        // Its session may exist already. Until the edge knew which it is, the client would miss
        // what others send to it.
        PendingKind::SessionOpen { event_generation } => {
            Some(EdgeCompletion::RegistrationRefused {
                generation,
                event_generation,
                why: NoSession::Unanswered(Unanswered::LinkLost),
            })
        }
        PendingKind::Login { attempt } => Some(EdgeCompletion::LoginAnswered {
            generation,
            attempt,
            answer: LoginAnswer::Unavailable,
        }),
        PendingKind::Command { message } | PendingKind::History { message } => {
            let answer = pending.begin_answer(message);
            history::forget(edge, generation);
            let reason = Unanswered::LinkLost;
            Some(EdgeCompletion::Unanswered { answer, reason })
        }
        PendingKind::SessionClose | PendingKind::Unattended => None,
    }
}
