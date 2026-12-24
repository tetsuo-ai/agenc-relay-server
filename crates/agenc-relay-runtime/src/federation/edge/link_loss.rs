//! Answers to the commands that wait when the link to the coordinator ends.

use std::collections::BTreeMap;

use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_types::RequestId;

use super::message_echo::{self, MessageEcho};
use super::request::{self, EdgeCompletion, PendingKind};
use super::{EdgeFederation, history};
use crate::client_render::Unanswered;
use crate::connection::ConnectionGeneration;
use crate::state_core::StateCoreContext;

/// Answers every command of a registered client that waits for the coordinator.
///
/// The requests stay and are sent again over the next link, because the
/// coordinator counts the requests of a connection. Nobody waits for their
/// results any more; what they change arrives in events.
pub(super) fn answer_waiting(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
) -> Vec<EdgeCompletion> {
    let mut completions = Vec::new();
    if edge.live.is_some() {
        return completions;
    }
    let mut sent = sent_requests(edge);
    for generation in answered_connections(edge, context) {
        let requests = sent.remove(&generation).unwrap_or_default();
        completions.extend(answer_sent(edge, context, generation, requests));
        completions.extend(request::dispatch_deferred(edge, context, generation));
    }
    completions
}

/// The requests of each connection that the coordinator has not answered.
fn sent_requests(edge: &EdgeFederation) -> BTreeMap<ConnectionGeneration, Vec<RequestId>> {
    let mut requests: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (id, pending) in &edge.pending {
        requests.entry(pending.generation).or_default().push(*id);
    }
    requests
}

/// Every registered connection that is still open, but for one whose history
/// page is being stored: storing it answers the read.
fn answered_connections(
    edge: &EdgeFederation,
    context: &StateCoreContext,
) -> Vec<ConnectionGeneration> {
    edge.origins
        .iter()
        .filter(|(_, origin)| origin.session.is_some() && !origin.deleted)
        .map(|(generation, _)| *generation)
        .filter(|generation| {
            context
                .sessions()
                .sink_for_generation(*generation)
                .is_some()
        })
        .filter(|generation| !history::record_staged(edge, *generation))
        .collect()
}

fn answer_sent(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    requests: Vec<RequestId>,
) -> Vec<EdgeCompletion> {
    history::forget(edge, generation);
    let mut answers = Vec::new();
    for id in requests {
        let Some(pending) = edge.pending.get_mut(&id) else {
            continue;
        };
        let echoes = std::mem::take(&mut pending.message_echoes);
        match std::mem::replace(&mut pending.kind, PendingKind::Unattended) {
            PendingKind::Command { message, .. } => {
                let reason = Unanswered::LinkLost;
                answers.extend(give_up(edge, context, generation, message, echoes, reason));
            }
            // What the session may do depends on the outcome.
            PendingKind::AccountCarrier { .. } => {
                answers.push(EdgeCompletion::Resync { generation });
            }
            PendingKind::SessionOpen { .. }
            | PendingKind::Join { .. }
            | PendingKind::Unattended => {}
        }
    }
    answers
}

/// Ends the answer to a command that the coordinator does not answer: the
/// echoes held for it, then the reason.
pub(super) fn give_up(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    message: Box<ParsedMessage>,
    echoes: Vec<MessageEcho>,
    reason: Unanswered,
) -> Vec<EdgeCompletion> {
    match reason.lines(&edge.config.server_name, message.command()) {
        Ok(lines) => message_echo::complete(context, generation, message, echoes, lines),
        Err(_) => vec![EdgeCompletion::Resync { generation }],
    }
}
