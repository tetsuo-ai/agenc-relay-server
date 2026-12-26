//! What events tell a client about its own command.
//!
//! The events of a change reach the edge before the answer to the request that caused it. That
//! answer has every line about the client itself, so the events stay silent towards a client that
//! waits for it. Their lines are held in case the link ends before the answer: then the client
//! reads them in its place. Only the text of a message is missing in the answer, because no result
//! keeps it. The client reads its echo with the event. If it has put a label on its line, the echo
//! belongs to the answer with that label and is held until the result is there.

use agenc_relay_client_wire::{CapabilityState, MAX_MESSAGE_TARGETS, ParsedMessage, WireMessage};
use agenc_relay_domain::AccountLabelValue;
use agenc_relay_domain::federation::{ActorView, ProjectedEvent, SourceView};
use agenc_relay_federation_wire::EventHeader;
use agenc_relay_types::{EventId, UserId};

use super::request::{PendingKind, PendingRequest};
use super::{EdgeFederation, Violation};
use crate::budget::MemoryPermit;
use crate::connection::ConnectionGeneration;
use crate::state_core::StateCoreContext;

/// A line that waits for the answer to the command that it is about.
pub(super) struct HeldLine {
    /// An event that is read again replaces the lines that it left.
    event: EventId,
    pub(super) line: WireMessage,
    pub(super) backing: MemoryPermit,
    /// The result has this line as well.
    pub(super) is_repeated: bool,
}

/// Who reads the lines of an event.
#[derive(Clone, Copy)]
pub(super) struct Recipient<'a> {
    pub(super) user: UserId,
    pub(super) generation: ConnectionGeneration,
    pub(super) capabilities: Option<&'a CapabilityState>,
}

/// Takes from `lines`, which `event` has for a client, what the answer to the client's own command
/// says as well.
pub(super) fn withhold(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    (header, event): (&EventHeader, &ProjectedEvent),
    recipient: Recipient<'_>,
    lines: &mut Vec<WireMessage>,
) -> Result<(), Violation> {
    if author(event) != Some(recipient.user) {
        return Ok(());
    }
    // A client has one command on its way. Its next ones wait.
    let command = edge
        .pending
        .with(recipient.generation)
        .find_map(|(id, pending)| {
            let PendingKind::Command { message } = &pending.kind else {
                return None;
            };
            let has_label = message.answer().is_labelled();
            Some((id, has_label, is_told_by_answer(message, event)))
        });
    let Some((id, has_label, is_told)) = command else {
        return Ok(());
    };
    let pending = edge.pending.get_mut(&id).ok_or(Violation::Consistency)?;
    let event_id = header.event_id;
    pending.held.retain(|held| held.event != event_id);
    if !matches!(event, ProjectedEvent::MessageDelivered(_)) {
        if is_told {
            let mut repeated = std::mem::take(lines).into_iter();
            // Without memory for them the client misses them only if the answer does not come.
            let _held = repeated.try_for_each(|line| hold(pending, context, event_id, line, true));
        }
        return Ok(());
    }
    let capabilities = recipient.capabilities;
    let has_echo = capabilities.is_some_and(|set| set.enabled("echo-message"));
    if !has_label || !has_echo {
        return Ok(());
    }
    // What the client sent to itself comes before the echo.
    let Some(echo) = lines.pop() else {
        return Ok(());
    };
    if pending.held.len() >= MAX_MESSAGE_TARGETS {
        return Err(Violation::Ceiling);
    }
    hold(pending, context, event_id, echo, false)
}

/// Whose command, or whose own state, an event tells about.
fn author(event: &ProjectedEvent) -> Option<UserId> {
    let actor = |actor: &ActorView| actor.0.as_ref().map(|source| source.user_id);
    let source = |source: &SourceView| Some(source.user_id);
    match event {
        ProjectedEvent::MessageDelivered(record) => source(&record.sender),
        ProjectedEvent::MemberJoined { view, .. } => source(&view.source),
        ProjectedEvent::MemberParted { source: own, .. } => source(own),
        ProjectedEvent::TopicChanged { actor: own, .. } => source(own),
        ProjectedEvent::ChannelModesChanged { actor: own, .. }
        | ProjectedEvent::Kicked { actor: own, .. } => actor(own),
        ProjectedEvent::Invited { inviter, .. } => actor(inviter),
        ProjectedEvent::NicknameChanged { view, .. }
        | ProjectedEvent::DisplayNameChanged { view, .. }
        | ProjectedEvent::AccountLabelChanged(view) => source(&view.source),
        _ => None,
    }
}

/// Whether the answer to `command` has the lines of `event`. The label of an account can also be
/// changed by another session of the account.
fn is_told_by_answer(command: &ParsedMessage, event: &ProjectedEvent) -> bool {
    let ProjectedEvent::AccountLabelChanged(view) = event else {
        return true;
    };
    let label = view.source.account_label.as_ref();
    let label = label.map_or("*", AccountLabelValue::as_str);
    command.command() == "ACCT"
        && matches!(command.parameters(), [operation, value]
            if operation.eq_ignore_ascii_case("LABEL") && value == label)
}

fn hold(
    pending: &mut PendingRequest,
    context: &StateCoreContext,
    event: EventId,
    line: WireMessage,
    is_repeated: bool,
) -> Result<(), Violation> {
    let bytes = size_of::<HeldLine>().saturating_add(line.memory_bytes());
    pending.held.push(HeldLine {
        event,
        line,
        backing: context.reserve_output_backing(bytes)?,
        is_repeated,
    });
    Ok(())
}
