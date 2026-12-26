//! What events tell a client about its own command.
//!
//! The events of a change reach the edge before the answer to the request that caused it. That
//! answer has every line about the client itself, so the events stay silent towards a client that
//! waits for it. Their lines are held in case the link ends before the answer: then the client
//! reads them in its place. Only the text of a message is missing in the answer, because no result
//! keeps it. The client reads its echo with the event. If it has put a label on its line, the echo
//! belongs to the answer with that label and is held until the result is there.

use agenc_relay_client_wire::{CapabilityState, ParsedMessage, WireMessage};
use agenc_relay_domain::federation::{ActorView, ProjectedEvent, SourceView};
use agenc_relay_types::{AccountLabel, RequestId, UserId};

use super::EdgeFederation;
use super::request::PendingKind;
use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::connection::ConnectionGeneration;
use crate::state_core::StateCoreContext;

/// A line that waits for the answer to the command that it is about.
pub(super) struct HeldLine {
    pub(super) request: RequestId,
    pub(super) line: WireMessage,
    pub(super) backing: MemoryPermit,
    /// The result has this line as well.
    pub(super) is_repeated: bool,
}

impl HeldLine {
    fn new(
        context: &StateCoreContext,
        request: RequestId,
        line: WireMessage,
        is_repeated: bool,
    ) -> Result<Self, RuntimeError> {
        let bytes = size_of::<Self>().saturating_add(line.memory_bytes());
        Ok(Self {
            request,
            line,
            backing: context.reserve_output_backing(bytes)?,
            is_repeated,
        })
    }
}

/// Who reads the lines of an event.
#[derive(Clone, Copy)]
pub(super) struct Recipient<'a> {
    pub(super) user: UserId,
    pub(super) generation: ConnectionGeneration,
    pub(super) capabilities: Option<&'a CapabilityState>,
}

/// Moves from `lines`, which `event` has for a client, to `held` what the client reads with the
/// answer to its own command.
pub(super) fn withhold(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    event: &ProjectedEvent,
    recipient: Recipient<'_>,
    lines: &mut Vec<WireMessage>,
    held: &mut Vec<HeldLine>,
) -> Result<(), RuntimeError> {
    if author(event) != Some(recipient.user) {
        return Ok(());
    }
    // A client has one command on its way. Its next ones wait.
    let mut pending = edge.pending.with(recipient.generation);
    let command = pending.find_map(|(request, pending)| match &pending.kind {
        PendingKind::Command { message } => Some((request, message)),
        _ => None,
    });
    let Some((request, message)) = command else {
        return Ok(());
    };
    if !matches!(event, ProjectedEvent::MessageDelivered(_)) {
        if is_told_by_answer(message, event) {
            // Without memory for them the client misses them only if the answer does not come.
            let repeated = std::mem::take(lines).into_iter();
            held.extend(
                repeated.map_while(|line| HeldLine::new(context, request, line, true).ok()),
            );
        }
        return Ok(());
    }
    let capabilities = recipient.capabilities;
    let has_echo = capabilities.is_some_and(|set| set.enabled("echo-message"));
    if message.answer().is_labelled()
        && has_echo
        // What the client sent to itself comes before the echo.
        && let Some(echo) = lines.pop()
    {
        held.push(HeldLine::new(context, request, echo, false)?);
    }
    Ok(())
}

/// The events of these lines are stored. A client that has left does not wait for an answer any
/// more.
pub(super) fn keep(edge: &mut EdgeFederation, held: Vec<HeldLine>) {
    for line in held {
        if let Some(pending) = edge.pending.get_mut(&line.request)
            && matches!(pending.kind, PendingKind::Command { .. })
        {
            pending.held.push(line);
        }
    }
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
    let label = label.map_or("*", AccountLabel::as_str);
    command.command() == "ACCT"
        && matches!(command.parameters(), [operation, value]
            if operation.eq_ignore_ascii_case("LABEL") && value == label)
}
