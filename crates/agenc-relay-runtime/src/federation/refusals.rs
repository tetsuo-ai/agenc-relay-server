//! Refusals of single targets on a federation link.
//!
//! The coordinator states each one as the numeric that a client without
//! standard replies gets. The edge takes only the reason from that line and
//! words the refusal itself, for its own client.

use agenc_relay_client_wire::{FramedLine, ParsedMessage, WireMessage, parse_message};
use agenc_relay_domain::{
    CanonicalCommand, CanonicalCommandView, ChannelNameValue, DomainError, FailedTarget,
    MessageKind, NicknameValue, TargetFailure,
};
use agenc_relay_federation_wire::SchemaObject;

use crate::RuntimeError;
use crate::client_render::{numeric_failure, requester_nickname};
use crate::federation::codec::results::{failure_code, reply_object};
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;

#[cfg(test)]
#[path = "tests/refusals.rs"]
mod tests;

/// The most targets that one command can name.
const MAX_TARGETS: usize = 20;

/// The reasons for which one target can be refused. Where two of them give
/// the same line, the first is the one that a client is told.
const TARGET_REFUSALS: [DomainError; 11] = [
    DomainError::SecretUnavailable,
    DomainError::NotFound,
    DomainError::Forbidden,
    DomainError::BadState,
    DomainError::RegistrationRequired,
    DomainError::LimitExceeded,
    DomainError::Banned,
    DomainError::InviteOnly,
    DomainError::WrongKey,
    DomainError::ChannelFull,
    DomainError::TooManyChannels,
];

/// The lines of a result for the refused targets of `command`. A NOTICE has
/// none, and neither has a command that is only accepted or refused whole.
pub(crate) fn refusal_replies(
    context: &StateCoreContext,
    bound: BoundSession,
    command: &CanonicalCommand,
    failures: &[TargetFailure],
) -> Result<Vec<SchemaObject>, RuntimeError> {
    let Some(request) = refused_request(command)? else {
        return Ok(Vec::new());
    };
    let nickname = requester_nickname(context, bound.user_id);
    failures
        .iter()
        .map(|failure| {
            let line = refusal_line(context, &nickname, &request, failure)?;
            reply_object(&line).map_err(|_| RuntimeError::InvalidValue)
        })
        .collect()
}

pub(crate) fn refusal_line(
    context: &StateCoreContext,
    nickname: &str,
    request: &ParsedMessage,
    failure: &TargetFailure,
) -> Result<WireMessage, RuntimeError> {
    numeric_failure(
        context.server_prefix(),
        nickname,
        request,
        failure.error(),
        Some(failure.target()),
    )
}

/// The command as far as its refusals mention it: its name, and the channel
/// that an INVITE or a KICK addresses.
pub(crate) fn refused_request(
    command: &CanonicalCommand,
) -> Result<Option<ParsedMessage>, RuntimeError> {
    let line = match command.view() {
        CanonicalCommandView::Join(_) => "JOIN".to_owned(),
        CanonicalCommandView::Part(_, _) => "PART".to_owned(),
        CanonicalCommandView::Invite(target, channel) => {
            format!(
                "INVITE {} {}",
                target.presentation(),
                channel.presentation()
            )
        }
        CanonicalCommandView::Kick(channel, _, _) => format!("KICK {}", channel.presentation()),
        CanonicalCommandView::Message(message) => match message.kind() {
            MessageKind::Privmsg => "PRIVMSG".to_owned(),
            MessageKind::Tagmsg => "TAGMSG".to_owned(),
            MessageKind::Notice => return Ok(None),
        },
        _ => return Ok(None),
    };
    let framed = FramedLine::new(&line).map_err(|_| RuntimeError::InvalidValue)?;
    parse_message(framed).map_err(|_| RuntimeError::InvalidValue)
}

/// The names that a JOIN, PART, INVITE, KICK or message is for, in canonical
/// order.
pub(crate) fn requested_targets(
    request: &ParsedMessage,
) -> Result<Vec<FailedTarget>, RuntimeError> {
    let position = usize::from(request.command() == "KICK");
    let names = request
        .middle()
        .get(position)
        .ok_or(RuntimeError::InvalidValue)?;
    let mut targets: Vec<&str> = names.split(',').take(MAX_TARGETS + 1).collect();
    if targets.len() > MAX_TARGETS {
        return Err(RuntimeError::InvalidValue);
    }
    // Names fold case in ASCII, and the mark of a channel sorts before every
    // letter.
    targets.sort_by_cached_key(|name| name.to_ascii_lowercase());
    targets.into_iter().map(failed_target).collect()
}

pub(crate) fn failed_target(name: &str) -> Result<FailedTarget, RuntimeError> {
    if name.starts_with(['#', '&']) {
        ChannelNameValue::parse(name).map(FailedTarget::Channel)
    } else {
        NicknameValue::parse(name).map(FailedTarget::User)
    }
    .map_err(|_| RuntimeError::InvalidValue)
}

/// Reads from the lines of a result why each target was refused; `None`
/// stands for an accepted target. `failed` holds the code and the context of
/// a failed request, which refuses every target and repeats the first
/// refusal. Any other request accepts at least one.
pub(crate) fn stated_refusals<'a>(
    request: &ParsedMessage,
    nickname: &str,
    targets: impl Iterator<Item = &'a FailedTarget>,
    lines: impl Iterator<Item = &'a WireMessage>,
    failed: Option<(&str, &str)>,
) -> Result<Vec<Option<DomainError>>, RuntimeError> {
    let mut lines = lines.peekable();
    let mut first = failed;
    let stated: Vec<_> = targets
        .map(|target| {
            let line = lines.peek()?;
            let error = stated_refusal(request, nickname, target, line, first)?;
            lines.next();
            first = None;
            Some(error)
        })
        .collect();
    if lines.next().is_some() || stated.iter().any(Option::is_none) == failed.is_some() {
        return Err(RuntimeError::InvalidValue);
    }
    Ok(stated)
}

fn stated_refusal(
    request: &ParsedMessage,
    nickname: &str,
    target: &FailedTarget,
    line: &WireMessage,
    first: Option<(&str, &str)>,
) -> Option<DomainError> {
    if first.is_some_and(|(_, context)| !context.eq_ignore_ascii_case(target.name())) {
        return None;
    }
    TARGET_REFUSALS.into_iter().find(|error| {
        first.is_none_or(|(code, _)| code == failure_code(*error))
            && numeric_failure("*", nickname, request, *error, Some(target))
                .is_ok_and(|refusal| states_the_same(&refusal, line))
    })
}

/// Whether two numerics are equal but for the case of names and their text.
fn states_the_same(expected: &WireMessage, line: &WireMessage) -> bool {
    expected.command() == line.command()
        && expected.middle().len() == line.middle().len()
        && expected
            .middle()
            .iter()
            .zip(line.middle())
            .all(|(expected, stated)| expected.eq_ignore_ascii_case(stated))
}
