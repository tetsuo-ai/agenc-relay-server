//! Public-safe replies for registered client commands.

mod grammar;

pub(crate) use grammar::grammar_failure;
use grammar::{named, shown};

use agenc_relay_client_wire::{
    Answer, CapabilityState, ParsedMessage, ReplyKind, SafeReplyContext, SafeReplyDescription,
    StandardReplies, WireMessage, numeric_reply, standard_reply,
};
use agenc_relay_domain::{
    DomainError, FailedTarget, MAX_MONITORED_NICKNAMES, RejectedPlan, TargetFailure,
};
use agenc_relay_types::{ChannelName, PublicErrorCode, UserId};

use crate::RuntimeError;
use crate::connection::sink::ConnectionGeneration;
use crate::state_core::StateCoreContext;

const INVALID_ARGUMENTS: &str = "Invalid command arguments";
const ACCOUNT_REQUIRED: &str = "An account is required";
const UNSAFE_CTCP: &str = "Unsafe CTCP command refused";
const WRONG_STATE: &str = "Command is not valid in the current state";
const TOO_MANY_CONTACTS: &str = "The account cannot have more contacts";
const TOO_MANY_NICKNAMES: &str = "The account cannot reserve more nicknames";
const ENCRYPTED_CHANNEL: &str = "The channel is encrypted";
const BUSY: &str = "Server is busy";

struct StandardFailure<'a> {
    operation: &'a str,
    code: PublicErrorCode,
    description: &'static str,
}

/// The command of a client that is connected to this relay.
#[derive(Clone, Copy)]
pub(crate) struct ReplyInput<'a> {
    pub requester: UserId,
    pub generation: ConnectionGeneration,
    pub capabilities: &'a CapabilityState,
    pub request: &'a ParsedMessage,
}

impl<'a> ReplyInput<'a> {
    /// Who gets the answer.
    pub(crate) fn asker<'b>(self, context: &'b StateCoreContext) -> Asker<'b>
    where
        'a: 'b,
    {
        Asker {
            user: self.requester,
            relay: context.server_prefix(),
            capabilities: self.capabilities,
            request: self.request,
        }
    }
}

/// Who gets an answer, at this relay or at an edge: all that its words depend on besides the state.
#[derive(Clone, Copy)]
pub(crate) struct Asker<'a> {
    pub user: UserId,
    /// The name of the relay that the client talks to.
    pub relay: &'a str,
    pub capabilities: &'a CapabilityState,
    pub request: &'a ParsedMessage,
}

pub(crate) fn render_domain_failure(
    context: &mut StateCoreContext,
    reply: ReplyInput<'_>,
    error: DomainError,
    silent: bool,
    target: Option<&FailedTarget>,
) -> Result<(), RuntimeError> {
    if silent {
        return send_logical(context, reply.generation, reply.request, Vec::new());
    }
    let frame = refusal(context, reply.asker(context), error, target)?;
    publish_failure(
        context,
        reply,
        vec![frame],
        floored(reply.request, std::slice::from_ref(&error)),
    )
}

/// The line that refuses a command, or one target of it.
pub(crate) fn refusal(
    context: &StateCoreContext,
    asker: Asker<'_>,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<WireMessage, RuntimeError> {
    let nickname = requester_nickname(context, asker.user);
    failure_frame(
        asker.capabilities,
        asker.relay,
        &nickname,
        asker.request,
        error,
        target,
    )
}

/// The lines that refuse every target of a command, or none if it is refused without a word.
pub(crate) fn refusals(
    context: &StateCoreContext,
    asker: Asker<'_>,
    plan: &RejectedPlan,
) -> Result<Vec<WireMessage>, RuntimeError> {
    if plan.is_silent() {
        return Ok(Vec::new());
    }
    refused_targets(context, asker, plan.failures())
}

/// The lines that refuse these targets of a command.
pub(crate) fn refused_targets(
    context: &StateCoreContext,
    asker: Asker<'_>,
    failures: &[TargetFailure],
) -> Result<Vec<WireMessage>, RuntimeError> {
    if asker.request.command() == "MONITOR" && !failures.is_empty() {
        let nickname = requester_nickname(context, asker.user);
        return monitor_list_is_full(asker.relay, &nickname, failures).map(|line| vec![line]);
    }
    failures
        .iter()
        .map(|failure| refusal(context, asker, failure.error(), Some(failure.target())))
        .collect()
}

/// The line that names all nicknames for which the list had no room.
fn monitor_list_is_full(
    prefix: &str,
    nickname: &str,
    failures: &[TargetFailure],
) -> Result<WireMessage, RuntimeError> {
    let limit = MAX_MONITORED_NICKNAMES.to_string();
    let names: Vec<&str> = failures
        .iter()
        .map(|failure| failure.target().name())
        .collect();
    let middle = [limit.as_str(), &names.join(",")];
    numeric_reply(prefix, 734, nickname, &middle, Some("Monitor list is full"))
        .map_err(|_| RuntimeError::InvalidValue)
}

/// Whether a command can say of a secret channel that it does not exist.
fn asks_for_a_channel(request: &ParsedMessage) -> bool {
    matches!(request.command(), "JOIN" | "NAMES" | "TOPIC" | "MODE")
}

/// Whether an answer of the coordinator says only that something does not exist. It waits for the
/// floor then, as [`floored`] says.
pub(crate) fn hides_a_channel(request: &ParsedMessage, lines: &[WireMessage]) -> bool {
    let is_hidden = |line: &WireMessage| match line.command() {
        "401" | "403" => true,
        "FAIL" => {
            let code = line.middle().get(1);
            code.is_some_and(|code| code == PublicErrorCode::SECRETUNAVAILABLE.as_str())
        }
        _ => false,
    };
    asks_for_a_channel(request) && !lines.is_empty() && lines.iter().all(is_hidden)
}

/// Whether a failed request must not answer before the configured
/// secret-lookup floor: a JOIN, NAMES, TOPIC, or MODE whose every failure
/// is a missing or concealed target, which must not be told apart by the
/// time the answer takes.
fn floored(request: &ParsedMessage, errors: &[DomainError]) -> bool {
    if !asks_for_a_channel(request) {
        return false;
    }
    !errors.is_empty()
        && errors.iter().all(|error| {
            matches!(
                error,
                DomainError::NotFound | DomainError::SecretUnavailable
            )
        })
}

/// Publishes one rendered failure, holding it for the floor when the
/// outcome is a concealment and the floor has not passed.
fn publish_failure(
    context: &mut StateCoreContext,
    reply: ReplyInput<'_>,
    frames: Vec<WireMessage>,
    floored: bool,
) -> Result<(), RuntimeError> {
    let logical = logical_frames(context.server_prefix(), reply.request, frames)?;
    let logical = if floored {
        match context.hold_secret_floor(reply.generation, logical) {
            Ok(()) => return Ok(()),
            Err(logical) => logical,
        }
    } else {
        logical
    };
    context
        .send_to(reply.generation, logical)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    Ok(())
}

pub(crate) fn render_rejected(
    context: &mut StateCoreContext,
    reply: ReplyInput<'_>,
    plan: &RejectedPlan,
) -> Result<(), RuntimeError> {
    let frames = refusals(context, reply.asker(context), plan)?;
    if frames.is_empty() {
        return send_logical(context, reply.generation, reply.request, frames);
    }
    let errors: Vec<DomainError> = plan
        .failures()
        .iter()
        .map(|failure| failure.error())
        .collect();
    publish_failure(context, reply, frames, floored(reply.request, &errors))
}

/// Whether a failed command is answered with an error: a `NOTICE` never is.
pub(crate) fn reports_errors(command: &str) -> bool {
    command != "NOTICE"
}

/// Why a command ends without the answer of the node that serves it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unanswered {
    /// The link to the coordinator is down, so the command was not sent.
    NetworkDown,
    /// The link broke with the command on its way.
    LinkLost,
    /// The coordinator no longer holds what the next page is read from.
    QueryExpired,
}

impl Unanswered {
    /// The line that says so, if `command` reports errors.
    pub(crate) fn lines(
        self,
        capabilities: &CapabilityState,
        prefix: &str,
        nickname: &str,
        command: &str,
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        if !reports_errors(command) {
            return Ok(Vec::new());
        }
        let (code, text) = match self {
            Self::NetworkDown => (
                PublicErrorCode::NETWORKUNAVAILABLE,
                "The network is unavailable",
            ),
            Self::LinkLost => (
                PublicErrorCode::UNAVAILABLE,
                "The outcome of the command is not known",
            ),
            Self::QueryExpired => (PublicErrorCode::QUERYEXPIRED, "Query snapshot expired"),
        };
        let line = if capabilities.enabled("standard-replies") {
            WireMessage::new(prefix, "FAIL", &[command, code.as_str()], Some(text))
        } else if matches!(self, Self::LinkLost) {
            // `263` would tell the client to try again.
            let text = format!("{command}: {text}");
            WireMessage::new(prefix, "NOTICE", &[nickname], Some(&text))
        } else {
            numeric_reply(prefix, 263, nickname, &[command], Some(text))
        };
        line.map(|line| vec![line])
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

/// The error that answers a failed command, if it is answered with one.
pub(crate) fn failure_frames(
    capabilities: &CapabilityState,
    prefix: &str,
    nickname: &str,
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    if !reports_errors(request.command()) {
        return Ok(Vec::new());
    }
    failure_frame(capabilities, prefix, nickname, request, error, target).map(|frame| vec![frame])
}

pub(crate) fn failure_frame(
    capabilities: &CapabilityState,
    prefix: &str,
    nickname: &str,
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<WireMessage, RuntimeError> {
    projected_failure(
        StandardReplies::negotiated(capabilities),
        prefix,
        nickname,
        request,
        error,
        target,
    )
}

pub(crate) fn projected_failure(
    capabilities: StandardReplies,
    prefix: &str,
    nickname: &str,
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<WireMessage, RuntimeError> {
    match standard_failure(capabilities, prefix, request, error, target)? {
        Some(frame) => Ok(frame),
        None => numeric_failure(prefix, nickname, request, error, target),
    }
}

/// A refusal as a client without standard replies gets it.
pub(crate) fn numeric_failure(
    prefix: &str,
    nickname: &str,
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<WireMessage, RuntimeError> {
    let addressed = addressed_name(request);
    let failure = NumericFailure {
        prefix,
        nickname,
        request,
        addressed,
        target: target.map_or(addressed, FailedTarget::name),
    };
    if is_busy_channel(request, error, target) {
        return failure.numeric(437, &[failure.target], "Channel is temporarily unavailable");
    }
    failure.render(error)
}

fn standard_failure(
    capabilities: StandardReplies,
    prefix: &str,
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> Result<Option<WireMessage>, RuntimeError> {
    if !capabilities.enabled() {
        return Ok(None);
    }
    let about_channel = match error {
        DomainError::SecretUnavailable => {
            Some((PublicErrorCode::SECRETUNAVAILABLE, "Channel is unavailable"))
        }
        DomainError::EncryptedChannel => Some((PublicErrorCode::E2EEREQUIRED, ENCRYPTED_CHANNEL)),
        _ if is_busy_channel(request, error, target) => Some((PublicErrorCode::SERVERBUSY, BUSY)),
        _ => None,
    };
    if let Some(reason) = about_channel {
        return standard_channel_failure(capabilities, prefix, request, target, reason);
    }
    let Some(failure) = plain_standard_failure(request, error) else {
        return Ok(None);
    };
    let frame = capabilities
        .render(
            prefix,
            ReplyKind::Fail,
            failure.operation,
            failure.code,
            &[],
            description(failure.description)?,
        )
        .map_err(|_| RuntimeError::InvalidValue)?;
    Ok(Some(frame))
}

fn plain_standard_failure(
    request: &ParsedMessage,
    error: DomainError,
) -> Option<StandardFailure<'_>> {
    let command = named(request.command());
    if let Some(fault) = argument_fault(request, error) {
        return Some(StandardFailure {
            operation: command,
            code: PublicErrorCode::INVALIDARGUMENT,
            description: fault,
        });
    }
    let (operation, code, description) = match error {
        // For an `INVITE` it is not the client that needs an account.
        DomainError::RegistrationRequired if command != "INVITE" => {
            ("*", PublicErrorCode::REGISTRATIONREQUIRED, ACCOUNT_REQUIRED)
        }
        DomainError::TooManyContacts => (command, PublicErrorCode::BADSTATE, TOO_MANY_CONTACTS),
        DomainError::TooManyNicknames => (command, PublicErrorCode::BADSTATE, TOO_MANY_NICKNAMES),
        DomainError::UnsafeCtcp if command == "PRIVMSG" => {
            (command, PublicErrorCode::UNSAFECTCP, UNSAFE_CTCP)
        }
        DomainError::BadState if has_wrong_state(command) => {
            (command, PublicErrorCode::BADSTATE, WRONG_STATE)
        }
        _ if is_busy(error) => (command, PublicErrorCode::SERVERBUSY, BUSY),
        _ => return None,
    };
    Some(StandardFailure {
        operation,
        code,
        description,
    })
}

/// What is wrong with the parameters, if the refusal is about them.
fn argument_fault(request: &ParsedMessage, error: DomainError) -> Option<&'static str> {
    match error {
        DomainError::InvalidArgument | DomainError::DuplicateTarget => Some(INVALID_ARGUMENTS),
        DomainError::PermanentMode if is_channel(addressed_name(request)) => {
            Some("Channel mode n cannot be removed")
        }
        DomainError::PermanentMode => Some("User mode i cannot be removed"),
        DomainError::InvalidMask => Some("Invalid mode mask"),
        DomainError::LimitExceeded if request.command() == "MODE" => Some("Channel list is full"),
        DomainError::RoleNotHeld => Some("Role is not the member's highest role"),
        _ => None,
    }
}

/// Whether the same command may succeed when it is sent again later.
const fn is_busy(error: DomainError) -> bool {
    matches!(
        error,
        DomainError::ServerBusy
            | DomainError::LimitExceeded
            | DomainError::AllocationFailed
            | DomainError::Overflow
            | DomainError::StaleGeneration
            | DomainError::StaleRevision
            | DomainError::WallClockUnavailable
    )
}

/// Whether a JOIN goes on without this one of its channels, which it could join later.
fn is_busy_channel(
    request: &ParsedMessage,
    error: DomainError,
    target: Option<&FailedTarget>,
) -> bool {
    request.command() == "JOIN" && target.is_some() && is_busy(error)
}

/// Whether `BadState` means that the account or channel is not in the state
/// that the command needs.
fn has_wrong_state(command: &str) -> bool {
    matches!(command, "ACCT" | "CHANCTL" | "CHATHISTORY" | "MODE")
}

fn standard_channel_failure(
    capabilities: StandardReplies,
    prefix: &str,
    request: &ParsedMessage,
    target: Option<&FailedTarget>,
    (code, text): (PublicErrorCode, &'static str),
) -> Result<Option<WireMessage>, RuntimeError> {
    let operation = request.command();
    if !matches!(operation, "JOIN" | "MODE" | "NAMES" | "TOPIC") {
        return Ok(None);
    }
    let name = target.map_or_else(|| addressed_name(request), FailedTarget::name);
    let Ok(channel) = ChannelName::parse(name) else {
        return Ok(None);
    };
    capabilities
        .render(
            prefix,
            ReplyKind::Fail,
            operation,
            code,
            &[SafeReplyContext::Channel(&channel)],
            description(text)?,
        )
        .map(Some)
        .map_err(|_| RuntimeError::InvalidValue)
}

/// One refusal as a numeric, for a client or a condition without a standard
/// reply.
struct NumericFailure<'a> {
    prefix: &'a str,
    nickname: &'a str,
    request: &'a ParsedMessage,
    /// The channel or nickname that the command addresses.
    addressed: &'a str,
    /// The channel or nickname that was refused.
    target: &'a str,
}

impl NumericFailure<'_> {
    fn render(&self, error: DomainError) -> Result<WireMessage, RuntimeError> {
        let command = shown(self.request.command());
        if let Some(fault) = argument_fault(self.request, error) {
            return self.numeric(461, &[command], fault);
        }
        match error {
            DomainError::UnknownMode => self.unknown_mode(),
            DomainError::NotFound | DomainError::SecretUnavailable => self.missing(),
            DomainError::EncryptedChannel => self.numeric(403, &[self.target], ENCRYPTED_CHANNEL),
            DomainError::Forbidden | DomainError::BadState => self.not_permitted(error),
            DomainError::UnsafeCtcp => self.numeric(404, &[self.target], UNSAFE_CTCP),
            DomainError::RegistrationRequired if command == "ACCT" => {
                self.numeric(481, &[], ACCOUNT_REQUIRED)
            }
            DomainError::RegistrationRequired if command == "INVITE" => {
                self.numeric(477, &[self.target], "Guests cannot join this channel")
            }
            DomainError::TooManyContacts => self.numeric(481, &[], TOO_MANY_CONTACTS),
            DomainError::TooManyNicknames => self.numeric(481, &[], TOO_MANY_NICKNAMES),
            DomainError::RegistrationRequired => {
                self.numeric(477, &[self.target], ACCOUNT_REQUIRED)
            }
            _ if is_busy(error) => {
                self.numeric(263, &[command], "Please wait a while and try again.")
            }
            _ => self.join_refused(error),
        }
    }

    fn unknown_mode(&self) -> Result<WireMessage, RuntimeError> {
        if is_channel(self.addressed) {
            let letter = unknown_channel_mode(self.request);
            self.numeric(472, &[letter], "is unknown mode char to me")
        } else {
            self.numeric(501, &[], "Unknown MODE flag")
        }
    }

    fn missing(&self) -> Result<WireMessage, RuntimeError> {
        if is_channel(self.target) {
            self.numeric(403, &[self.target], "No such channel")
        } else if is_channel(self.addressed) && matches!(self.request.command(), "KICK" | "MODE") {
            let absent = "They aren't on that channel";
            self.numeric(441, &[self.target, self.addressed], absent)
        } else {
            self.numeric(401, &[self.target], "No such nick")
        }
    }

    fn not_permitted(&self, error: DomainError) -> Result<WireMessage, RuntimeError> {
        let target = self.target;
        match self.request.command() {
            command if error == DomainError::BadState && has_wrong_state(command) => {
                self.wrong_state()
            }
            "NICK" => self.numeric(433, &[target], "Nickname is already in use"),
            "JOIN" => self.already_present(self.nickname, target),
            "INVITE" if error == DomainError::BadState => {
                self.already_present(target, self.addressed)
            }
            "PART" | "CHATHISTORY" => self.numeric(442, &[target], "You're not on that channel"),
            "PRIVMSG" | "NOTICE" | "TAGMSG" if is_channel(target) => {
                self.numeric(404, &[target], "Cannot send to channel")
            }
            "PRIVMSG" | "NOTICE" | "TAGMSG" => self.numeric(404, &[target], "Cannot send to user"),
            _ if is_channel(self.addressed) => {
                self.numeric(482, &[self.addressed], "Permission denied for channel")
            }
            "MODE" => self.numeric(502, &[], "Cant change mode for other users"),
            _ => self.numeric(481, &[], "Permission denied"),
        }
    }

    fn already_present(&self, nickname: &str, channel: &str) -> Result<WireMessage, RuntimeError> {
        self.numeric(443, &[nickname, channel], "is already on channel")
    }

    fn wrong_state(&self) -> Result<WireMessage, RuntimeError> {
        if is_channel(self.addressed) {
            self.numeric(482, &[self.addressed], WRONG_STATE)
        } else {
            self.numeric(481, &[], WRONG_STATE)
        }
    }

    fn join_refused(&self, error: DomainError) -> Result<WireMessage, RuntimeError> {
        let (code, text) = match error {
            DomainError::TooManyChannels => (405, "You have joined too many channels"),
            DomainError::ChannelFull => (471, "Cannot join channel (+l)"),
            DomainError::InviteOnly => (473, "Cannot join channel (+i)"),
            DomainError::Banned => (474, "Cannot join channel (+b)"),
            DomainError::WrongKey => (475, "Cannot join channel (+k)"),
            _ => return self.numeric(481, &[], "Command is unavailable"),
        };
        self.numeric(code, &[self.target], text)
    }

    fn numeric(
        &self,
        code: u16,
        parameters: &[&str],
        text: &str,
    ) -> Result<WireMessage, RuntimeError> {
        numeric_reply(self.prefix, code, self.nickname, parameters, Some(text))
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

/// The channel or nickname that a command addresses: the first of a list.
fn addressed_name(request: &ParsedMessage) -> &str {
    let position = match request.command() {
        "INVITE" | "CHANCTL" | "CHATHISTORY" => 1,
        _ => 0,
    };
    request
        .parameters()
        .get(position)
        .and_then(|value| value.split(',').next())
        .unwrap_or("*")
}

fn is_channel(name: &str) -> bool {
    name.starts_with('#')
}

/// The first letter of a channel's mode string that this relay does not know.
fn unknown_channel_mode(request: &ParsedMessage) -> &str {
    let modes = request.parameters().get(1).map_or("", String::as_str);
    modes
        .split("")
        .find(|text| {
            text.chars().next().is_some_and(|letter| {
                !matches!(letter, '+' | '-') && !crate::command_convert::is_channel_mode(letter)
            })
        })
        .unwrap_or("*")
}

pub(crate) fn requester_nickname(context: &StateCoreContext, requester: UserId) -> String {
    context
        .domain()
        .session(requester)
        .map(|session| session.nickname().presentation().to_owned())
        .unwrap_or_else(|| "*".to_owned())
}

/// What one `900` names for an authenticated session.
pub(crate) struct LoggedIn {
    /// The session's public prefix, `<nick>!<user>@<host>`, rendered by the
    /// same function as every other prefix of that session.
    pub(crate) mask: String,
    /// The account's public label, or `*` when the account has none.
    pub(crate) label: String,
}

impl LoggedIn {
    /// `:<server> 900 <target> <mask> <label> :You are now logged in`.
    pub(crate) fn numeric(
        &self,
        server_prefix: &str,
        target: &str,
    ) -> Result<WireMessage, RuntimeError> {
        numeric_reply(
            server_prefix,
            900,
            target,
            &[&self.mask, &self.label],
            Some("You are now logged in"),
        )
        .map_err(|_| RuntimeError::InvalidValue)
    }
}

pub(crate) fn description(text: &'static str) -> Result<SafeReplyDescription, RuntimeError> {
    SafeReplyDescription::new(text).map_err(|_| RuntimeError::InvalidValue)
}

/// Says that a setting of the client's account is stored.
pub(crate) fn account_setting_updated(
    capabilities: &CapabilityState,
    prefix: &str,
) -> Result<WireMessage, RuntimeError> {
    let code = PublicErrorCode::UPDATED;
    let text = description("Account setting updated")?;
    standard_reply(
        capabilities,
        prefix,
        ReplyKind::Note,
        "ACCT",
        code,
        &[],
        text,
    )
    .map_err(|_| RuntimeError::InvalidValue)
}

/// The same public committed channel-setting receipt on both relay roles.
pub(crate) fn channel_setting_updated(
    capabilities: &CapabilityState,
    prefix: &str,
    channel: &ChannelName,
) -> Result<WireMessage, RuntimeError> {
    standard_reply(
        capabilities,
        prefix,
        ReplyKind::Note,
        "CHANCTL",
        PublicErrorCode::UPDATED,
        &[SafeReplyContext::Channel(channel)],
        description("Channel setting updated")?,
    )
    .map_err(|_| RuntimeError::InvalidValue)
}

pub(crate) fn send_logical(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    request: &ParsedMessage,
    frames: Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    send_answer(context, generation, request.answer(), frames)
}

/// Sends `frames` as a whole answer, or as the rest of it when parts were
/// sent before.
pub(crate) fn send_answer(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    answer: &Answer,
    frames: Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let frames = answer
        .finish(context.server_prefix(), frames)
        .map_err(|_| RuntimeError::InvalidValue)?;
    if frames.is_empty() {
        return Ok(());
    }
    context
        .send_to(generation, frames)
        .map(|_| ())
        .map_err(|_| RuntimeError::MemoryExhausted)
}

/// Marks `frames` as the whole answer to `request`, or as the rest of it when
/// parts were sent before.
pub(crate) fn logical_frames(
    prefix: &str,
    request: &ParsedMessage,
    frames: Vec<WireMessage>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    request
        .answer()
        .finish(prefix, frames)
        .map_err(|_| RuntimeError::InvalidValue)
}

/// Marks one page of the answer to `request`.
pub(crate) fn page_frames(
    prefix: &str,
    request: &mut ParsedMessage,
    frames: Vec<WireMessage>,
    has_next: bool,
) -> Result<Vec<WireMessage>, RuntimeError> {
    if !has_next {
        return logical_frames(prefix, request, frames);
    }
    request
        .answer_mut()
        .part(prefix, frames)
        .map_err(|_| RuntimeError::InvalidValue)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use agenc_relay_client_wire::{
        CapRequestReply, CapabilityProfile, CapabilitySpec, FramedLine, OutputBudget, RenderError,
        parse_message,
    };

    use super::*;
    use crate::test_support::text_of;

    struct ExactBudget(usize);

    impl OutputBudget for ExactBudget {
        type Permit = ();

        fn try_reserve_exact(&mut self, bytes: usize) -> Result<Self::Permit, RenderError> {
            (bytes == self.0)
                .then_some(())
                .ok_or(RenderError::ReservationFailed)
        }
    }

    fn parsed(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
        parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty message".into())
    }

    fn encoded(message: WireMessage) -> Result<Vec<u8>, Box<dyn Error>> {
        let measured = message.measure()?;
        let mut budget = ExactBudget(measured.bytes());
        Ok(measured.encode(&mut budget)?.as_bytes().to_vec())
    }

    fn standard_capabilities() -> Result<CapabilityState, Box<dyn Error>> {
        let advertised =
            CapabilityProfile::new(vec![CapabilitySpec::new("standard-replies", None)?])?;
        let mut capabilities = CapabilityState::default();
        capabilities.ls(true, &advertised)?;
        assert!(matches!(
            capabilities.request("standard-replies", &advertised)?,
            CapRequestReply::Ack(_)
        ));
        Ok(capabilities)
    }

    #[test]
    fn a_client_reads_in_its_own_way_why_a_command_has_no_answer() -> Result<(), Box<dyn Error>> {
        for (reason, standard, plain) in [
            (
                Unanswered::NetworkDown,
                "FAIL WHO NETWORK_UNAVAILABLE :The network is unavailable",
                "263 alice WHO :The network is unavailable",
            ),
            (
                Unanswered::LinkLost,
                "FAIL WHO UNAVAILABLE :The outcome of the command is not known",
                "NOTICE alice :WHO: The outcome of the command is not known",
            ),
            (
                Unanswered::QueryExpired,
                "FAIL WHO QUERY_EXPIRED :Query snapshot expired",
                "263 alice WHO :Query snapshot expired",
            ),
        ] {
            for (names, expected) in [("standard-replies", standard), ("batch", plain)] {
                let capabilities = CapabilityState::with_enabled(names)?;
                let lines = reason.lines(&capabilities, "server.example", "alice", "WHO")?;
                let lines: Vec<String> = lines.iter().map(text_of).collect();
                assert_eq!(lines, [format!(":server.example {expected}")]);
                let to_nobody = reason.lines(&capabilities, "server.example", "alice", "NOTICE")?;
                assert!(to_nobody.is_empty());
            }
        }
        Ok(())
    }

    /// The floor covers exactly the concealment outcomes of the four
    /// commands whose answer would otherwise distinguish a missing target
    /// from a concealed one.
    #[test]
    fn only_concealment_outcomes_of_the_four_commands_are_floored() -> Result<(), Box<dyn Error>> {
        for command in [
            "JOIN #secret",
            "NAMES #secret",
            "TOPIC #secret",
            "MODE #secret",
        ] {
            let request = parsed(command)?;
            for error in [DomainError::NotFound, DomainError::SecretUnavailable] {
                assert!(floored(&request, &[error]), "{command} {error:?}");
            }
            for error in [
                DomainError::Forbidden,
                DomainError::LimitExceeded,
                DomainError::InvalidArgument,
                DomainError::ServerBusy,
            ] {
                assert!(!floored(&request, &[error]), "{command} {error:?}");
            }
            // A multi-target request is floored only when every outcome is
            // a concealment, so no other failure is delayed.
            assert!(floored(
                &request,
                &[DomainError::NotFound, DomainError::SecretUnavailable]
            ));
            assert!(!floored(
                &request,
                &[DomainError::NotFound, DomainError::Forbidden]
            ));
            assert!(!floored(&request, &[]));
        }
        for command in ["PRIVMSG #secret :hi", "WHO #secret", "LIST", "PART #secret"] {
            let request = parsed(command)?;
            assert!(!floored(&request, &[DomainError::NotFound]), "{command}");
        }
        Ok(())
    }

    fn named(name: &str) -> Result<FailedTarget, DomainError> {
        if is_channel(name) {
            agenc_relay_domain::ChannelNameValue::parse(name).map(FailedTarget::Channel)
        } else {
            agenc_relay_domain::NicknameValue::parse(name).map(FailedTarget::User)
        }
    }

    /// The refusal of a request that "sam" sent, without the server prefix.
    fn refusal(
        capabilities: &CapabilityState,
        request: &str,
        error: DomainError,
        target: Option<&str>,
    ) -> Result<String, Box<dyn Error>> {
        let target = target.map(named).transpose()?;
        let request = parsed(request)?;
        let frame = failure_frame(
            capabilities,
            "server",
            "sam",
            &request,
            error,
            target.as_ref(),
        )?;
        let line = String::from_utf8(encoded(frame)?)?;
        let line = line.strip_prefix(":server ").ok_or("missing prefix")?;
        Ok(line.trim_end().to_owned())
    }

    /// The text of each refusal below, by the start of its line.
    const REASONS: [(&str, &str); 19] = [
        ("401", "No such nick"),
        ("403", "No such channel"),
        ("404 sam #", "Cannot send to channel"),
        ("404 sam a", "Cannot send to user"),
        ("405", "You have joined too many channels"),
        ("433", "Nickname is already in use"),
        ("441", "They aren't on that channel"),
        ("442", "You're not on that channel"),
        ("443", "is already on channel"),
        ("471", "Cannot join channel (+l)"),
        ("472", "is unknown mode char to me"),
        ("473", "Cannot join channel (+i)"),
        ("474", "Cannot join channel (+b)"),
        ("475", "Cannot join channel (+k)"),
        ("477", "Guests cannot join this channel"),
        ("481", "Command is unavailable"),
        ("482", "Permission denied for channel"),
        ("501", "Unknown MODE flag"),
        ("502", "Cant change mode for other users"),
    ];

    #[test]
    fn a_refusal_names_the_target_and_the_reason() -> Result<(), Box<dyn Error>> {
        use DomainError::{
            BadState, Banned, ChannelFull, Forbidden, InvariantViolation, InviteOnly, NotFound,
            RegistrationRequired, SecretUnavailable, TooManyChannels, UnknownMode, WrongKey,
        };
        for (request, error, target, line) in [
            ("NICK amy", BadState, None, "433 sam amy"),
            ("NICK amy", Forbidden, None, "433 sam amy"),
            ("MODE amy +i", Forbidden, None, "502 sam"),
            ("MODE sam +x", UnknownMode, None, "501 sam"),
            ("MODE #a +m-nxz", UnknownMode, None, "472 sam x"),
            ("MODE #a +m", Forbidden, None, "482 sam #a"),
            ("MODE #a +mv amy", NotFound, Some("amy"), "441 sam amy #a"),
            ("KICK #a amy,joe", NotFound, Some("joe"), "441 sam joe #a"),
            ("KICK #a amy,joe", Forbidden, Some("joe"), "482 sam #a"),
            ("KICK #a amy", SecretUnavailable, None, "403 sam #a"),
            ("INVITE amy #a", NotFound, Some("amy"), "401 sam amy"),
            ("INVITE amy #a", BadState, Some("amy"), "443 sam amy #a"),
            (
                "INVITE amy #a",
                RegistrationRequired,
                Some("amy"),
                "477 sam amy",
            ),
            ("INVITE amy #a", Forbidden, None, "482 sam #a"),
            ("INVITE amy #a", SecretUnavailable, None, "403 sam #a"),
            ("TOPIC #a :new", Forbidden, None, "482 sam #a"),
            ("PART #a,#b", Forbidden, Some("#b"), "442 sam #b"),
            ("PART #a,#b", NotFound, Some("#b"), "403 sam #b"),
            ("JOIN #a,#b", BadState, Some("#b"), "443 sam sam #b"),
            ("JOIN #a,#b", TooManyChannels, Some("#b"), "405 sam #b"),
            ("JOIN #a,#b", ChannelFull, Some("#b"), "471 sam #b"),
            ("JOIN #a,#b", InviteOnly, Some("#b"), "473 sam #b"),
            ("JOIN #a,#b", Banned, Some("#b"), "474 sam #b"),
            ("JOIN #a,#b", WrongKey, Some("#b"), "475 sam #b"),
            ("PRIVMSG #a,amy :x", Forbidden, Some("#a"), "404 sam #a"),
            ("PRIVMSG #a,amy :x", Forbidden, Some("amy"), "404 sam amy"),
            ("PRIVMSG #a,amy :x", NotFound, Some("amy"), "401 sam amy"),
            ("PRIVMSG amy,joe :x", NotFound, None, "401 sam amy"),
            ("PING token", InvariantViolation, None, "481 sam"),
            ("CHANCTL REGISTER #a", Forbidden, None, "482 sam #a"),
            ("CHANCTL REGISTER #a", SecretUnavailable, None, "403 sam #a"),
            ("CHATHISTORY LATEST #a * 5", Forbidden, None, "442 sam #a"),
            (
                "CHATHISTORY LATEST #a * 5",
                SecretUnavailable,
                None,
                "403 sam #a",
            ),
        ] {
            let (_, reason) = REASONS
                .into_iter()
                .find(|(start, _)| line.starts_with(start))
                .ok_or("missing reason")?;
            for capabilities in [CapabilityState::default(), standard_capabilities()?] {
                assert_eq!(
                    refusal(&capabilities, request, error, target)?,
                    format!("{line} :{reason}"),
                    "{request}"
                );
            }
        }
        Ok(())
    }

    /// The rest of the JOIN is carried out.
    #[test]
    fn a_join_names_the_channel_that_it_has_to_leave_out() -> Result<(), Box<dyn Error>> {
        for error in [DomainError::ServerBusy, DomainError::LimitExceeded] {
            for (target, capabilities, line) in [
                (
                    Some("#b"),
                    CapabilityState::default(),
                    "437 sam #b :Channel is temporarily unavailable",
                ),
                (
                    Some("#b"),
                    standard_capabilities()?,
                    "FAIL JOIN SERVER_BUSY #b :Server is busy",
                ),
                (
                    None,
                    CapabilityState::default(),
                    "263 sam JOIN :Please wait a while and try again.",
                ),
                (
                    None,
                    standard_capabilities()?,
                    "FAIL JOIN SERVER_BUSY :Server is busy",
                ),
            ] {
                assert_eq!(refusal(&capabilities, "JOIN #a,#b", error, target)?, line);
            }
        }
        Ok(())
    }

    #[test]
    fn a_standard_reply_and_its_numeric_give_the_same_reason() -> Result<(), Box<dyn Error>> {
        use DomainError::{
            AllocationFailed, BadState, DuplicateTarget, EncryptedChannel, InvalidArgument,
            InvalidMask, LimitExceeded, Overflow, PermanentMode, RegistrationRequired, RoleNotHeld,
            SecretUnavailable, ServerBusy, StaleGeneration, StaleRevision, TooManyContacts,
            TooManyNicknames, UnsafeCtcp, WallClockUnavailable,
        };
        let invalid = (
            "FAIL MODE INVALID_ARGUMENT :Invalid command arguments",
            "461 sam MODE :Invalid command arguments",
        );
        let busy = (
            "FAIL PRIVMSG SERVER_BUSY :Server is busy",
            "263 sam PRIVMSG :Please wait a while and try again.",
        );
        for (request, errors, (standard, numeric)) in [
            (
                "MODE #a +o",
                &[InvalidArgument, DuplicateTarget][..],
                invalid,
            ),
            (
                "PRIVMSG amy :x",
                &[
                    ServerBusy,
                    LimitExceeded,
                    AllocationFailed,
                    Overflow,
                    StaleGeneration,
                    StaleRevision,
                    WallClockUnavailable,
                ],
                busy,
            ),
            (
                "MODE #a -n",
                &[PermanentMode],
                (
                    "FAIL MODE INVALID_ARGUMENT :Channel mode n cannot be removed",
                    "461 sam MODE :Channel mode n cannot be removed",
                ),
            ),
            (
                "MODE sam -i",
                &[PermanentMode],
                (
                    "FAIL MODE INVALID_ARGUMENT :User mode i cannot be removed",
                    "461 sam MODE :User mode i cannot be removed",
                ),
            ),
            (
                "MODE #a +b amy",
                &[InvalidMask],
                (
                    "FAIL MODE INVALID_ARGUMENT :Invalid mode mask",
                    "461 sam MODE :Invalid mode mask",
                ),
            ),
            (
                "MODE #a +b $n:amy",
                &[LimitExceeded],
                (
                    "FAIL MODE INVALID_ARGUMENT :Channel list is full",
                    "461 sam MODE :Channel list is full",
                ),
            ),
            (
                "MODE #a -o amy",
                &[RoleNotHeld],
                (
                    "FAIL MODE INVALID_ARGUMENT :Role is not the member's highest role",
                    "461 sam MODE :Role is not the member's highest role",
                ),
            ),
            (
                "PRIVMSG amy :x",
                &[UnsafeCtcp],
                (
                    "FAIL PRIVMSG UNSAFE_CTCP :Unsafe CTCP command refused",
                    "404 sam amy :Unsafe CTCP command refused",
                ),
            ),
            (
                "PRIVMSG amy :x",
                &[RegistrationRequired],
                (
                    "FAIL * REGISTRATION_REQUIRED :An account is required",
                    "477 sam amy :An account is required",
                ),
            ),
            (
                "ACCT LABEL sam",
                &[RegistrationRequired],
                (
                    "FAIL * REGISTRATION_REQUIRED :An account is required",
                    "481 sam :An account is required",
                ),
            ),
            (
                "CHANCTL REGISTER #a",
                &[BadState],
                (
                    "FAIL CHANCTL BAD_STATE :Command is not valid in the current state",
                    "482 sam #a :Command is not valid in the current state",
                ),
            ),
            (
                "ACCT CONTACT ADD a_AAAAAAAAAAAAAAAAAAAAAA",
                &[TooManyContacts],
                (
                    "FAIL ACCT BAD_STATE :The account cannot have more contacts",
                    "481 sam :The account cannot have more contacts",
                ),
            ),
            (
                "ACCT NICK RESERVE amy",
                &[TooManyNicknames],
                (
                    "FAIL ACCT BAD_STATE :The account cannot reserve more nicknames",
                    "481 sam :The account cannot reserve more nicknames",
                ),
            ),
            (
                "ACCT NICK RESERVE amy",
                &[BadState],
                (
                    "FAIL ACCT BAD_STATE :Command is not valid in the current state",
                    "481 sam :Command is not valid in the current state",
                ),
            ),
            (
                "MODE #a +s",
                &[BadState],
                (
                    "FAIL MODE BAD_STATE :Command is not valid in the current state",
                    "482 sam #a :Command is not valid in the current state",
                ),
            ),
        ] {
            for error in errors {
                let plain = CapabilityState::default();
                assert_eq!(
                    refusal(&plain, request, *error, None)?,
                    numeric,
                    "{error:?}"
                );
                let negotiated = standard_capabilities()?;
                assert_eq!(
                    refusal(&negotiated, request, *error, None)?,
                    standard,
                    "{error:?}"
                );
            }
        }
        assert_eq!(
            refusal(&standard_capabilities()?, "CHATHISTORY", BadState, None)?,
            format!("FAIL CHATHISTORY BAD_STATE :{WRONG_STATE}")
        );
        for command in ["JOIN", "MODE", "NAMES", "TOPIC"] {
            let request = format!("{command} #a,#b");
            let target = Some("#b");
            assert_eq!(
                refusal(
                    &standard_capabilities()?,
                    &request,
                    SecretUnavailable,
                    target
                )?,
                format!("FAIL {command} SECRET_UNAVAILABLE #b :Channel is unavailable")
            );
            let plain = CapabilityState::default();
            assert_eq!(
                refusal(&plain, &request, SecretUnavailable, target)?,
                "403 sam #b :No such channel"
            );
        }
        for (capabilities, line) in [
            (standard_capabilities()?, "FAIL JOIN E2EE_REQUIRED #b"),
            (CapabilityState::default(), "403 sam #b"),
        ] {
            assert_eq!(
                refusal(&capabilities, "JOIN #a,#b", EncryptedChannel, Some("#b"))?,
                format!("{line} :The channel is encrypted")
            );
        }
        Ok(())
    }
}
