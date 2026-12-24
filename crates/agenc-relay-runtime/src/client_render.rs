//! Public-safe replies for registered client commands.

use agenc_relay_client_wire::{
    Answer, CapabilityState, ParsedMessage, RegistrationGrammarError, ReplyKind, SafeReplyContext,
    SafeReplyDescription, StandardReplies, WireMessage, numeric_reply,
};
use agenc_relay_domain::{DomainError, FailedTarget, RejectedPlan};
use agenc_relay_types::{ChannelName, PublicErrorCode, UserId};

use crate::RuntimeError;
use crate::connection::sink::ConnectionGeneration;
use crate::state_core::StateCoreContext;

const INVALID_ARGUMENTS: &str = "Invalid command arguments";
const ACCOUNT_REQUIRED: &str = "An account is required";
const UNSAFE_CTCP: &str = "Unsafe CTCP command refused";
const WRONG_STATE: &str = "Command is not valid in the current state";
const MISSING_CAPABILITY: &str = "A capability that this command needs is not enabled";

struct StandardFailure<'a> {
    operation: &'a str,
    code: PublicErrorCode,
    description: &'static str,
}

#[derive(Clone, Copy)]
pub(crate) struct ReplyInput<'a> {
    pub requester: UserId,
    pub generation: ConnectionGeneration,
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
    let nickname = requester_nickname(context, reply.requester);
    let frame = failure_frame(
        reply.capabilities,
        context.server_prefix(),
        &nickname,
        reply.request,
        error,
        target,
    )?;
    publish_failure(
        context,
        reply,
        vec![frame],
        floored(reply.request, std::slice::from_ref(&error)),
    )
}

/// Whether a failed request must not answer before the configured
/// secret-lookup floor: a JOIN, NAMES, TOPIC, or MODE whose every failure
/// is a missing or concealed target, which must not be told apart by the
/// time the answer takes.
fn floored(request: &ParsedMessage, errors: &[DomainError]) -> bool {
    let command = request.command();
    if !matches!(command, "JOIN" | "NAMES" | "TOPIC" | "MODE") {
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
    if plan.is_silent() {
        return send_logical(context, reply.generation, reply.request, Vec::new());
    }
    let nickname = requester_nickname(context, reply.requester);
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(plan.failures().len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for failure in plan.failures() {
        frames.push(failure_frame(
            reply.capabilities,
            context.server_prefix(),
            &nickname,
            reply.request,
            failure.error(),
            Some(failure.target()),
        )?);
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
#[derive(Clone, Copy, Debug)]
pub(crate) enum Unanswered {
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
        prefix: &str,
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
        WireMessage::new(prefix, "FAIL", &[command, code.as_str()], Some(text))
            .map(|line| vec![line])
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
    if error == DomainError::LimitExceeded
        && request.command() == "MONITOR"
        && let [operation, targets] = request.middle()
        && operation == "+"
    {
        let limit = agenc_relay_domain::MAX_MONITORED_NICKNAMES.to_string();
        return numeric_reply(
            prefix,
            734,
            nickname,
            &[&limit, targets],
            Some("Monitor list is full"),
        )
        .map_err(|_| RuntimeError::InvalidValue);
    }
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
    NumericFailure {
        prefix,
        nickname,
        request,
        addressed,
        target: target.map_or(addressed, FailedTarget::name),
    }
    .render(error)
}

/// Answers a command that the client grammar refuses.
pub(crate) fn grammar_failure(
    capabilities: &CapabilityState,
    prefix: &str,
    nickname: &str,
    command: &str,
    error: RegistrationGrammarError,
) -> Result<WireMessage, RuntimeError> {
    let capabilities = StandardReplies::negotiated(capabilities);
    let standard = match error {
        RegistrationGrammarError::InvalidArgument => {
            Some((PublicErrorCode::INVALIDARGUMENT, INVALID_ARGUMENTS))
        }
        RegistrationGrammarError::BadState => Some((PublicErrorCode::BADSTATE, WRONG_STATE)),
        _ => None,
    };
    if let Some((code, text)) = standard.filter(|_| capabilities.enabled()) {
        let text = description(text)?;
        return capabilities
            .render(prefix, ReplyKind::Fail, command, code, &[], text)
            .map_err(|_| RuntimeError::InvalidValue);
    }
    let (code, parameters, text): (u16, &[&str], _) = match error {
        RegistrationGrammarError::InvalidArgument => (461, &[command], INVALID_ARGUMENTS),
        RegistrationGrammarError::BadState => (481, &[], WRONG_STATE),
        RegistrationGrammarError::NeedMoreParameters if command == "NICK" => {
            (431, &[], "No nickname given")
        }
        RegistrationGrammarError::NeedMoreParameters => (461, &[command], "Not enough parameters"),
        RegistrationGrammarError::InputTooLong => (417, &[], "Input line was too long"),
        RegistrationGrammarError::NoPrivileges => (481, &[], "Permission denied"),
        RegistrationGrammarError::UnknownCommand => (421, &[command], "Unknown command"),
        RegistrationGrammarError::MissingCapability => (421, &[command], MISSING_CAPABILITY),
        RegistrationGrammarError::AllocationFailed => return Err(RuntimeError::MemoryExhausted),
    };
    numeric_reply(prefix, code, nickname, parameters, Some(text))
        .map_err(|_| RuntimeError::InvalidValue)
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
    if error == DomainError::SecretUnavailable {
        return standard_channel_failure(capabilities, prefix, request, target);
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
    let command = request.command();
    if let Some(fault) = argument_fault(request, error) {
        return Some(StandardFailure {
            operation: command,
            code: PublicErrorCode::INVALIDARGUMENT,
            description: fault,
        });
    }
    let (operation, code, description) = match error {
        DomainError::RegistrationRequired => {
            ("*", PublicErrorCode::REGISTRATIONREQUIRED, ACCOUNT_REQUIRED)
        }
        DomainError::UnsafeCtcp if command == "PRIVMSG" => {
            (command, PublicErrorCode::UNSAFECTCP, UNSAFE_CTCP)
        }
        DomainError::BadState if has_wrong_state(command) => {
            (command, PublicErrorCode::BADSTATE, WRONG_STATE)
        }
        _ if is_busy(error) => (command, PublicErrorCode::SERVERBUSY, "Server is busy"),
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
        DomainError::InvalidArgument
        | DomainError::DuplicateTarget
        | DomainError::MixedAuthority => Some(INVALID_ARGUMENTS),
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

/// Whether `BadState` means that the account or channel is not in the state
/// that the command needs.
fn has_wrong_state(command: &str) -> bool {
    matches!(
        command,
        "ACCT" | "ACCTCREATE" | "ACCTCRED" | "AUTHENTICATE" | "CHANCTL" | "CHATHISTORY" | "MODE"
    )
}

fn standard_channel_failure(
    capabilities: StandardReplies,
    prefix: &str,
    request: &ParsedMessage,
    target: Option<&FailedTarget>,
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
            PublicErrorCode::SECRETUNAVAILABLE,
            &[SafeReplyContext::Channel(&channel)],
            description("Channel is unavailable")?,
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
        let command = self.request.command();
        if let Some(fault) = argument_fault(self.request, error) {
            return self.numeric(461, &[command], fault);
        }
        match error {
            DomainError::UnknownMode => self.unknown_mode(),
            DomainError::NotFound | DomainError::SecretUnavailable => self.missing(),
            DomainError::Forbidden | DomainError::BadState => self.not_permitted(error),
            DomainError::UnsafeCtcp => self.numeric(404, &[self.target], UNSAFE_CTCP),
            DomainError::RegistrationRequired if command == "ACCT" => {
                self.numeric(481, &[], ACCOUNT_REQUIRED)
            }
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
        } else if self.request.command() == "KICK" {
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
        .middle()
        .get(position)
        .and_then(|value| value.split(',').next())
        .unwrap_or("*")
}

fn is_channel(name: &str) -> bool {
    name.starts_with(['#', '&'])
}

/// The first letter of a channel's mode string that this relay does not know.
fn unknown_channel_mode(request: &ParsedMessage) -> &str {
    let modes = request.middle().get(1).map_or("", String::as_str);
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

    /// `:<mask> ACCOUNT <label>`, for the session's peers and itself.
    pub(crate) fn account_line(&self) -> Result<WireMessage, RuntimeError> {
        WireMessage::new(&self.mask, "ACCOUNT", &[&self.label], None)
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

fn description(text: &'static str) -> Result<SafeReplyDescription, RuntimeError> {
    SafeReplyDescription::new(text).map_err(|_| RuntimeError::InvalidValue)
}

/// The same public committed channel-setting receipt on both relay roles.
pub(crate) fn channel_setting_updated(
    capabilities: &CapabilityState,
    prefix: &str,
    channel: &ChannelName,
) -> Result<WireMessage, RuntimeError> {
    agenc_relay_client_wire::standard_reply(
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
        capabilities.ls(Some("302"), &advertised)?;
        assert!(matches!(
            capabilities.request("standard-replies", &advertised)?,
            CapRequestReply::Ack(_)
        ));
        Ok(capabilities)
    }

    #[test]
    fn a_full_monitor_list_returns_its_limit_and_requested_targets() -> Result<(), Box<dyn Error>> {
        let request = parsed("MONITOR + alice,bob")?;
        for capabilities in [CapabilityState::default(), standard_capabilities()?] {
            let reply = failure_frame(
                &capabilities,
                "server",
                "requester",
                &request,
                DomainError::LimitExceeded,
                None,
            )?;
            assert_eq!(
                encoded(reply)?,
                b":server 734 requester 100 alice,bob :Monitor list is full\r\n"
            );
        }
        Ok(())
    }

    #[test]
    fn a_command_outside_the_grammar_is_refused_with_its_reason() -> Result<(), Box<dyn Error>> {
        use RegistrationGrammarError::{
            BadState, InputTooLong, InvalidArgument, MissingCapability, NeedMoreParameters,
            NoPrivileges, UnknownCommand,
        };
        for (command, error, line) in [
            (
                "KICK",
                InvalidArgument,
                "461 sam KICK :Invalid command arguments",
            ),
            (
                "KICK",
                NeedMoreParameters,
                "461 sam KICK :Not enough parameters",
            ),
            ("NICK", NeedMoreParameters, "431 sam :No nickname given"),
            ("KICK", InputTooLong, "417 sam :Input line was too long"),
            ("KILL", NoPrivileges, "481 sam :Permission denied"),
            ("BOGUS", UnknownCommand, "421 sam BOGUS :Unknown command"),
            (
                "ACCT",
                MissingCapability,
                "421 sam ACCT :A capability that this command needs is not enabled",
            ),
            (
                "AUTHENTICATE",
                BadState,
                "481 sam :Command is not valid in the current state",
            ),
        ] {
            let plain = CapabilityState::default();
            let frame = grammar_failure(&plain, "server", "sam", command, error)?;
            assert_eq!(encoded(frame)?, format!(":server {line}\r\n").as_bytes());
        }
        let negotiated = standard_capabilities()?;
        for (command, error, line) in [
            (
                "KICK",
                InvalidArgument,
                "FAIL KICK INVALID_ARGUMENT :Invalid command arguments",
            ),
            (
                "AUTHENTICATE",
                BadState,
                "FAIL AUTHENTICATE BAD_STATE :Command is not valid in the current state",
            ),
        ] {
            let frame = grammar_failure(&negotiated, "server", "sam", command, error)?;
            assert_eq!(encoded(frame)?, format!(":server {line}\r\n").as_bytes());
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
    const REASONS: [(&str, &str); 18] = [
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
        ("481", "Command is unavailable"),
        ("482", "Permission denied for channel"),
        ("501", "Unknown MODE flag"),
        ("502", "Cant change mode for other users"),
    ];

    #[test]
    fn a_refusal_names_the_target_and_the_reason() -> Result<(), Box<dyn Error>> {
        use DomainError::{
            BadState, Banned, ChannelFull, Forbidden, InvariantViolation, InviteOnly, NotFound,
            SecretUnavailable, TooManyChannels, UnknownMode, WrongKey,
        };
        for (request, error, target, line) in [
            ("NICK amy", BadState, None, "433 sam amy"),
            ("NICK amy", Forbidden, None, "433 sam amy"),
            ("MODE amy +w", Forbidden, None, "502 sam"),
            ("MODE sam +x", UnknownMode, None, "501 sam"),
            ("MODE #a +m-nxz", UnknownMode, None, "472 sam x"),
            ("MODE #a +m", Forbidden, None, "482 sam #a"),
            ("MODE #a +mv amy", NotFound, Some("amy"), "401 sam amy"),
            ("KICK #a amy,joe", NotFound, Some("joe"), "441 sam joe #a"),
            ("KICK #a amy,joe", Forbidden, Some("joe"), "482 sam #a"),
            ("KICK #a amy", SecretUnavailable, None, "403 sam #a"),
            ("INVITE amy #a", NotFound, Some("amy"), "401 sam amy"),
            ("INVITE amy #a", BadState, Some("amy"), "443 sam amy #a"),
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

    #[test]
    fn a_standard_reply_and_its_numeric_give_the_same_reason() -> Result<(), Box<dyn Error>> {
        use DomainError::{
            AllocationFailed, BadState, DuplicateTarget, InvalidArgument, InvalidMask,
            LimitExceeded, MixedAuthority, Overflow, PermanentMode, RegistrationRequired,
            RoleNotHeld, SecretUnavailable, ServerBusy, StaleGeneration, StaleRevision, UnsafeCtcp,
            WallClockUnavailable,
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
                &[InvalidArgument, DuplicateTarget, MixedAuthority][..],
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
                "MODE #a -b $n:amy",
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
                "ACCT DELETE START",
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
        for command in ["ACCTCREATE", "ACCTCRED", "AUTHENTICATE", "CHATHISTORY"] {
            assert_eq!(
                refusal(&standard_capabilities()?, command, BadState, None)?,
                format!("FAIL {command} BAD_STATE :{WRONG_STATE}")
            );
        }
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
        Ok(())
    }
}
