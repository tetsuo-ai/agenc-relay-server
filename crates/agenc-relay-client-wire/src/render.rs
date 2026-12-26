//! The lines that the relay sends to its clients.
//!
//! A line is checked while it is put together. Then it is measured, and written into memory that has
//! been reserved for it.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{
    AccountId, AccountLabel, CLIENT_COMMANDS, ChannelName, NetworkId, Nickname, PublicCloak,
    PublicErrorCode, SERVER_COMMANDS, SERVER_NUMERICS,
};

use crate::capability::is_mechanism_list;
use crate::registration_command::validate_nickname;
use crate::tags::{ClientOnlyBudget, encoded_tag_len, is_tag_key, write_tag};
use crate::{
    CapabilityState, MAX_CLIENT_TAG_DATA_BYTES, MAX_COMMAND_BYTES, MAX_CORRELATION_TAG_BYTES,
    MAX_NICKNAME_BYTES, MAX_PARAMETERS, MAX_PHYSICAL_LINE_BYTES, MAX_SERVER_TAG_DATA_BYTES,
    relays_client_only_tags,
};

pub(crate) const LABEL_TAG: &str = "label";
pub(crate) const BATCH_TAG: &str = "batch";
const STANDARD_REPLIES_CAPABILITY: &str = "standard-replies";
const MESSAGE_TAGS_CAPABILITY: &str = "message-tags";
const MAX_STANDARD_REPLY_DESCRIPTION_BYTES: usize = 256;

/// Gives the memory for finished lines.
pub trait OutputBudget {
    /// Stands for the reserved memory. The finished line keeps it.
    type Permit;

    /// Reserves the memory for a line of `bytes` bytes, before the line is written.
    fn try_reserve_exact(&mut self, bytes: usize) -> Result<Self::Permit, RenderError>;
}

/// Why the relay cannot send a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenderError {
    /// The prefix, a parameter, a tag or a text has a form that no line can have.
    InvalidSyntax,
    /// The protocol has no such command, or no such numeric.
    UnknownRegistryValue,
    /// The client has not enabled the capability that the line needs.
    CapabilityRequired,
    /// The numeric or the code of a standard reply does not go with these parameters.
    InapplicableReply,
    /// The line, or one kind of its tags, is too long.
    LineBudget,
    /// The memory for the line is not reserved.
    ReservationFailed,
    /// The system has no memory for the line.
    AllocationFailed,
    /// One part of an answer has more than 512 messages.
    TooManyReplies,
    /// Only an [`crate::Answer`] makes `BATCH` lines.
    InvalidBatch,
    /// A label or the name of a batch is empty or has more than 64 bytes.
    InvalidCorrelation,
}

impl fmt::Display for RenderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidSyntax => "a part of the line has a wrong form",
            Self::UnknownRegistryValue => "the protocol has no such command or numeric",
            Self::CapabilityRequired => "the client has not enabled the capability",
            Self::InapplicableReply => "the reply does not go with these parameters",
            Self::LineBudget => "the line or its tags are too long",
            Self::ReservationFailed => "no memory is reserved for the line",
            Self::AllocationFailed => "there is no memory for the line",
            Self::TooManyReplies => "one part of an answer has more than 512 messages",
            Self::InvalidBatch => "only an answer makes BATCH lines",
            Self::InvalidCorrelation => "the label or the name of the batch is wrong",
        };
        formatter.write_str(message)
    }
}

impl Error for RenderError {}

#[derive(Eq, Hash, PartialEq)]
struct RenderTag {
    key: String,
    value: Option<String>,
}

impl RenderTag {
    fn encoded_len(&self) -> usize {
        encoded_tag_len(&self.key, self.value.as_deref())
    }

    /// The memory that its texts take.
    fn memory_bytes(&self) -> usize {
        self.key.capacity() + self.value.as_ref().map_or(0, String::capacity)
    }
}

/// One line for a client.
#[derive(Eq, Hash, PartialEq)]
pub struct WireMessage {
    prefix: String,
    command: String,
    middle: Vec<String>,
    trailing: Option<String>,
    server_tags: Vec<RenderTag>,
    client_tags: Vec<RenderTag>,
}

impl fmt::Debug for WireMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireMessage")
            .field("command", &self.command)
            .field("middle_count", &self.middle.len())
            .field("trailing_present", &self.trailing.is_some())
            .field("server_tag_count", &self.server_tags.len())
            .field("client_tag_count", &self.client_tags.len())
            .finish()
    }
}

impl WireMessage {
    /// Puts a line together. Numerics come from [`numeric_reply`], and `BATCH` lines from
    /// [`crate::Answer`].
    pub fn new(
        prefix: &str,
        command: &str,
        middle: &[&str],
        trailing: Option<&str>,
    ) -> Result<Self, RenderError> {
        if command == "BATCH" {
            return Err(RenderError::InvalidBatch);
        }
        if !SERVER_COMMANDS.contains(&command) {
            return Err(RenderError::UnknownRegistryValue);
        }
        Self::with_any_command(prefix, command, middle, trailing)
    }

    /// Puts a line together whose `command` the caller has looked at.
    pub(crate) fn with_any_command(
        prefix: &str,
        command: &str,
        middle: &[&str],
        trailing: Option<&str>,
    ) -> Result<Self, RenderError> {
        if command_bytes(prefix, command, middle, trailing) > MAX_COMMAND_BYTES {
            return Err(RenderError::LineBudget);
        }
        check_prefix(prefix)?;
        check_parameters(middle, trailing)?;
        Ok(Self {
            prefix: prefix.to_owned(),
            command: command.to_owned(),
            middle: middle.iter().copied().map(str::to_owned).collect(),
            trailing: trailing.map(str::to_owned),
            server_tags: Vec::new(),
            client_tags: Vec::new(),
        })
    }

    /// Who the message is from.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The command or numeric.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The parameters before the trailing one.
    #[must_use]
    pub fn middle(&self) -> &[String] {
        &self.middle
    }

    /// The last parameter, if a colon stands before it.
    #[must_use]
    pub fn trailing(&self) -> Option<&str> {
        self.trailing.as_deref()
    }

    /// Adds a tag of the relay. The tags `label` and `batch` come from [`crate::Answer`].
    pub fn add_server_tag(&mut self, key: &str, value: Option<&str>) -> Result<(), RenderError> {
        if key.starts_with('+') || matches!(key, LABEL_TAG | BATCH_TAG) {
            return Err(RenderError::InvalidSyntax);
        }
        insert_tag(&mut self.server_tags, key, value, MAX_SERVER_TAG_DATA_BYTES)
    }

    /// Adds a tag of the client that has sent the message. These come behind those of the relay.
    pub fn add_client_only_tag(
        &mut self,
        capabilities: &CapabilityState,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), RenderError> {
        if !capabilities.enabled(MESSAGE_TAGS_CAPABILITY) {
            return Err(RenderError::CapabilityRequired);
        }
        if !key.starts_with('+') || !relays_client_only_tags(&self.command) {
            return Err(RenderError::InvalidSyntax);
        }
        let mut budget = ClientOnlyBudget::default();
        let tags = self.client_tags.iter();
        tags.map(|tag| (tag.key.as_str(), tag.value.as_deref()))
            .chain([(key, value)])
            .try_for_each(|(key, value)| budget.admit(key, value.map_or(0, str::len)))
            .map_err(|_| RenderError::LineBudget)?;
        insert_tag(&mut self.client_tags, key, value, MAX_CLIENT_TAG_DATA_BYTES)
    }

    pub(crate) fn add_correlation_tag(
        &mut self,
        key: &'static str,
        value: &str,
    ) -> Result<(), RenderError> {
        if value.is_empty() || value.len() > MAX_CORRELATION_TAG_BYTES {
            return Err(RenderError::InvalidCorrelation);
        }
        insert_tag(
            &mut self.server_tags,
            key,
            Some(value),
            MAX_SERVER_TAG_DATA_BYTES,
        )
    }

    /// The memory that the message takes, its own fields included.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        let texts = [&self.prefix, &self.command].into_iter();
        let texts = texts.chain(&self.middle).chain(&self.trailing);
        size_of::<Self>()
            + self.middle.capacity() * size_of::<String>()
            + (self.server_tags.capacity() + self.client_tags.capacity()) * size_of::<RenderTag>()
            + texts.map(String::capacity).sum::<usize>()
            + self.tags().map(RenderTag::memory_bytes).sum::<usize>()
    }

    /// All tags in the order of the line.
    fn tags(&self) -> impl Iterator<Item = &RenderTag> {
        self.server_tags.iter().chain(&self.client_tags)
    }

    /// Measures the line with its tags and its line end.
    pub fn measure(&self) -> Result<MeasuredMessage<'_>, RenderError> {
        // One character stands before every tag, and a space behind the last one.
        let tags: usize = self.tags().map(|tag| 1 + tag.encoded_len()).sum();
        let tags = tags + usize::from(tags > 0);
        let trailing = self.trailing.as_deref();
        let command = command_bytes(&self.prefix, &self.command, &self.middle, trailing);
        let bytes = tags + command + 2;
        if bytes > MAX_PHYSICAL_LINE_BYTES {
            return Err(RenderError::LineBudget);
        }
        Ok(MeasuredMessage {
            message: self,
            bytes,
        })
    }

    fn write_to(&self, line: &mut String) {
        for (position, tag) in self.tags().enumerate() {
            line.push(if position == 0 { '@' } else { ';' });
            write_tag(&tag.key, tag.value.as_deref(), line);
        }
        if !line.is_empty() {
            line.push(' ');
        }
        for part in [":", &self.prefix, " ", &self.command] {
            line.push_str(part);
        }
        for parameter in &self.middle {
            line.push(' ');
            line.push_str(parameter);
        }
        if let Some(trailing) = &self.trailing {
            line.push_str(" :");
            line.push_str(trailing);
        }
        line.push_str("\r\n");
    }
}

/// A line whose length is known.
pub struct MeasuredMessage<'a> {
    message: &'a WireMessage,
    bytes: usize,
}

impl MeasuredMessage<'_> {
    /// The bytes of the line with its tags and its line end.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Reserves the memory of the line and writes the line.
    pub fn encode<B: OutputBudget>(
        self,
        budget: &mut B,
    ) -> Result<RenderedMessage<B::Permit>, RenderError> {
        let permit = budget.try_reserve_exact(self.bytes)?;
        let mut line = String::new();
        line.try_reserve_exact(self.bytes)
            .map_err(|_| RenderError::AllocationFailed)?;
        self.message.write_to(&mut line);
        debug_assert_eq!(line.len(), self.bytes);
        let bytes = line.into_bytes();
        Ok(RenderedMessage { bytes, permit })
    }
}

/// A finished line, which keeps the reservation of its memory. The order of the fields is the order
/// in which Rust drops them, so the memory is free before its reservation is.
pub struct RenderedMessage<P> {
    bytes: Vec<u8>,
    permit: P,
}

impl<P> RenderedMessage<P> {
    /// The bytes to send.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The reservation of the memory.
    #[must_use]
    pub const fn permit(&self) -> &P {
        &self.permit
    }
}

/// The command of a standard reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyKind {
    /// FAIL.
    Fail,
    /// NOTE.
    Note,
}

impl ReplyKind {
    const fn command(self) -> &'static str {
        match self {
            Self::Fail => "FAIL",
            Self::Note => "NOTE",
        }
    }
}

/// The text of a standard reply. It is a fixed text of the program, so nothing that somebody has
/// sent and nothing secret can come into it by mistake.
///
/// ```compile_fail
/// use agenc_relay_client_wire::SafeReplyDescription;
///
/// let request_text = String::from("peer controlled");
/// let _ = SafeReplyDescription::new(&request_text);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafeReplyDescription(&'static str);

impl SafeReplyDescription {
    /// Takes a text of 1 to 256 bytes without control characters.
    pub fn new(description: &'static str) -> Result<Self, RenderError> {
        if description.is_empty()
            || description.len() > MAX_STANDARD_REPLY_DESCRIPTION_BYTES
            || description.chars().any(char::is_control)
        {
            return Err(RenderError::InvalidSyntax);
        }
        Ok(Self(description))
    }

    /// The text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// A parameter of a standard reply between its code and its text.
#[derive(Clone, Copy)]
pub enum SafeReplyContext<'a> {
    /// The name of a channel.
    Channel(&'a ChannelName),
    /// A nickname.
    Nickname(&'a Nickname),
    /// The ID of an account.
    AccountId(AccountId),
    /// The public label of an account, `*` for an account without one.
    AccountLabel(Option<&'a AccountLabel>),
    /// A fixed word that the reply table lists for its place.
    Word(&'static str),
}

impl SafeReplyContext<'_> {
    fn text(&self) -> String {
        match self {
            Self::Channel(channel) => channel.presentation().to_owned(),
            Self::Nickname(nickname) => nickname.presentation().to_owned(),
            Self::AccountId(account_id) => account_id.to_text(),
            Self::AccountLabel(label) => label.map_or("*", AccountLabel::as_str).to_owned(),
            Self::Word(word) => (*word).to_owned(),
        }
    }
}

impl fmt::Debug for SafeReplyContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::Channel(_) => "Channel",
            Self::Nickname(_) => "Nickname",
            Self::AccountId(_) => "AccountId",
            Self::AccountLabel(_) => "AccountLabel",
            Self::Word(_) => "Word",
        };
        formatter.debug_tuple(variant).field(&"[public]").finish()
    }
}

/// Builds a standard reply. Only the codes and parameters that the protocol lists for the command are
/// possible.
pub fn standard_reply(
    capabilities: &CapabilityState,
    prefix: &str,
    kind: ReplyKind,
    operation: &str,
    code: PublicErrorCode,
    context: &[SafeReplyContext<'_>],
    description: SafeReplyDescription,
) -> Result<WireMessage, RenderError> {
    StandardReplies::negotiated(capabilities).render(
        prefix,
        kind,
        operation,
        code,
        context,
        description,
    )
}

/// Whether a client gets standard replies. A request keeps it from the moment it comes in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StandardReplies(bool);

impl StandardReplies {
    /// What a client with these capabilities gets.
    #[must_use]
    pub fn negotiated(capabilities: &CapabilityState) -> Self {
        Self(capabilities.enabled(STANDARD_REPLIES_CAPABILITY))
    }

    /// Whether the client gets standard replies.
    #[must_use]
    pub const fn enabled(self) -> bool {
        self.0
    }

    /// Builds a standard reply, as [`standard_reply`] does.
    pub fn render(
        self,
        prefix: &str,
        kind: ReplyKind,
        operation: &str,
        code: PublicErrorCode,
        context: &[SafeReplyContext<'_>],
        description: SafeReplyDescription,
    ) -> Result<WireMessage, RenderError> {
        if operation != "*" && !CLIENT_COMMANDS.contains(&operation) {
            return Err(RenderError::UnknownRegistryValue);
        }
        if !self.enabled() {
            return Err(RenderError::CapabilityRequired);
        }
        if !standard_reply_is_applicable(kind, operation, code, context) {
            return Err(RenderError::InapplicableReply);
        }
        let context: Vec<String> = context.iter().map(SafeReplyContext::text).collect();
        let mut middle = vec![operation, code.as_str()];
        middle.extend(context.iter().map(String::as_str));
        let description = Some(description.as_str());
        WireMessage::with_any_command(prefix, kind.command(), &middle, description)
    }
}

fn standard_reply_is_applicable(
    kind: ReplyKind,
    operation: &str,
    code: PublicErrorCode,
    context: &[SafeReplyContext<'_>],
) -> bool {
    match (kind, operation, code, context) {
        (
            ReplyKind::Fail,
            "*",
            PublicErrorCode::INVALIDARGUMENT
            | PublicErrorCode::REGISTRATIONREQUIRED
            | PublicErrorCode::SERVERBUSY,
            [],
        ) => true,
        (ReplyKind::Fail, _, _, _) => failed_standard_reply_is_applicable(operation, code, context),
        (ReplyKind::Note, _, _, _) => note_standard_reply_is_applicable(operation, code, context),
    }
}

fn failed_standard_reply_is_applicable(
    operation: &str,
    code: PublicErrorCode,
    context: &[SafeReplyContext<'_>],
) -> bool {
    // No error may answer a NOTICE.
    if matches!(operation, "*" | "NOTICE") {
        return false;
    }
    matches!(
        (operation, code, context),
        (
            "ACCT" | "CHANCTL" | "CHATHISTORY" | "MODE",
            PublicErrorCode::BADSTATE,
            [],
        ) | (_, PublicErrorCode::INVALIDARGUMENT, [])
            | (_, PublicErrorCode::NETWORKUNAVAILABLE, [])
            | (
                "JOIN",
                PublicErrorCode::E2EEREQUIRED | PublicErrorCode::SERVERBUSY,
                [SafeReplyContext::Channel(_)],
            )
            | (
                "ACCT"
                    | "CHATHISTORY"
                    | "JOIN"
                    | "LIST"
                    | "MONITOR"
                    | "NAMES"
                    | "WHO"
                    | "WHOIS"
                    | "WHOWAS",
                PublicErrorCode::QUERYEXPIRED,
                [],
            )
            | (
                "JOIN" | "MODE" | "NAMES" | "TOPIC",
                PublicErrorCode::SECRETUNAVAILABLE,
                [SafeReplyContext::Channel(_)],
            )
            | (_, PublicErrorCode::SERVERBUSY, [])
            | (_, PublicErrorCode::UNAVAILABLE, [])
            | ("PRIVMSG", PublicErrorCode::UNSAFECTCP, [])
    )
}

fn note_standard_reply_is_applicable(
    operation: &str,
    code: PublicErrorCode,
    context: &[SafeReplyContext<'_>],
) -> bool {
    matches!(
        (operation, code, context),
        ("*", PublicErrorCode::SESSIONREPLACED, [])
            | ("ACCT", PublicErrorCode::UPDATED, [])
            | (
                "ACCT",
                PublicErrorCode::SETTINGS,
                [
                    SafeReplyContext::AccountLabel(_),
                    SafeReplyContext::Word("PUBLIC" | "PRIVATE"),
                    SafeReplyContext::Word("ALLOW" | "DENY"),
                    SafeReplyContext::Word("ALLOW" | "CONTACTS" | "DENY"),
                ],
            )
            | (
                "ACCT",
                PublicErrorCode::NICKNAME,
                [SafeReplyContext::Nickname(_)],
            )
            | (
                "ACCT",
                PublicErrorCode::CONTACT,
                [SafeReplyContext::AccountId(_)],
            )
            | (
                "CHANCTL",
                PublicErrorCode::UPDATED,
                [SafeReplyContext::Channel(_)],
            )
    )
}

const CLOAK_USER_COMPONENT_BYTES: usize = 10;
const CLOAK_HOST_COMPONENT_BYTES: usize = 16;
pub(crate) const CLOAK_USER_FRAME: &str = "u-";
pub(crate) const CLOAK_HOST_FRAME: &str = "h-";
pub(crate) const CLOAK_HOST_SUFFIX: &str = ".invalid";

/// Bytes of the user that clients see: `u-` and ten characters.
pub const VISIBLE_CLOAK_USER_BYTES: usize = CLOAK_USER_FRAME.len() + CLOAK_USER_COMPONENT_BYTES;
/// Bytes of the host that clients see: `h-`, sixteen characters and `.invalid`.
pub const VISIBLE_CLOAK_HOST_BYTES: usize =
    CLOAK_HOST_FRAME.len() + CLOAK_HOST_COMPONENT_BYTES + CLOAK_HOST_SUFFIX.len();
/// Bytes of the longest `<nickname>!<user>@<host>`.
pub const MAX_USER_MASK_BYTES: usize =
    MAX_NICKNAME_BYTES + 1 + VISIBLE_CLOAK_USER_BYTES + 1 + VISIBLE_CLOAK_HOST_BYTES;

/// The user and the host of a person as clients see them. A [`PublicCloak`] has only the random
/// characters of both, and all lines take the rest from here.
#[derive(Clone, Eq, PartialEq)]
pub struct VisibleCloak {
    user: String,
    host: String,
}

impl VisibleCloak {
    /// Adds what stands around the random characters.
    pub fn new(cloak: &PublicCloak) -> Result<Self, RenderError> {
        let user: &[u8; CLOAK_USER_COMPONENT_BYTES] = cloak.user_component();
        let host: &[u8; CLOAK_HOST_COMPONENT_BYTES] = cloak.host_component();
        Ok(Self {
            user: framed_cloak_field(CLOAK_USER_FRAME, user, "")?,
            host: framed_cloak_field(CLOAK_HOST_FRAME, host, CLOAK_HOST_SUFFIX)?,
        })
    }

    /// The user, `u-` and ten characters.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The host, `h-`, sixteen characters and `.invalid`.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The mask `<nickname>!<user>@<host>`, which has at most [`MAX_USER_MASK_BYTES`].
    pub fn mask(&self, nickname: &str) -> Result<String, RenderError> {
        validate_nickname(nickname).map_err(|_| RenderError::InvalidSyntax)?;
        Ok(format!("{nickname}!{}@{}", self.user, self.host))
    }
}

/// The mask of a person, with which every line begins that comes from them.
pub fn user_mask(nickname: &str, cloak: &PublicCloak) -> Result<String, RenderError> {
    VisibleCloak::new(cloak)?.mask(nickname)
}

fn framed_cloak_field(frame: &str, component: &[u8], suffix: &str) -> Result<String, RenderError> {
    let component = std::str::from_utf8(component).map_err(|_| RenderError::InvalidSyntax)?;
    Ok(format!("{frame}{component}{suffix}"))
}

/// Builds a numeric. Only the parameters that the protocol lists for the numeric are possible.
pub fn numeric_reply(
    prefix: &str,
    code: u16,
    target: &str,
    middle: &[&str],
    trailing: Option<&str>,
) -> Result<WireMessage, RenderError> {
    if !SERVER_NUMERICS.contains(&code) {
        return Err(RenderError::UnknownRegistryValue);
    }
    if !numeric_shape_is_applicable(code, middle, trailing) {
        return Err(RenderError::InapplicableReply);
    }
    let mut parameters = vec![target];
    parameters.extend_from_slice(middle);
    WireMessage::with_any_command(prefix, &format!("{code:03}"), &parameters, trailing)
}

fn numeric_shape_is_applicable(code: u16, middle: &[&str], trailing: Option<&str>) -> bool {
    if code == 4 {
        return middle.len() == 4 && trailing.is_none();
    }
    let trailing_is_applicable = match code {
        221 | 324 | 329 | 333 | 341 | 346 | 348 | 367 => trailing.is_none(),
        302 | 303 | 311 | 319 | 322 | 332 | 353 => trailing.is_some(),
        _ => trailing.is_some_and(|description| !description.is_empty()),
    };
    trailing_is_applicable && numeric_middle_is_applicable(code, middle)
}

fn numeric_middle_is_applicable(code: u16, middle: &[&str]) -> bool {
    match code {
        1..=3
        | 251
        | 255
        | 266
        | 372
        | 375
        | 376
        | 417
        | 422
        | 431
        | 451
        | 462
        | 464
        | 903..=907 => middle.is_empty(),
        5 => (1..=13).contains(&middle.len()) && middle.iter().copied().all(is_isupport_token),
        254 => matches!(middle, [value] if is_ascii_decimal(value)),
        421 | 432 | 433 | 461 => middle.len() == 1,
        900 => middle.len() == 2,
        908 => matches!(middle, [mechanisms] if is_mechanism_list(mechanisms)),
        _ => {
            query_numeric_middle_is_applicable(code, middle)
                || refusal_numeric_middle_is_applicable(code, middle)
        }
    }
}

fn query_numeric_middle_is_applicable(code: u16, middle: &[&str]) -> bool {
    match code {
        302 | 303 | 305 | 306 | 323 | 371 | 374 | 730..=733 => middle.is_empty(),
        221 => matches!(middle, [modes] if modes.starts_with('+')),
        301 | 315 | 318 | 319 | 321 | 331 | 332 | 347 | 349 | 366 | 368 | 369 | 391 => {
            middle.len() == 1
        }
        311 | 314 => middle.len() == 4,
        312 | 341 | 346 | 348 | 353 => middle.len() == 2,
        322 => matches!(middle, [_, users] if is_ascii_decimal(users)),
        324 => (2..=8).contains(&middle.len()),
        329 => matches!(middle, [_, timestamp] if is_ascii_decimal(timestamp)),
        333 => matches!(middle, [_, _, timestamp] if is_ascii_decimal(timestamp)),
        352 => middle.len() == 6,
        367 => {
            (2..=4).contains(&middle.len())
                && middle
                    .get(3)
                    .is_none_or(|timestamp| is_ascii_decimal(timestamp))
        }
        _ => false,
    }
}

fn refusal_numeric_middle_is_applicable(code: u16, middle: &[&str]) -> bool {
    match code {
        263 => middle.len() == 1,
        734 => {
            matches!(middle, [limit, targets] if is_ascii_decimal(limit) && *limit != "0" && !targets.is_empty())
        }
        481 | 501 | 502 => middle.is_empty(),
        401 | 403..=406 | 437 | 442 | 471 | 473..=475 | 477 | 482 => middle.len() == 1,
        441 | 443 => middle.len() == 2,
        472 => matches!(middle, [mode] if mode.chars().count() == 1),
        _ => false,
    }
}

fn is_ascii_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_isupport_token(value: &str) -> bool {
    let (name, parameter) = value
        .split_once('=')
        .map_or((value, None), |(name, parameter)| (name, Some(parameter)));
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        && parameter.is_none_or(|parameter| {
            !parameter.is_empty() && parameter.bytes().all(|byte| byte.is_ascii_graphic())
        })
}

/// Builds the `005` lines with the limits of the relay and the names of its network.
pub fn isupport_messages(
    prefix: &str,
    target: &str,
    display_name: &str,
    network_id: &NetworkId,
) -> Result<Vec<WireMessage>, RenderError> {
    let network = format!("NETWORK={display_name}");
    let agencnet = format!("AGENCNET={}", network_id.to_base64url());
    let groups: [&[&str]; 3] = [
        &[
            "AWAYLEN=256",
            "CASEMAPPING=ascii",
            "CHANNELLEN=64",
            "CHANTYPES=#",
            "CHANMODES=beI,,kl,imnpst",
            "EXCEPTS=e",
            "INVEX=I",
            "KICKLEN=256",
            "MAXLIST=b:100,e:100,I:100",
            "MODES=6",
        ],
        &[
            "MONITOR=100",
            "NICKLEN=32",
            "PREFIX=(qaohv)~&@%+",
            "SAFELIST",
            "TARGMAX=PRIVMSG:4,NOTICE:4,TAGMSG:1,JOIN:20,PART:20",
            "TOPICLEN=1024",
            "UTF8ONLY",
            "EXTBAN=$,auncq",
            "LISTBUCKETS=1,2,5,10,25,50,100",
        ],
        &[network.as_str(), agencnet.as_str()],
    ];
    let text = Some("are supported by this server");
    let lines = groups.map(|tokens| numeric_reply(prefix, 5, target, tokens, text));
    lines.into_iter().collect()
}

fn check_prefix(prefix: &str) -> Result<(), RenderError> {
    let is_part = |byte: u8| byte.is_ascii_graphic() && byte != b':';
    if prefix.is_empty() || !prefix.bytes().all(is_part) {
        return Err(RenderError::InvalidSyntax);
    }
    Ok(())
}

fn check_parameters(middle: &[&str], trailing: Option<&str>) -> Result<(), RenderError> {
    let ends_line = |byte: u8| matches!(byte, 0 | b'\r' | b'\n');
    let is_middle = |value: &&str| {
        let ends_parameter = |byte: u8| ends_line(byte) || byte == b' ';
        !value.is_empty() && !value.starts_with(':') && !value.bytes().any(ends_parameter)
    };
    if middle.len() + usize::from(trailing.is_some()) <= MAX_PARAMETERS
        && middle.iter().all(is_middle)
        && !trailing.is_some_and(|value| value.bytes().any(ends_line))
    {
        Ok(())
    } else {
        Err(RenderError::InvalidSyntax)
    }
}

/// Adds a tag where it belongs in the order of the keys. Together the tags have at most `maximum`
/// bytes.
fn insert_tag(
    tags: &mut Vec<RenderTag>,
    key: &str,
    value: Option<&str>,
    maximum: usize,
) -> Result<(), RenderError> {
    if !is_tag_key(key)
        || value.is_some_and(|value| value.contains('\0'))
        || tags.iter().any(|tag| tag.key == key)
    {
        return Err(RenderError::InvalidSyntax);
    }
    let others: usize = tags.iter().map(|tag| tag.encoded_len() + 1).sum();
    if others + encoded_tag_len(key, value) > maximum {
        return Err(RenderError::LineBudget);
    }
    let position = tags.partition_point(|tag| tag.key.as_str() < key);
    let tag = RenderTag {
        key: key.to_owned(),
        value: value.map(str::to_owned),
    };
    tags.insert(position, tag);
    Ok(())
}

/// The bytes of a line between its tags and its line end.
fn command_bytes<T: AsRef<str>>(
    prefix: &str,
    command: &str,
    middle: &[T],
    trailing: Option<&str>,
) -> usize {
    let middle: usize = middle.iter().map(|value| 1 + value.as_ref().len()).sum();
    2 + prefix.len() + command.len() + middle + trailing.map_or(0, |value| 2 + value.len())
}
