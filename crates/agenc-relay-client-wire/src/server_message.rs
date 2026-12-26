//! The parts of a line of a relay, as a client reads them: tags, prefix, command and parameters. The
//! relay itself does not use this.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{PublicCloak, SERVER_COMMANDS, SERVER_NUMERICS};

use crate::registration_command::{validate_nickname, validate_server_name};
use crate::render::{CLOAK_HOST_FRAME, CLOAK_HOST_SUFFIX, CLOAK_USER_FRAME};
use crate::server_tags::parse_server_tags;
use crate::{
    MAX_PARAMETERS, ServerFramedLine, ServerTagError, ServerTags, relays_client_only_tags,
};

const MAX_REPLY_CODE_BYTES: usize = 64;

/// Why a line cannot be read. It concerns only this line, and the stream goes on behind it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerMessageError {
    /// There is nothing behind the tags.
    UnterminatedTags,
    /// The tags cannot be read.
    Tags(ServerTagError),
    /// The prefix is neither the name of a relay nor the mask of a user.
    InvalidPrefix,
    /// There is no command, or one more space stands before it.
    MissingCommand,
    /// The command is neither upper-case letters nor three digits.
    InvalidCommand,
    /// The protocol has no such command for a relay.
    UnregisteredCommand,
    /// The protocol has no such numeric.
    UnregisteredNumeric,
    /// There are more than 15 parameters.
    TooManyParameters,
    /// There is nothing between two spaces, or behind the last one.
    EmptyParameter,
    /// A `FAIL` or `NOTE` has no command or `*`, no code or no text.
    MalformedStandardReply,
    /// The code of a `FAIL` or `NOTE` is not one to 64 upper-case letters, digits and underscores.
    InvalidReplyCode,
    /// The line has a client-only tag but is no message.
    MisplacedClientOnlyTag,
}

impl fmt::Display for ServerMessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnterminatedTags => "there is nothing behind the tags",
            Self::Tags(error) => return error.fmt(formatter),
            Self::InvalidPrefix => "the prefix is neither a relay nor a user",
            Self::MissingCommand => "there is no command",
            Self::InvalidCommand => "the command has a wrong form",
            Self::UnregisteredCommand => "the protocol has no such command for a relay",
            Self::UnregisteredNumeric => "the protocol has no such numeric",
            Self::TooManyParameters => "there are more than 15 parameters",
            Self::EmptyParameter => "a parameter is empty",
            Self::MalformedStandardReply => "a FAIL or NOTE has no command, no code or no text",
            Self::InvalidReplyCode => "the code of a FAIL or NOTE has a wrong form",
            Self::MisplacedClientOnlyTag => "a client-only tag is on a line that is no message",
        };
        formatter.write_str(message)
    }
}

impl Error for ServerMessageError {}

impl From<ServerTagError> for ServerMessageError {
    fn from(error: ServerTagError) -> Self {
        Self::Tags(error)
    }
}

/// The command of a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerCommand {
    /// A command with a name.
    Named(&'static str),
    /// A numeric; `001` is `1`.
    Numeric(u16),
}

impl ServerCommand {
    /// The name, if the command has one.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Named(name) => Some(name),
            Self::Numeric(_) => None,
        }
    }

    /// The numeric, if this is one.
    #[must_use]
    pub const fn numeric(self) -> Option<u16> {
        match self {
            Self::Named(_) => None,
            Self::Numeric(code) => Some(code),
        }
    }
}

/// The mask of a user, `<nickname>!u-<10 characters>@h-<16 characters>.invalid`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServerUserPrefix<'a> {
    mask: &'a str,
    nickname: &'a str,
    user: &'a str,
    host: &'a str,
}

impl<'a> ServerUserPrefix<'a> {
    /// The nickname.
    #[must_use]
    pub const fn nickname(&self) -> &'a str {
        self.nickname
    }

    /// What stands between the `!` and the `@`.
    #[must_use]
    pub const fn user(&self) -> &'a str {
        self.user
    }

    /// What stands behind the `@`.
    #[must_use]
    pub const fn host(&self) -> &'a str {
        self.host
    }
}

impl fmt::Debug for ServerUserPrefix<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerUserPrefix")
            .field("mask_bytes", &self.mask.len())
            .finish()
    }
}

/// Who a line is from.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ServerPrefix<'a> {
    /// The relay with this name.
    Server(&'a str),
    /// A user.
    User(ServerUserPrefix<'a>),
}

impl<'a> ServerPrefix<'a> {
    /// The prefix without its colon.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        match *self {
            Self::Server(name) => name,
            Self::User(user) => user.mask,
        }
    }
}

impl fmt::Debug for ServerPrefix<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(_) => formatter.write_str("ServerPrefix::Server"),
            Self::User(_) => formatter.write_str("ServerPrefix::User"),
        }
    }
}

/// The parameters of one line.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServerParams<'a> {
    items: [&'a str; MAX_PARAMETERS],
    len: usize,
    has_trailing: bool,
}

impl<'a> ServerParams<'a> {
    const fn new() -> Self {
        Self {
            items: [""; MAX_PARAMETERS],
            len: 0,
            has_trailing: false,
        }
    }

    fn push(&mut self, parameter: &'a str, trailing: bool) -> Result<(), ServerMessageError> {
        let slot = self
            .items
            .get_mut(self.len)
            .ok_or(ServerMessageError::TooManyParameters)?;
        *slot = parameter;
        self.len += 1;
        self.has_trailing = trailing;
        Ok(())
    }

    /// All parameters. The trailing one is the last.
    #[must_use]
    pub fn all(&self) -> &[&'a str] {
        self.items.get(..self.len).unwrap_or_default()
    }

    /// The parameters before the trailing one.
    #[must_use]
    pub fn middle(&self) -> &[&'a str] {
        let count = self.len - usize::from(self.has_trailing);
        self.items.get(..count).unwrap_or_default()
    }

    /// The last parameter, if a colon stands before it. It can be empty.
    #[must_use]
    pub fn trailing(&self) -> Option<&'a str> {
        if self.has_trailing {
            self.all().last().copied()
        } else {
            None
        }
    }
}

impl fmt::Debug for ServerParams<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerParams")
            .field("len", &self.len)
            .field("has_trailing", &self.has_trailing)
            .finish()
    }
}

/// One line of a relay.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServerMessage<'a> {
    tags: ServerTags<'a>,
    prefix: Option<ServerPrefix<'a>>,
    command: ServerCommand,
    params: ServerParams<'a>,
}

impl<'a> ServerMessage<'a> {
    /// The tags.
    #[must_use]
    pub const fn tags(&self) -> &ServerTags<'a> {
        &self.tags
    }

    /// Who the line is from.
    #[must_use]
    pub const fn prefix(&self) -> Option<ServerPrefix<'a>> {
        self.prefix
    }

    /// The command or numeric.
    #[must_use]
    pub const fn command(&self) -> ServerCommand {
        self.command
    }

    /// The parameters.
    #[must_use]
    pub const fn params(&self) -> &ServerParams<'a> {
        &self.params
    }
}

impl fmt::Debug for ServerMessage<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerMessage")
            .field("command", &self.command)
            .field("prefix", &self.prefix)
            .field("tags", &self.tags)
            .field("params", &self.params)
            .finish()
    }
}

/// Reads one line, which has to look as a relay writes it:
///
/// ```text
/// line     = [ "@" tags SP ] [ ":" prefix SP ] command *( SP middle ) [ SP ":" trailing ]
/// command  = 1*UPPER / 3DIGIT
/// middle   = 1*( any byte but NUL, CR, LF and SP ), not starting with ":"
/// trailing = *( any byte but NUL, CR and LF )
/// ```
///
/// The host of a user is never a real one. The code of a `FAIL` or `NOTE` can be one that this
/// client does not know. Which parameters a numeric has is not checked.
pub fn parse_server_message(
    line: ServerFramedLine<'_>,
) -> Result<ServerMessage<'_>, ServerMessageError> {
    let (tags, rest) = split_tags(line.as_str())?;
    let (prefix, rest) = split_prefix(rest)?;
    let (token, after_command) = match rest.split_once(' ') {
        Some((token, tail)) => (token, Some(tail)),
        None => (rest, None),
    };
    let command = classify_command(token)?;
    let params = parse_params(after_command)?;
    if let ServerCommand::Named("FAIL" | "NOTE") = command {
        check_standard_reply(&params)?;
    }
    let has_client_only_tags = tags.iter().any(|tag| tag.is_client_only());
    if has_client_only_tags && !command.name().is_some_and(relays_client_only_tags) {
        return Err(ServerMessageError::MisplacedClientOnlyTag);
    }
    Ok(ServerMessage {
        tags,
        prefix,
        command,
        params,
    })
}

fn split_tags(line: &str) -> Result<(ServerTags<'_>, &str), ServerMessageError> {
    let Some(tagged) = line.strip_prefix('@') else {
        return Ok((ServerTags::NONE, line));
    };
    let (raw, rest) = tagged
        .split_once(' ')
        .ok_or(ServerMessageError::UnterminatedTags)?;
    Ok((parse_server_tags(raw)?, rest))
}

fn split_prefix(rest: &str) -> Result<(Option<ServerPrefix<'_>>, &str), ServerMessageError> {
    let Some(source) = rest.strip_prefix(':') else {
        return Ok((None, rest));
    };
    let (raw, rest) = source
        .split_once(' ')
        .ok_or(ServerMessageError::MissingCommand)?;
    Ok((Some(parse_prefix(raw)?), rest))
}

fn parse_prefix(raw: &str) -> Result<ServerPrefix<'_>, ServerMessageError> {
    if !raw.contains(['!', '@']) {
        validate_server_name(raw).map_err(|_| ServerMessageError::InvalidPrefix)?;
        return Ok(ServerPrefix::Server(raw));
    }
    let (nickname, rest) = raw
        .split_once('!')
        .ok_or(ServerMessageError::InvalidPrefix)?;
    let (user, host) = rest
        .split_once('@')
        .ok_or(ServerMessageError::InvalidPrefix)?;
    validate_nickname(nickname).map_err(|_| ServerMessageError::InvalidPrefix)?;
    if !is_cloak(user, host) {
        return Err(ServerMessageError::InvalidPrefix);
    }
    Ok(ServerPrefix::User(ServerUserPrefix {
        mask: raw,
        nickname,
        user,
        host,
    }))
}

/// Whether these are the parts of a mask, which a real host name never is.
fn is_cloak(user: &str, host: &str) -> bool {
    let user = user.strip_prefix(CLOAK_USER_FRAME);
    let host = host.strip_prefix(CLOAK_HOST_FRAME);
    let host = host.and_then(|host| host.strip_suffix(CLOAK_HOST_SUFFIX));
    user.zip(host)
        .is_some_and(|(user, host)| PublicCloak::parse(user, host).is_ok())
}

fn classify_command(token: &str) -> Result<ServerCommand, ServerMessageError> {
    if token.is_empty() {
        return Err(ServerMessageError::MissingCommand);
    }
    if token.len() == 3 && token.bytes().all(|byte| byte.is_ascii_digit()) {
        return classify_numeric(token);
    }
    if !is_command_name(token) {
        return Err(ServerMessageError::InvalidCommand);
    }
    SERVER_COMMANDS
        .iter()
        .copied()
        .find(|name| *name == token)
        .map(ServerCommand::Named)
        .ok_or(ServerMessageError::UnregisteredCommand)
}

fn is_command_name(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn classify_numeric(token: &str) -> Result<ServerCommand, ServerMessageError> {
    let code = token
        .bytes()
        .fold(0_u16, |value, digit| value * 10 + u16::from(digit - b'0'));
    if SERVER_NUMERICS.contains(&code) {
        Ok(ServerCommand::Numeric(code))
    } else {
        Err(ServerMessageError::UnregisteredNumeric)
    }
}

/// `None` stands for a line that ends with its command.
fn parse_params(after_command: Option<&str>) -> Result<ServerParams<'_>, ServerMessageError> {
    let mut params = ServerParams::new();
    let Some(mut rest) = after_command else {
        return Ok(params);
    };
    loop {
        if let Some(trailing) = rest.strip_prefix(':') {
            params.push(trailing, true)?;
            return Ok(params);
        }
        let (middle, tail) = match rest.split_once(' ') {
            Some((middle, tail)) => (middle, Some(tail)),
            None => (rest, None),
        };
        if middle.is_empty() {
            return Err(ServerMessageError::EmptyParameter);
        }
        params.push(middle, false)?;
        let Some(tail) = tail else {
            return Ok(params);
        };
        rest = tail;
    }
}

fn check_standard_reply(params: &ServerParams<'_>) -> Result<(), ServerMessageError> {
    let [command, code, ..] = params.middle() else {
        return Err(ServerMessageError::MalformedStandardReply);
    };
    let names_a_command = *command == "*" || is_command_name(command);
    if !names_a_command || params.trailing().is_none() {
        return Err(ServerMessageError::MalformedStandardReply);
    }
    if !is_reply_code(code) {
        return Err(ServerMessageError::InvalidReplyCode);
    }
    Ok(())
}

/// The code is never empty, because no parameter before the last one is.
fn is_reply_code(code: &str) -> bool {
    code.len() <= MAX_REPLY_CODE_BYTES
        && code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}
