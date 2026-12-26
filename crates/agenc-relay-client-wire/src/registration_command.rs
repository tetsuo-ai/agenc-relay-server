//! The commands that a client can send, and the form of their parameters.
//!
//! Nothing here depends on what the relay knows: whether a channel is there and what the client may
//! do is seen later.

use std::error::Error;
use std::fmt;
use std::ops::RangeInclusive;

use agenc_relay_types::{
    AccountLabel, AccountRandomId, BoundedUtf8, ChannelName, ControlPolicy, DisplayName, MessageId,
    Nickname, ServerName, ValidationError,
};

use crate::{
    AccessTokenPolicy, MAX_CHANNEL_KEY_BYTES, MAX_CHANNEL_TARGETS, MAX_COMPATIBILITY_PASS_BYTES,
    MAX_HISTORY_LIMIT, MAX_ISON_NICKNAMES, MAX_KICK_TARGETS, MAX_MESSAGE_BODY_BYTES,
    MAX_MESSAGE_TARGETS, MAX_MODE_CHANGES, MAX_MONITOR_NICKNAMES, MAX_PART_KICK_AWAY_BYTES,
    MAX_PING_PONG_BYTES, MAX_QUIT_REASON_BYTES, MAX_TOPIC_BYTES, MAX_USERHOST_NICKNAMES,
    MAX_WHOWAS_COUNT, MIN_CHANNEL_KEY_BYTES, MessageParseError, ParsedMessage, parse_time,
};

/// Commands with which operators run other servers. Here they use `arcd admin`.
const OPERATOR_COMMANDS: &[&str] = &[
    "AUDIT", "BACKUP", "CHANNEL", "CONNECT", "DIE", "KILL", "OPER", "PEER", "REHASH", "RESTART",
    "SQUIT", "STATS", "TRACE",
];

/// What a `CAP` asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationCapCommand {
    /// `CAP LS`, with or without a version.
    ListSupported,
    /// `CAP LIST`.
    ListEnabled,
    /// `CAP REQ`.
    Request,
    /// `CAP END`.
    End,
}

/// A question about the relay itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalInformationCommand {
    /// The message of the day.
    Motd,
    /// How many people are there.
    Lusers,
    /// The version of the program.
    Version,
    /// What time it is.
    Time,
    /// Who runs the relay.
    Admin,
    /// What the program is.
    Info,
    /// The relays of the network.
    Links,
}

/// What a `MONITOR` does with the list of the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorCommand {
    /// Puts nicknames on it.
    Add,
    /// Takes nicknames off it.
    Remove,
    /// Empties it.
    Clear,
    /// Shows it.
    List,
    /// Says who of it is there.
    Status,
}

/// What an `ACCT` changes or shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountControlCommand {
    /// The public label.
    Label,
    /// Who can see that the account is there.
    Presence,
    /// Whether guests can write to it.
    GuestDirectMessages,
    /// Which accounts can write to it.
    DirectMessages,
    /// One contact more.
    ContactAdd,
    /// One contact less.
    ContactRemove,
    /// One reserved nickname more.
    NickReserve,
    /// One reserved nickname less.
    NickRelease,
    /// Shows all settings.
    Settings,
}

/// What a `CHANCTL` does with a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelControlCommand {
    /// The channel stays when everybody has left.
    Register,
    /// The channel ends with its last member.
    Unregister,
    /// How long the relay keeps its messages.
    History,
}

/// Which messages of a channel a `CHATHISTORY` asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChatHistoryCommand {
    /// The newest.
    Latest,
    /// Those before a message or time.
    Before,
    /// Those after a message or time.
    After,
    /// Those around a message or time.
    Around,
    /// Those between two messages or times.
    Between,
}

/// The commands that need a registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostRegistrationCommandKind {
    /// `JOIN 0`, which leaves all channels.
    JoinAll,
    /// `JOIN` with channels, and perhaps keys.
    JoinChannels,
    /// `PART`.
    Part,
    /// `MODE` with only a target.
    ModeQuery,
    /// `MODE` with changes.
    ModeChange,
    /// `TOPIC` with only a channel.
    TopicQuery,
    /// `TOPIC` with a text, which can be empty.
    TopicSet,
    /// `NAMES` alone.
    NamesAll,
    /// `NAMES` with channels.
    NamesChannels,
    /// `LIST` alone.
    ListAll,
    /// `LIST` with channels.
    ListChannels,
    /// `INVITE`.
    Invite,
    /// `KICK`.
    Kick,
    /// `PRIVMSG`.
    Privmsg,
    /// `NOTICE`.
    Notice,
    /// `TAGMSG`.
    Tagmsg,
    /// `MOTD`, `LUSERS`, `VERSION`, `TIME`, `ADMIN`, `INFO` or `LINKS`.
    LocalInformation(LocalInformationCommand),
    /// `WHO` alone.
    WhoSelf,
    /// `WHO` with a nickname or a channel.
    WhoTarget,
    /// `WHOIS`.
    Whois,
    /// `WHOWAS`.
    Whowas,
    /// `AWAY`, with or without a text.
    Away,
    /// `ISON`.
    Ison,
    /// `USERHOST`.
    Userhost,
    /// `MONITOR`.
    Monitor(MonitorCommand),
    /// `SETNAME`.
    Setname,
    /// `ACCT`.
    Account(AccountControlCommand),
    /// `CHANCTL`.
    ChannelControl(ChannelControlCommand),
    /// `CHATHISTORY`.
    ChatHistory(ChatHistoryCommand),
}

/// A command whose parameters have the right form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationCommand {
    /// `CAP`.
    Cap(RegistrationCapCommand),
    /// `AUTHENTICATE`.
    Authenticate,
    /// `PASS`.
    Pass,
    /// `NICK`.
    Nick,
    /// `USER`.
    User,
    /// `PING`.
    Ping,
    /// `PONG`.
    Pong,
    /// `QUIT`.
    Quit,
    /// A command that needs a registration.
    PostRegistration(PostRegistrationCommandKind),
}

/// Why the relay does not take a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationGrammarError {
    /// The line is no message.
    Unreadable(MessageParseError),
    /// The relay has no such command.
    UnknownCommand,
    /// The command is for operators, who do not use it here.
    NoPrivileges,
    /// The connection did not enable a capability that the command needs.
    MissingCapability,
    /// A parameter is missing.
    NeedMoreParameters,
    /// A parameter is too long.
    InputTooLong,
    /// A text has a character that it may not have.
    ForbiddenCharacter,
    /// A parameter has a wrong form, or there are too many.
    InvalidArgument,
}

impl fmt::Display for RegistrationGrammarError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unreadable(_) => "client line is no message",
            Self::UnknownCommand => "command is unknown",
            Self::NoPrivileges => "command is for operators",
            Self::MissingCapability => "command needs a capability that is not enabled",
            Self::NeedMoreParameters => "command lacks a parameter",
            Self::InputTooLong => "command has a parameter that is too long",
            Self::ForbiddenCharacter => "command has a text with a character that is not allowed",
            Self::InvalidArgument => "command has invalid parameters",
        };
        formatter.write_str(message)
    }
}

impl Error for RegistrationGrammarError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unreadable(fault) => Some(fault),
            _ => None,
        }
    }
}

/// Finds out which command a client has sent, and checks the form of its parameters.
pub fn parse_registration_command(
    message: &ParsedMessage,
    access_policy: AccessTokenPolicy,
) -> Result<RegistrationCommand, RegistrationGrammarError> {
    if let Some(fault) = message.fault() {
        return Err(RegistrationGrammarError::Unreadable(fault));
    }
    match message.command() {
        "CAP" => parse_cap(message).map(RegistrationCommand::Cap),
        "AUTHENTICATE" => one_parameter(message).map(|_| RegistrationCommand::Authenticate),
        "PASS" => validate_pass(message, access_policy),
        "NICK" => nickname(message).map(|_| RegistrationCommand::Nick),
        "USER" => real_name(message).map(|_| RegistrationCommand::User),
        "PING" => validate_ping_pong(message).map(|()| RegistrationCommand::Ping),
        "PONG" => validate_ping_pong(message).map(|()| RegistrationCommand::Pong),
        "QUIT" => validate_quit(message),
        command if OPERATOR_COMMANDS.contains(&command) => {
            Err(RegistrationGrammarError::NoPrivileges)
        }
        _ => validate_post_registration_command(message).map(RegistrationCommand::PostRegistration),
    }
}

/// Checks a command that needs a registration.
pub fn validate_post_registration_command(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    match message.command() {
        "JOIN" => validate_join(message),
        "PART" => validate_part(message),
        "MODE" => validate_mode(message),
        "TOPIC" => validate_topic(message),
        "NAMES" => validate_optional_channel_csv(message, true),
        "LIST" => validate_optional_channel_csv(message, false),
        "INVITE" => validate_invite(message),
        "KICK" => validate_kick(message),
        "PRIVMSG" => validate_message_command(message, true),
        "NOTICE" => validate_message_command(message, false),
        "TAGMSG" => validate_tagmsg(message),
        "MOTD" => validate_local_information(message, LocalInformationCommand::Motd, true),
        "LUSERS" => validate_local_information(message, LocalInformationCommand::Lusers, false),
        "VERSION" => validate_local_information(message, LocalInformationCommand::Version, true),
        "TIME" => validate_local_information(message, LocalInformationCommand::Time, true),
        "ADMIN" => validate_local_information(message, LocalInformationCommand::Admin, true),
        "INFO" => validate_local_information(message, LocalInformationCommand::Info, true),
        "LINKS" => validate_local_information(message, LocalInformationCommand::Links, false),
        "WHO" => validate_who(message),
        "WHOIS" => validate_whois(message),
        "WHOWAS" => validate_whowas(message),
        "AWAY" => validate_away(message),
        "ISON" => validate_listed_nicknames(message, MAX_ISON_NICKNAMES)
            .map(|()| PostRegistrationCommandKind::Ison),
        "USERHOST" => validate_listed_nicknames(message, MAX_USERHOST_NICKNAMES)
            .map(|()| PostRegistrationCommandKind::Userhost),
        "MONITOR" => validate_monitor(message),
        "SETNAME" => validate_setname(message),
        "ACCT" => validate_account_control(message),
        "CHANCTL" => validate_channel_control(message),
        "CHATHISTORY" => validate_chat_history(message),
        // The connection takes the lines of a client that has the capability.
        "CONV" => Err(RegistrationGrammarError::MissingCapability),
        _ => Err(RegistrationGrammarError::UnknownCommand),
    }
}

fn validate_join(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    match parameters(message, 1..=2)? {
        [all] if all == "0" => Ok(PostRegistrationCommandKind::JoinAll),
        [channels] => {
            validate_csv(channels, MAX_CHANNEL_TARGETS, validate_channel, ascii_equal)?;
            Ok(PostRegistrationCommandKind::JoinChannels)
        }
        [channels, keys] => {
            let channel_count =
                validate_csv(channels, MAX_CHANNEL_TARGETS, validate_channel, ascii_equal)?;
            let key_count =
                validate_csv(keys, MAX_CHANNEL_TARGETS, validate_channel_key, |_, _| {
                    false
                })?;
            if key_count > channel_count {
                return Err(RegistrationGrammarError::InvalidArgument);
            }
            Ok(PostRegistrationCommandKind::JoinChannels)
        }
        _ => Err(RegistrationGrammarError::InvalidArgument),
    }
}

fn validate_part(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [channels, reason @ ..] = parameters(message, 1..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_csv(channels, MAX_CHANNEL_TARGETS, validate_channel, ascii_equal)?;
    validate_optional_text(reason)?;
    Ok(PostRegistrationCommandKind::Part)
}

fn validate_mode(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [target, change @ ..] = parameters(message, 1..=2 + MAX_MODE_CHANGES)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_target(target)?;
    let Some(modes) = change.first() else {
        return Ok(PostRegistrationCommandKind::ModeQuery);
    };
    validate_mode_string(modes)?;
    Ok(PostRegistrationCommandKind::ModeChange)
}

fn validate_topic(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [channel, topic @ ..] = parameters(message, 1..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    let Some(topic) = topic.first() else {
        return Ok(PostRegistrationCommandKind::TopicQuery);
    };
    validate_text::<MAX_TOPIC_BYTES>(topic)?;
    Ok(PostRegistrationCommandKind::TopicSet)
}

fn validate_optional_channel_csv(
    message: &ParsedMessage,
    names: bool,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    match parameters(message, 0..=1)? {
        [channels] => {
            validate_csv(channels, MAX_CHANNEL_TARGETS, validate_channel, ascii_equal)?;
            Ok(if names {
                PostRegistrationCommandKind::NamesChannels
            } else {
                PostRegistrationCommandKind::ListChannels
            })
        }
        _ if names => Ok(PostRegistrationCommandKind::NamesAll),
        _ => Ok(PostRegistrationCommandKind::ListAll),
    }
}

fn validate_invite(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [nickname, channel] = parameters(message, 2..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_nickname(nickname)?;
    validate_channel(channel)?;
    Ok(PostRegistrationCommandKind::Invite)
}

fn validate_kick(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [channel, nicknames, reason @ ..] = parameters(message, 2..=3)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    validate_csv(nicknames, MAX_KICK_TARGETS, validate_nickname, ascii_equal)?;
    validate_optional_text(reason)?;
    Ok(PostRegistrationCommandKind::Kick)
}

fn validate_message_command(
    message: &ParsedMessage,
    requires_body: bool,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [targets, body] = parameters(message, 2..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_csv(targets, MAX_MESSAGE_TARGETS, validate_target, ascii_equal)?;
    if requires_body && body.is_empty() {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    validate_bound(body, MAX_MESSAGE_BODY_BYTES)?;
    Ok(if requires_body {
        PostRegistrationCommandKind::Privmsg
    } else {
        PostRegistrationCommandKind::Notice
    })
}

fn validate_tagmsg(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    validate_target(one_parameter(message)?)?;
    if !message.tags().iter().any(|tag| tag.is_client_only()) {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(PostRegistrationCommandKind::Tagmsg)
}

fn validate_local_information(
    message: &ParsedMessage,
    command: LocalInformationCommand,
    permits_server: bool,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    if let [server] = parameters(message, 0..=usize::from(permits_server))? {
        validate_server_name(server)?;
    }
    Ok(PostRegistrationCommandKind::LocalInformation(command))
}

fn validate_who(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [target] = parameters(message, 0..=1)? else {
        return Ok(PostRegistrationCommandKind::WhoSelf);
    };
    validate_target(target)?;
    Ok(PostRegistrationCommandKind::WhoTarget)
}

fn validate_whois(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    validate_nickname(one_parameter(message)?)?;
    Ok(PostRegistrationCommandKind::Whois)
}

fn validate_whowas(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let [nickname, count @ ..] = parameters(message, 1..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_nickname(nickname)?;
    if let Some(count) = count.first() {
        validate_count(count, MAX_WHOWAS_COUNT)?;
    }
    Ok(PostRegistrationCommandKind::Whowas)
}

fn validate_away(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    validate_optional_text(parameters(message, 0..=1)?)?;
    Ok(PostRegistrationCommandKind::Away)
}

/// The nicknames that `ISON` or `USERHOST` names. Many clients send them as one list with spaces
/// in the last parameter.
pub fn listed_nicknames(message: &ParsedMessage) -> impl Iterator<Item = &str> {
    let parameters = message.parameters().iter();
    let listed = parameters.flat_map(|parameter| parameter.split(' '));
    listed.filter(|nickname| !nickname.is_empty())
}

fn validate_listed_nicknames(
    message: &ParsedMessage,
    maximum: usize,
) -> Result<(), RegistrationGrammarError> {
    let mut count = 0;
    for nickname in listed_nicknames(message) {
        validate_nickname(nickname)?;
        count += 1;
    }
    match count {
        0 => Err(RegistrationGrammarError::NeedMoreParameters),
        count if count > maximum => Err(RegistrationGrammarError::InvalidArgument),
        _ => Ok(()),
    }
}

fn validate_monitor(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let operation = match parameters(message, 1..=2)? {
        [operation, nicknames] if matches!(operation.as_str(), "+" | "-") => {
            validate_csv(
                nicknames,
                MAX_MONITOR_NICKNAMES,
                validate_nickname,
                ascii_equal,
            )?;
            if operation == "+" {
                MonitorCommand::Add
            } else {
                MonitorCommand::Remove
            }
        }
        [operation] => match operation.as_str() {
            "C" => MonitorCommand::Clear,
            "L" => MonitorCommand::List,
            "S" => MonitorCommand::Status,
            "+" | "-" => return Err(RegistrationGrammarError::NeedMoreParameters),
            _ => return Err(RegistrationGrammarError::InvalidArgument),
        },
        _ => return Err(RegistrationGrammarError::InvalidArgument),
    };
    Ok(PostRegistrationCommandKind::Monitor(operation))
}

fn validate_setname(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    DisplayName::prepare(one_parameter(message)?).map_err(text_error)?;
    Ok(PostRegistrationCommandKind::Setname)
}

fn validate_account_control(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let operation = match operation(message)? {
        "LABEL" => validate_account_label_control(message)?,
        "PRESENCE" => validate_account_setting(
            message,
            &["PUBLIC", "PRIVATE"],
            AccountControlCommand::Presence,
        )?,
        "GUEST-DM" => validate_account_setting(
            message,
            &["ALLOW", "DENY"],
            AccountControlCommand::GuestDirectMessages,
        )?,
        "DIRECT-MESSAGES" => validate_account_setting(
            message,
            &["ALLOW", "CONTACTS", "DENY"],
            AccountControlCommand::DirectMessages,
        )?,
        "CONTACT" => validate_account_contact(message)?,
        "NICK" => validate_account_nick(message)?,
        "SETTINGS" => {
            one_parameter(message)?;
            AccountControlCommand::Settings
        }
        _ => return Err(RegistrationGrammarError::InvalidArgument),
    };
    Ok(PostRegistrationCommandKind::Account(operation))
}

fn validate_account_label_control(
    message: &ParsedMessage,
) -> Result<AccountControlCommand, RegistrationGrammarError> {
    let [_, value] = parameters(message, 2..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    if value != "*" {
        AccountLabel::validate(value).map_err(text_error)?;
    }
    Ok(AccountControlCommand::Label)
}

fn validate_account_setting(
    message: &ParsedMessage,
    allowed: &[&str],
    operation: AccountControlCommand,
) -> Result<AccountControlCommand, RegistrationGrammarError> {
    let [_, value] = parameters(message, 2..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    if !allowed.contains(&value.as_str()) {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(operation)
}

fn validate_account_contact(
    message: &ParsedMessage,
) -> Result<AccountControlCommand, RegistrationGrammarError> {
    let [_, action, account] = parameters(message, 3..=3)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    AccountRandomId::parse(account).map_err(|_| RegistrationGrammarError::InvalidArgument)?;
    match action.as_str() {
        "ADD" => Ok(AccountControlCommand::ContactAdd),
        "REMOVE" => Ok(AccountControlCommand::ContactRemove),
        _ => Err(RegistrationGrammarError::InvalidArgument),
    }
}

fn validate_account_nick(
    message: &ParsedMessage,
) -> Result<AccountControlCommand, RegistrationGrammarError> {
    let [_, action, nickname] = parameters(message, 3..=3)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_nickname(nickname)?;
    match action.as_str() {
        "RESERVE" => Ok(AccountControlCommand::NickReserve),
        "RELEASE" => Ok(AccountControlCommand::NickRelease),
        _ => Err(RegistrationGrammarError::InvalidArgument),
    }
}

fn validate_channel_control(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let operation = match operation(message)? {
        "REGISTER" => validate_channel_control_target(message, ChannelControlCommand::Register)?,
        "UNREGISTER" => {
            validate_channel_control_target(message, ChannelControlCommand::Unregister)?
        }
        "HISTORY" => validate_channel_history_control(message)?,
        _ => return Err(RegistrationGrammarError::InvalidArgument),
    };
    Ok(PostRegistrationCommandKind::ChannelControl(operation))
}

fn validate_channel_control_target(
    message: &ParsedMessage,
    operation: ChannelControlCommand,
) -> Result<ChannelControlCommand, RegistrationGrammarError> {
    let [_, channel] = parameters(message, 2..=2)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    Ok(operation)
}

fn validate_channel_history_control(
    message: &ParsedMessage,
) -> Result<ChannelControlCommand, RegistrationGrammarError> {
    let [_, channel, retention] = parameters(message, 3..=3)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    if !matches!(retention.as_str(), "OFF" | "ON" | "1H" | "24H" | "7D") {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(ChannelControlCommand::History)
}

fn validate_chat_history(
    message: &ParsedMessage,
) -> Result<PostRegistrationCommandKind, RegistrationGrammarError> {
    let operation = match operation(message)? {
        "LATEST" => validate_single_history_reference(message, ChatHistoryCommand::Latest, true)?,
        "BEFORE" => validate_single_history_reference(message, ChatHistoryCommand::Before, false)?,
        "AFTER" => validate_single_history_reference(message, ChatHistoryCommand::After, false)?,
        "AROUND" => validate_single_history_reference(message, ChatHistoryCommand::Around, false)?,
        "BETWEEN" => validate_between_history_references(message)?,
        _ => return Err(RegistrationGrammarError::InvalidArgument),
    };
    Ok(PostRegistrationCommandKind::ChatHistory(operation))
}

fn validate_single_history_reference(
    message: &ParsedMessage,
    operation: ChatHistoryCommand,
    permits_wildcard: bool,
) -> Result<ChatHistoryCommand, RegistrationGrammarError> {
    let [_, channel, reference, limit] = parameters(message, 4..=4)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    if reference != "*" {
        validate_history_reference(reference)?;
    } else if !permits_wildcard {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    validate_count(limit, MAX_HISTORY_LIMIT)?;
    Ok(operation)
}

fn validate_between_history_references(
    message: &ParsedMessage,
) -> Result<ChatHistoryCommand, RegistrationGrammarError> {
    let [_, channel, first, second, limit] = parameters(message, 5..=5)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    validate_channel(channel)?;
    validate_history_reference(first)?;
    validate_history_reference(second)?;
    validate_count(limit, MAX_HISTORY_LIMIT)?;
    Ok(ChatHistoryCommand::Between)
}

/// The parameters of a command that takes so many of them.
fn parameters(
    message: &ParsedMessage,
    number: RangeInclusive<usize>,
) -> Result<&[String], RegistrationGrammarError> {
    let parameters = message.parameters();
    if parameters.len() < *number.start() {
        return Err(RegistrationGrammarError::NeedMoreParameters);
    }
    if parameters.len() > *number.end() {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(parameters)
}

fn one_parameter(message: &ParsedMessage) -> Result<&str, RegistrationGrammarError> {
    let [only] = parameters(message, 1..=1)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    Ok(only)
}

/// The word that says which of its operations a command means.
fn operation(message: &ParsedMessage) -> Result<&str, RegistrationGrammarError> {
    let first = message.parameters().first();
    first
        .map(String::as_str)
        .ok_or(RegistrationGrammarError::NeedMoreParameters)
}

/// Checks a list with commas, and returns how many values it has.
fn validate_csv(
    raw: &str,
    maximum: usize,
    validate: fn(&str) -> Result<(), RegistrationGrammarError>,
    equal: fn(&str, &str) -> bool,
) -> Result<usize, RegistrationGrammarError> {
    if raw.is_empty() {
        return Err(RegistrationGrammarError::NeedMoreParameters);
    }
    let mut count = 0;
    for value in raw.split(',') {
        if count == maximum {
            return Err(RegistrationGrammarError::InvalidArgument);
        }
        validate(value)?;
        if raw.split(',').take(count).any(|prior| equal(prior, value)) {
            return Err(RegistrationGrammarError::InvalidArgument);
        }
        count += 1;
    }
    Ok(count)
}

fn validate_channel(value: &str) -> Result<(), RegistrationGrammarError> {
    ChannelName::validate(value).map_err(text_error)
}

pub(crate) fn validate_nickname(value: &str) -> Result<(), RegistrationGrammarError> {
    Nickname::validate(value).map_err(text_error)
}

fn validate_target(value: &str) -> Result<(), RegistrationGrammarError> {
    if value.starts_with('#') {
        validate_channel(value)
    } else {
        validate_nickname(value)
    }
}

fn validate_channel_key(value: &str) -> Result<(), RegistrationGrammarError> {
    if value.len() > MAX_CHANNEL_KEY_BYTES {
        return Err(RegistrationGrammarError::InputTooLong);
    }
    if value.len() < MIN_CHANNEL_KEY_BYTES || value.chars().any(char::is_control) {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(())
}

fn validate_mode_string(value: &str) -> Result<(), RegistrationGrammarError> {
    let mut changes = 0;
    let mut previous_was_sign = false;
    for byte in value.bytes() {
        let is_sign = matches!(byte, b'+' | b'-');
        if (is_sign && previous_was_sign) || !(is_sign || byte.is_ascii_alphabetic()) {
            return Err(RegistrationGrammarError::InvalidArgument);
        }
        changes += usize::from(!is_sign);
        previous_was_sign = is_sign;
    }
    if previous_was_sign || !(1..=MAX_MODE_CHANGES).contains(&changes) {
        return Err(RegistrationGrammarError::InvalidArgument);
    }
    Ok(())
}

pub(crate) fn validate_server_name(value: &str) -> Result<(), RegistrationGrammarError> {
    ServerName::validate(value).map_err(text_error)
}

/// Checks a `msgid=` or a `timestamp=`.
fn validate_history_reference(value: &str) -> Result<(), RegistrationGrammarError> {
    let is_valid = match value.split_once('=') {
        Some(("msgid", id)) => MessageId::parse(id).is_ok(),
        Some(("timestamp", time)) => parse_time(time).is_some(),
        _ => false,
    };
    if is_valid {
        Ok(())
    } else {
        Err(RegistrationGrammarError::InvalidArgument)
    }
}

/// Checks a number from 1 to this maximum, without a sign and without zeros before it.
fn validate_count(value: &str, maximum: u64) -> Result<(), RegistrationGrammarError> {
    let starts_well = value.starts_with(|first| matches!(first, '1'..='9'));
    match value.parse::<u64>() {
        Ok(count) if starts_well && count <= maximum => Ok(()),
        _ => Err(RegistrationGrammarError::InvalidArgument),
    }
}

fn validate_bound(value: &str, maximum: usize) -> Result<(), RegistrationGrammarError> {
    if value.len() > maximum {
        return Err(RegistrationGrammarError::InputTooLong);
    }
    Ok(())
}

/// Checks a text that others read. It can have tabs, but no other control characters.
fn validate_text<const MAX: usize>(text: &str) -> Result<(), RegistrationGrammarError> {
    BoundedUtf8::<0, MAX>::try_from_str(text, ControlPolicy::PermitHorizontalTab)
        .map_err(text_error)?;
    Ok(())
}

/// Checks a reason or an absence, which can be left out.
fn validate_optional_text(rest: &[String]) -> Result<(), RegistrationGrammarError> {
    rest.iter()
        .try_for_each(|text| validate_text::<MAX_PART_KICK_AWAY_BYTES>(text))
}

fn text_error(error: ValidationError) -> RegistrationGrammarError {
    match error {
        ValidationError::TooLong => RegistrationGrammarError::InputTooLong,
        ValidationError::Control | ValidationError::PrecisRejected => {
            RegistrationGrammarError::ForbiddenCharacter
        }
        _ => RegistrationGrammarError::InvalidArgument,
    }
}

fn ascii_equal(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn parse_cap(message: &ParsedMessage) -> Result<RegistrationCapCommand, RegistrationGrammarError> {
    match operation(message)? {
        "LS" => match parameters(message, 1..=2)? {
            [_, version] if !is_number(version) => Err(RegistrationGrammarError::InvalidArgument),
            _ => Ok(RegistrationCapCommand::ListSupported),
        },
        "LIST" => one_parameter(message).map(|_| RegistrationCapCommand::ListEnabled),
        "REQ" => {
            let [_, request] = parameters(message, 2..=2)? else {
                return Err(RegistrationGrammarError::InvalidArgument);
            };
            validate_capability_list(request)?;
            Ok(RegistrationCapCommand::Request)
        }
        "END" => one_parameter(message).map(|_| RegistrationCapCommand::End),
        _ => Err(RegistrationGrammarError::InvalidArgument),
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether a client that names this number behind `CAP LS` can read values and answers of several
/// lines. Whoever knows a later version knows 302 as well.
pub(crate) fn is_302_or_later(version: &str) -> bool {
    let digits = version.trim_start_matches('0');
    digits.len() > 3 || (digits.len() == 3 && digits >= "302")
}

fn validate_capability_list(request: &str) -> Result<(), RegistrationGrammarError> {
    if request.is_empty() {
        return Err(RegistrationGrammarError::NeedMoreParameters);
    }
    for token in request.split(' ') {
        let name = token.strip_prefix('-').unwrap_or(token);
        if name.is_empty()
            || name.contains('=')
            || !name.bytes().all(|byte| matches!(byte, b'!'..=b'~'))
        {
            return Err(RegistrationGrammarError::InvalidArgument);
        }
    }
    Ok(())
}

/// The form of an access token is no matter of grammar: one of another form is a wrong one.
fn validate_pass(
    message: &ParsedMessage,
    access_policy: AccessTokenPolicy,
) -> Result<RegistrationCommand, RegistrationGrammarError> {
    let token = one_parameter(message)?;
    if access_policy == AccessTokenPolicy::IgnoreCompatibilityPass
        && token.len() > MAX_COMPATIBILITY_PASS_BYTES
    {
        return Err(RegistrationGrammarError::InputTooLong);
    }
    Ok(RegistrationCommand::Pass)
}

/// The nickname in a `NICK` line.
pub(crate) fn nickname(message: &ParsedMessage) -> Result<Nickname, RegistrationGrammarError> {
    Nickname::parse(one_parameter(message)?).map_err(text_error)
}

/// The real name in a `USER` line. Control characters are left out.
pub(crate) fn real_name(message: &ParsedMessage) -> Result<DisplayName, RegistrationGrammarError> {
    let [_, _, _, real_name] = parameters(message, 4..=4)? else {
        return Err(RegistrationGrammarError::InvalidArgument);
    };
    let real_name = real_name
        .chars()
        .filter(|character| !character.is_control());
    DisplayName::prepare(&real_name.collect::<String>()).map_err(text_error)
}

fn validate_ping_pong(message: &ParsedMessage) -> Result<(), RegistrationGrammarError> {
    validate_bound(one_parameter(message)?, MAX_PING_PONG_BYTES)
}

/// A client whose reason nobody should read leaves all the same.
fn validate_quit(message: &ParsedMessage) -> Result<RegistrationCommand, RegistrationGrammarError> {
    for reason in parameters(message, 0..=1)? {
        validate_bound(reason, MAX_QUIT_REASON_BYTES)?;
    }
    Ok(RegistrationCommand::Quit)
}
