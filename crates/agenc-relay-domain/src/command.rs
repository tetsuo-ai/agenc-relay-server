//! The commands of plain chat, after their text has been checked.

use agenc_relay_types::{
    AccountId, AccountLabel, BoundedUtf8, ChannelInstanceId, ChannelName, DisplayName, Nickname,
    Revision, SessionId, TypedMask, UserId,
};

use crate::{
    AwayText, DirectMessagePolicy, DomainError, GuestDirectMessagePolicy, HistoryPolicy,
    PresencePolicy, Role, TopicText,
};

const MAX_CHANNEL_TARGETS: usize = 20;
const MAX_MESSAGE_TARGETS: usize = 4;
const MAX_KICK_TARGETS: usize = 4;
const MAX_MODE_CHANGES: usize = 6;
const MAX_MONITOR_COMMAND_TARGETS: usize = 20;
const MAX_WHOWAS_RESULTS: u8 = 10;
const MAX_ISON_TARGETS: usize = 15;
const MAX_USERHOST_TARGETS: usize = 5;
const MAX_MESSAGE_TEXT_BYTES: usize = 512;

/// The text of a message.
///
/// It can have control characters besides NUL and line breaks, so that an `ACTION` and the
/// formatting of IRC arrive as they were sent.
#[must_use]
pub struct MessageText(String);

impl MessageText {
    /// Takes a text of at most 512 bytes.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        if input.len() > MAX_MESSAGE_TEXT_BYTES
            || input
                .as_bytes()
                .iter()
                .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        {
            return Err(DomainError::InvalidArgument);
        }
        let mut text = String::new();
        text.try_reserve_exact(input.len())
            .map_err(|_| DomainError::AllocationFailed)?;
        text.push_str(input);
        Ok(Self(text))
    }

    /// The text as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the text is empty, which only that of a `NOTICE` can be.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The reason of a `PART` or `KICK`.
pub type DepartureReason = BoundedUtf8<0, 256>;

/// Which command somebody gives.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DomainCommandKind {
    /// Change the nickname.
    Nick,
    /// Join channels, or leave all.
    Join,
    /// Leave channels.
    Part,
    /// Read or change modes.
    Mode,
    /// Read or set a topic.
    Topic,
    /// Read who is in a channel.
    Names,
    /// Read which channels there are.
    List,
    /// Invite somebody.
    Invite,
    /// Remove people from a channel.
    Kick,
    /// Send a text.
    Privmsg,
    /// Send a text that nothing answers with an error.
    Notice,
    /// Send only tags.
    Tagmsg,
    /// Read the message of the day.
    Motd,
    /// Read how many clients and channels there are.
    Lusers,
    /// Read the version.
    Version,
    /// Read the time.
    Time,
    /// Read who runs the relay.
    Admin,
    /// Read what the relay says of itself.
    Info,
    /// Read which relays the network has.
    Links,
    /// Read about one person or the members of a channel.
    Who,
    /// Read all that one person shows.
    Whois,
    /// Read who had a nickname before.
    Whowas,
    /// Say that one is away, or back.
    Away,
    /// Ask who of some people is there.
    Ison,
    /// Ask for the masks of some people.
    Userhost,
    /// Watch who comes and goes.
    Monitor,
    /// Change the real name.
    Setname,
    /// Change the settings of the own account.
    Acct,
    /// Read the settings of the own account.
    AcctSettings,
    /// Register a channel, or set how long its messages are kept.
    Chanctl,
    /// Read the history of a channel.
    Chathistory,
}

/// A channel to join, and whether a key came with it. The key itself never gets here.
pub struct ChannelTarget {
    name: ChannelName,
    key_supplied: bool,
}

impl ChannelTarget {
    /// A channel to join.
    #[must_use]
    pub const fn new(name: ChannelName, key_supplied: bool) -> Self {
        Self { name, key_supplied }
    }

    /// The name of the channel.
    #[must_use]
    pub const fn name(&self) -> &ChannelName {
        &self.name
    }

    /// Whether a key came with it.
    #[must_use]
    pub const fn key_supplied(&self) -> bool {
        self.key_supplied
    }

    pub(crate) fn into_name(self) -> ChannelName {
        self.name
    }
}

/// Whom a message is for.
#[derive(Clone)]
pub enum MessageTarget {
    /// The members of a channel.
    Channel(ChannelName),
    /// Whoever has this nickname.
    User(Nickname),
}

/// What kind of message somebody sends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    /// A text, which cannot be empty.
    Privmsg,
    /// A text, which can be empty and must not be answered by a program.
    Notice,
    /// Only tags.
    Tagmsg,
}

/// A message and whom it is for.
pub struct MessageCommand {
    kind: MessageKind,
    targets: Vec<MessageTarget>,
    body: Option<MessageText>,
}

impl MessageCommand {
    /// Takes up to four different targets, and a text if this kind of message has one.
    pub fn new(
        kind: MessageKind,
        mut targets: Vec<MessageTarget>,
        body: Option<MessageText>,
    ) -> Result<Self, DomainError> {
        validate_message_shape(kind, &targets, body.as_ref())?;
        targets.sort_by(compare_message_targets);
        Ok(Self {
            kind,
            targets,
            body,
        })
    }

    /// What kind of message it is.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Whom it is for, channels first, both in the order of the names.
    #[must_use]
    pub fn targets(&self) -> &[MessageTarget] {
        &self.targets
    }

    pub(crate) fn into_kind_and_body(self) -> (MessageKind, Option<MessageText>) {
        (self.kind, self.body)
    }
}

fn validate_message_shape(
    kind: MessageKind,
    targets: &[MessageTarget],
    body: Option<&MessageText>,
) -> Result<(), DomainError> {
    let valid_count = match kind {
        MessageKind::Tagmsg => targets.len() == 1,
        MessageKind::Privmsg | MessageKind::Notice => {
            !targets.is_empty() && targets.len() <= MAX_MESSAGE_TARGETS
        }
    };
    if !valid_count {
        return Err(DomainError::LimitExceeded);
    }
    match kind {
        MessageKind::Privmsg if body.is_none_or(MessageText::is_empty) => {
            return Err(DomainError::InvalidArgument);
        }
        MessageKind::Tagmsg if body.is_some() => return Err(DomainError::InvalidArgument),
        _ => {}
    }
    if body.is_some_and(|body| contains_unsafe_ctcp_dcc(body.as_str())) {
        return Err(DomainError::UnsafeCtcp);
    }
    validate_message_targets(targets)
}

fn contains_unsafe_ctcp_dcc(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().any(|(index, byte)| {
        if *byte != 0x01 {
            return false;
        }
        let Some(candidate) = bytes.get(index + 1..) else {
            return false;
        };
        let Some(command) = candidate.get(..3) else {
            return false;
        };
        command.eq_ignore_ascii_case(b"DCC")
            && candidate
                .get(3)
                .is_none_or(|separator| *separator == 0x01 || separator.is_ascii_whitespace())
    })
}

fn validate_message_targets(targets: &[MessageTarget]) -> Result<(), DomainError> {
    for (index, target) in targets.iter().enumerate() {
        let Some(remaining) = targets.get(index + 1..) else {
            return Err(DomainError::InvariantViolation);
        };
        if remaining
            .iter()
            .any(|other| same_message_target(target, other))
        {
            return Err(DomainError::DuplicateTarget);
        }
    }
    Ok(())
}

fn same_message_target(left: &MessageTarget, right: &MessageTarget) -> bool {
    match (left, right) {
        (MessageTarget::Channel(left), MessageTarget::Channel(right)) => left == right,
        (MessageTarget::User(left), MessageTarget::User(right)) => left == right,
        _ => false,
    }
}

fn compare_message_targets(left: &MessageTarget, right: &MessageTarget) -> std::cmp::Ordering {
    match (left, right) {
        (MessageTarget::Channel(left), MessageTarget::Channel(right)) => left.cmp(right),
        (MessageTarget::User(left), MessageTarget::User(right)) => left.cmp(right),
        (MessageTarget::Channel(_), MessageTarget::User(_)) => std::cmp::Ordering::Less,
        (MessageTarget::User(_), MessageTarget::Channel(_)) => std::cmp::Ordering::Greater,
    }
}

/// Whether a mode is set or taken away.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModeOperation {
    /// `+`
    Add,
    /// `-`
    Remove,
}

/// A list of masks of a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaskList {
    /// `b`: who cannot join, or cannot speak.
    Ban,
    /// `e`: for whom an entry in `b` does not count.
    Exception,
    /// `I`: who can join in spite of `i`.
    InviteException,
}

/// The modes that hide a channel. It has at most one of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisibilityMode {
    /// The `p` mode: the channel does not exist for anybody who is not in it.
    Unlisted,
    /// The `s` mode: the same, but only an owner with an account can set it.
    Secret,
}

/// One change of the modes of a channel.
#[derive(Clone, Eq, PartialEq)]
pub enum ModeChange {
    /// `p` or `s`.
    Visibility {
        /// Whether it is set or taken away.
        operation: ModeOperation,
        /// Which of the two.
        mode: VisibilityMode,
    },
    /// `i`: whether only people who are invited can join.
    InviteOnly(bool),
    /// `m`: whether only people with a role can speak.
    Moderated(bool),
    /// `t`: whether it takes a role to change the topic.
    TopicProtected(bool),
    /// `k`: whether it takes a key to join. The key itself never gets here.
    JoinKey(bool),
    /// `l`: how many people can be in the channel.
    MemberLimit(Option<u16>),
    /// The role of a member.
    Role {
        /// Whether it is given or taken away.
        operation: ModeOperation,
        /// Whose role it is.
        target: Nickname,
        /// Which role.
        role: Role,
    },
    /// Add a mask to a list. A mask that the list has stays as it is.
    AddMask {
        /// Which list.
        list: MaskList,
        /// The mask.
        mask: TypedMask,
    },
    /// Remove a mask from a list, if the list has it.
    RemoveMask {
        /// Which list.
        list: MaskList,
        /// The mask.
        mask: TypedMask,
    },
}

/// What a `MODE` asks for.
pub enum ModeCommand {
    /// Read the modes of one user, which are always `+i`.
    UserQuery(Nickname),
    /// Read the modes of a channel.
    ChannelQuery(ChannelName),
    /// Read a list of masks.
    ChannelList(ChannelName, MaskList),
    /// Make all of these changes, or none.
    ChannelChange(ChannelName, Vec<ModeChange>),
}

/// One change of the settings of the own account.
pub enum AccountCommand {
    /// Set or clear the public label.
    Label(Option<AccountLabel>),
    /// Set public or private presence.
    Presence(PresencePolicy),
    /// Set whether guests can send direct messages.
    GuestDirectMessages(GuestDirectMessagePolicy),
    /// Set which accounts can send direct messages.
    DirectMessages(DirectMessagePolicy),
    /// Add an account to the contacts.
    ContactAdd(AccountId),
    /// Take an account out of the contacts.
    ContactRemove(AccountId),
    /// Reserve a nickname.
    NickReserve(Nickname),
    /// Give a reserved nickname up.
    NickRelease(Nickname),
}

/// What the owner of a channel asks for with `CHANCTL`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelCommand {
    /// Keep the channel when nobody is in it.
    Register(ChannelInstanceId),
    /// Let the channel end with its last member again.
    Unregister(ChannelInstanceId),
    /// Set how long messages are kept.
    History(ChannelInstanceId, HistoryPolicy),
    /// Keep messages for as long as the configuration of the coordinator says.
    HistoryDefault(ChannelInstanceId),
}

/// What an `AWAY` or a `MONITOR` asks for.
pub enum PresenceCommand {
    /// Be away with this text, or be back.
    Away(Option<AwayText>),
    /// Watch these nicknames too.
    MonitorAdd(Vec<Nickname>),
    /// Stop watching these nicknames.
    MonitorRemove(Vec<Nickname>),
    /// Stop watching all of them.
    MonitorClear,
    /// Read which nicknames are watched.
    MonitorList,
    /// Read who of them is there.
    MonitorStatus,
}

/// Whom a `WHO` asks about.
pub enum WhoTarget {
    /// One person.
    Nickname(Nickname),
    /// The members of a channel.
    Channel(ChannelName),
}

/// A question about people.
pub enum UserQuery {
    /// `WHO` for a target, or for oneself.
    Who(Option<WhoTarget>),
    /// `WHOIS` for one person.
    Whois(Nickname),
    /// `WHOWAS` for a nickname, and how many entries are wanted.
    Whowas(Nickname, u8),
    /// `ISON` for up to 15 nicknames.
    Ison(Vec<Nickname>),
    /// `USERHOST` for up to 5 nicknames.
    Userhost(Vec<Nickname>),
}

/// A question about the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InformationQuery {
    /// The message of the day.
    Motd,
    /// How many clients and channels there are.
    Lusers,
    /// The version.
    Version,
    /// The time.
    Time,
    /// Who runs the relay.
    Admin,
    /// What the relay says of itself.
    Info,
    /// The relays of the network.
    Links,
}

/// A command whose parameters are right by themselves. It may still be refused.
pub struct CanonicalCommand(CanonicalCommandData);

pub(crate) enum CanonicalCommandData {
    Nick(Nickname),
    Join(Vec<ChannelTarget>),
    Part(Vec<ChannelName>, Option<DepartureReason>),
    PartAll,
    Mode(ModeCommand),
    TopicQuery(ChannelName),
    TopicSet(ChannelName, TopicText),
    Names(Vec<ChannelName>),
    List(Vec<ChannelName>),
    Invite(Nickname, ChannelName),
    Kick(ChannelName, Vec<Nickname>, Option<DepartureReason>),
    Message(MessageCommand),
    Information(InformationQuery),
    UserQuery(UserQuery),
    Presence(PresenceCommand),
    Setname(DisplayName),
    AccountSettings,
    Account(AccountCommand),
    Channel(ChannelCommand),
    Chathistory(ChannelInstanceId, crate::HistoryQuery),
}

/// What a command says.
pub enum CanonicalCommandView<'a> {
    /// Change the nickname.
    Nick(&'a Nickname),
    /// Join channels.
    Join(&'a [ChannelTarget]),
    /// Leave channels, maybe with a reason.
    Part(&'a [ChannelName], Option<&'a DepartureReason>),
    /// Leave all channels.
    PartAll,
    /// Read or change modes.
    Mode(&'a ModeCommand),
    /// Read a topic.
    TopicQuery(&'a ChannelName),
    /// Set a topic. An empty text clears it.
    TopicSet(&'a ChannelName, &'a TopicText),
    /// Read who is in these channels.
    Names(&'a [ChannelName]),
    /// Read about these channels, or about those that everybody can see.
    List(&'a [ChannelName]),
    /// Invite somebody into a channel.
    Invite(&'a Nickname, &'a ChannelName),
    /// Remove people from a channel, maybe with a reason.
    Kick(&'a ChannelName, &'a [Nickname], Option<&'a DepartureReason>),
    /// Send a message.
    Message(&'a MessageCommand),
    /// Ask about the relay.
    Information(InformationQuery),
    /// Ask about people.
    UserQuery(&'a UserQuery),
    /// Be away or back, or watch who comes and goes.
    Presence(&'a PresenceCommand),
    /// Change the real name.
    Setname(&'a DisplayName),
    /// Read the settings of the own account.
    AccountSettings,
    /// Change a setting of the own account.
    Account(&'a AccountCommand),
    /// Register a channel, or set how long its messages are kept.
    Channel(ChannelCommand),
    /// Read the history of a channel.
    Chathistory(ChannelInstanceId, crate::HistoryQuery),
}

impl CanonicalCommand {
    /// Changes the nickname.
    #[must_use]
    pub const fn nick(nickname: Nickname) -> Self {
        Self(CanonicalCommandData::Nick(nickname))
    }

    /// Joins up to 20 different channels.
    pub fn join(mut targets: Vec<ChannelTarget>) -> Result<Self, DomainError> {
        if targets.is_empty() || targets.len() > MAX_CHANNEL_TARGETS {
            return Err(DomainError::LimitExceeded);
        }
        validate_channel_target_names(targets.iter().map(ChannelTarget::name))?;
        targets.sort_by(|left, right| left.name().cmp(right.name()));
        Ok(Self(CanonicalCommandData::Join(targets)))
    }

    /// Leaves up to 20 different channels.
    pub fn part(
        mut channels: Vec<ChannelName>,
        reason: Option<DepartureReason>,
    ) -> Result<Self, DomainError> {
        if channels.is_empty() || channels.len() > MAX_CHANNEL_TARGETS {
            return Err(DomainError::LimitExceeded);
        }
        validate_channel_target_names(channels.iter())?;
        channels.sort();
        Ok(Self(CanonicalCommandData::Part(channels, reason)))
    }

    /// Leaves all channels.
    #[must_use]
    pub const fn part_all() -> Self {
        Self(CanonicalCommandData::PartAll)
    }

    /// Makes up to six changes of a channel. No mode is set or taken away twice.
    pub fn mode(channel: ChannelName, changes: Vec<ModeChange>) -> Result<Self, DomainError> {
        if changes.is_empty() || changes.len() > MAX_MODE_CHANGES {
            return Err(DomainError::LimitExceeded);
        }
        refuse_repeated_modes(&changes)?;
        for change in &changes {
            match change {
                ModeChange::MemberLimit(Some(0)) => return Err(DomainError::InvalidArgument),
                ModeChange::AddMask { list, mask } | ModeChange::RemoveMask { list, mask }
                    if mask.is_quiet() && *list != MaskList::Ban =>
                {
                    return Err(DomainError::InvalidMask);
                }
                _ => {}
            }
        }
        Ok(Self(CanonicalCommandData::Mode(
            ModeCommand::ChannelChange(channel, changes),
        )))
    }

    /// Reads the modes of a person.
    #[must_use]
    pub const fn user_mode_query(nickname: Nickname) -> Self {
        Self(CanonicalCommandData::Mode(ModeCommand::UserQuery(nickname)))
    }

    /// Reads the modes of a channel.
    #[must_use]
    pub const fn channel_mode_query(channel: ChannelName) -> Self {
        Self(CanonicalCommandData::Mode(ModeCommand::ChannelQuery(
            channel,
        )))
    }

    /// Reads a list of masks.
    #[must_use]
    pub const fn channel_mode_list(channel: ChannelName, list: MaskList) -> Self {
        Self(CanonicalCommandData::Mode(ModeCommand::ChannelList(
            channel, list,
        )))
    }

    /// Reads a topic.
    #[must_use]
    pub const fn topic_query(channel: ChannelName) -> Self {
        Self(CanonicalCommandData::TopicQuery(channel))
    }

    /// Sets a topic. An empty text clears it.
    #[must_use]
    pub const fn topic_set(channel: ChannelName, topic: TopicText) -> Self {
        Self(CanonicalCommandData::TopicSet(channel, topic))
    }

    /// Reads who is in up to 20 different channels.
    pub fn names(mut channels: Vec<ChannelName>) -> Result<Self, DomainError> {
        validate_optional_channel_targets(&mut channels)?;
        Ok(Self(CanonicalCommandData::Names(channels)))
    }

    /// Reads about up to 20 different channels, or about those that everybody can see.
    pub fn list(mut channels: Vec<ChannelName>) -> Result<Self, DomainError> {
        validate_optional_channel_targets(&mut channels)?;
        Ok(Self(CanonicalCommandData::List(channels)))
    }

    /// Invites somebody into a channel.
    #[must_use]
    pub const fn invite(target: Nickname, channel: ChannelName) -> Self {
        Self(CanonicalCommandData::Invite(target, channel))
    }

    /// Removes up to four different people from a channel.
    pub fn kick(
        channel: ChannelName,
        mut targets: Vec<Nickname>,
        reason: Option<DepartureReason>,
    ) -> Result<Self, DomainError> {
        if targets.is_empty() || targets.len() > MAX_KICK_TARGETS {
            return Err(DomainError::LimitExceeded);
        }
        if has_duplicate_nicknames(&targets) {
            return Err(DomainError::DuplicateTarget);
        }
        targets.sort();
        Ok(Self(CanonicalCommandData::Kick(channel, targets, reason)))
    }

    /// Sends a message.
    #[must_use]
    pub const fn message(message: MessageCommand) -> Self {
        Self(CanonicalCommandData::Message(message))
    }

    /// Asks about the relay.
    #[must_use]
    pub const fn information(query: InformationQuery) -> Self {
        Self(CanonicalCommandData::Information(query))
    }

    /// Asks about people.
    pub fn user_query(mut query: UserQuery) -> Result<Self, DomainError> {
        match &mut query {
            UserQuery::Whowas(_, count) if !(1..=MAX_WHOWAS_RESULTS).contains(count) => {
                return Err(DomainError::LimitExceeded);
            }
            UserQuery::Ison(targets) => {
                validate_nickname_targets(targets, 1, MAX_ISON_TARGETS)?;
            }
            UserQuery::Userhost(targets) => {
                validate_nickname_targets(targets, 1, MAX_USERHOST_TARGETS)?;
            }
            UserQuery::Who(_) | UserQuery::Whois(_) | UserQuery::Whowas(_, _) => {}
        }
        Ok(Self(CanonicalCommandData::UserQuery(query)))
    }

    /// Is away or back, or watches who comes and goes.
    pub fn presence(mut command: PresenceCommand) -> Result<Self, DomainError> {
        match &mut command {
            PresenceCommand::MonitorAdd(targets) | PresenceCommand::MonitorRemove(targets) => {
                validate_nickname_targets(targets, 1, MAX_MONITOR_COMMAND_TARGETS)?;
            }
            PresenceCommand::Away(Some(text)) if text.as_str().is_empty() => {
                return Err(DomainError::InvalidArgument);
            }
            PresenceCommand::Away(_)
            | PresenceCommand::MonitorClear
            | PresenceCommand::MonitorList
            | PresenceCommand::MonitorStatus => {}
        }
        Ok(Self(CanonicalCommandData::Presence(command)))
    }

    /// Changes the real name.
    #[must_use]
    pub const fn setname(display_name: DisplayName) -> Self {
        Self(CanonicalCommandData::Setname(display_name))
    }

    /// Reads the settings of the own account.
    #[must_use]
    pub const fn account_settings() -> Self {
        Self(CanonicalCommandData::AccountSettings)
    }

    /// Changes a setting of the own account.
    #[must_use]
    pub const fn account(command: AccountCommand) -> Self {
        Self(CanonicalCommandData::Account(command))
    }

    /// Registers a channel, or sets how long its messages are kept.
    #[must_use]
    pub const fn channel(command: ChannelCommand) -> Self {
        Self(CanonicalCommandData::Channel(command))
    }

    /// Reads the history of a channel.
    #[must_use]
    pub const fn history_query(channel_id: ChannelInstanceId, query: crate::HistoryQuery) -> Self {
        Self(CanonicalCommandData::Chathistory(channel_id, query))
    }

    /// Puts the time of the configuration in the place of a `CHANCTL HISTORY ON`.
    pub fn resolve_history_default(self, default: HistoryPolicy) -> Result<Self, DomainError> {
        match self.0 {
            CanonicalCommandData::Channel(ChannelCommand::HistoryDefault(channel_id)) => {
                if default == HistoryPolicy::Off {
                    return Err(DomainError::BadState);
                }
                Ok(Self::channel(ChannelCommand::History(channel_id, default)))
            }
            command => Ok(Self(command)),
        }
    }

    /// Which command it is.
    #[must_use]
    pub fn kind(&self) -> DomainCommandKind {
        match &self.0 {
            CanonicalCommandData::Nick(_) => DomainCommandKind::Nick,
            CanonicalCommandData::Join(_) | CanonicalCommandData::PartAll => {
                DomainCommandKind::Join
            }
            CanonicalCommandData::Part(_, _) => DomainCommandKind::Part,
            CanonicalCommandData::Mode(_) => DomainCommandKind::Mode,
            CanonicalCommandData::TopicQuery(_) | CanonicalCommandData::TopicSet(_, _) => {
                DomainCommandKind::Topic
            }
            CanonicalCommandData::Names(_) => DomainCommandKind::Names,
            CanonicalCommandData::List(_) => DomainCommandKind::List,
            CanonicalCommandData::Invite(_, _) => DomainCommandKind::Invite,
            CanonicalCommandData::Kick(_, _, _) => DomainCommandKind::Kick,
            CanonicalCommandData::Message(message) => match message.kind() {
                MessageKind::Privmsg => DomainCommandKind::Privmsg,
                MessageKind::Notice => DomainCommandKind::Notice,
                MessageKind::Tagmsg => DomainCommandKind::Tagmsg,
            },
            CanonicalCommandData::Information(query) => information_kind(*query),
            CanonicalCommandData::UserQuery(query) => user_query_kind(query),
            CanonicalCommandData::Presence(PresenceCommand::Away(_)) => DomainCommandKind::Away,
            CanonicalCommandData::Presence(_) => DomainCommandKind::Monitor,
            CanonicalCommandData::Setname(_) => DomainCommandKind::Setname,
            CanonicalCommandData::Account(_) => DomainCommandKind::Acct,
            CanonicalCommandData::AccountSettings => DomainCommandKind::AcctSettings,
            CanonicalCommandData::Channel(_) => DomainCommandKind::Chanctl,
            CanonicalCommandData::Chathistory(_, _) => DomainCommandKind::Chathistory,
        }
    }

    /// What the command says.
    #[must_use]
    pub fn view(&self) -> CanonicalCommandView<'_> {
        match &self.0 {
            CanonicalCommandData::Nick(nickname) => CanonicalCommandView::Nick(nickname),
            CanonicalCommandData::Join(targets) => CanonicalCommandView::Join(targets),
            CanonicalCommandData::Part(channels, reason) => {
                CanonicalCommandView::Part(channels, reason.as_ref())
            }
            CanonicalCommandData::PartAll => CanonicalCommandView::PartAll,
            CanonicalCommandData::Mode(command) => CanonicalCommandView::Mode(command),
            CanonicalCommandData::TopicQuery(channel) => CanonicalCommandView::TopicQuery(channel),
            CanonicalCommandData::TopicSet(channel, topic) => {
                CanonicalCommandView::TopicSet(channel, topic)
            }
            CanonicalCommandData::Names(channels) => CanonicalCommandView::Names(channels),
            CanonicalCommandData::List(channels) => CanonicalCommandView::List(channels),
            CanonicalCommandData::Invite(target, channel) => {
                CanonicalCommandView::Invite(target, channel)
            }
            CanonicalCommandData::Kick(channel, targets, reason) => {
                CanonicalCommandView::Kick(channel, targets, reason.as_ref())
            }
            CanonicalCommandData::Message(message) => CanonicalCommandView::Message(message),
            CanonicalCommandData::Information(query) => CanonicalCommandView::Information(*query),
            CanonicalCommandData::UserQuery(query) => CanonicalCommandView::UserQuery(query),
            CanonicalCommandData::Presence(command) => CanonicalCommandView::Presence(command),
            CanonicalCommandData::Setname(display_name) => {
                CanonicalCommandView::Setname(display_name)
            }
            CanonicalCommandData::AccountSettings => CanonicalCommandView::AccountSettings,
            CanonicalCommandData::Account(command) => CanonicalCommandView::Account(command),
            CanonicalCommandData::Channel(command) => CanonicalCommandView::Channel(*command),
            CanonicalCommandData::Chathistory(channel_id, count) => {
                CanonicalCommandView::Chathistory(*channel_id, *count)
            }
        }
    }

    pub(crate) const fn data(&self) -> &CanonicalCommandData {
        &self.0
    }

    pub(crate) fn into_data(self) -> CanonicalCommandData {
        self.0
    }

    pub(crate) const fn from_data(data: CanonicalCommandData) -> Self {
        Self(data)
    }
}

fn information_kind(query: InformationQuery) -> DomainCommandKind {
    match query {
        InformationQuery::Motd => DomainCommandKind::Motd,
        InformationQuery::Lusers => DomainCommandKind::Lusers,
        InformationQuery::Version => DomainCommandKind::Version,
        InformationQuery::Time => DomainCommandKind::Time,
        InformationQuery::Admin => DomainCommandKind::Admin,
        InformationQuery::Info => DomainCommandKind::Info,
        InformationQuery::Links => DomainCommandKind::Links,
    }
}

fn user_query_kind(query: &UserQuery) -> DomainCommandKind {
    match query {
        UserQuery::Who(_) => DomainCommandKind::Who,
        UserQuery::Whois(_) => DomainCommandKind::Whois,
        UserQuery::Whowas(_, _) => DomainCommandKind::Whowas,
        UserQuery::Ison(_) => DomainCommandKind::Ison,
        UserQuery::Userhost(_) => DomainCommandKind::Userhost,
    }
}

fn validate_optional_channel_targets(channels: &mut [ChannelName]) -> Result<(), DomainError> {
    if channels.len() > MAX_CHANNEL_TARGETS {
        return Err(DomainError::LimitExceeded);
    }
    validate_channel_target_names(channels.iter())?;
    channels.sort();
    Ok(())
}

fn validate_nickname_targets(
    targets: &mut [Nickname],
    minimum: usize,
    maximum: usize,
) -> Result<(), DomainError> {
    if targets.len() < minimum || targets.len() > maximum {
        return Err(DomainError::LimitExceeded);
    }
    if has_duplicate_nicknames(targets) {
        return Err(DomainError::DuplicateTarget);
    }
    targets.sort();
    Ok(())
}

fn validate_channel_target_names<'a>(
    mut names: impl Iterator<Item = &'a ChannelName> + Clone,
) -> Result<(), DomainError> {
    while let Some(name) = names.next() {
        if names.clone().any(|other| other == name) {
            return Err(DomainError::DuplicateTarget);
        }
    }
    Ok(())
}

fn refuse_repeated_modes(changes: &[ModeChange]) -> Result<(), DomainError> {
    for (index, change) in changes.iter().enumerate() {
        let Some(remaining) = changes.get(index + 1..) else {
            return Err(DomainError::InvariantViolation);
        };
        if remaining.iter().any(|other| same_mode(change, other)) {
            return Err(DomainError::InvalidArgument);
        }
    }
    Ok(())
}

/// Whether two changes set, or take away, the same mode or role. An entry of a list can be there
/// twice, because it does nothing the second time.
fn same_mode(left: &ModeChange, right: &ModeChange) -> bool {
    match (left, right) {
        (ModeChange::MemberLimit(left), ModeChange::MemberLimit(right)) => {
            left.is_some() == right.is_some()
        }
        (ModeChange::AddMask { .. } | ModeChange::RemoveMask { .. }, _) => false,
        _ => left == right,
    }
}

fn has_duplicate_nicknames(targets: &[Nickname]) -> bool {
    targets.iter().enumerate().any(|(index, target)| {
        targets
            .get(index + 1..)
            .is_some_and(|remaining| remaining.contains(target))
    })
}

/// A command, whose it is, and the state that it was made for.
pub struct CommandEnvelope {
    session_id: SessionId,
    user_id: UserId,
    expected_state_revision: Revision,
    command: CanonicalCommand,
}

impl CommandEnvelope {
    /// A command of a session. It counts only as long as the state has this revision.
    #[must_use]
    pub const fn new(
        session_id: SessionId,
        user_id: UserId,
        expected_state_revision: Revision,
        command: CanonicalCommand,
    ) -> Self {
        Self {
            session_id,
            user_id,
            expected_state_revision,
            command,
        }
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub(crate) const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub(crate) const fn expected_state_revision(&self) -> Revision {
        self.expected_state_revision
    }

    pub(crate) const fn command(&self) -> &CanonicalCommand {
        &self.command
    }

    pub(crate) fn into_command(self) -> CanonicalCommand {
        self.command
    }
}
