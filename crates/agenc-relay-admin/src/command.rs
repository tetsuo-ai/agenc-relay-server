//! The commands that an operator can give.

use agenc_relay_types::{
    AccountId, AdminPermission, BoundedUtf8, ChannelInstanceId, ChannelName, ControlPolicy,
    ServerId, UserId, ValidationError,
};

use crate::{AdminError, ShowTarget, StatsSelector};

/// Most bytes of the reason that an operator gives.
pub const MAX_ADMIN_REASON_BYTES: usize = 512;
/// Longest suspension: 365 days.
const MAX_SUSPENSION_SECONDS: u64 = 31_536_000;
/// Longest suspension that needs no confirmation: 30 days.
const UNCONFIRMED_SUSPENSION_SECONDS: u64 = 2_592_000;

/// Why an operator gives a command: text without control characters.
pub type Reason = BoundedUtf8<1, MAX_ADMIN_REASON_BYTES>;

/// Length of a suspension, one second to 365 days.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuspensionSeconds(u64);

impl SuspensionSeconds {
    /// Checks the length.
    pub const fn new(seconds: u64) -> Result<Self, AdminError> {
        if seconds == 0 || seconds > MAX_SUSPENSION_SECONDS {
            return Err(AdminError::Argument);
        }
        Ok(Self(seconds))
    }

    /// The seconds.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A range of audit sequence numbers. Both ends belong to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditRange {
    from: u64,
    to: u64,
}

impl AuditRange {
    /// Checks that the range does not end before it starts.
    pub const fn new(from: u64, to: u64) -> Result<Self, AdminError> {
        if from > to {
            return Err(AdminError::Argument);
        }
        Ok(Self { from, to })
    }

    /// The first number.
    #[must_use]
    pub const fn from(self) -> u64 {
        self.from
    }

    /// The last number.
    #[must_use]
    pub const fn to(self) -> u64 {
        self.to
    }

    /// Whether the number lies in the range.
    #[must_use]
    pub const fn contains(self, sequence: u64) -> bool {
        self.from <= sequence && sequence <= self.to
    }
}

/// One command.
///
/// It holds what the operator typed, so it cannot be formatted for a log.
///
/// ```compile_fail
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<agenc_relay_admin::AdminCommand>();
/// ```
#[derive(Eq, PartialEq)]
pub enum AdminCommand {
    /// `PING`: shows that the session is alive.
    Ping,
    /// `MOTD`: shows the message of the day.
    Motd,
    /// `VERSION`: shows the version of the relay.
    Version,
    /// `TIME`: shows the clock of the relay.
    Time,
    /// `INFO`: shows whether the relay is healthy.
    Info,
    /// `LINKS`: shows the links of the relay.
    Links,
    /// `STATS <selector>`: shows one group of figures.
    Stats(StatsSelector),
    /// `SHOW USER <nickname>`, `SHOW ACCOUNT <account>` or `SHOW CHANNEL <name or ID>`: shows a
    /// user, an account or a channel with the IDs that other commands take.
    Show(ShowTarget),
    /// `REHASH :<reason>`: reads the configuration again.
    Rehash(Reason),
    /// `KILL <user> :<reason>`: ends the session of a user.
    Kill {
        /// The session.
        user: UserId,
        /// Why.
        reason: Reason,
    },
    /// `ACCOUNT SUSPEND <account> <seconds> :<reason>`: locks an account for some time.
    AccountSuspend {
        /// The account.
        account: AccountId,
        /// For how long.
        seconds: SuspensionSeconds,
        /// Why.
        reason: Reason,
    },
    /// `ACCOUNT RESTORE <account> :<reason>`: ends a suspension.
    AccountRestore {
        /// The account.
        account: AccountId,
        /// Why.
        reason: Reason,
    },
    /// `CHANNEL QUARANTINE <channel> :<reason>`: closes a channel.
    ChannelQuarantine {
        /// The channel.
        channel: ChannelInstanceId,
        /// Why.
        reason: Reason,
    },
    /// `CHANNEL HISTORY PURGE <channel> :<reason>`: deletes the stored messages of a channel.
    ChannelHistoryPurge {
        /// The channel.
        channel: ChannelInstanceId,
        /// Why.
        reason: Reason,
    },
    /// `CHANNEL CLOSE <name> :<reason>`: ends an encrypted channel and deletes everything that the
    /// relay has of it.
    ChannelClose {
        /// The name of the channel.
        name: ChannelName,
        /// Why.
        reason: Reason,
    },
    /// `CONNECT <server> :<reason>`: links a configured relay.
    Connect {
        /// The other relay.
        server: ServerId,
        /// Why.
        reason: Reason,
    },
    /// `SQUIT <server> :<reason>`: ends the link to a relay.
    Squit {
        /// The other relay.
        server: ServerId,
        /// Why.
        reason: Reason,
    },
    /// `PEER QUARANTINE <server> :<reason>`: locks a relay out.
    PeerQuarantine {
        /// The other relay.
        server: ServerId,
        /// Why.
        reason: Reason,
    },
    /// `PEER RESTORE <server> :<reason>`: lets it in again.
    PeerRestore {
        /// The other relay.
        server: ServerId,
        /// Why.
        reason: Reason,
    },
    /// `BACKUP CREATE :<reason>`: writes a backup.
    BackupCreate(Reason),
    /// `AUDIT EXPORT <from> <to>`: shows a part of the audit log.
    AuditExport(AuditRange),
    /// `RESTART :<reason>`: restarts the relay.
    Restart(Reason),
    /// `DIE :<reason>`: stops the relay.
    Die(Reason),
}

impl AdminCommand {
    /// Reads a command as an operator types it.
    ///
    /// Several spaces count as one, the case of the command words does not matter, and the colon
    /// before the reason may be left out.
    pub fn parse(text: &str) -> Result<Self, AdminError> {
        let mut words = Words(text);
        let command = match words.keyword().as_str() {
            "PING" => Self::Ping,
            "MOTD" => Self::Motd,
            "VERSION" => Self::Version,
            "TIME" => Self::Time,
            "INFO" => Self::Info,
            "LINKS" => Self::Links,
            "STATS" => Self::Stats(StatsSelector::parse(&words.keyword())?),
            "SHOW" => Self::Show(ShowTarget::parse(&words.keyword(), words.word())?),
            "REHASH" => Self::Rehash(words.reason()?),
            "KILL" => Self::Kill {
                user: words.value(UserId::parse)?,
                reason: words.reason()?,
            },
            "ACCOUNT" => match words.keyword().as_str() {
                "SUSPEND" => Self::AccountSuspend {
                    account: words.value(AccountId::parse)?,
                    seconds: SuspensionSeconds::new(words.number()?)?,
                    reason: words.reason()?,
                },
                "RESTORE" => Self::AccountRestore {
                    account: words.value(AccountId::parse)?,
                    reason: words.reason()?,
                },
                _ => return Err(AdminError::Command),
            },
            "CHANNEL" => match words.keyword().as_str() {
                "QUARANTINE" => Self::ChannelQuarantine {
                    channel: words.value(ChannelInstanceId::parse)?,
                    reason: words.reason()?,
                },
                "HISTORY" if words.keyword() == "PURGE" => Self::ChannelHistoryPurge {
                    channel: words.value(ChannelInstanceId::parse)?,
                    reason: words.reason()?,
                },
                "CLOSE" => Self::ChannelClose {
                    name: words.value(ChannelName::parse)?,
                    reason: words.reason()?,
                },
                _ => return Err(AdminError::Command),
            },
            "CONNECT" => Self::Connect {
                server: words.value(ServerId::parse)?,
                reason: words.reason()?,
            },
            "SQUIT" => Self::Squit {
                server: words.value(ServerId::parse)?,
                reason: words.reason()?,
            },
            "PEER" => match words.keyword().as_str() {
                "QUARANTINE" => Self::PeerQuarantine {
                    server: words.value(ServerId::parse)?,
                    reason: words.reason()?,
                },
                "RESTORE" => Self::PeerRestore {
                    server: words.value(ServerId::parse)?,
                    reason: words.reason()?,
                },
                _ => return Err(AdminError::Command),
            },
            "BACKUP" if words.keyword() == "CREATE" => Self::BackupCreate(words.reason()?),
            "AUDIT" if words.keyword() == "EXPORT" => {
                Self::AuditExport(AuditRange::new(words.number()?, words.number()?)?)
            }
            "RESTART" => Self::Restart(words.reason()?),
            "DIE" => Self::Die(words.reason()?),
            _ => return Err(AdminError::Command),
        };
        words.finish()?;
        Ok(command)
    }

    /// Reads a command in the one form that is signed, sent and recorded: the form that
    /// [`Self::to_text`] writes.
    pub fn parse_exact(text: &str) -> Result<Self, AdminError> {
        let command = Self::parse(text)?;
        if command.to_text() == text {
            Ok(command)
        } else {
            Err(AdminError::Line)
        }
    }

    /// Writes the one form in which the command is signed, sent and recorded.
    #[must_use]
    pub fn to_text(&self) -> String {
        match self {
            Self::Ping | Self::Motd | Self::Version | Self::Time | Self::Info | Self::Links => {
                self.verb().to_owned()
            }
            Self::Stats(selector) => format!("STATS {}", selector.as_str()),
            Self::Show(target) => format!("SHOW {}", target.to_text()),
            Self::Rehash(reason) => format!("REHASH :{}", reason.as_str()),
            Self::Kill { user, reason } => {
                format!("KILL {} :{}", user.to_base64url(), reason.as_str())
            }
            Self::AccountSuspend {
                account,
                seconds,
                reason,
            } => format!(
                "ACCOUNT SUSPEND {} {} :{}",
                account.to_text(),
                seconds.get(),
                reason.as_str()
            ),
            Self::AccountRestore { account, reason } => {
                format!("ACCOUNT RESTORE {} :{}", account.to_text(), reason.as_str())
            }
            Self::ChannelQuarantine { channel, reason } => format!(
                "CHANNEL QUARANTINE {} :{}",
                channel.to_base64url(),
                reason.as_str()
            ),
            Self::ChannelHistoryPurge { channel, reason } => format!(
                "CHANNEL HISTORY PURGE {} :{}",
                channel.to_base64url(),
                reason.as_str()
            ),
            Self::ChannelClose { name, reason } => {
                format!("CHANNEL CLOSE {} :{}", name.presentation(), reason.as_str())
            }
            Self::Connect { server, reason } => {
                format!("CONNECT {} :{}", server.to_base64url(), reason.as_str())
            }
            Self::Squit { server, reason } => {
                format!("SQUIT {} :{}", server.to_base64url(), reason.as_str())
            }
            Self::PeerQuarantine { server, reason } => format!(
                "PEER QUARANTINE {} :{}",
                server.to_base64url(),
                reason.as_str()
            ),
            Self::PeerRestore { server, reason } => {
                format!(
                    "PEER RESTORE {} :{}",
                    server.to_base64url(),
                    reason.as_str()
                )
            }
            Self::BackupCreate(reason) => format!("BACKUP CREATE :{}", reason.as_str()),
            Self::AuditExport(range) => format!("AUDIT EXPORT {} {}", range.from(), range.to()),
            Self::Restart(reason) => format!("RESTART :{}", reason.as_str()),
            Self::Die(reason) => format!("DIE :{}", reason.as_str()),
        }
    }

    /// The first word of the command. Every line of the answer names it.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::Ping => "PING",
            Self::Motd => "MOTD",
            Self::Version => "VERSION",
            Self::Time => "TIME",
            Self::Info => "INFO",
            Self::Links => "LINKS",
            Self::Stats(_) => "STATS",
            Self::Show(_) => "SHOW",
            Self::Rehash(_) => "REHASH",
            Self::Kill { .. } => "KILL",
            Self::AccountSuspend { .. } | Self::AccountRestore { .. } => "ACCOUNT",
            Self::ChannelQuarantine { .. }
            | Self::ChannelHistoryPurge { .. }
            | Self::ChannelClose { .. } => "CHANNEL",
            Self::Connect { .. } => "CONNECT",
            Self::Squit { .. } => "SQUIT",
            Self::PeerQuarantine { .. } | Self::PeerRestore { .. } => "PEER",
            Self::BackupCreate(_) => "BACKUP",
            Self::AuditExport(_) => "AUDIT",
            Self::Restart(_) => "RESTART",
            Self::Die(_) => "DIE",
        }
    }

    /// The permission that the operator needs. Every operator may give the other commands.
    #[must_use]
    pub const fn required_permission(&self) -> Option<AdminPermission> {
        match self {
            Self::Ping | Self::Motd | Self::Version | Self::Time | Self::Info | Self::Links => None,
            Self::Stats(_) | Self::Show(_) => Some(AdminPermission::Observe),
            Self::Rehash(_) => Some(AdminPermission::Configure),
            Self::Kill { .. } => Some(AdminPermission::Sessions),
            Self::AccountSuspend { .. } | Self::AccountRestore { .. } => {
                Some(AdminPermission::Accounts)
            }
            Self::ChannelQuarantine { .. }
            | Self::ChannelHistoryPurge { .. }
            | Self::ChannelClose { .. } => Some(AdminPermission::Channels),
            Self::Connect { .. }
            | Self::Squit { .. }
            | Self::PeerQuarantine { .. }
            | Self::PeerRestore { .. } => Some(AdminPermission::Federation),
            Self::BackupCreate(_) => Some(AdminPermission::Backup),
            Self::AuditExport(_) => Some(AdminPermission::Audit),
            Self::Restart(_) | Self::Die(_) => Some(AdminPermission::Process),
        }
    }

    /// Whether the relay asks back before it carries the command out.
    #[must_use]
    pub const fn needs_confirmation(&self) -> bool {
        match self {
            Self::Die(_)
            | Self::Restart(_)
            | Self::PeerQuarantine { .. }
            | Self::PeerRestore { .. }
            | Self::ChannelHistoryPurge { .. }
            | Self::ChannelClose { .. } => true,
            Self::AccountSuspend { seconds, .. } => seconds.get() > UNCONFIRMED_SUSPENSION_SECONDS,
            _ => false,
        }
    }
}

/// Reads a decimal number in its one form: no sign and no leading zero.
pub(crate) fn parse_number(text: &str) -> Option<u64> {
    text.parse()
        .ok()
        .filter(|value: &u64| value.to_string() == text)
}

/// The part of a command that is not read yet.
struct Words<'a>(&'a str);

impl<'a> Words<'a> {
    /// The next word, or nothing at the end.
    fn word(&mut self) -> &'a str {
        let text = self.0.trim_start_matches(' ');
        let (word, rest) = text.split_once(' ').unwrap_or((text, ""));
        self.0 = rest;
        word
    }

    /// The next word of the command itself, in upper case.
    fn keyword(&mut self) -> String {
        self.word().to_ascii_uppercase()
    }

    fn value<T>(
        &mut self,
        parse: impl FnOnce(&str) -> Result<T, ValidationError>,
    ) -> Result<T, AdminError> {
        parse(self.word()).map_err(|_| AdminError::Argument)
    }

    fn number(&mut self) -> Result<u64, AdminError> {
        parse_number(self.word()).ok_or(AdminError::Argument)
    }

    /// Everything that is left, without the colon that marks it.
    fn reason(&mut self) -> Result<Reason, AdminError> {
        let text = std::mem::take(&mut self.0).trim_matches(' ');
        let text = text.strip_prefix(':').unwrap_or(text).trim_matches(' ');
        Reason::try_from_str(text, ControlPolicy::RejectAll).map_err(|_| AdminError::Argument)
    }

    fn finish(&mut self) -> Result<(), AdminError> {
        if self.word().is_empty() {
            Ok(())
        } else {
            Err(AdminError::Argument)
        }
    }
}

#[cfg(test)]
mod tests;
