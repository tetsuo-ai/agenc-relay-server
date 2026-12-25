//! What `SHOW` is asked for.

use agenc_relay_types::{AccountId, ChannelInstanceId, ChannelName, Nickname};

use crate::AdminError;

/// The user, account or channel that an operator wants to know more about.
///
/// The other commands take the IDs that the answer to `SHOW` contains.
#[derive(Clone, Eq, PartialEq)]
pub enum ShowTarget {
    /// `USER <nickname>`: whoever uses the nickname, or the account that has reserved it.
    User(Nickname),
    /// `ACCOUNT <account>`: an account with its sessions.
    Account(AccountId),
    /// `CHANNEL <name>`: the channel that has the name now.
    NamedChannel(ChannelName),
    /// `CHANNEL <channel>`: the channel with this ID.
    Channel(ChannelInstanceId),
}

impl ShowTarget {
    /// Reads the two words that follow `SHOW`.
    pub(crate) fn parse(kind: &str, value: &str) -> Result<Self, AdminError> {
        let target = match kind {
            "USER" => Nickname::parse(value).map(Self::User),
            "ACCOUNT" => AccountId::parse(value).map(Self::Account),
            // No ID starts with this.
            "CHANNEL" if value.starts_with('#') => {
                ChannelName::parse(value).map(Self::NamedChannel)
            }
            "CHANNEL" => ChannelInstanceId::parse(value).map(Self::Channel),
            _ => return Err(AdminError::Command),
        };
        target.map_err(|_| AdminError::Argument)
    }

    /// Writes the two words.
    pub(crate) fn to_text(&self) -> String {
        match self {
            Self::User(nickname) => format!("USER {}", nickname.presentation()),
            Self::Account(account) => format!("ACCOUNT {}", account.to_text()),
            Self::NamedChannel(name) => format!("CHANNEL {}", name.presentation()),
            Self::Channel(channel) => format!("CHANNEL {}", channel.to_base64url()),
        }
    }
}
