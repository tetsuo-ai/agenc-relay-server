//! What a conversation is and who may take part in it (section 6.2).
//!
//! The policy is part of the group context, so all members agree on it and only a commit changes
//! it.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{AccountId, ChannelName, NetworkId};
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSerialize, TlsSize};

use crate::encoding::{EncodingError, List, OpaqueList, Text, Version, ascending, opaque};
use crate::identity::Principal;
use crate::limits::{MAX_BANNED, MAX_CHANNEL_NAME_BYTES, MAX_PARTICIPANTS, MAX_TOPIC_BYTES};

/// How a person enters a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum JoinRule {
    /// Only participants.
    Invited = 1,
    /// Every account that is not banned.
    Open = 2,
}

/// Who may post in a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum PostingRule {
    /// Every member.
    Members = 1,
    /// Only admins.
    Admins = 2,
}

/// Whether the relay lists a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Visibility {
    /// Not listed.
    Unlisted = 0,
    /// Listed.
    Listed = 1,
}

/// The role of a participant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Role {
    /// Takes part.
    Member = 1,
    /// Takes part and changes the policy.
    Admin = 2,
}

/// A person whom the policy of a channel names.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Participant {
    /// The person.
    pub principal: Principal,
    /// The person's role.
    pub role: Role,
}

/// The two people of a direct conversation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Direct {
    /// The person with the lower account ID.
    pub low: Principal,
    /// The person with the higher account ID.
    pub high: Principal,
}

/// The policy of a channel.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Channel {
    /// The canonical name with the `#`.
    #[tls_codec(with = "Text::<0, MAX_CHANNEL_NAME_BYTES>")]
    pub name: String,
    /// The topic. Clients treat it as untrusted text.
    #[tls_codec(with = "Text::<0, MAX_TOPIC_BYTES>")]
    pub topic: String,
    /// How a person enters.
    pub join: JoinRule,
    /// Who may post.
    pub posting: PostingRule,
    /// Whether the relay lists the channel.
    pub visibility: Visibility,
    /// The participants, sorted by account.
    #[tls_codec(with = "List::<0, MAX_PARTICIPANTS>")]
    pub participants: Vec<Participant>,
    /// The banned accounts, sorted.
    #[tls_codec(with = "OpaqueList::<0, MAX_BANNED>")]
    pub banned: Vec<AccountId>,
}

/// The two kinds of a conversation.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Kind {
    /// A conversation of two people.
    #[tls_codec(discriminant = 1)]
    Direct(Direct),
    /// A conversation with a name.
    #[tls_codec(discriminant = 2)]
    Channel(Channel),
}

/// The policy of a conversation.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ConversationPolicy {
    version: Version<1>,
    /// The network to which the conversation belongs.
    #[tls_codec(with = "opaque")]
    pub network: NetworkId,
    /// What the conversation is.
    pub kind: Kind,
}

impl ConversationPolicy {
    /// The policy of a direct conversation. The two people may be given in any order.
    #[must_use]
    pub fn direct(network: NetworkId, one: Principal, other: Principal) -> Self {
        Self {
            version: Version,
            network,
            kind: Kind::Direct(Direct {
                low: one.min(other),
                high: one.max(other),
            }),
        }
    }

    /// The policy of a channel. Participants and banned accounts may be given in any order.
    #[must_use]
    pub fn channel(network: NetworkId, mut channel: Channel) -> Self {
        channel
            .participants
            .sort_unstable_by_key(|participant| participant.principal);
        channel.banned.sort_unstable();
        Self {
            version: Version,
            network,
            kind: Kind::Channel(channel),
        }
    }

    /// Reads and validates a policy.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        let policy = Self::tls_deserialize_exact(bytes).map_err(EncodingError::from)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validates and writes a policy.
    pub fn encode(&self) -> Result<Vec<u8>, PolicyError> {
        let bytes = self.tls_serialize_detached().map_err(EncodingError::from)?;
        self.validate()?;
        Ok(bytes)
    }

    /// Checks what the encoding alone does not ensure.
    pub(crate) fn validate(&self) -> Result<(), PolicyError> {
        match &self.kind {
            Kind::Direct(direct) if direct.low.account < direct.high.account => Ok(()),
            Kind::Direct(_) => Err(PolicyError::Accounts),
            Kind::Channel(channel) => channel.validate(),
        }
    }

    /// Whether a device of this principal may be in the group.
    #[must_use]
    pub fn admits(&self, principal: &Principal) -> bool {
        match (self.named(principal.account), &self.kind) {
            (Some(named), _) => named == *principal,
            (None, Kind::Direct(_)) => false,
            (None, Kind::Channel(channel)) => {
                channel.join == JoinRule::Open
                    && channel.banned.binary_search(&principal.account).is_err()
            }
        }
    }

    /// The principal with which the policy names an account, if it does.
    #[must_use]
    pub fn named(&self, account: AccountId) -> Option<Principal> {
        match &self.kind {
            Kind::Direct(direct) => [direct.low, direct.high]
                .into_iter()
                .find(|principal| principal.account == account),
            Kind::Channel(channel) => channel.participant(account).map(|found| found.principal),
        }
    }

    /// Everybody whom the policy names, in ascending order.
    #[must_use]
    pub fn principals(&self) -> Vec<Principal> {
        match &self.kind {
            Kind::Direct(direct) => vec![direct.low, direct.high],
            Kind::Channel(channel) => channel
                .participants
                .iter()
                .map(|participant| participant.principal)
                .collect(),
        }
    }

    /// Whether this principal is an admin. A direct conversation has none.
    #[must_use]
    pub fn is_admin(&self, principal: &Principal) -> bool {
        match &self.kind {
            Kind::Direct(_) => false,
            Kind::Channel(channel) => channel
                .participant(principal.account)
                .is_some_and(|found| found.principal == *principal && found.role == Role::Admin),
        }
    }

    /// Whether this principal may post.
    #[must_use]
    pub fn may_post(&self, principal: &Principal) -> bool {
        match &self.kind {
            Kind::Channel(channel) if channel.posting == PostingRule::Admins => {
                self.is_admin(principal)
            }
            _ => self.admits(principal),
        }
    }

    /// Whether the conversation can go on although root keys have changed: both people of a direct
    /// conversation, or an admin of a channel, still have the root key that the policy names.
    /// Otherwise it has to be replaced (section 6.9). `is_current` says whether a principal has the
    /// root key that its account has now.
    #[must_use]
    pub fn can_go_on(&self, mut is_current: impl FnMut(&Principal) -> bool) -> bool {
        match &self.kind {
            Kind::Direct(direct) => is_current(&direct.low) && is_current(&direct.high),
            Kind::Channel(channel) => channel
                .admins()
                .any(|participant| is_current(&participant.principal)),
        }
    }

    /// Whether this account may replace the conversation when it cannot go on (section 6.9):
    /// either account of a direct conversation, or an admin of a channel. The root key does not
    /// count, because a new one can be the reason.
    #[must_use]
    pub fn may_be_replaced_by(&self, account: AccountId) -> bool {
        match &self.kind {
            Kind::Direct(_) => self.named(account).is_some(),
            Kind::Channel(channel) => channel
                .admins()
                .any(|participant| participant.principal.account == account),
        }
    }

    /// Whether an admin may put `next` in the place of this policy. The network and the name of a
    /// channel stay, and nothing about a direct conversation changes.
    #[must_use]
    pub fn may_become(&self, next: &Self) -> bool {
        match (&self.kind, &next.kind) {
            (Kind::Channel(old), Kind::Channel(new)) => {
                self.network == next.network && old.name == new.name
            }
            _ => self == next,
        }
    }
}

impl Channel {
    /// The participant with this account.
    #[must_use]
    pub fn participant(&self, account: AccountId) -> Option<&Participant> {
        self.participants
            .binary_search_by_key(&account, |participant| participant.principal.account)
            .ok()
            .and_then(|index| self.participants.get(index))
    }

    fn admins(&self) -> impl Iterator<Item = &Participant> {
        self.participants
            .iter()
            .filter(|participant| participant.role == Role::Admin)
    }

    fn validate(&self) -> Result<(), PolicyError> {
        let canonical =
            ChannelName::parse(&self.name).is_ok_and(|name| name.canonical() == self.name);
        if !canonical {
            return Err(PolicyError::Name);
        }
        let is_sorted = ascending(&self.participants, |participant| {
            participant.principal.account
        });
        if !is_sorted || self.admins().next().is_none() {
            return Err(PolicyError::Participants);
        }
        if !ascending(&self.banned, |account| *account)
            || self
                .banned
                .iter()
                .any(|account| self.participant(*account).is_some())
        {
            return Err(PolicyError::Banned);
        }
        Ok(())
    }
}

/// Why a policy is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// The bytes are not a policy, or a text or a list is too long.
    Encoding(EncodingError),
    /// A direct conversation needs two different accounts in ascending order.
    Accounts,
    /// The name is not the canonical name of a network-wide channel.
    Name,
    /// The participants are not sorted, not unique or without an admin.
    Participants,
    /// The banned accounts are not sorted, not unique or among the participants.
    Banned,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Encoding(error) => return error.fmt(formatter),
            Self::Accounts => "the two accounts are equal or not sorted",
            Self::Name => "invalid channel name",
            Self::Participants => "invalid list of participants",
            Self::Banned => "invalid list of banned accounts",
        })
    }
}

impl Error for PolicyError {}

impl From<EncodingError> for PolicyError {
    fn from(error: EncodingError) -> Self {
        Self::Encoding(error)
    }
}
