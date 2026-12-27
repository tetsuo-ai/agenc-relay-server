//! What a command costs of the rates that its sender has.

use agenc_relay_types::{AccountId, ChannelInstanceId, UserId};

use crate::command::{CanonicalCommandData, MessageTarget};
use crate::{CanonicalCommand, DomainCommandKind, DomainState};

/// What a command takes a token from.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RateBucket {
    /// All commands of a session.
    RegisteredCommand(UserId),
    /// The messages of a guest.
    GuestMessage(UserId),
    /// The messages of an account, from all of its sessions.
    AccountMessage(AccountId),
    /// The messages into a channel, from everybody.
    ChannelMessage(ChannelInstanceId),
    /// The questions of a session that are costly to answer.
    ExpensiveQuery(UserId),
}

/// What a command takes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateCharge {
    bucket: RateBucket,
    tokens: u64,
}

impl RateCharge {
    /// From where.
    #[must_use]
    pub const fn bucket(self) -> RateBucket {
        self.bucket
    }

    /// How much.
    #[must_use]
    pub const fn tokens(self) -> u64 {
        self.tokens
    }
}

fn rate_charge(bucket: RateBucket) -> RateCharge {
    RateCharge { bucket, tokens: 1 }
}

/// Whether a command is a question that is costly to answer. These have a rate of their own, and a
/// relay that is short of room refuses them first.
#[must_use]
pub const fn is_expensive_query(kind: DomainCommandKind) -> bool {
    matches!(
        kind,
        DomainCommandKind::Names
            | DomainCommandKind::List
            | DomainCommandKind::Who
            | DomainCommandKind::Whois
            | DomainCommandKind::Whowas
            | DomainCommandKind::AcctSettings
            | DomainCommandKind::Chathistory
    )
}

impl DomainState {
    /// What the runtime has to charge for a command.
    #[must_use]
    pub fn command_charges(&self, user_id: UserId, command: &CanonicalCommand) -> Vec<RateCharge> {
        let mut charges = Vec::new();
        charges.push(rate_charge(RateBucket::RegisteredCommand(user_id)));
        if let CanonicalCommandData::List(selected) = command.data() {
            charges.push(RateCharge {
                bucket: RateBucket::ExpensiveQuery(user_id),
                tokens: self.list_query_tokens(selected),
            });
        } else if is_expensive_query(command.kind()) {
            charges.push(rate_charge(RateBucket::ExpensiveQuery(user_id)));
        }
        if let CanonicalCommandData::Message(message) = command.data() {
            self.add_message_charges(user_id, message, &mut charges);
        }
        charges
    }

    fn add_message_charges(
        &self,
        user_id: UserId,
        message: &crate::MessageCommand,
        charges: &mut Vec<RateCharge>,
    ) {
        let Some(sender) = self.sessions.get(&user_id) else {
            return;
        };
        charges.push(rate_charge(match sender.account_id {
            Some(account_id) => RateBucket::AccountMessage(account_id),
            None => RateBucket::GuestMessage(user_id),
        }));
        for target in message.targets() {
            // Whoever may not speak in a channel cannot silence it by using up its messages, and
            // does not learn from an empty bucket that it exists.
            if let MessageTarget::Channel(name) = target
                && self.authorize_channel_message(sender, name).is_ok()
                && let Some(channel_id) = self.channel_names.get(name)
            {
                charges.push(rate_charge(RateBucket::ChannelMessage(*channel_id)));
            }
        }
    }
}
