//! How much of everything there can be, and the lower limits that an operator sets.

use super::DomainState;
use crate::DomainError;

/// Sessions of an account that are not sessions of its devices.
pub const MAX_SESSIONS_PER_ACCOUNT: usize = 32;

/// Members of a channel.
pub const MAX_MEMBERS_PER_CHANNEL: usize = 65_535;

/// Channels that a session is in.
pub const MAX_CHANNELS_PER_SESSION: usize = 256;

/// Accounts with a role in a registered channel.
pub const MAX_ROLE_GRANTS_PER_CHANNEL: usize = 65_535;

/// Entries in each list of masks of a channel.
pub const MAX_MASK_ENTRIES_PER_LIST: usize = 100;

/// Invitations into a channel.
pub const MAX_INVITES_PER_CHANNEL: usize = 4_096;

/// Invitations of one person or account into all channels.
const MAX_INVITES_PER_PRINCIPAL: usize = 256;

/// Contacts of an account.
pub const MAX_CONTACTS_PER_ACCOUNT: usize = 1_000;

/// Nicknames that an account reserves.
pub const MAX_RESERVED_NICKNAMES: usize = 5;

/// Nicknames that a session watches.
pub const MAX_MONITORED_NICKNAMES: usize = 100;

/// Invitations in the network.
const MAX_INVITES_NETWORK_WIDE: usize = 1_000_000;

/// Channels of the network.
pub const MAX_CHANNELS: usize = 1_000_000;

/// The limits that an operator sets, before their check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalLimitValues {
    /// Sessions of an account that are not sessions of its devices.
    pub sessions_per_account: usize,
    /// Channels that a session is in.
    pub channels_per_session: usize,
    /// Members of a channel.
    pub members_per_channel: usize,
    /// Channels of the network.
    pub channels: usize,
    /// Invitations into a channel.
    pub invites_per_channel: usize,
    /// Invitations of one person or account into all channels.
    pub invites_per_principal: usize,
    /// Invitations in the network.
    pub invites_global: usize,
    /// Contacts of an account.
    pub contacts_per_account: usize,
}

/// The limits that an operator sets.
///
/// None is above the highest value that there can be. What there is already may be more than a
/// limit allows: it stays, and only something new is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalLimits {
    values: OperationalLimitValues,
}

impl OperationalLimits {
    /// The highest values that there can be. They count until others are set.
    pub const HARD_MAX: Self = Self {
        values: OperationalLimitValues {
            sessions_per_account: MAX_SESSIONS_PER_ACCOUNT,
            channels_per_session: MAX_CHANNELS_PER_SESSION,
            members_per_channel: MAX_MEMBERS_PER_CHANNEL,
            channels: MAX_CHANNELS,
            invites_per_channel: MAX_INVITES_PER_CHANNEL,
            invites_per_principal: MAX_INVITES_PER_PRINCIPAL,
            invites_global: MAX_INVITES_NETWORK_WIDE,
            contacts_per_account: MAX_CONTACTS_PER_ACCOUNT,
        },
    };

    /// Checks that no limit is zero or above the highest value that there can be.
    pub fn new(values: OperationalLimitValues) -> Result<Self, DomainError> {
        let pairs = [
            (values.sessions_per_account, MAX_SESSIONS_PER_ACCOUNT),
            (values.channels_per_session, MAX_CHANNELS_PER_SESSION),
            (values.members_per_channel, MAX_MEMBERS_PER_CHANNEL),
            (values.channels, MAX_CHANNELS),
            (values.invites_per_channel, MAX_INVITES_PER_CHANNEL),
            (values.invites_per_principal, MAX_INVITES_PER_PRINCIPAL),
            (values.invites_global, MAX_INVITES_NETWORK_WIDE),
            (values.contacts_per_account, MAX_CONTACTS_PER_ACCOUNT),
        ];
        if pairs
            .into_iter()
            .any(|(value, hard_maximum)| value == 0 || value > hard_maximum)
        {
            return Err(DomainError::InvalidArgument);
        }
        Ok(Self { values })
    }

    /// The limits, each by itself.
    #[must_use]
    pub const fn values(self) -> OperationalLimitValues {
        self.values
    }

    pub(crate) const fn sessions_per_account(self) -> usize {
        self.values.sessions_per_account
    }

    pub(crate) const fn channels_per_session(self) -> usize {
        self.values.channels_per_session
    }

    pub(crate) const fn members_per_channel(self) -> usize {
        self.values.members_per_channel
    }

    pub(crate) const fn channels(self) -> usize {
        self.values.channels
    }

    pub(crate) const fn invites_per_channel(self) -> usize {
        self.values.invites_per_channel
    }

    pub(crate) const fn invites_per_principal(self) -> usize {
        self.values.invites_per_principal
    }

    pub(crate) const fn invites_global(self) -> usize {
        self.values.invites_global
    }

    pub(crate) const fn contacts_per_account(self) -> usize {
        self.values.contacts_per_account
    }
}

impl DomainState {
    /// Sets the limits for all decisions from now on.
    pub fn set_operational_limits(&mut self, limits: OperationalLimits) {
        self.operational_limits = limits;
    }

    /// The limits that count now.
    #[must_use]
    pub const fn operational_limits(&self) -> OperationalLimits {
        self.operational_limits
    }
}
