//! How much of everything there can be, and the lower limits that an operator sets.

use super::DomainState;
use crate::DomainError;

/// Maximum live sessions of one account that are not sessions of its devices.
pub const MAX_SESSIONS_PER_ACCOUNT: usize = 32;

/// Maximum live channel memberships.
pub const MAX_MEMBERS_PER_CHANNEL: usize = 65_535;

/// Maximum channels joined by one session.
pub const MAX_CHANNELS_PER_SESSION: usize = 256;

/// Maximum persistent role grants in one channel.
pub const MAX_ROLE_GRANTS_PER_CHANNEL: usize = 65_535;

/// Maximum entries in each typed channel mask list.
pub const MAX_MASK_ENTRIES_PER_LIST: usize = 100;

/// Maximum pending invitations in one channel.
pub const MAX_INVITES_PER_CHANNEL: usize = 4_096;

/// Maximum pending invitations naming one principal across all channels.
pub(crate) const MAX_INVITES_PER_PRINCIPAL: usize = 256;

/// Maximum contacts stored by one account.
pub const MAX_CONTACTS_PER_ACCOUNT: usize = 1_000;

/// Maximum reserved nicknames stored by one account.
pub const MAX_RESERVED_NICKNAMES: usize = 5;

/// Maximum monitored nicknames stored by one live session.
pub const MAX_MONITORED_NICKNAMES: usize = 100;

/// Maximum pending invitations across the network.
pub(crate) const MAX_INVITES_NETWORK_WIDE: usize = 1_000_000;

/// Maximum channels of the network.
pub const MAX_CHANNELS: usize = 1_000_000;

/// The limits that an operator sets, before their check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalLimitValues {
    /// Live sessions of one account that are not sessions of its devices.
    pub sessions_per_account: usize,
    /// Channels joined by one session.
    pub channels_per_session: usize,
    /// Live members in one channel.
    pub members_per_channel: usize,
    /// Channels of the network.
    pub channels: usize,
    /// Pending invitations in one channel.
    pub invites_per_channel: usize,
    /// Pending invitations naming one principal.
    pub invites_per_principal: usize,
    /// Pending invitations across the network.
    pub invites_global: usize,
    /// Contacts stored by one account.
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

    /// Returns the values.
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

    /// Returns the limits in effect.
    #[must_use]
    pub const fn operational_limits(&self) -> OperationalLimits {
        self.operational_limits
    }
}
