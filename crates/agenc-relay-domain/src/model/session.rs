//! A session: somebody who is there now.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, BoundedUtf8, ChannelInstanceId, DeviceId, DisplayName, Generation, Nickname,
    PublicCloak, Revision, ServerId, SessionId, UserId, UtcSecond,
};

use super::account::Principal;

/// What somebody who is away has left for the others.
pub type AwayText = BoundedUtf8<0, 256>;

/// All explicit inputs needed to introduce one registered session.
pub struct SessionSeed {
    /// New accepted session identifier.
    pub session_id: SessionId,
    /// New per-connection user identifier.
    pub user_id: UserId,
    /// Server that owns the physical connection.
    pub home_server_id: ServerId,
    /// Account authority, absent for a guest.
    pub account_id: Option<AccountId>,
    /// Device that logged in, absent for a guest and after a login with the password.
    pub device: Option<DeviceId>,
    /// Account-session generation at the time of the login, zero for a guest.
    pub account_session_generation: Generation,
    /// Validated routing nickname.
    pub nickname: Nickname,
    /// Prepared presentation name.
    pub display_name: DisplayName,
    /// Independently random public cloak.
    pub public_cloak: PublicCloak,
    /// Explicit accepted UTC second.
    pub created_at_utc: UtcSecond,
    /// Initial state revision.
    pub revision: Revision,
}

/// Coordinator-owned logical session state.
///
/// A session belongs to a guest, an account or a device of an account from its
/// first to its last moment.
pub struct SessionState {
    pub(crate) session_id: SessionId,
    pub(crate) user_id: UserId,
    pub(crate) home_server_id: ServerId,
    pub(crate) account_id: Option<AccountId>,
    pub(crate) device: Option<DeviceId>,
    pub(crate) account_session_generation: Generation,
    pub(crate) nickname: Nickname,
    pub(crate) display_name: DisplayName,
    pub(crate) public_cloak: PublicCloak,
    pub(crate) away: Option<AwayText>,
    pub(crate) monitored_nicknames: BTreeSet<Nickname>,
    pub(crate) joined_channels: BTreeSet<ChannelInstanceId>,
    pub(crate) created_at_utc: UtcSecond,
    pub(crate) revision: Revision,
}

impl SessionState {
    pub(crate) fn from_seed(seed: SessionSeed) -> Self {
        Self {
            session_id: seed.session_id,
            user_id: seed.user_id,
            home_server_id: seed.home_server_id,
            account_id: seed.account_id,
            device: seed.device,
            account_session_generation: seed.account_session_generation,
            nickname: seed.nickname,
            display_name: seed.display_name,
            public_cloak: seed.public_cloak,
            away: None,
            monitored_nicknames: BTreeSet::new(),
            joined_channels: BTreeSet::new(),
            created_at_utc: seed.created_at_utc,
            revision: seed.revision,
        }
    }

    /// Returns this physical-session identity.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns this per-connection user identity.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// Returns the account of the session, absent for a guest.
    #[must_use]
    pub const fn account_id(&self) -> Option<AccountId> {
        self.account_id
    }

    /// Returns the device that logged in, absent for a guest and after a
    /// login with the password.
    #[must_use]
    pub const fn device(&self) -> Option<DeviceId> {
        self.device
    }

    /// Returns the edge or coordinator that owns the physical connection.
    #[must_use]
    pub const fn home_server_id(&self) -> ServerId {
        self.home_server_id
    }

    /// Returns the account-session generation captured at authentication.
    #[must_use]
    pub const fn account_session_generation(&self) -> Generation {
        self.account_session_generation
    }

    /// Borrows the routing nickname.
    #[must_use]
    pub const fn nickname(&self) -> &Nickname {
        &self.nickname
    }

    /// Returns the independently generated visible cloak.
    #[must_use]
    pub const fn public_cloak(&self) -> PublicCloak {
        self.public_cloak
    }

    /// Borrows the prepared presentation name.
    #[must_use]
    pub const fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    /// Borrows the optional per-session away value.
    #[must_use]
    pub const fn away(&self) -> Option<&AwayText> {
        self.away.as_ref()
    }

    /// Iterates monitored canonical nicknames in deterministic order.
    pub fn monitored_nicknames(&self) -> impl Iterator<Item = &Nickname> {
        self.monitored_nicknames.iter()
    }

    /// Iterates joined immutable channel identities in canonical order.
    pub fn joined_channels(&self) -> impl Iterator<Item = ChannelInstanceId> + '_ {
        self.joined_channels.iter().copied()
    }

    /// Returns the current session revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the accepted UTC creation second.
    #[must_use]
    pub const fn created_at_utc(&self) -> UtcSecond {
        self.created_at_utc
    }

    /// Returns a principal that does not confuse account and guest authority.
    #[must_use]
    pub const fn principal(&self) -> Principal {
        match self.account_id {
            Some(account_id) => Principal::Account(account_id),
            None => Principal::Guest(self.user_id),
        }
    }
}
