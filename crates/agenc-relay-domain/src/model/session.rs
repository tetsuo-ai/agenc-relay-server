//! A session: somebody who is there now.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, BoundedUtf8, ChannelInstanceId, DeviceId, DisplayName, Generation, Nickname,
    PublicCloak, Revision, ServerId, SessionId, UserId, UtcSecond,
};

use super::account::Principal;

/// What somebody who is away has left for the others.
pub type AwayText = BoundedUtf8<0, 256>;

/// What a new session begins with.
pub struct SessionSeed {
    /// The ID of the session.
    pub session_id: SessionId,
    /// The ID of the person, as long as this session lasts.
    pub user_id: UserId,
    /// The relay that holds the connection.
    pub home_server_id: ServerId,
    /// The account, unless it is a guest.
    pub account_id: Option<AccountId>,
    /// The device that logged in. Neither a guest nor a login with the password has one.
    pub device: Option<DeviceId>,
    /// The session generation of the account at the login, 0 for a guest.
    pub account_session_generation: Generation,
    /// The nickname.
    pub nickname: Nickname,
    /// The display name.
    pub display_name: DisplayName,
    /// What others see instead of the address. It is random.
    pub public_cloak: PublicCloak,
    /// When the session began.
    pub created_at_utc: UtcSecond,
    /// The revision with which it begins.
    pub revision: Revision,
}

/// Somebody who is there.
///
/// A session belongs to a guest, an account or a device of an account from its first to its last
/// moment.
#[derive(Clone)]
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

    /// The ID of the session.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// The ID of the person, as long as this session lasts.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// The account, unless it is a guest.
    #[must_use]
    pub const fn account_id(&self) -> Option<AccountId> {
        self.account_id
    }

    /// The device that logged in. Neither a guest nor a login with the password has one.
    #[must_use]
    pub const fn device(&self) -> Option<DeviceId> {
        self.device
    }

    /// The relay that holds the connection.
    #[must_use]
    pub const fn home_server_id(&self) -> ServerId {
        self.home_server_id
    }

    /// The session generation of the account at the login, 0 for a guest.
    #[must_use]
    pub const fn account_session_generation(&self) -> Generation {
        self.account_session_generation
    }

    /// The nickname.
    #[must_use]
    pub const fn nickname(&self) -> &Nickname {
        &self.nickname
    }

    /// What others see instead of the address.
    #[must_use]
    pub const fn public_cloak(&self) -> PublicCloak {
        self.public_cloak
    }

    /// The display name.
    #[must_use]
    pub const fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    /// The nicknames that the person watches, in their order.
    pub fn monitored_nicknames(&self) -> impl Iterator<Item = &Nickname> {
        self.monitored_nicknames.iter()
    }

    /// The channels that the person is in, in the order of their IDs.
    pub fn joined_channels(&self) -> impl Iterator<Item = ChannelInstanceId> + '_ {
        self.joined_channels.iter().copied()
    }

    /// The revision of the last change.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// When the session began.
    #[must_use]
    pub const fn created_at_utc(&self) -> UtcSecond {
        self.created_at_utc
    }

    /// Who holds the rights of this session: its account, or the guest.
    #[must_use]
    pub const fn principal(&self) -> Principal {
        match self.account_id {
            Some(account_id) => Principal::Account(account_id),
            None => Principal::Guest(self.user_id),
        }
    }
}
