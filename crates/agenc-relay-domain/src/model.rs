//! The state of a network: its accounts, sessions and channels, with the indexes that lead to them.
//!
//! Nothing here asks who may do something ([`crate::decision`]) or talks to anybody.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    AccountId, ChannelInstanceId, DeviceId, PublicCloak, Revision, ServerId, SessionId, UserId,
};

use crate::DomainError;
use crate::presence::NicknameWatchers;

mod account;
mod channel;
mod checks;
mod limits;
mod names;
mod operators;
mod session;
mod stored;

pub use account::{
    AccountState, DirectMessagePolicy, GuestDirectMessagePolicy, PresencePolicy, Principal,
};
pub(crate) use channel::Invite;
pub use channel::{
    ChannelKeyVerifier, ChannelModes, ChannelState, ChannelTopic, HistoryPolicy, ListEntry,
    Membership, PersistencePolicy, Role, Visibility,
};
pub use limits::{
    MAX_CHANNELS, MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_PER_CHANNEL,
    MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL, MAX_MONITORED_NICKNAMES,
    MAX_RESERVED_NICKNAMES, MAX_ROLE_GRANTS_PER_CHANNEL, MAX_SESSIONS_PER_ACCOUNT,
    OperationalLimitValues, OperationalLimits,
};
#[cfg(test)]
pub(crate) use limits::{MAX_INVITES_NETWORK_WIDE, MAX_INVITES_PER_PRINCIPAL};
pub use names::{
    AccountLabelValue, AwayText, ChannelNameValue, DisplayNameValue, NicknameValue, TopicText,
};
pub use session::{SessionSeed, SessionState};

/// Everything that the relay knows of its network.
pub struct DomainState {
    pub(crate) revision: Revision,
    pub(crate) fenced_federation_peers: BTreeSet<ServerId>,
    pub(crate) suspended_federation_peers: BTreeSet<ServerId>,
    pub(crate) accounts: BTreeMap<AccountId, AccountState>,
    /// Which account reserves a nickname. This follows from `accounts`.
    pub(crate) reserved_nicknames: BTreeMap<NicknameValue, AccountId>,
    pub(crate) sessions: BTreeMap<UserId, SessionState>,
    /// The sessions of each account that has any. This follows from `sessions`.
    pub(crate) account_sessions: BTreeMap<AccountId, BTreeSet<UserId>>,
    pub(crate) session_ids: BTreeMap<SessionId, UserId>,
    pub(crate) nicknames: BTreeMap<NicknameValue, UserId>,
    pub(crate) watchers: NicknameWatchers,
    pub(crate) public_cloaks: BTreeMap<PublicCloak, UserId>,
    pub(crate) channels: BTreeMap<ChannelInstanceId, ChannelState>,
    pub(crate) channel_names: BTreeMap<ChannelNameValue, ChannelInstanceId>,
    /// How many channels are not hidden. This follows from `channels`.
    pub(crate) listed_channels: usize,
    pub(crate) operational_limits: OperationalLimits,
}

impl Default for DomainState {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainState {
    /// A network in which nothing has happened yet.
    #[must_use]
    pub fn new() -> Self {
        Self::at_revision(Revision::new(0))
    }

    /// A network without accounts, sessions and channels, at a certain revision.
    pub(crate) fn at_revision(revision: Revision) -> Self {
        Self {
            revision,
            fenced_federation_peers: BTreeSet::new(),
            suspended_federation_peers: BTreeSet::new(),
            accounts: BTreeMap::new(),
            reserved_nicknames: BTreeMap::new(),
            sessions: BTreeMap::new(),
            account_sessions: BTreeMap::new(),
            session_ids: BTreeMap::new(),
            nicknames: BTreeMap::new(),
            watchers: NicknameWatchers::default(),
            public_cloaks: BTreeMap::new(),
            channels: BTreeMap::new(),
            channel_names: BTreeMap::new(),
            listed_channels: 0,
            operational_limits: OperationalLimits::HARD_MAX,
        }
    }

    /// Returns the current authoritative revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Looks up one live session by its User ID.
    #[must_use]
    pub fn session(&self, user_id: UserId) -> Option<&SessionState> {
        self.sessions.get(&user_id).filter(|session| {
            !self
                .fenced_federation_peers
                .contains(&session.home_server_id)
        })
    }

    /// Retains physical rows for expiry plans after the peer's authority fence.
    #[must_use]
    pub fn retained_session(&self, user_id: UserId) -> Option<&SessionState> {
        self.sessions.get(&user_id)
    }

    /// Iterates retained sessions in the durable cleanup order, including fenced rows.
    pub fn retained_peer_sessions(
        &self,
        peer: ServerId,
    ) -> impl Iterator<Item = (SessionId, UserId)> + '_ {
        self.session_ids
            .iter()
            .filter_map(move |(session_id, user)| {
                self.sessions
                    .get(user)
                    .filter(|session| session.home_server_id == peer)
                    .map(|_| (*session_id, *user))
            })
    }

    /// Shuts an edge out: its sessions can do nothing, and nobody sees them any more. They are
    /// ended afterwards.
    pub fn fence_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.insert(peer);
        self.fenced_federation_peers.insert(peer);
    }

    /// Lets the sessions of an edge act again. Those from before it was shut out must have ended.
    pub fn resume_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.remove(&peer);
        self.fenced_federation_peers.remove(&peer);
    }

    /// The link to an edge is lost. Its sessions stay visible for a while, but they can do nothing,
    /// and nobody can send them a message.
    pub fn suspend_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.insert(peer);
    }

    /// Whether a session can do something and can get messages.
    #[must_use]
    pub fn session_authority_available(&self, user: UserId) -> bool {
        self.session(user).is_some_and(|session| {
            !self
                .suspended_federation_peers
                .contains(&session.home_server_id)
        })
    }

    /// Looks up one account by immutable Account ID.
    #[must_use]
    pub fn account(&self, account_id: AccountId) -> Option<&AccountState> {
        self.accounts.get(&account_id)
    }

    /// Looks up one channel creation by immutable instance ID.
    #[must_use]
    pub fn channel(&self, channel_id: ChannelInstanceId) -> Option<&ChannelState> {
        self.channels.get(&channel_id)
    }

    /// Returns every live user currently bound to one account.
    #[must_use]
    pub fn users_for_account(&self, account_id: AccountId) -> Vec<UserId> {
        self.sessions_of(account_id)
            .filter(|session| {
                !self
                    .fenced_federation_peers
                    .contains(&session.home_server_id)
            })
            .map(|session| session.user_id)
            .collect()
    }

    /// The session of a device of an account.
    #[must_use]
    pub fn session_of_device(&self, account_id: AccountId, device: DeviceId) -> Option<UserId> {
        self.sessions_of(account_id)
            .find(|session| session.device == Some(device))
            .map(|session| session.user_id)
    }

    /// The relay that holds the connection of a session.
    pub(crate) fn home_of(&self, user_id: UserId) -> Option<ServerId> {
        let session = self.sessions.get(&user_id);
        session.map(|session| session.home_server_id)
    }

    /// All sessions of an account, also those behind a fenced peer.
    pub(crate) fn sessions_of(&self, account_id: AccountId) -> impl Iterator<Item = &SessionState> {
        self.account_sessions
            .get(&account_id)
            .into_iter()
            .flatten()
            .filter_map(|user_id| self.sessions.get(user_id))
    }

    /// Adds a session and its index entries. Returns whether none of them was taken.
    pub(crate) fn insert_session(&mut self, session: SessionState) -> bool {
        let user_id = session.user_id;
        if let Some(account_id) = session.account_id {
            let sessions = self.account_sessions.entry(account_id).or_default();
            sessions.insert(user_id);
        }
        let replaced = [
            self.session_ids.insert(session.session_id, user_id),
            self.nicknames.insert(session.nickname.clone(), user_id),
            self.public_cloaks.insert(session.public_cloak, user_id),
        ];
        self.sessions.insert(user_id, session).is_none() && replaced == [None; 3]
    }

    /// Takes a session out, with its index entries and what it monitors.
    pub(crate) fn remove_session(&mut self, user_id: UserId) -> Option<SessionState> {
        let session = self.sessions.remove(&user_id)?;
        if let Some(account_id) = session.account_id
            && let Some(sessions) = self.account_sessions.get_mut(&account_id)
        {
            sessions.remove(&user_id);
            if sessions.is_empty() {
                self.account_sessions.remove(&account_id);
            }
        }
        self.session_ids.remove(&session.session_id);
        self.nicknames.remove(&session.nickname);
        self.public_cloaks.remove(&session.public_cloak);
        for nickname in &session.monitored_nicknames {
            self.watchers.remove(nickname, user_id);
        }
        Some(session)
    }

    /// Returns the number of live sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.session_user_ids().count()
    }

    /// Returns the number of current channel instances.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Returns the number of channels that are not hidden.
    #[must_use]
    pub const fn listed_channel_count(&self) -> usize {
        self.listed_channels
    }

    /// Resolves one canonical nickname to the current live user.
    #[must_use]
    pub fn resolve_nickname(&self, nickname: &NicknameValue) -> Option<UserId> {
        self.nicknames
            .get(nickname)
            .copied()
            .filter(|user| self.session(*user).is_some())
    }

    /// Resolves one canonical channel name to its current channel creation.
    #[must_use]
    pub fn resolve_channel(&self, name: &ChannelNameValue) -> Option<ChannelInstanceId> {
        self.channel_names.get(name).copied()
    }

    /// Adds an account and the index entries of the nicknames that it reserves.
    pub(crate) fn insert_account(&mut self, account: AccountState) -> Option<AccountState> {
        for nickname in &account.reserved_nicknames {
            self.reserved_nicknames
                .insert(nickname.clone(), account.account_id);
        }
        self.accounts.insert(account.account_id, account)
    }

    /// Adds a channel and counts it if it is not hidden.
    pub(crate) fn insert_channel(&mut self, channel: ChannelState) -> Option<ChannelState> {
        self.count_channel(None, Some(channel.visibility));
        self.channels.insert(channel.channel_id, channel)
    }

    /// Counts a channel whose visibility changes. `None` stands for a channel that is not there.
    pub(crate) fn count_channel(&mut self, before: Option<Visibility>, after: Option<Visibility>) {
        let listed = |visibility| usize::from(visibility == Some(Visibility::Listed));
        let others = self.listed_channels.saturating_sub(listed(before));
        self.listed_channels = others.saturating_add(listed(after));
    }

    /// Iterates live user identities in canonical order.
    pub fn session_user_ids(&self) -> impl Iterator<Item = UserId> + '_ {
        self.sessions
            .iter()
            .filter(|(_, session)| {
                !self
                    .fenced_federation_peers
                    .contains(&session.home_server_id)
            })
            .map(|(user, _)| *user)
    }

    /// Resolves an accepted session identity to its live user.
    #[must_use]
    pub fn user_for_session(&self, session_id: SessionId) -> Option<UserId> {
        self.session_ids.get(&session_id).copied()
    }

    /// Resolves a public cloak only while its session remains authoritative.
    /// Callers must still apply requester-specific visibility before disclosure.
    #[must_use]
    pub fn user_for_public_cloak(&self, cloak: PublicCloak) -> Option<UserId> {
        let user = *self.public_cloaks.get(&cloak)?;
        self.session(user).map(|_| user)
    }

    /// Finds the account holding a durable reservation for one canonical nickname.
    #[must_use]
    pub fn nickname_reserved_by(&self, nickname: &NicknameValue) -> Option<AccountId> {
        self.reserved_nicknames.get(nickname).copied()
    }
}

pub(crate) fn next_revision(revision: Revision) -> Result<Revision, DomainError> {
    revision.checked_add(1).map_err(Into::into)
}

#[cfg(test)]
pub(crate) fn test_public_cloak(seed: u8) -> Result<PublicCloak, DomainError> {
    const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

    let high = usize::from(seed) / BASE32.len();
    let low = usize::from(seed) % BASE32.len();
    let high = char::from(*BASE32.get(high).ok_or(DomainError::InvariantViolation)?);
    let low = char::from(*BASE32.get(low).ok_or(DomainError::InvariantViolation)?);
    PublicCloak::parse(&format!("aaaaaaaa{high}{low}"), "bbbbbbbbbbbbbbbb").map_err(Into::into)
}

#[cfg(test)]
mod tests;
