//! The state of a network: its accounts, sessions and channels, with the indexes that lead to them.
//!
//! Nothing here asks who may do something ([`crate::decision`]) or talks to anybody.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, DeviceId, InviteId, MonotonicTick, Nickname,
    PublicCloak, Revision, ServerId, SessionId, UserId,
};

use crate::DomainError;
use crate::presence::NicknameWatchers;

mod account;
mod channel;
mod checks;
mod limits;
mod operators;
mod session;
mod stored;

pub use account::{
    AccountState, DirectMessagePolicy, GuestDirectMessagePolicy, PresencePolicy, Principal,
};
pub(crate) use channel::Invite;
pub use channel::{
    ChannelKeyVerifier, ChannelModes, ChannelState, ChannelTopic, HistoryPolicy, ListEntry,
    Membership, PersistencePolicy, Role, TopicText, Visibility,
};
pub use limits::{
    MAX_CHANNELS, MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_PER_CHANNEL,
    MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL, MAX_MONITORED_NICKNAMES,
    MAX_RESERVED_NICKNAMES, MAX_ROLE_GRANTS_PER_CHANNEL, MAX_SESSIONS_PER_ACCOUNT,
    OperationalLimitValues, OperationalLimits,
};
pub use session::{AwayText, SessionSeed, SessionState};

/// Everything that the relay knows of its network.
pub struct DomainState {
    pub(crate) revision: Revision,
    pub(crate) suspended_federation_peers: BTreeSet<ServerId>,
    pub(crate) accounts: BTreeMap<AccountId, AccountState>,
    /// Which account reserves a nickname. This follows from `accounts`.
    pub(crate) reserved_nicknames: BTreeMap<Nickname, AccountId>,
    pub(crate) sessions: BTreeMap<UserId, SessionState>,
    /// The sessions of each account that has any. This follows from `sessions`.
    pub(crate) account_sessions: BTreeMap<AccountId, BTreeSet<UserId>>,
    pub(crate) session_ids: BTreeMap<SessionId, UserId>,
    pub(crate) nicknames: BTreeMap<Nickname, UserId>,
    pub(crate) watchers: NicknameWatchers,
    pub(crate) public_cloaks: BTreeMap<PublicCloak, UserId>,
    pub(crate) channels: BTreeMap<ChannelInstanceId, ChannelState>,
    pub(crate) channel_names: BTreeMap<ChannelName, ChannelInstanceId>,
    /// The channels that are not hidden. This follows from `channels`.
    pub(crate) listed_channels: BTreeSet<ChannelInstanceId>,
    /// When each invitation ends, by the person whom it is for. This follows from `channels`.
    pub(crate) invitations: BTreeMap<(Principal, ChannelInstanceId, InviteId), MonotonicTick>,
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
            listed_channels: BTreeSet::new(),
            invitations: BTreeMap::new(),
            operational_limits: OperationalLimits::HARD_MAX,
        }
    }

    /// The revision of the state. Every change makes a new one.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// The session of somebody.
    #[must_use]
    pub fn session(&self, user_id: UserId) -> Option<&SessionState> {
        self.sessions.get(&user_id)
    }

    /// The sessions of the clients of one relay.
    pub fn sessions_at(&self, relay: ServerId) -> impl Iterator<Item = UserId> + '_ {
        let sessions = self.sessions.values();
        let hosted = sessions.filter(move |session| session.home_server_id == relay);
        hosted.map(|session| session.user_id)
    }

    /// Lets the sessions of an edge act again.
    pub fn resume_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.remove(&peer);
    }

    /// The link to an edge is lost. Its sessions stay visible until they end, but they can do
    /// nothing, and nobody can send them a message.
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

    /// An account.
    #[must_use]
    pub fn account(&self, account_id: AccountId) -> Option<&AccountState> {
        self.accounts.get(&account_id)
    }

    /// A channel.
    #[must_use]
    pub fn channel(&self, channel_id: ChannelInstanceId) -> Option<&ChannelState> {
        self.channels.get(&channel_id)
    }

    /// The people who are there with an account, one for each session.
    #[must_use]
    pub fn users_for_account(&self, account_id: AccountId) -> Vec<UserId> {
        let sessions = self.sessions_of(account_id);
        sessions.map(|session| session.user_id).collect()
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

    /// The sessions of an account.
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

    /// How many sessions there are.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// How many channels there are.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// How many of the channels are not hidden.
    #[must_use]
    pub fn listed_channel_count(&self) -> usize {
        self.listed_channels.len()
    }

    /// Who has a nickname now.
    #[must_use]
    pub fn resolve_nickname(&self, nickname: &Nickname) -> Option<UserId> {
        self.nicknames.get(nickname).copied()
    }

    /// The channel that has a name now.
    #[must_use]
    pub fn resolve_channel(&self, name: &ChannelName) -> Option<ChannelInstanceId> {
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

    /// Adds a channel and its index entries. Returns whether its name and its ID were free.
    pub(crate) fn insert_channel(&mut self, channel: ChannelState) -> bool {
        let channel_id = channel.channel_id;
        self.index_visibility(channel_id, channel.visibility);
        for invite in channel.invites.values() {
            let key = (invite.target, channel_id, invite.invite_id);
            self.invitations.insert(key, invite.expires_at);
        }
        let same_name = self.channel_names.insert(channel.name.clone(), channel_id);
        let same_id = self.channels.insert(channel_id, channel);
        same_name.is_none() && same_id.is_none()
    }

    /// Takes a channel out, with its index entries.
    pub(crate) fn remove_channel(&mut self, channel_id: ChannelInstanceId) {
        let Some(channel) = self.channels.remove(&channel_id) else {
            return;
        };
        self.channel_names.remove(&channel.name);
        self.listed_channels.remove(&channel_id);
        for invite in channel.invites.values() {
            let key = (invite.target, channel_id, invite.invite_id);
            self.invitations.remove(&key);
        }
    }

    /// Keeps the index of the listed channels right for a channel with this visibility.
    pub(crate) fn index_visibility(&mut self, channel: ChannelInstanceId, visibility: Visibility) {
        if visibility == Visibility::Listed {
            self.listed_channels.insert(channel);
        } else {
            self.listed_channels.remove(&channel);
        }
    }

    /// Adds an invitation into a channel.
    pub(crate) fn insert_invite(
        &mut self,
        channel_id: ChannelInstanceId,
        invite: Invite,
        revision: Revision,
    ) {
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            let key = (invite.target, channel_id, invite.invite_id);
            self.invitations.insert(key, invite.expires_at);
            channel.invites.insert(invite.invite_id, invite);
            channel.revision = revision;
        }
    }

    /// Ends invitations into a channel.
    pub(crate) fn remove_invites(
        &mut self,
        channel_id: ChannelInstanceId,
        invites: &[InviteId],
        revision: Revision,
    ) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        for invite_id in invites {
            if let Some(invite) = channel.invites.remove(invite_id) {
                let key = (invite.target, channel_id, *invite_id);
                self.invitations.remove(&key);
            }
        }
        channel.revision = revision;
    }

    /// The invitations of somebody: each with its channel and its end.
    pub(crate) fn invitations_of(
        &self,
        person: Principal,
    ) -> impl Iterator<Item = (ChannelInstanceId, InviteId, MonotonicTick)> + '_ {
        let first = (
            person,
            ChannelInstanceId::from_bytes([0; 16]),
            InviteId::from_bytes([0; 16]),
        );
        self.invitations
            .range(first..)
            .take_while(move |((target, _, _), _)| *target == person)
            .map(|((_, channel_id, invite_id), end)| (*channel_id, *invite_id, *end))
    }

    /// Everybody who is there, in the order of the user IDs.
    pub fn session_user_ids(&self) -> impl Iterator<Item = UserId> + '_ {
        self.sessions.keys().copied()
    }

    /// Whose session it is.
    #[must_use]
    pub fn user_for_session(&self, session_id: SessionId) -> Option<UserId> {
        self.session_ids.get(&session_id).copied()
    }

    /// Who has a cloak now. Whether somebody else may learn it is another question.
    #[must_use]
    pub fn user_for_public_cloak(&self, cloak: PublicCloak) -> Option<UserId> {
        self.public_cloaks.get(&cloak).copied()
    }

    /// The account that reserves a nickname.
    #[must_use]
    pub fn nickname_reserved_by(&self, nickname: &Nickname) -> Option<AccountId> {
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
