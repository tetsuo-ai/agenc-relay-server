//! What the database keeps of accounts, sessions and channels, and what a plan writes.
//!
//! Whom a session watches is not kept. How a value becomes bytes is the business of the storage.

use std::fmt;

use agenc_relay_types::{
    AccountId, AccountLabel, ChannelInstanceId, ChannelName, ControlPolicy, DeviceId, DeviceList,
    DisplayName, EntryId, Generation, InviteId, MessageId, MonotonicTick, Nickname, PublicCloak,
    Revision, ServerId, SessionId, TypedMask, UserId, UtcSecond,
};

use crate::decision::INVITE_LIFETIME_SECONDS;
use crate::error::DomainError;
use crate::model::{
    AccountState, AwayText, ChannelKeyVerifier, ChannelModes, ChannelState, ChannelTopic,
    DirectMessagePolicy, GuestDirectMessagePolicy, HistoryPolicy, ListEntry, PersistencePolicy,
    PresencePolicy, Principal, Role, SessionState, TopicText, Visibility,
};

/// An account as it is stored.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableAccount {
    /// The ID of the account.
    pub account_id: AccountId,
    /// The fingerprint of the root key, which signs the list of devices.
    pub root: [u8; 32],
    /// The number of the newest accepted list of devices, 0 before the first.
    pub roster_number: u64,
    /// The devices of the account.
    pub devices: DeviceList,
    /// The name that others see, if it has one.
    pub label: Option<AccountLabel>,
    /// Who can see that its owner is there.
    pub presence: PresencePolicy,
    /// Whether guests can write to it.
    pub guest_direct_messages: GuestDirectMessagePolicy,
    /// Which accounts can write to it.
    pub direct_messages: DirectMessagePolicy,
    /// Its contacts in the order of their IDs, each once.
    pub contacts: Vec<AccountId>,
    /// The nicknames that it reserves in their order, each once.
    pub reserved_nicknames: Vec<Nickname>,
    /// The number of its password: 1 at first, and one more with each change.
    pub session_generation: Generation,
    /// The revision of the last change that was stored.
    pub revision: Revision,
    /// Until when an operator has suspended it. The value stays when the suspension has run out.
    pub admin_suspension_expires_at: Option<UtcSecond>,
}

impl DurableAccount {
    pub(crate) fn from_state(account: &AccountState) -> Self {
        Self {
            account_id: account.account_id,
            root: account.root,
            roster_number: account.roster_number,
            devices: account.devices.clone(),
            label: account.label.clone(),
            presence: account.presence,
            guest_direct_messages: account.guest_direct_messages,
            direct_messages: account.direct_messages,
            contacts: account.contacts.iter().copied().collect(),
            reserved_nicknames: account.reserved_nicknames.iter().cloned().collect(),
            session_generation: account.session_generation,
            revision: account.revision,
            admin_suspension_expires_at: account.admin_suspension_expires_at,
        }
    }

    pub(crate) fn into_state(self) -> Result<AccountState, DomainError> {
        if !strictly_ascending(&self.contacts) || !strictly_ascending(&self.reserved_nicknames) {
            return Err(DomainError::InvalidArgument);
        }
        Ok(AccountState {
            account_id: self.account_id,
            root: self.root,
            roster_number: self.roster_number,
            devices: self.devices,
            label: self.label,
            presence: self.presence,
            guest_direct_messages: self.guest_direct_messages,
            direct_messages: self.direct_messages,
            contacts: self.contacts.into_iter().collect(),
            reserved_nicknames: self.reserved_nicknames.into_iter().collect(),
            session_generation: self.session_generation,
            revision: self.revision,
            admin_suspension_expires_at: self.admin_suspension_expires_at,
        })
    }

    /// Whether nothing but the revision is different.
    #[must_use]
    pub fn same_content(mut self, other: &Self) -> bool {
        self.revision = other.revision;
        self == *other
    }
}

/// A session as it is stored.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableSession {
    /// The ID of the session.
    pub session_id: SessionId,
    /// The ID of the person, as long as this session lasts.
    pub user_id: UserId,
    /// The relay that holds the connection.
    pub home_server_id: ServerId,
    /// The account, unless it is a guest.
    pub account_id: Option<AccountId>,
    /// The device that logged in, if a device did.
    pub device: Option<DeviceId>,
    /// The session generation of the account at the login, 0 for a guest.
    pub account_session_generation: Generation,
    /// The nickname.
    pub nickname: Nickname,
    /// The display name.
    pub display_name: DisplayName,
    /// What others see instead of the address.
    pub public_cloak: PublicCloak,
    /// Why the person is away, if they are.
    pub away: Option<String>,
    /// The channels that the person is in, in the order of their IDs, each once.
    pub joined_channels: Vec<ChannelInstanceId>,
    /// When the session began.
    pub created_at_utc: UtcSecond,
    /// The revision of the last change that was stored.
    pub revision: Revision,
}

impl DurableSession {
    /// What the database keeps of a session.
    #[must_use]
    pub fn from_state(session: &SessionState) -> Self {
        Self {
            session_id: session.session_id,
            user_id: session.user_id,
            home_server_id: session.home_server_id,
            account_id: session.account_id,
            device: session.device,
            account_session_generation: session.account_session_generation,
            nickname: session.nickname.clone(),
            display_name: session.display_name.clone(),
            public_cloak: session.public_cloak,
            away: session.away.as_ref().map(|away| away.as_str().to_owned()),
            joined_channels: session.joined_channels.iter().copied().collect(),
            created_at_utc: session.created_at_utc,
            revision: session.revision,
        }
    }

    /// The session again. It watches nobody.
    pub fn into_state(self) -> Result<SessionState, DomainError> {
        if !strictly_ascending(&self.joined_channels)
            || self.account_id.is_none() != (self.account_session_generation.get() == 0)
            || (self.account_id.is_none() && self.device.is_some())
        {
            return Err(DomainError::InvalidArgument);
        }
        let away = self
            .away
            .map(|text| AwayText::try_from_str(&text, ControlPolicy::PermitHorizontalTab))
            .transpose()?;
        Ok(SessionState {
            session_id: self.session_id,
            user_id: self.user_id,
            home_server_id: self.home_server_id,
            account_id: self.account_id,
            device: self.device,
            account_session_generation: self.account_session_generation,
            nickname: self.nickname,
            display_name: self.display_name,
            public_cloak: self.public_cloak,
            away,
            monitored_nicknames: Default::default(),
            joined_channels: self.joined_channels.into_iter().collect(),
            created_at_utc: self.created_at_utc,
            revision: self.revision,
        })
    }

    /// Whether nothing but the revision is different. Another spelling of the nickname is a
    /// difference, although both name the same person.
    #[must_use]
    pub fn same_content(mut self, other: &Self) -> bool {
        self.revision = other.revision;
        self.nickname.presentation() == other.nickname.presentation() && self == *other
    }
}

/// A topic as it is stored.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableTopic {
    /// The text.
    pub text: String,
    /// The ID of the event that set it.
    pub message_id: MessageId,
    /// Who set it.
    pub setter: UserId,
    /// When it was set.
    pub set_at: UtcSecond,
}

impl DurableTopic {
    fn from_state(topic: &ChannelTopic) -> Self {
        Self {
            text: topic.text.as_str().to_owned(),
            message_id: topic.message_id,
            setter: topic.setter,
            set_at: topic.set_at,
        }
    }

    fn into_state(self) -> Result<ChannelTopic, DomainError> {
        // A channel without a topic is stored without one.
        if self.text.is_empty() {
            return Err(DomainError::InvalidArgument);
        }
        Ok(ChannelTopic {
            text: TopicText::try_from_str(&self.text, ControlPolicy::PermitHorizontalTab)?,
            message_id: self.message_id,
            setter: self.setter,
            set_at: self.set_at,
        })
    }
}

/// An entry in a list of masks as it is stored.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableListEntry {
    /// The ID of the entry.
    pub entry_id: EntryId,
    /// The text of the mask.
    pub mask: String,
    /// Who made it.
    pub setter: Principal,
    /// When it was made.
    pub created_at: UtcSecond,
}

/// A session in a channel as it is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableMembership {
    /// Who it is.
    pub user_id: UserId,
    /// The account, unless it is a guest.
    pub account_id: Option<AccountId>,
    /// The role of this session.
    pub session_role: Role,
    /// The role that counts: that of the session or that of its account.
    pub effective_role: Role,
    /// The revision with which it began.
    pub membership_revision: Revision,
    /// When it began.
    pub joined_at: UtcSecond,
}

impl DurableMembership {
    fn from_state(membership: &crate::Membership) -> Self {
        Self {
            user_id: membership.user_id,
            account_id: membership.account_id,
            session_role: membership.session_role,
            effective_role: membership.effective_role,
            membership_revision: membership.membership_revision,
            joined_at: membership.joined_at,
        }
    }

    fn into_state(self) -> crate::Membership {
        crate::Membership {
            user_id: self.user_id,
            account_id: self.account_id,
            session_role: self.session_role,
            effective_role: self.effective_role,
            membership_revision: self.membership_revision,
            joined_at: self.joined_at,
        }
    }
}

/// An invitation as it is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableInvite {
    /// The ID of the invitation.
    pub invite_id: InviteId,
    /// Whom it is for.
    pub target: Principal,
    /// Who made it.
    pub inviter: UserId,
    /// The revision with which it was made.
    pub creation_revision: Revision,
    /// When it ends.
    pub expires_at_utc: UtcSecond,
}

impl DurableInvite {
    fn from_state(invite: &crate::model::Invite) -> Self {
        Self {
            invite_id: invite.invite_id,
            target: invite.target,
            inviter: invite.inviter,
            creation_revision: invite.creation_revision,
            expires_at_utc: invite.expires_at_utc,
        }
    }

    fn into_state(
        self,
        monotonic_now: MonotonicTick,
        utc_now: UtcSecond,
    ) -> Result<crate::model::Invite, DomainError> {
        let remaining_seconds = self.expires_at_utc.get().saturating_sub(utc_now.get());
        // The clock can have been set back while the relay was not running.
        let remaining_milliseconds = remaining_seconds
            .min(INVITE_LIFETIME_SECONDS)
            .checked_mul(1_000)
            .ok_or(DomainError::Overflow)?;
        let expires_at = monotonic_now.checked_add(remaining_milliseconds)?;
        Ok(crate::model::Invite {
            invite_id: self.invite_id,
            target: self.target,
            inviter: self.inviter,
            creation_revision: self.creation_revision,
            expires_at,
            expires_at_utc: self.expires_at_utc,
        })
    }
}

impl DurableListEntry {
    fn from_state(entry: &ListEntry) -> Self {
        Self {
            entry_id: entry.entry_id,
            mask: entry.mask.to_text(),
            setter: entry.setter,
            created_at: entry.created_at,
        }
    }

    fn into_state(self) -> Result<ListEntry, DomainError> {
        Ok(ListEntry::new(
            self.entry_id,
            TypedMask::parse(&self.mask)?,
            self.setter,
            self.created_at,
        ))
    }
}

/// A channel as it is stored.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableChannel {
    /// The ID of the channel.
    pub channel_id: ChannelInstanceId,
    /// The name, as whoever made the channel wrote it.
    pub name: ChannelName,
    /// Who can find it.
    pub visibility: Visibility,
    /// How long it stays.
    pub persistence: PersistencePolicy,
    /// Who made it.
    pub creator: Principal,
    /// When it was made.
    pub created_at: UtcSecond,
    /// The revision of the last change that was stored.
    pub revision: Revision,
    /// The modes that are on or off.
    pub modes: ChannelModes,
    /// What its key is checked with, if it has one. The key itself is not stored.
    pub key_verifier: Option<ChannelKeyVerifier>,
    /// How many members its operators allow.
    pub member_limit: Option<u16>,
    /// The topic, if there is one.
    pub topic: Option<DurableTopic>,
    /// Its members, in the order of the user IDs.
    pub memberships: Vec<DurableMembership>,
    /// The roles of accounts, in the order of their IDs. Only a registered channel has any.
    pub role_grants: Vec<(AccountId, Role)>,
    /// The bans, the oldest first.
    pub bans: Vec<DurableListEntry>,
    /// The exceptions from bans, the oldest first.
    pub exceptions: Vec<DurableListEntry>,
    /// Those who need no invitation, the oldest first.
    pub invite_exceptions: Vec<DurableListEntry>,
    /// The invitations, in the order of their IDs.
    pub invites: Vec<DurableInvite>,
    /// How long its messages are kept.
    pub history: HistoryPolicy,
    /// Whether an operator has closed it.
    pub admin_quarantined: bool,
}

impl DurableChannel {
    pub(crate) fn from_state(channel: &ChannelState) -> Self {
        Self {
            channel_id: channel.channel_id,
            name: channel.name.clone(),
            visibility: channel.visibility,
            persistence: channel.persistence,
            creator: channel.creator,
            created_at: channel.created_at,
            revision: channel.revision,
            modes: channel.modes,
            key_verifier: channel.key_verifier,
            member_limit: channel.member_limit,
            topic: channel.topic.as_ref().map(DurableTopic::from_state),
            memberships: channel
                .memberships
                .values()
                .map(DurableMembership::from_state)
                .collect(),
            role_grants: channel
                .role_grants
                .iter()
                .map(|(account_id, role)| (*account_id, *role))
                .collect(),
            bans: channel
                .bans
                .iter()
                .map(DurableListEntry::from_state)
                .collect(),
            exceptions: channel
                .exceptions
                .iter()
                .map(DurableListEntry::from_state)
                .collect(),
            invite_exceptions: channel
                .invite_exceptions
                .iter()
                .map(DurableListEntry::from_state)
                .collect(),
            invites: channel
                .invites
                .values()
                .map(DurableInvite::from_state)
                .collect(),
            history: channel.history,
            admin_quarantined: channel.admin_quarantined,
        }
    }

    pub(crate) fn into_state(
        self,
        monotonic_now: MonotonicTick,
        utc_now: UtcSecond,
    ) -> Result<ChannelState, DomainError> {
        if !strictly_ascending(
            &self
                .role_grants
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
        ) || !strictly_ascending(
            &self
                .memberships
                .iter()
                .map(|membership| membership.user_id)
                .collect::<Vec<_>>(),
        ) || !strictly_ascending(
            &self
                .invites
                .iter()
                .map(|invite| invite.invite_id)
                .collect::<Vec<_>>(),
        ) {
            return Err(DomainError::InvalidArgument);
        }
        let invites = self
            .invites
            .into_iter()
            .map(|invite| {
                invite
                    .into_state(monotonic_now, utc_now)
                    .map(|invite| (invite.invite_id, invite))
            })
            .collect::<Result<_, _>>()?;
        Ok(ChannelState {
            channel_id: self.channel_id,
            name: self.name,
            visibility: self.visibility,
            persistence: self.persistence,
            creator: self.creator,
            created_at: self.created_at,
            revision: self.revision,
            modes: self.modes,
            key_verifier: self.key_verifier,
            member_limit: self.member_limit,
            topic: self.topic.map(DurableTopic::into_state).transpose()?,
            memberships: self
                .memberships
                .into_iter()
                .map(|membership| (membership.user_id, membership.into_state()))
                .collect(),
            role_grants: self.role_grants.into_iter().collect(),
            bans: entries_into_state(self.bans)?,
            exceptions: entries_into_state(self.exceptions)?,
            invite_exceptions: entries_into_state(self.invite_exceptions)?,
            invites,
            history: self.history,
            admin_quarantined: self.admin_quarantined,
        })
    }

    /// Whether nothing but the revision is different.
    #[must_use]
    pub fn same_content(mut self, other: &Self) -> bool {
        self.revision = other.revision;
        self == *other
    }
}

/// What a plan writes.
#[derive(Clone, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum DurableWrite {
    /// Store an account.
    PutAccount(DurableAccount),
    /// Delete an account.
    DeleteAccount(AccountId),
    /// Store a session.
    PutSession(DurableSession),
    /// Delete a session that has ended.
    DeleteSession(SessionId),
    /// Store a channel.
    PutChannel(DurableChannel),
    /// Delete a channel that has ended.
    DeleteChannel {
        /// The ID of the channel.
        channel_id: ChannelInstanceId,
        /// The name that it had.
        name: ChannelName,
    },
}

fn entries_into_state(entries: Vec<DurableListEntry>) -> Result<Vec<ListEntry>, DomainError> {
    entries
        .into_iter()
        .map(DurableListEntry::into_state)
        .collect()
}

fn strictly_ascending<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| match pair {
        [first, second] => first < second,
        _ => true,
    })
}

impl fmt::Debug for DurableAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableAccount")
            .field("account_id", &self.account_id)
            .field("session_generation", &self.session_generation)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DurableSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableSession")
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("home_server_id", &self.home_server_id)
            .field("account_id", &self.account_id)
            .field(
                "account_session_generation",
                &self.account_session_generation,
            )
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DurableTopic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableTopic")
            .field("message_id", &self.message_id)
            .field("setter", &self.setter)
            .field("set_at", &self.set_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DurableListEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableListEntry")
            .field("entry_id", &self.entry_id)
            .field("setter", &self.setter)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DurableChannel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableChannel")
            .field("channel_id", &self.channel_id)
            .field("visibility", &self.visibility)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DurableWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PutAccount(account) => {
                formatter.debug_tuple("PutAccount").field(account).finish()
            }
            Self::DeleteAccount(account_id) => formatter
                .debug_tuple("DeleteAccount")
                .field(account_id)
                .finish(),
            Self::PutSession(session) => {
                formatter.debug_tuple("PutSession").field(session).finish()
            }
            Self::DeleteSession(session_id) => formatter
                .debug_tuple("DeleteSession")
                .field(session_id)
                .finish(),
            Self::PutChannel(channel) => {
                formatter.debug_tuple("PutChannel").field(channel).finish()
            }
            Self::DeleteChannel { channel_id, .. } => formatter
                .debug_struct("DeleteChannel")
                .field("channel_id", channel_id)
                .finish_non_exhaustive(),
        }
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::{
        AccountDevice, AccountRandomId, DeviceId, DeviceList, DisplayName, Generation, InviteId,
        MonotonicTick, Nickname, Revision, ServerId, SessionId, UserId, UtcSecond,
    };

    use super::{DurableAccount, DurableInvite, DurableSession};
    use crate::{AccountState, DomainError, PresencePolicy, Principal, SessionSeed, SessionState};

    fn durable_account() -> Result<DurableAccount, DomainError> {
        let mut account = AccountState::new(
            AccountRandomId::from_bytes([1; 16]).to_account_id(),
            [2; 32],
            Generation::new(1),
            Revision::new(1),
        );
        account.roster_number = 3;
        account.devices = DeviceList::new(vec![AccountDevice {
            leaf_hash: [4; 32],
            login_hash: [5; 32],
        }])?;
        account.reserved_nicknames.insert(Nickname::parse("Alice")?);
        Ok(DurableAccount::from_state(&account))
    }

    fn durable_session() -> Result<DurableSession, DomainError> {
        Ok(DurableSession::from_state(&SessionState::from_seed(
            SessionSeed {
                session_id: SessionId::from_bytes([1; 16]),
                user_id: UserId::from_bytes([2; 16]),
                home_server_id: ServerId::from_bytes([3; 16]),
                account_id: Some(AccountRandomId::from_bytes([1; 16]).to_account_id()),
                device: Some(DeviceId::from_bytes([4; 16])),
                account_session_generation: Generation::new(1),
                nickname: Nickname::parse("Alice")?,
                display_name: DisplayName::prepare("Alice")?,
                public_cloak: crate::model::test_public_cloak(1)?,
                created_at_utc: UtcSecond::from_unix_seconds(10),
                revision: Revision::new(1),
            },
        )))
    }

    fn durable_invite(expires_at: u64) -> DurableInvite {
        DurableInvite {
            invite_id: InviteId::from_bytes([8; 16]),
            target: Principal::Guest(UserId::from_bytes([9; 16])),
            inviter: UserId::from_bytes([10; 16]),
            creation_revision: Revision::new(1),
            expires_at_utc: UtcSecond::from_unix_seconds(expires_at),
        }
    }

    #[test]
    fn an_invitation_ends_at_the_same_time_after_a_restart() -> Result<(), crate::DomainError> {
        let invite = durable_invite(110).into_state(
            MonotonicTick::from_ticks(5_000),
            UtcSecond::from_unix_seconds(100),
        )?;
        assert_eq!(invite.expires_at, MonotonicTick::from_ticks(15_000));
        assert_eq!(invite.expires_at_utc, UtcSecond::from_unix_seconds(110));
        Ok(())
    }

    #[test]
    fn an_invitation_that_ran_out_before_a_restart_is_over() -> Result<(), crate::DomainError> {
        let now = MonotonicTick::from_ticks(5_000);
        let invite = durable_invite(99).into_state(now, UtcSecond::from_unix_seconds(100))?;
        assert_eq!(invite.expires_at, now);
        Ok(())
    }

    #[test]
    fn an_invitation_never_lasts_longer_after_a_restart() -> Result<(), crate::DomainError> {
        let now = MonotonicTick::from_ticks(5_000);
        let invite = durable_invite(86_400).into_state(now, UtcSecond::from_unix_seconds(100))?;
        assert_eq!(invite.expires_at, MonotonicTick::from_ticks(605_000));
        Ok(())
    }

    #[test]
    fn same_content_ignores_only_the_revision() -> Result<(), crate::DomainError> {
        let account = durable_account()?;
        let mut later = account.clone();
        later.revision = Revision::new(9);
        assert!(account.clone().same_content(&later));
        assert!(account != later);
        let changes: [fn(&mut DurableAccount); 4] = [
            |account| account.presence = PresencePolicy::Public,
            |account| account.root = [9; 32],
            |account| account.roster_number = 4,
            |account| account.devices = DeviceList::default(),
        ];
        for change in changes {
            let mut changed = account.clone();
            change(&mut changed);
            assert!(!account.clone().same_content(&changed));
        }
        let mut renamed = account.clone();
        renamed.reserved_nicknames = vec![Nickname::parse("alice")?];
        assert!(account.same_content(&renamed));

        let session = durable_session()?;
        let mut later = session.clone();
        later.revision = Revision::new(9);
        assert!(session.clone().same_content(&later));
        let mut other_device = session.clone();
        other_device.device = None;
        assert!(!session.clone().same_content(&other_device));
        let mut other_spelling = session.clone();
        let nickname = session.nickname.presentation().to_ascii_uppercase();
        other_spelling.nickname = Nickname::parse(&nickname)?;
        assert!(session.nickname == other_spelling.nickname);
        assert!(!session.same_content(&other_spelling));
        Ok(())
    }

    #[test]
    fn accounts_and_sessions_return_as_they_were_stored() -> Result<(), DomainError> {
        let account = durable_account()?;
        assert!(DurableAccount::from_state(&account.clone().into_state()?) == account);
        let session = durable_session()?;
        assert!(DurableSession::from_state(&session.clone().into_state()?) == session);
        Ok(())
    }

    #[test]
    fn a_stored_guest_has_neither_a_generation_nor_a_device() -> Result<(), DomainError> {
        let mut guest = durable_session()?;
        guest.account_id = None;
        guest.account_session_generation = Generation::new(0);
        guest.device = None;
        assert!(guest.clone().into_state().is_ok());
        let mut with_device = guest.clone();
        with_device.device = Some(DeviceId::from_bytes([4; 16]));
        let mut with_generation = guest;
        with_generation.account_session_generation = Generation::new(1);
        let mut without_generation = durable_session()?;
        without_generation.account_session_generation = Generation::new(0);
        for corrupt in [with_device, with_generation, without_generation] {
            assert_eq!(
                corrupt.into_state().map(|_| ()),
                Err(DomainError::InvalidArgument)
            );
        }
        Ok(())
    }
}
