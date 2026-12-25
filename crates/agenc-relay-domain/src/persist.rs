//! Durable projections of authoritative domain entities.
//!
//! Monitor query state, sockets, and output queues remain process-local.
//! Accounts, logical sessions, and channels have canonical durable
//! after-images. This module owns those values and the logical write set a plan
//! produces without naming a storage codec, key, or handle.

use std::fmt;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ControlPolicy, DeviceId, DeviceList, EntryId, Generation,
    InviteId, MaskSubject, MessageId, MonotonicTick, PublicCloak, Revision, ServerId, SessionId,
    TypedMask, UserId, UtcSecond,
};

use crate::decision::INVITE_LIFETIME_SECONDS;
use crate::error::DomainError;
use crate::model::{
    AccountLabelValue, AccountState, AwayText, ChannelKeyVerifier, ChannelModes, ChannelNameValue,
    ChannelState, ChannelTopic, DirectMessagePolicy, DisplayNameValue, GuestDirectMessagePolicy,
    HistoryPolicy, ListEntry, NicknameValue, PersistencePolicy, PresencePolicy, Principal, Role,
    SessionState, TopicText, Visibility,
};

/// The persisted value of one account.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableAccount {
    /// Immutable account authority.
    pub account_id: AccountId,
    /// Fingerprint of the root key, which signs the list of devices.
    pub root: [u8; 32],
    /// Number of the newest accepted list of devices, 0 before the first.
    pub roster_number: u64,
    /// Devices of the account.
    pub devices: DeviceList,
    /// Optional public label.
    pub label: Option<AccountLabelValue>,
    /// Account-wide presence policy.
    pub presence: PresencePolicy,
    /// Guest direct-message policy.
    pub guest_direct_messages: GuestDirectMessagePolicy,
    /// Authenticated direct-message policy.
    pub direct_messages: DirectMessagePolicy,
    /// Unilateral contacts in ascending Account ID order without duplicates.
    pub contacts: Vec<AccountId>,
    /// Reserved nicknames in canonical order without duplicates.
    pub reserved_nicknames: Vec<NicknameValue>,
    /// Account-session fence.
    pub session_generation: Generation,
    /// Revision of the last persisted change to this account.
    pub revision: Revision,
    /// Optional bounded administrative suspension that survives audit retention.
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

    /// Compares every persisted field except the revision.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.account_id == other.account_id
            && self.root == other.root
            && self.roster_number == other.roster_number
            && self.devices == other.devices
            && self.label == other.label
            && self.presence == other.presence
            && self.guest_direct_messages == other.guest_direct_messages
            && self.direct_messages == other.direct_messages
            && self.contacts == other.contacts
            && self.reserved_nicknames == other.reserved_nicknames
            && self.session_generation == other.session_generation
            && self.admin_suspension_expires_at == other.admin_suspension_expires_at
    }
}

/// The persisted coordinator-owned portion of one logical session.
///
/// Monitor selections are deliberately absent because they are process-local.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableSession {
    /// Immutable accepted session identity and storage key.
    pub session_id: SessionId,
    /// Immutable per-connection user identity.
    pub user_id: UserId,
    /// Server that owns the physical connection or suspended origin.
    pub home_server_id: ServerId,
    /// Optional authenticated account authority.
    pub account_id: Option<AccountId>,
    /// Device of the account that logged in, if a device did.
    pub device: Option<DeviceId>,
    /// Account-session fence, zero exactly for guests.
    pub account_session_generation: Generation,
    /// Current routing nickname.
    pub nickname: NicknameValue,
    /// Current prepared presentation name.
    pub display_name: DisplayNameValue,
    /// Independently random public cloak.
    pub public_cloak: PublicCloak,
    /// Optional bounded away text.
    pub away: Option<String>,
    /// Joined channel identities in ascending order without duplicates.
    pub joined_channels: Vec<ChannelInstanceId>,
    /// Accepted wall-clock creation second.
    pub created_at_utc: UtcSecond,
    /// Revision of the last authoritative session change.
    pub revision: Revision,
}

impl DurableSession {
    /// Captures every persistable field from one validated live session.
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

    /// Rebuilds one live session while clearing process-local state.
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

    /// Compares every persisted field except the revision. Another spelling of the nickname is
    /// another content, although both name the same user.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.content_key() == other.content_key()
    }

    fn content_key(&self) -> DurableSessionContentKey<'_> {
        (
            (
                &self.session_id,
                &self.user_id,
                &self.home_server_id,
                &self.account_id,
                &self.device,
                &self.account_session_generation,
                self.nickname.presentation(),
                &self.display_name,
                &self.public_cloak,
            ),
            (&self.away, &self.joined_channels, &self.created_at_utc),
        )
    }
}

/// Every durable session field except the revision, borrowed for comparison.
type DurableSessionContentKey<'a> = (
    (
        &'a SessionId,
        &'a UserId,
        &'a ServerId,
        &'a Option<AccountId>,
        &'a Option<DeviceId>,
        &'a Generation,
        &'a str,
        &'a DisplayNameValue,
        &'a PublicCloak,
    ),
    (&'a Option<String>, &'a [ChannelInstanceId], &'a UtcSecond),
);

/// The persisted value of one channel topic.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableTopic {
    /// Validated topic text.
    pub text: String,
    /// Topic assignment identity.
    pub message_id: MessageId,
    /// Live user that set the topic.
    pub setter: UserId,
    /// Authoritative topic second.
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
        // A cleared topic is stored as absent, never as empty text.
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

/// The persisted value of one typed list entry.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableListEntry {
    /// Entry identity.
    pub entry_id: EntryId,
    /// Canonical typed mask text.
    pub mask: String,
    /// Principal that created the entry.
    pub setter: Principal,
    /// Authoritative creation second.
    pub created_at: UtcSecond,
}

/// The persisted authority and timing of one live channel membership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableMembership {
    /// Live user identity and canonical vector key.
    pub user_id: UserId,
    /// Optional authenticated account authority.
    pub account_id: Option<AccountId>,
    /// Highest role granted to this live session.
    pub session_role: Role,
    /// Effective role after any durable account grant.
    pub effective_role: Role,
    /// Channel revision that accepted the membership.
    pub membership_revision: Revision,
    /// Accepted wall-clock join second.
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

/// The persisted wall-clock projection of one pending channel invite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableInvite {
    /// Immutable invite identity and canonical vector key.
    pub invite_id: InviteId,
    /// Guest User ID or authenticated Account ID authorized to consume it.
    pub target: Principal,
    /// Live user that created the invite.
    pub inviter: UserId,
    /// Channel revision that created the invite.
    pub creation_revision: Revision,
    /// Absolute expiry used to reconcile the invite after restart.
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
            mask: typed_mask_text(&entry.mask),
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

/// The complete persisted value of one channel.
#[derive(Clone, Eq, PartialEq)]
pub struct DurableChannel {
    /// Immutable channel creation identity.
    pub channel_id: ChannelInstanceId,
    /// Stable name and display spelling.
    pub name: ChannelNameValue,
    /// Discovery policy.
    pub visibility: Visibility,
    /// Lifetime policy; an ephemeral channel is stored while it exists.
    pub persistence: PersistencePolicy,
    /// Creator authority.
    pub creator: Principal,
    /// Authoritative creation second.
    pub created_at: UtcSecond,
    /// Revision of the last persisted change to this channel.
    pub revision: Revision,
    /// Simple channel modes.
    pub modes: ChannelModes,
    /// Optional Argon2id channel-key verifier; raw keys are never persisted.
    pub key_verifier: Option<ChannelKeyVerifier>,
    /// Optional membership limit.
    pub member_limit: Option<u16>,
    /// Optional topic.
    pub topic: Option<DurableTopic>,
    /// Live memberships in ascending User ID order.
    pub memberships: Vec<DurableMembership>,
    /// Durable account role grants in ascending Account ID order.
    pub role_grants: Vec<(AccountId, Role)>,
    /// Ban list in application order.
    pub bans: Vec<DurableListEntry>,
    /// Exception list in application order.
    pub exceptions: Vec<DurableListEntry>,
    /// Invite-exception list in application order.
    pub invite_exceptions: Vec<DurableListEntry>,
    /// Pending invites in ascending Invite ID order.
    pub invites: Vec<DurableInvite>,
    /// Message history policy.
    pub history: HistoryPolicy,
    /// Whether new channel delivery is administratively quarantined.
    pub admin_quarantined: bool,
}

impl DurableChannel {
    /// Projects one channel into its persisted value.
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

    /// Compares every persisted field except the revision.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.content_key() == other.content_key()
    }

    fn content_key(&self) -> ChannelContentKey<'_> {
        (
            (
                &self.channel_id,
                &self.name,
                &self.visibility,
                &self.persistence,
                &self.creator,
                &self.created_at,
            ),
            (
                (
                    &self.modes,
                    &self.key_verifier,
                    &self.member_limit,
                    &self.topic,
                    &self.memberships,
                    &self.role_grants,
                ),
                (
                    &self.bans,
                    &self.exceptions,
                    &self.invite_exceptions,
                    &self.invites,
                    &self.history,
                    &self.admin_quarantined,
                ),
            ),
        )
    }
}

/// Every persisted channel field except the revision, borrowed for comparison.
type ChannelContentKey<'a> = (
    (
        &'a ChannelInstanceId,
        &'a ChannelNameValue,
        &'a Visibility,
        &'a PersistencePolicy,
        &'a Principal,
        &'a UtcSecond,
    ),
    (
        (
            &'a ChannelModes,
            &'a Option<ChannelKeyVerifier>,
            &'a Option<u16>,
            &'a Option<DurableTopic>,
            &'a [DurableMembership],
            &'a [(AccountId, Role)],
        ),
        (
            &'a [DurableListEntry],
            &'a [DurableListEntry],
            &'a [DurableListEntry],
            &'a [DurableInvite],
            &'a HistoryPolicy,
            &'a bool,
        ),
    ),
);

/// One logical persisted write produced by a plan.
#[derive(Clone, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum DurableWrite {
    /// Store the complete after-image of one account.
    PutAccount(DurableAccount),
    /// Delete the row of a deleted account.
    DeleteAccount(AccountId),
    /// Store the complete after-image of one logical session.
    PutSession(DurableSession),
    /// Delete the row of a session that has ended.
    DeleteSession(SessionId),
    /// Store the complete after-image of one durable channel.
    PutChannel(DurableChannel),
    /// Delete the rows of a channel that has ended.
    DeleteChannel {
        /// Channel creation identity.
        channel_id: ChannelInstanceId,
        /// The name that it had.
        name: ChannelNameValue,
    },
}

/// Renders the exact canonical text that [`TypedMask::parse`] accepts.
pub(crate) fn typed_mask_text(mask: &TypedMask) -> String {
    let subject = match mask.subject() {
        MaskSubject::Account(random) => format!("$a:{}", random.to_text()),
        MaskSubject::User(user_id) => format!("$u:{}", user_id.to_base64url()),
        MaskSubject::Nickname(glob) => format!("$n:{}", glob.pattern()),
        MaskSubject::Cloak(glob) => format!("$c:{}", glob.pattern()),
    };
    if mask.is_quiet() {
        format!("$q:{subject}")
    } else {
        subject
    }
}

/// Rebuilds one typed mask from a value produced by [`typed_mask_text`].
pub(crate) fn duplicate_typed_mask(mask: &TypedMask) -> Result<TypedMask, DomainError> {
    Ok(TypedMask::parse(&typed_mask_text(mask))?)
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
        AccountDevice, AccountRandomId, DeviceId, DeviceList, Generation, InviteId, MonotonicTick,
        Revision, ServerId, SessionId, TypedMask, UserId, UtcSecond,
    };

    use super::{DurableAccount, DurableInvite, DurableSession, typed_mask_text};
    use crate::{
        AccountState, DisplayNameValue, DomainError, NicknameValue, PresencePolicy, Principal,
        SessionSeed, SessionState,
    };

    fn durable_account() -> Result<DurableAccount, DomainError> {
        let mut account = AccountState::new(
            AccountRandomId::from_bytes([1; 16]).to_account_id(),
            [2; 32],
            Generation::new(1)?,
            Revision::new(1)?,
        );
        account.roster_number = 3;
        account.devices = DeviceList::new(vec![AccountDevice {
            leaf_hash: [4; 32],
            login_hash: [5; 32],
        }])?;
        account
            .reserved_nicknames
            .insert(NicknameValue::parse("Alice")?);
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
                account_session_generation: Generation::new(1)?,
                nickname: NicknameValue::parse("Alice")?,
                display_name: DisplayNameValue::prepare("Alice")?,
                public_cloak: crate::model::test_public_cloak(1)?,
                created_at_utc: UtcSecond::from_unix_seconds(10),
                revision: Revision::new(1)?,
            },
        )))
    }

    fn durable_invite(expires_at: u64) -> Result<DurableInvite, crate::DomainError> {
        Ok(DurableInvite {
            invite_id: InviteId::from_bytes([8; 16]),
            target: Principal::Guest(UserId::from_bytes([9; 16])),
            inviter: UserId::from_bytes([10; 16]),
            creation_revision: Revision::new(1)?,
            expires_at_utc: UtcSecond::from_unix_seconds(expires_at),
        })
    }

    #[test]
    fn typed_mask_text_round_trips_every_subject_and_the_quiet_wrapper()
    -> Result<(), crate::DomainError> {
        let user = UserId::from_bytes([7; 16]).to_base64url();
        let account = AccountRandomId::from_bytes([8; 16]).to_text();
        for text in [
            format!("$u:{user}"),
            format!("$a:{account}"),
            "$n:spam*".to_owned(),
            "$c:*.example".to_owned(),
            format!("$q:$u:{user}"),
            "$q:$n:lo?d".to_owned(),
        ] {
            let mask = TypedMask::parse(&text)?;
            assert_eq!(typed_mask_text(&mask), text);
            assert!(TypedMask::parse(&typed_mask_text(&mask))? == mask);
        }
        assert_eq!(typed_mask_text(&TypedMask::parse("$n:a**b")?), "$n:a*b");
        Ok(())
    }

    #[test]
    fn durable_invite_rebases_remaining_utc_onto_monotonic_time() -> Result<(), crate::DomainError>
    {
        let invite = durable_invite(110)?.into_state(
            MonotonicTick::from_ticks(5_000),
            UtcSecond::from_unix_seconds(100),
        )?;
        assert_eq!(invite.expires_at, MonotonicTick::from_ticks(15_000));
        assert_eq!(invite.expires_at_utc, UtcSecond::from_unix_seconds(110));
        Ok(())
    }

    #[test]
    fn expired_durable_invite_is_non_live_at_restart_time() -> Result<(), crate::DomainError> {
        let now = MonotonicTick::from_ticks(5_000);
        let invite = durable_invite(99)?.into_state(now, UtcSecond::from_unix_seconds(100))?;
        assert_eq!(invite.expires_at, now);
        Ok(())
    }

    #[test]
    fn an_invitation_never_lasts_longer_after_a_restart() -> Result<(), crate::DomainError> {
        let now = MonotonicTick::from_ticks(5_000);
        let invite = durable_invite(86_400)?.into_state(now, UtcSecond::from_unix_seconds(100))?;
        assert_eq!(invite.expires_at, MonotonicTick::from_ticks(605_000));
        Ok(())
    }

    #[test]
    fn same_content_ignores_only_the_revision() -> Result<(), crate::DomainError> {
        let account = durable_account()?;
        let mut later = account.clone();
        later.revision = Revision::new(9)?;
        assert!(account.same_content(&later));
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
            assert!(!account.same_content(&changed));
        }
        let mut renamed = account.clone();
        renamed.reserved_nicknames = vec![NicknameValue::parse("alice")?];
        assert!(account.same_content(&renamed));

        let session = durable_session()?;
        let mut later = session.clone();
        later.revision = Revision::new(9)?;
        assert!(session.same_content(&later));
        let mut other_device = session.clone();
        other_device.device = None;
        assert!(!session.same_content(&other_device));
        let mut other_spelling = session.clone();
        let nickname = session.nickname.presentation().to_ascii_uppercase();
        other_spelling.nickname = NicknameValue::parse(&nickname)?;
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
        guest.account_session_generation = Generation::new(0)?;
        guest.device = None;
        assert!(guest.clone().into_state().is_ok());
        let mut with_device = guest.clone();
        with_device.device = Some(DeviceId::from_bytes([4; 16]));
        let mut with_generation = guest;
        with_generation.account_session_generation = Generation::new(1)?;
        let mut without_generation = durable_session()?;
        without_generation.account_session_generation = Generation::new(0)?;
        for corrupt in [with_device, with_generation, without_generation] {
            assert_eq!(
                corrupt.into_state().map(|_| ()),
                Err(DomainError::InvalidArgument)
            );
        }
        Ok(())
    }

    #[test]
    fn unsorted_projections_are_rejected_on_restore() -> Result<(), crate::DomainError> {
        let mut account = durable_account()?;
        account.reserved_nicknames =
            vec![NicknameValue::parse("bob")?, NicknameValue::parse("alice")?];
        assert_eq!(
            account.into_state().map(|_| ()),
            Err(crate::DomainError::InvalidArgument)
        );
        Ok(())
    }
}
