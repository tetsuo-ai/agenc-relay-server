//! A channel: its members, their roles, its modes, lists, topic and invitations.

use std::cmp;
use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountId, BoundedUtf8, ChannelInstanceId, ChannelName, EntryId, InviteId, MessageId,
    MonotonicTick, Revision, TypedMask, UserId, UtcSecond,
};

use super::account::Principal;
use super::limits::{
    MAX_INVITES_PER_CHANNEL, MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL,
    MAX_ROLE_GRANTS_PER_CHANNEL,
};
use crate::DomainError;

/// The topic of a channel.
pub type TopicText = BoundedUtf8<0, 1024>;

/// Who can find a channel.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Visibility {
    /// Everybody. `LIST` shows it.
    Listed,
    /// Only its members (`p`).
    Unlisted,
    /// Only its members too (`s`), but only an owner with an account can choose it.
    Secret,
}

/// How long a channel stays.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PersistencePolicy {
    /// It ends with its last member.
    Ephemeral,
    /// It stays without members, with the roles of the accounts.
    Registered,
}

/// How long the messages of a channel are kept.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HistoryPolicy {
    /// They are not kept.
    Off,
    /// One hour.
    OneHour,
    /// A day.
    TwentyFourHours,
    /// A week.
    SevenDays,
}

impl HistoryPolicy {
    pub(crate) fn is_allowed_for(self, channel: &ChannelState) -> bool {
        self == Self::Off
            || (channel.visibility == Visibility::Listed
                && channel.persistence == PersistencePolicy::Registered)
    }
}

/// What a member may do in a channel. Each role can do what the ones below it can.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Role {
    /// A member without a special role.
    Member,
    /// May speak in a moderated channel.
    Voice,
    /// May set the topic, give a voice and remove members (`h`).
    HalfOperator,
    /// May change modes and lists, invite, and make operators (`o`).
    Operator,
    /// May make administrators too (`a`).
    Administrator,
    /// Decides about the channel itself, and can make other owners (`q`).
    Owner,
}

impl Role {
    /// What is left when the role is taken away.
    #[must_use]
    pub const fn next_lower(self) -> Option<Self> {
        match self {
            Self::Member => None,
            Self::Voice => Some(Self::Member),
            Self::HalfOperator => Some(Self::Voice),
            Self::Operator => Some(Self::HalfOperator),
            Self::Administrator => Some(Self::Operator),
            Self::Owner => Some(Self::Administrator),
        }
    }
}

/// The modes that are on or off. `n` is not among them, because it is always on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelModes {
    /// Only somebody who is invited can join (`i`).
    pub invite_only: bool,
    /// Only members with a voice can speak (`m`).
    pub moderated: bool,
    /// Only half-operators and above set the topic (`t`).
    pub topic_protected: bool,
    /// Only somebody with the key can join (`k`).
    pub join_key: bool,
}

impl Default for ChannelModes {
    fn default() -> Self {
        Self {
            invite_only: false,
            moderated: false,
            topic_protected: true,
            join_key: false,
        }
    }
}

/// What a channel key is checked with: a random salt, and the hash that Argon2id makes of the key.
///
/// The key itself never gets here.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChannelKeyVerifier {
    salt: [u8; 16],
    hash: [u8; 32],
}

impl ChannelKeyVerifier {
    /// The hash of a key with this salt.
    #[must_use]
    pub const fn new(salt: [u8; 16], hash: [u8; 32]) -> Self {
        Self { salt, hash }
    }

    /// The salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// The hash.
    #[must_use]
    pub const fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// A session in a channel.
///
/// The role of the session can be lower than what counts: in a registered channel an account can
/// have a role for all its sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Membership {
    pub(crate) user_id: UserId,
    pub(crate) account_id: Option<AccountId>,
    pub(crate) session_role: Role,
    pub(crate) effective_role: Role,
    pub(crate) membership_revision: Revision,
    pub(crate) joined_at: UtcSecond,
}

impl Membership {
    #[cfg(test)]
    pub(crate) const fn new(user_id: UserId, account_id: Option<AccountId>, role: Role) -> Self {
        let joined_at = UtcSecond::from_unix_seconds(0);
        Self::joined(user_id, account_id, role, Revision::INITIAL, joined_at)
    }

    /// Somebody who comes in with this role, at this revision and time.
    #[must_use]
    pub const fn joined(
        user_id: UserId,
        account_id: Option<AccountId>,
        role: Role,
        membership_revision: Revision,
        joined_at: UtcSecond,
    ) -> Self {
        Self {
            user_id,
            account_id,
            session_role: role,
            effective_role: role,
            membership_revision,
            joined_at,
        }
    }

    /// Who it is.
    #[must_use]
    pub const fn user_id(self) -> UserId {
        self.user_id
    }

    /// The role that counts.
    #[must_use]
    pub const fn role(self) -> Role {
        self.effective_role
    }

    /// The revision with which the membership began. A question about the history holds only for
    /// it.
    #[must_use]
    pub const fn revision(self) -> Revision {
        self.membership_revision
    }
}

/// A topic, and who set it.
#[derive(Clone)]
pub struct ChannelTopic {
    pub(crate) text: TopicText,
    pub(crate) message_id: MessageId,
    pub(crate) setter: UserId,
    pub(crate) set_at: UtcSecond,
}

impl ChannelTopic {
    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// Who set it. The person can be gone.
    #[must_use]
    pub const fn setter(&self) -> UserId {
        self.setter
    }

    /// When it was set.
    #[must_use]
    pub const fn set_at(&self) -> UtcSecond {
        self.set_at
    }
}

/// An entry in a list of masks.
#[derive(Clone)]
pub struct ListEntry {
    pub(crate) entry_id: EntryId,
    pub(crate) mask: TypedMask,
    pub(crate) setter: Principal,
    pub(crate) created_at: UtcSecond,
}

impl ListEntry {
    /// An entry for a mask.
    #[must_use]
    pub const fn new(
        entry_id: EntryId,
        mask: TypedMask,
        setter: Principal,
        created_at: UtcSecond,
    ) -> Self {
        Self {
            entry_id,
            mask,
            setter,
            created_at,
        }
    }

    /// The ID of the entry.
    #[must_use]
    pub const fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// Whom it means.
    #[must_use]
    pub const fn mask(&self) -> &TypedMask {
        &self.mask
    }

    /// When it was made.
    #[must_use]
    pub const fn created_at(&self) -> UtcSecond {
        self.created_at
    }
}

#[derive(Clone)]
pub(crate) struct Invite {
    pub(crate) invite_id: InviteId,
    pub(crate) target: Principal,
    pub(crate) inviter: UserId,
    pub(crate) creation_revision: Revision,
    pub(crate) expires_at: MonotonicTick,
    pub(crate) expires_at_utc: UtcSecond,
}

/// A channel.
#[derive(Clone)]
pub struct ChannelState {
    pub(crate) channel_id: ChannelInstanceId,
    pub(crate) name: ChannelName,
    pub(crate) visibility: Visibility,
    pub(crate) persistence: PersistencePolicy,
    pub(crate) creator: Principal,
    pub(crate) created_at: UtcSecond,
    pub(crate) revision: Revision,
    pub(crate) modes: ChannelModes,
    pub(crate) key_verifier: Option<ChannelKeyVerifier>,
    pub(crate) member_limit: Option<u16>,
    pub(crate) topic: Option<ChannelTopic>,
    pub(crate) memberships: BTreeMap<UserId, Membership>,
    pub(crate) role_grants: BTreeMap<AccountId, Role>,
    pub(crate) bans: Vec<ListEntry>,
    pub(crate) exceptions: Vec<ListEntry>,
    pub(crate) invite_exceptions: Vec<ListEntry>,
    pub(crate) invites: BTreeMap<InviteId, Invite>,
    pub(crate) history: HistoryPolicy,
    pub(crate) admin_quarantined: bool,
}

impl ChannelState {
    pub(crate) fn new_ephemeral(
        channel_id: ChannelInstanceId,
        name: ChannelName,
        creator: Principal,
        creator_membership: Membership,
        created_at: UtcSecond,
        revision: Revision,
    ) -> Self {
        let mut memberships = BTreeMap::new();
        memberships.insert(creator_membership.user_id, creator_membership);
        Self {
            channel_id,
            name,
            visibility: Visibility::Listed,
            persistence: PersistencePolicy::Ephemeral,
            creator,
            created_at,
            revision,
            modes: ChannelModes::default(),
            key_verifier: None,
            member_limit: None,
            topic: None,
            memberships,
            role_grants: BTreeMap::new(),
            bans: Vec::new(),
            exceptions: Vec::new(),
            invite_exceptions: Vec::new(),
            invites: BTreeMap::new(),
            history: HistoryPolicy::Off,
            admin_quarantined: false,
        }
    }

    /// The ID of the channel. Another channel with the same name has another one.
    #[must_use]
    pub const fn channel_id(&self) -> ChannelInstanceId {
        self.channel_id
    }

    /// The name, as whoever made the channel wrote it.
    #[must_use]
    pub const fn name(&self) -> &ChannelName {
        &self.name
    }

    /// The revision of the last change.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// When it was made.
    #[must_use]
    pub const fn created_at(&self) -> UtcSecond {
        self.created_at
    }

    /// Who is in the channel, in the order of the user IDs.
    pub fn members(&self) -> impl Iterator<Item = UserId> + '_ {
        self.memberships.keys().copied()
    }

    /// A list of masks.
    #[must_use]
    pub fn mask_list(&self, list: crate::MaskList) -> &[ListEntry] {
        match list {
            crate::MaskList::Ban => &self.bans,
            crate::MaskList::Exception => &self.exceptions,
            crate::MaskList::InviteException => &self.invite_exceptions,
        }
    }

    /// Who can find it.
    #[must_use]
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// How long it stays.
    #[must_use]
    pub const fn persistence_policy(&self) -> PersistencePolicy {
        self.persistence
    }

    /// How long its messages are kept.
    #[must_use]
    pub const fn history_policy(&self) -> HistoryPolicy {
        self.history
    }

    /// The membership of somebody.
    #[must_use]
    pub fn membership(&self, user_id: UserId) -> Option<Membership> {
        self.memberships.get(&user_id).copied()
    }

    /// The modes that are on or off.
    #[must_use]
    pub const fn modes(&self) -> ChannelModes {
        self.modes
    }

    /// What its key is checked with, if it has one.
    #[must_use]
    pub const fn key_verifier(&self) -> Option<&ChannelKeyVerifier> {
        self.key_verifier.as_ref()
    }

    /// How many members its operators allow.
    #[must_use]
    pub const fn member_limit(&self) -> Option<u16> {
        self.member_limit
    }

    /// The topic, if there is one.
    #[must_use]
    pub const fn topic(&self) -> Option<&ChannelTopic> {
        self.topic.as_ref()
    }

    /// The role of somebody who is in the channel.
    #[must_use]
    pub fn role_of(&self, user_id: UserId) -> Option<Role> {
        self.memberships
            .get(&user_id)
            .map(|membership| membership.effective_role)
    }

    /// How many members it has.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.memberships.len()
    }

    /// The role that counts for a membership: that of the session or that of its account, whichever
    /// is higher.
    #[must_use]
    pub fn effective_role(&self, membership: Membership) -> Role {
        let grant = membership
            .account_id
            .and_then(|account_id| self.role_grants.get(&account_id).copied())
            .unwrap_or(Role::Member);
        cmp::max(membership.session_role, grant)
    }

    /// The invitations for which `is_wanted` holds.
    pub(crate) fn invites_that(&self, is_wanted: impl Fn(&Invite) -> bool) -> Vec<InviteId> {
        let wanted = self.invites.values().filter(|invite| is_wanted(invite));
        wanted.map(|invite| invite.invite_id).collect()
    }

    pub(crate) fn matching_invite(
        &self,
        principal: Principal,
        now: MonotonicTick,
    ) -> Option<InviteId> {
        self.invites
            .values()
            .find(|invite| invite.target == principal && now < invite.expires_at)
            .map(|invite| invite.invite_id)
    }

    pub(crate) fn validate(&self) -> Result<(), DomainError> {
        if !self.identities_and_limits_are_valid() {
            return Err(DomainError::InvariantViolation);
        }
        if self.modes.join_key != self.key_verifier.is_some() {
            return Err(DomainError::InvariantViolation);
        }
        if !self.history.is_allowed_for(self) {
            return Err(DomainError::InvariantViolation);
        }
        if !self.registered_owner_is_preserved() {
            return Err(DomainError::InvariantViolation);
        }
        if !self.membership_roles_are_current() {
            return Err(DomainError::InvariantViolation);
        }
        Ok(())
    }

    fn identities_and_limits_are_valid(&self) -> bool {
        self.lifetime_shape_is_valid()
            && self.collection_limits_are_valid()
            && self.grants_exceed_membership()
            && self.membership_identities_are_valid()
            && self.invite_identities_are_valid()
    }

    fn lifetime_shape_is_valid(&self) -> bool {
        self.persistence == PersistencePolicy::Registered
            || (!self.memberships.is_empty() && self.role_grants.is_empty())
    }

    fn collection_limits_are_valid(&self) -> bool {
        self.memberships.len() <= MAX_MEMBERS_PER_CHANNEL
            && self.role_grants.len() <= MAX_ROLE_GRANTS_PER_CHANNEL
            && self.bans.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.exceptions.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.invite_exceptions.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.invites.len() <= MAX_INVITES_PER_CHANNEL
    }

    /// An account without a special role is not among the roles.
    fn grants_exceed_membership(&self) -> bool {
        self.role_grants.values().all(|role| *role > Role::Member)
    }

    fn membership_identities_are_valid(&self) -> bool {
        self.memberships.iter().all(|(user_id, membership)| {
            *user_id == membership.user_id
                && membership.membership_revision.get() != 0
                && membership.membership_revision <= self.revision
        })
    }

    fn invite_identities_are_valid(&self) -> bool {
        self.invites.iter().all(|(invite_id, invite)| {
            *invite_id == invite.invite_id
                && invite.creation_revision.get() != 0
                && invite.creation_revision <= self.revision
        })
    }

    fn registered_owner_is_preserved(&self) -> bool {
        self.persistence != PersistencePolicy::Registered
            || self.role_grants.values().any(|role| *role == Role::Owner)
    }

    fn membership_roles_are_current(&self) -> bool {
        self.memberships.values().copied().all(|membership| {
            membership.effective_role == self.effective_role(membership)
                && (self.persistence != PersistencePolicy::Registered
                    || membership.account_id.is_none()
                    || membership.session_role == Role::Member)
        })
    }
}
