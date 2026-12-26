//! A channel: its members, their roles, its modes, lists, topic and invitations.

use std::cmp;
use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ControlPolicy, EntryId, InviteId, MessageId, MonotonicTick,
    Revision, TypedMask, UserId, UtcSecond,
};

use super::account::Principal;
use super::limits::{
    MAX_INVITES_PER_CHANNEL, MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL,
    MAX_ROLE_GRANTS_PER_CHANNEL,
};
use super::names::{ChannelNameValue, TopicText};
use crate::DomainError;

/// Channel discovery policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Visibility {
    /// Visible in bounded LIST results.
    Listed,
    /// Hidden from everybody who is not in it (`p`).
    Unlisted,
    /// Hidden in the same way (`s`), but only an owner with an account can choose it.
    Secret,
}

/// Channel lifetime policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PersistencePolicy {
    /// Destroy after the final membership and security preconditions clear.
    Ephemeral,
    /// Preserve the instance and durable policy through zero membership.
    Registered,
}

/// Optional plaintext channel-history policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HistoryPolicy {
    /// Do not retain retrievable plaintext history.
    Off,
    /// Retain new messages for one hour.
    OneHour,
    /// Retain new messages for twenty-four hours.
    TwentyFourHours,
    /// Retain new messages for seven days.
    SevenDays,
}

impl HistoryPolicy {
    pub(crate) fn is_allowed_for(self, channel: &ChannelState) -> bool {
        self == Self::Off
            || (channel.visibility == Visibility::Listed
                && channel.persistence == PersistencePolicy::Registered)
    }
}

/// Strict channel authorization role.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Role {
    /// Ordinary membership.
    Member,
    /// May speak in a moderated channel.
    Voice,
    /// May change topic, voice, and routine removals.
    HalfOperator,
    /// May change modes, bans, invites, and operator grants.
    Operator,
    /// May change policy and grant through administrator.
    Administrator,
    /// May change ownership, registration, and all lower roles.
    Owner,
}

impl Role {
    /// Returns the exact next lower role for a valid prefix-mode removal.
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

    /// Reports whether this role can grant the requested highest role.
    #[must_use]
    pub fn can_grant(self, requested: Self) -> bool {
        self >= requested
    }
}

/// Simple channel modes represented without the mandatory `+n` escape hatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelModes {
    /// Invite-only admission.
    pub invite_only: bool,
    /// Moderated speaking policy.
    pub moderated: bool,
    /// Topic changes require half-operator or higher.
    pub topic_protected: bool,
    /// A join secret must be verified before admission.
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

/// Fixed-size Argon2id verifier material for one channel join secret.
///
/// The domain stores and persists only the random salt and derived hash. Raw
/// channel keys remain runtime-owned external inputs and never enter domain
/// state, plans, events, or formatted diagnostics.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChannelKeyVerifier {
    salt: [u8; 16],
    hash: [u8; 32],
}

impl ChannelKeyVerifier {
    /// Wraps one already-derived verifier.
    #[must_use]
    pub const fn new(salt: [u8; 16], hash: [u8; 32]) -> Self {
        Self { salt, hash }
    }

    /// Returns the random Argon2id salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Returns the derived Argon2id hash.
    #[must_use]
    pub const fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// One live channel membership with session and effective roles separated.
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
    /// Creates a membership before any durable account grant is applied.
    #[must_use]
    pub const fn new(user_id: UserId, account_id: Option<AccountId>, role: Role) -> Self {
        Self {
            user_id,
            account_id,
            session_role: role,
            effective_role: role,
            membership_revision: Revision::INITIAL,
            joined_at: UtcSecond::UNIX_EPOCH,
        }
    }

    /// Creates a membership with its accepted channel revision and UTC second.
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

    /// Returns the live user identity.
    #[must_use]
    pub const fn user_id(self) -> UserId {
        self.user_id
    }

    /// Returns the highest effective authorization role.
    #[must_use]
    pub const fn role(self) -> Role {
        self.effective_role
    }

    /// Returns the immutable accepted membership revision used to fence history reads.
    #[must_use]
    pub const fn revision(self) -> Revision {
        self.membership_revision
    }
}

/// One channel topic and its immutable assignment identity.
pub struct ChannelTopic {
    pub(crate) text: TopicText,
    pub(crate) message_id: MessageId,
    pub(crate) setter: UserId,
    pub(crate) set_at: UtcSecond,
}

impl ChannelTopic {
    /// Borrows the validated topic text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// Returns the topic assignment identity.
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message_id
    }

    /// Returns the live user that set this topic.
    #[must_use]
    pub const fn setter(&self) -> UserId {
        self.setter
    }

    /// Returns the authoritative topic UTC second.
    #[must_use]
    pub const fn set_at(&self) -> UtcSecond {
        self.set_at
    }
}

impl ChannelTopic {
    /// Copies the topic by re-validating its text under the most permissive policy.
    pub(crate) fn duplicate(&self) -> Result<Self, DomainError> {
        Ok(Self {
            text: TopicText::try_from_str(self.text.as_str(), ControlPolicy::PermitHorizontalTab)?,
            message_id: self.message_id,
            setter: self.setter,
            set_at: self.set_at,
        })
    }
}

/// One typed channel list entry.
pub struct ListEntry {
    pub(crate) entry_id: EntryId,
    pub(crate) mask: TypedMask,
    pub(crate) setter: Principal,
    pub(crate) created_at: UtcSecond,
}

impl ListEntry {
    /// Creates one already validated typed list entry.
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

    /// Returns whether this is the quiet wrapper legal only in the ban list.
    #[must_use]
    pub const fn is_quiet(&self) -> bool {
        self.mask.is_quiet()
    }

    /// Returns the immutable list-entry identity used for removals.
    #[must_use]
    pub const fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    /// Borrows the canonical typed mask.
    #[must_use]
    pub const fn mask(&self) -> &TypedMask {
        &self.mask
    }

    /// Returns the principal that created this entry.
    #[must_use]
    pub const fn setter(&self) -> Principal {
        self.setter
    }

    /// Returns the authoritative creation second.
    #[must_use]
    pub const fn created_at(&self) -> UtcSecond {
        self.created_at
    }
}

impl ListEntry {
    /// Copies the entry by rebuilding its mask from the canonical text.
    pub(crate) fn duplicate(&self) -> Result<Self, DomainError> {
        Ok(Self {
            entry_id: self.entry_id,
            mask: crate::persist::duplicate_typed_mask(&self.mask)?,
            setter: self.setter,
            created_at: self.created_at,
        })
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

/// Authoritative channel state.
pub struct ChannelState {
    pub(crate) channel_id: ChannelInstanceId,
    pub(crate) name: ChannelNameValue,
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
        name: ChannelNameValue,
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

    /// Returns the immutable identity of this channel creation.
    #[must_use]
    pub const fn channel_id(&self) -> ChannelInstanceId {
        self.channel_id
    }

    /// Borrows the stable name and display spelling.
    #[must_use]
    pub const fn name(&self) -> &ChannelNameValue {
        &self.name
    }

    /// Returns the current channel revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the accepted UTC creation second.
    #[must_use]
    pub const fn created_at(&self) -> UtcSecond {
        self.created_at
    }

    /// Iterates live membership identities in canonical user order.
    pub fn members(&self) -> impl Iterator<Item = UserId> + '_ {
        self.memberships.keys().copied()
    }

    /// Borrows one typed mask list.
    #[must_use]
    pub fn mask_list(&self, list: crate::MaskList) -> &[ListEntry] {
        match list {
            crate::MaskList::Ban => &self.bans,
            crate::MaskList::Exception => &self.exceptions,
            crate::MaskList::InviteException => &self.invite_exceptions,
        }
    }

    /// Returns the channel discovery policy.
    #[must_use]
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// Returns the current channel lifetime policy.
    #[must_use]
    pub const fn persistence_policy(&self) -> PersistencePolicy {
        self.persistence
    }

    /// Returns the optional plaintext-history policy.
    #[must_use]
    pub const fn history_policy(&self) -> HistoryPolicy {
        self.history
    }

    /// Returns the exact live membership, including its accepted authorization revision.
    #[must_use]
    pub fn membership(&self, user_id: UserId) -> Option<Membership> {
        self.memberships.get(&user_id).copied()
    }

    /// Returns the simple channel-mode vector. Mandatory `+n` is structural.
    #[must_use]
    pub const fn modes(&self) -> ChannelModes {
        self.modes
    }

    /// Borrows the optional channel-key verifier without exposing a raw key.
    #[must_use]
    pub const fn key_verifier(&self) -> Option<&ChannelKeyVerifier> {
        self.key_verifier.as_ref()
    }

    /// Returns the optional simultaneous-membership limit.
    #[must_use]
    pub const fn member_limit(&self) -> Option<u16> {
        self.member_limit
    }

    /// Borrows the optional plaintext topic.
    #[must_use]
    pub const fn topic(&self) -> Option<&ChannelTopic> {
        self.topic.as_ref()
    }

    /// Returns one user's effective role when currently joined.
    #[must_use]
    pub fn role_of(&self, user_id: UserId) -> Option<Role> {
        self.memberships
            .get(&user_id)
            .map(|membership| membership.effective_role)
    }

    /// Returns the current number of memberships.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.memberships.len()
    }

    /// The invitations, with the people whom they are for.
    pub fn pending_invites(&self) -> impl Iterator<Item = (InviteId, Principal)> + '_ {
        let invites = self.invites.values();
        invites.map(|invite| (invite.invite_id, invite.target))
    }

    /// Computes the effective role for a prospective or current membership.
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

    pub(super) fn identities_and_limits_are_valid(&self) -> bool {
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

    pub(super) fn collection_limits_are_valid(&self) -> bool {
        self.memberships.len() <= MAX_MEMBERS_PER_CHANNEL
            && self.role_grants.len() <= MAX_ROLE_GRANTS_PER_CHANNEL
            && self.bans.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.exceptions.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.invite_exceptions.len() <= MAX_MASK_ENTRIES_PER_LIST
            && self.invites.len() <= MAX_INVITES_PER_CHANNEL
    }

    /// A plain member holds no grant; storage refuses one.
    fn grants_exceed_membership(&self) -> bool {
        self.role_grants.values().all(|role| *role > Role::Member)
    }

    pub(super) fn membership_identities_are_valid(&self) -> bool {
        self.memberships.iter().all(|(user_id, membership)| {
            *user_id == membership.user_id
                && membership.membership_revision.get() != 0
                && membership.membership_revision <= self.revision
        })
    }

    pub(super) fn invite_identities_are_valid(&self) -> bool {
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

impl ChannelState {
    /// Copies the complete live channel for plan projection.
    pub(crate) fn duplicate(&self) -> Result<Self, DomainError> {
        Ok(Self {
            channel_id: self.channel_id,
            name: self.name.clone(),
            visibility: self.visibility,
            persistence: self.persistence,
            creator: self.creator,
            created_at: self.created_at,
            revision: self.revision,
            modes: self.modes,
            key_verifier: self.key_verifier,
            member_limit: self.member_limit,
            topic: self
                .topic
                .as_ref()
                .map(ChannelTopic::duplicate)
                .transpose()?,
            memberships: self.memberships.clone(),
            role_grants: self.role_grants.clone(),
            bans: duplicate_entries(&self.bans)?,
            exceptions: duplicate_entries(&self.exceptions)?,
            invite_exceptions: duplicate_entries(&self.invite_exceptions)?,
            invites: self.invites.clone(),
            history: self.history,
            admin_quarantined: self.admin_quarantined,
        })
    }
}

fn duplicate_entries(entries: &[ListEntry]) -> Result<Vec<ListEntry>, DomainError> {
    entries.iter().map(ListEntry::duplicate).collect()
}
