//! Authoritative value state and its local invariants.

use std::cmp;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use agenc_relay_types::{
    AccountId, AccountLabel, BoundedUtf8, ChannelInstanceId, ChannelName, ControlPolicy, DeviceId,
    DeviceList, DisplayName, EntryId, Generation, InviteId, MessageId, MonotonicTick, Nickname,
    PublicCloak, Revision, ServerId, SessionId, TypedMask, UserId, UtcSecond,
};

use crate::DomainError;
use crate::persist::{DurableAccount, DurableChannel};
use crate::presence::NicknameWatchers;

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

/// Unvalidated values used to construct the live operational ceiling view.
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

/// Validated reloadable ceilings consulted by domain decisions.
///
/// Hard protocol maxima remain fixed. Lowering this view blocks new use but
/// does not invalidate or remove already accepted state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalLimits {
    values: OperationalLimitValues,
}

/// Exact live-use floors captured before a configuration activation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationalUsage {
    /// Greatest live session count belonging to one account.
    pub sessions_per_account: usize,
    /// Greatest joined-channel count on one live session.
    pub channels_per_session: usize,
    /// Greatest live membership count in one channel.
    pub members_per_channel: usize,
    /// Current channel count.
    pub channels: usize,
    /// Greatest pending-invite count in one channel.
    pub invites_per_channel: usize,
    /// Greatest pending-invite count naming one principal.
    pub invites_per_principal: usize,
    /// Current pending-invite count across all channels.
    pub invites_global: usize,
    /// Greatest contact count on one account.
    pub contacts_per_account: usize,
}

impl OperationalLimits {
    /// The hard protocol maxima used until a validated runtime profile is installed.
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

    /// Validates nonzero ceilings at or below every hard protocol maximum.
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

    /// Returns the validated values.
    #[must_use]
    pub const fn values(self) -> OperationalLimitValues {
        self.values
    }

    /// Returns whether a captured live-use view fits within these ceilings.
    ///
    /// This is diagnostic only. Reload activation may install ceilings below
    /// current use so existing state can drain while subsequent decisions are
    /// fenced by the new values.
    #[must_use]
    pub const fn admits(self, usage: OperationalUsage) -> bool {
        usage.sessions_per_account <= self.values.sessions_per_account
            && usage.channels_per_session <= self.values.channels_per_session
            && usage.members_per_channel <= self.values.members_per_channel
            && usage.channels <= self.values.channels
            && usage.invites_per_channel <= self.values.invites_per_channel
            && usage.invites_per_principal <= self.values.invites_per_principal
            && usage.invites_global <= self.values.invites_global
            && usage.contacts_per_account <= self.values.contacts_per_account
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

/// A validated away message.
pub type AwayText = BoundedUtf8<0, 256>;
/// A validated plaintext topic.
pub type TopicText = BoundedUtf8<0, 1024>;

fn copy_bounded(input: &str) -> Result<String, DomainError> {
    let mut output = String::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| DomainError::AllocationFailed)?;
    output.push_str(input);
    Ok(output)
}

/// A domain-owned nickname with routing identity separate from presentation.
#[derive(Clone)]
pub struct NicknameValue {
    presentation: String,
    canonical: String,
}

impl PartialEq for NicknameValue {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for NicknameValue {}

impl PartialOrd for NicknameValue {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NicknameValue {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for NicknameValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl NicknameValue {
    /// Copies one already validated foundational nickname.
    pub fn from_validated(nickname: &Nickname) -> Result<Self, DomainError> {
        Ok(Self {
            presentation: copy_bounded(nickname.presentation())?,
            canonical: copy_bounded(nickname.canonical())?,
        })
    }

    /// Parses and owns one nickname.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&Nickname::parse(input)?)
    }

    /// Borrows the first accepted display spelling.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// Borrows the lowercase routing identity.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

/// A domain-owned channel name with routing identity separate from presentation.
#[derive(Clone)]
pub struct ChannelNameValue {
    presentation: String,
    canonical: String,
}

impl PartialEq for ChannelNameValue {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for ChannelNameValue {}

impl PartialOrd for ChannelNameValue {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ChannelNameValue {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for ChannelNameValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl ChannelNameValue {
    /// Copies one already validated foundational channel name.
    pub fn from_validated(channel: &ChannelName) -> Result<Self, DomainError> {
        Ok(Self {
            presentation: copy_bounded(channel.presentation())?,
            canonical: copy_bounded(channel.canonical())?,
        })
    }

    /// Parses and owns one channel name.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&ChannelName::parse(input)?)
    }

    /// Borrows the first accepted display spelling.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// Borrows the lowercase routing identity.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

/// A domain-owned prepared display name.
#[derive(Clone, Eq, PartialEq)]
pub struct DisplayNameValue(String);

impl DisplayNameValue {
    /// Copies one prepared display name.
    pub fn from_validated(display_name: &DisplayName) -> Result<Self, DomainError> {
        copy_bounded(display_name.as_str()).map(Self)
    }

    /// Applies the pinned preparation profile and owns the result.
    pub fn prepare(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&DisplayName::prepare(input)?)
    }

    /// Borrows prepared public display text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A domain-owned public account label.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountLabelValue(String);

impl AccountLabelValue {
    /// Copies one validated public account label.
    pub fn from_validated(label: &AccountLabel) -> Result<Self, DomainError> {
        copy_bounded(label.as_str()).map(Self)
    }

    /// Parses and owns one public account label.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&AccountLabel::parse(input)?)
    }

    /// Borrows the exact public spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Domain authority carried by one session or durable channel creator.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Principal {
    /// Authority belonging only to one live guest user.
    Guest(UserId),
    /// Authority belonging to one immutable account.
    Account(AccountId),
}

impl Principal {
    /// Returns the account authority when this principal is authenticated.
    #[must_use]
    pub const fn account_id(self) -> Option<AccountId> {
        match self {
            Self::Guest(_) => None,
            Self::Account(account_id) => Some(account_id),
        }
    }
}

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

/// Account-wide presence visibility.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PresencePolicy {
    /// Presence may be projected under the documented visibility rules.
    Public,
    /// Presence is visible only through shared or mutual-contact context.
    Private,
}

/// Policy for direct messages sent by guests.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GuestDirectMessagePolicy {
    /// Permit a guest sender.
    Allow,
    /// Reject every guest sender.
    Deny,
}

/// Policy for direct messages sent by another account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DirectMessagePolicy {
    /// Permit every authenticated sender.
    Allow,
    /// Permit only accounts in the recipient's unilateral contact set.
    Contacts,
    /// Reject messages from other accounts.
    Deny,
}

/// One account's public and authorization-relevant domain state.
#[derive(Clone)]
pub struct AccountState {
    pub(crate) account_id: AccountId,
    pub(crate) root: [u8; 32],
    pub(crate) roster_number: u64,
    pub(crate) devices: DeviceList,
    pub(crate) label: Option<AccountLabelValue>,
    pub(crate) presence: PresencePolicy,
    pub(crate) guest_direct_messages: GuestDirectMessagePolicy,
    pub(crate) direct_messages: DirectMessagePolicy,
    pub(crate) contacts: BTreeSet<AccountId>,
    pub(crate) reserved_nicknames: BTreeSet<NicknameValue>,
    pub(crate) session_generation: Generation,
    pub(crate) revision: Revision,
    pub(crate) admin_suspension_expires_at: Option<UtcSecond>,
}

impl AccountState {
    /// Creates an account with the default policies.
    ///
    /// `root` is the fingerprint of the key that signs the account's list of devices.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        root: [u8; 32],
        session_generation: Generation,
        revision: Revision,
    ) -> Self {
        Self::with_policies(
            account_id,
            root,
            session_generation,
            revision,
            PresencePolicy::Private,
            GuestDirectMessagePolicy::Allow,
            DirectMessagePolicy::Allow,
        )
    }

    /// Creates an account with the policies that the operator chose for new accounts.
    #[must_use]
    pub fn with_policies(
        account_id: AccountId,
        root: [u8; 32],
        session_generation: Generation,
        revision: Revision,
        presence: PresencePolicy,
        guest_direct_messages: GuestDirectMessagePolicy,
        direct_messages: DirectMessagePolicy,
    ) -> Self {
        Self {
            account_id,
            root,
            roster_number: 0,
            devices: DeviceList::default(),
            label: None,
            presence,
            guest_direct_messages,
            direct_messages,
            contacts: BTreeSet::new(),
            reserved_nicknames: BTreeSet::new(),
            session_generation,
            revision,
            admin_suspension_expires_at: None,
        }
    }

    /// Returns the immutable account authority.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The fingerprint of the root key, which signs the account's list of devices.
    #[must_use]
    pub const fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The number of the newest accepted list of devices, 0 before the first.
    #[must_use]
    pub const fn roster_number(&self) -> u64 {
        self.roster_number
    }

    /// The devices of the account.
    #[must_use]
    pub const fn devices(&self) -> &DeviceList {
        &self.devices
    }

    /// Borrows the optional public label.
    #[must_use]
    pub const fn label(&self) -> Option<&AccountLabelValue> {
        self.label.as_ref()
    }

    /// Returns the account-session fence.
    #[must_use]
    pub const fn session_generation(&self) -> Generation {
        self.session_generation
    }

    /// Returns the account revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the account-wide presence policy.
    #[must_use]
    pub const fn presence_policy(&self) -> PresencePolicy {
        self.presence
    }

    /// Returns the guest direct-message policy.
    #[must_use]
    pub const fn guest_direct_message_policy(&self) -> GuestDirectMessagePolicy {
        self.guest_direct_messages
    }

    /// Returns the authenticated direct-message policy.
    #[must_use]
    pub const fn direct_message_policy(&self) -> DirectMessagePolicy {
        self.direct_messages
    }

    /// Until when an operator has suspended the account, if the suspension lasts at `now`.
    #[must_use]
    pub fn suspended_until(&self, now: UtcSecond) -> Option<UtcSecond> {
        self.admin_suspension_expires_at
            .filter(|expires_at| now < *expires_at)
    }

    /// Whether an operator has suspended the account and the suspension lasts at `now`.
    pub(crate) fn is_suspended(&self, now: UtcSecond) -> bool {
        self.suspended_until(now).is_some()
    }
}

impl AccountState {
    /// Iterates reserved nicknames in canonical order.
    pub fn reserved_nicknames(&self) -> impl Iterator<Item = &NicknameValue> {
        self.reserved_nicknames.iter()
    }

    /// Iterates unilateral contacts in ascending Account ID order.
    pub fn contacts(&self) -> impl Iterator<Item = AccountId> + '_ {
        self.contacts.iter().copied()
    }
}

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
    pub nickname: NicknameValue,
    /// Prepared presentation name.
    pub display_name: DisplayNameValue,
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
    pub(crate) nickname: NicknameValue,
    pub(crate) display_name: DisplayNameValue,
    pub(crate) public_cloak: PublicCloak,
    pub(crate) away: Option<AwayText>,
    pub(crate) monitored_nicknames: BTreeSet<NicknameValue>,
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
    pub const fn nickname(&self) -> &NicknameValue {
        &self.nickname
    }

    /// Returns the independently generated visible cloak.
    #[must_use]
    pub const fn public_cloak(&self) -> PublicCloak {
        self.public_cloak
    }

    /// Borrows the prepared presentation name.
    #[must_use]
    pub const fn display_name(&self) -> &DisplayNameValue {
        &self.display_name
    }

    /// Borrows the optional per-session away value.
    #[must_use]
    pub const fn away(&self) -> Option<&AwayText> {
        self.away.as_ref()
    }

    /// Iterates monitored canonical nicknames in deterministic order.
    pub fn monitored_nicknames(&self) -> impl Iterator<Item = &NicknameValue> {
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

    /// A plain member holds no grant; storage refuses one.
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

/// Complete pure authoritative state.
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

impl DomainState {
    /// Creates empty state at revision zero.
    pub fn new() -> Result<Self, DomainError> {
        Ok(Self::at_revision(Revision::new(0)?))
    }

    /// Creates empty state at an explicit revision for boundary tests.
    #[must_use]
    pub fn at_revision(revision: Revision) -> Self {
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

    /// Installs validated operational ceilings for subsequent decisions.
    pub fn set_operational_limits(&mut self, limits: OperationalLimits) {
        self.operational_limits = limits;
    }

    /// Returns the operational ceilings consulted by subsequent decisions.
    #[must_use]
    pub const fn operational_limits(&self) -> OperationalLimits {
        self.operational_limits
    }

    /// Captures exact live use for diagnostics.
    ///
    /// Pending invitations are counted conservatively until their ordinary
    /// expiry mutation removes them. This view is not a reload floor: lowered
    /// ceilings retain existing state and fence subsequent decisions.
    pub fn operational_usage(&self) -> Result<OperationalUsage, DomainError> {
        let mut account_sessions = BTreeMap::<AccountId, usize>::new();
        let mut invite_principals = BTreeMap::<Principal, usize>::new();
        let mut usage = OperationalUsage {
            channels: self.channels.len(),
            ..OperationalUsage::default()
        };
        for session in self.sessions.values() {
            usage.channels_per_session = usage
                .channels_per_session
                .max(session.joined_channels.len());
            if let Some(account_id) = session.account_id
                && session.device.is_none()
            {
                let count = account_sessions.entry(account_id).or_default();
                *count = count.checked_add(1).ok_or(DomainError::Overflow)?;
                usage.sessions_per_account = usage.sessions_per_account.max(*count);
            }
        }
        for channel in self.channels.values() {
            usage.members_per_channel = usage.members_per_channel.max(channel.memberships.len());
            usage.invites_per_channel = usage.invites_per_channel.max(channel.invites.len());
            usage.invites_global = usage
                .invites_global
                .checked_add(channel.invites.len())
                .ok_or(DomainError::Overflow)?;
            for invite in channel.invites.values() {
                let count = invite_principals.entry(invite.target).or_default();
                *count = count.checked_add(1).ok_or(DomainError::Overflow)?;
                usage.invites_per_principal = usage.invites_per_principal.max(*count);
            }
        }
        for account in self.accounts.values() {
            usage.contacts_per_account = usage.contacts_per_account.max(account.contacts.len());
        }
        Ok(usage)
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

    /// Applies a committed federation authority fence without discarding physical rows.
    pub fn fence_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.insert(peer);
        self.fenced_federation_peers.insert(peer);
    }

    /// Allows a new incarnation after all sessions behind its old fence are gone.
    pub fn resume_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.remove(&peer);
        self.fenced_federation_peers.remove(&peer);
    }

    /// Keeps grace visibility while refusing new execution and direct targeting.
    pub fn suspend_federation_peer(&mut self, peer: ServerId) {
        self.suspended_federation_peers.insert(peer);
    }

    /// Whether a session can execute or become a new direct-message target.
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

    /// Applies one committed bounded account suspension.
    pub fn admin_suspend_account(
        &mut self,
        account_id: AccountId,
        expires_at: UtcSecond,
    ) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or(DomainError::NotFound)?;
        account.admin_suspension_expires_at = Some(expires_at);
        account.revision = revision;
        self.revision = revision;
        Ok(())
    }

    /// Removes one committed account suspension.
    pub fn admin_restore_account(&mut self, account_id: AccountId) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or(DomainError::NotFound)?;
        if account.admin_suspension_expires_at.take().is_none() {
            return Err(DomainError::NotFound);
        }
        account.revision = revision;
        self.revision = revision;
        Ok(())
    }

    /// Applies one committed channel-delivery quarantine. The channel keeps its revision, because
    /// the edges do not hear of a quarantine and would refuse every event with a newer one.
    pub fn admin_quarantine_channel(
        &mut self,
        channel_id: ChannelInstanceId,
    ) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let channel = self
            .channels
            .get_mut(&channel_id)
            .ok_or(DomainError::NotFound)?;
        if channel.persistence != PersistencePolicy::Registered || channel.admin_quarantined {
            return Err(DomainError::NotFound);
        }
        channel.admin_quarantined = true;
        self.revision = revision;
        Ok(())
    }

    /// Counts one committed purge of a plaintext history. No channel changes with it.
    pub fn admin_purge_history(&mut self) -> Result<(), DomainError> {
        self.revision = next_revision(self.revision)?;
        Ok(())
    }

    /// Returns whether account authority is suspended at `now`.
    #[must_use]
    pub fn account_is_suspended(&self, account_id: AccountId, now: UtcSecond) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.is_suspended(now))
    }

    /// Returns whether the verified audit chain retains a suspension entry,
    /// including one whose bounded effect has already expired.
    #[must_use]
    pub fn account_has_admin_suspension(&self, account_id: AccountId) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.admin_suspension_expires_at.is_some())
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

    /// Returns whether new delivery to a channel is quarantined.
    #[must_use]
    pub fn channel_is_quarantined(&self, channel_id: ChannelInstanceId) -> bool {
        self.channels
            .get(&channel_id)
            .is_some_and(|channel| channel.admin_quarantined)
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

    /// Checks every cross-index and model invariant without changing state.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.validate_sessions()?;
        self.validate_channels()?;
        self.validate_accounts()
    }

    fn validate_sessions(&self) -> Result<(), DomainError> {
        let monitored: usize = self
            .sessions
            .values()
            .map(|session| session.monitored_nicknames.len())
            .sum();
        let of_accounts: usize = self.account_sessions.values().map(BTreeSet::len).sum();
        let with_account = self
            .sessions
            .values()
            .filter(|session| session.account_id.is_some())
            .count();
        if self.sessions.len() != self.session_ids.len()
            || self.sessions.len() != self.nicknames.len()
            || self.sessions.len() != self.public_cloaks.len()
            || of_accounts != with_account
            || self.watchers.len() != monitored
        {
            return Err(DomainError::InvariantViolation);
        }
        for (user_id, session) in &self.sessions {
            self.validate_session(user_id, session)?;
        }
        Ok(())
    }

    fn validate_session(
        &self,
        user_id: &UserId,
        session: &SessionState,
    ) -> Result<(), DomainError> {
        if user_id != &session.user_id
            || self.session_ids.get(&session.session_id) != Some(user_id)
            || self.nicknames.get(&session.nickname) != Some(user_id)
            || self.public_cloaks.get(&session.public_cloak) != Some(user_id)
            || session.account_id.is_some_and(|account_id| {
                self.account_sessions
                    .get(&account_id)
                    .is_none_or(|sessions| !sessions.contains(user_id))
            })
            || session.joined_channels.len() > MAX_CHANNELS_PER_SESSION
            || session.monitored_nicknames.len() > MAX_MONITORED_NICKNAMES
            || session
                .monitored_nicknames()
                .any(|nickname| !self.watchers.contains(nickname, *user_id))
        {
            return Err(DomainError::InvariantViolation);
        }
        self.validate_session_account(session)?;
        if session.joined_channels.iter().any(|channel_id| {
            self.channels
                .get(channel_id)
                .is_none_or(|channel| !channel.memberships.contains_key(user_id))
        }) {
            return Err(DomainError::InvariantViolation);
        }
        Ok(())
    }

    fn validate_session_account(&self, session: &SessionState) -> Result<(), DomainError> {
        let consistent = match session.account_id {
            Some(account_id) => self.accounts.get(&account_id).is_some_and(|account| {
                account.session_generation == session.account_session_generation
                    && session
                        .device
                        .is_none_or(|device| account.devices.get(device).is_some())
            }),
            None => session.device.is_none() && session.account_session_generation.get() == 0,
        };
        if consistent {
            Ok(())
        } else {
            Err(DomainError::InvariantViolation)
        }
    }

    fn validate_channels(&self) -> Result<(), DomainError> {
        let all = self.channels.values();
        let listed = all.filter(|channel| channel.visibility == Visibility::Listed);
        if self.channels.len() != self.channel_names.len() || self.listed_channels != listed.count()
        {
            return Err(DomainError::InvariantViolation);
        }
        validate_network_invite_count(self.channels.values().map(|channel| channel.invites.len()))?;
        for (channel_id, channel) in &self.channels {
            channel.validate()?;
            if channel_id != &channel.channel_id
                || self.channel_names.get(&channel.name) != Some(channel_id)
            {
                return Err(DomainError::InvariantViolation);
            }
            self.validate_channel_memberships(channel)?;
        }
        Ok(())
    }

    fn validate_channel_memberships(&self, channel: &ChannelState) -> Result<(), DomainError> {
        if channel
            .role_grants
            .keys()
            .any(|account_id| !self.accounts.contains_key(account_id))
        {
            return Err(DomainError::InvariantViolation);
        }
        if channel.invites.values().any(|invite| match invite.target {
            Principal::Account(account_id) => !self.accounts.contains_key(&account_id),
            Principal::Guest(user_id) => !self.sessions.contains_key(&user_id),
        }) {
            return Err(DomainError::InvariantViolation);
        }
        // `ChannelState::validate` already proved every membership is keyed
        // by its own user, so only the cross-index relations remain.
        for (user_id, membership) in &channel.memberships {
            let Some(session) = self.sessions.get(user_id) else {
                return Err(DomainError::InvariantViolation);
            };
            if membership.account_id != session.account_id
                || !session.joined_channels.contains(&channel.channel_id)
            {
                return Err(DomainError::InvariantViolation);
            }
        }
        Ok(())
    }

    fn validate_accounts(&self) -> Result<(), DomainError> {
        let mut reservations = 0;
        for (account_id, account) in &self.accounts {
            if account_id != &account.account_id
                || account.contacts.len() > MAX_CONTACTS_PER_ACCOUNT
                || account.reserved_nicknames.len() > MAX_RESERVED_NICKNAMES
                || (account.roster_number == 0 && !account.devices.as_slice().is_empty())
                || account
                    .reserved_nicknames
                    .iter()
                    .any(|nickname| self.reserved_nicknames.get(nickname) != Some(account_id))
            {
                return Err(DomainError::InvariantViolation);
            }
            reservations += account.reserved_nicknames.len();
        }
        if reservations != self.reserved_nicknames.len() {
            return Err(DomainError::InvariantViolation);
        }
        self.validate_account_sessions()
    }

    /// Checks the rules for all sessions of an account together: the limit for
    /// sessions without a device, one session per device and reserved nicknames.
    fn validate_account_sessions(&self) -> Result<(), DomainError> {
        let mut without_device = BTreeMap::<AccountId, usize>::new();
        let mut devices = BTreeSet::new();
        for session in self.sessions.values() {
            if self
                .reserved_nicknames
                .get(&session.nickname)
                .is_some_and(|owner| Some(*owner) != session.account_id)
            {
                return Err(DomainError::InvariantViolation);
            }
            let Some(account_id) = session.account_id else {
                continue;
            };
            let allowed = if let Some(device) = session.device {
                devices.insert((account_id, device))
            } else {
                let count = without_device.entry(account_id).or_default();
                *count += 1;
                *count <= MAX_SESSIONS_PER_ACCOUNT
            };
            if !allowed {
                return Err(DomainError::InvariantViolation);
            }
        }
        Ok(())
    }
}

fn validate_network_invite_count(
    invite_counts: impl IntoIterator<Item = usize>,
) -> Result<(), DomainError> {
    let mut total = 0_usize;
    for count in invite_counts {
        total = total
            .checked_add(count)
            .ok_or(DomainError::InvariantViolation)?;
        if total > MAX_INVITES_NETWORK_WIDE {
            return Err(DomainError::InvariantViolation);
        }
    }
    Ok(())
}

pub(crate) fn next_revision(revision: Revision) -> Result<Revision, DomainError> {
    revision.checked_add(1).map_err(Into::into)
}

impl DomainState {
    /// Rebuilds the complete coordinator authority recovered from live rows.
    ///
    /// Durable invite expiries are rebased from UTC onto this process's
    /// monotonic clock before the resulting state is validated.
    pub fn restore(
        revision: Revision,
        accounts: Vec<DurableAccount>,
        sessions: Vec<crate::DurableSession>,
        channels: Vec<DurableChannel>,
        monotonic_now: MonotonicTick,
        utc_now: UtcSecond,
    ) -> Result<Self, DomainError> {
        let mut state = Self::at_revision(revision);
        for account in accounts {
            if state.insert_account(account.into_state()?).is_some() {
                return Err(DomainError::InvariantViolation);
            }
        }
        for session in sessions {
            if !state.insert_session(session.into_state()?) {
                return Err(DomainError::InvariantViolation);
            }
        }
        for channel in channels {
            let channel = channel.into_state(monotonic_now, utc_now)?;
            let replaced_name = state
                .channel_names
                .insert(channel.name.clone(), channel.channel_id)
                .is_some();
            if replaced_name || state.insert_channel(channel).is_some() {
                return Err(DomainError::InvariantViolation);
            }
        }
        state.validate()?;
        Ok(state)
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

    /// Projects one account into its persisted value.
    #[must_use]
    pub fn durable_account(&self, account_id: AccountId) -> Option<DurableAccount> {
        self.accounts
            .get(&account_id)
            .map(DurableAccount::from_state)
    }

    /// Projects one logical session into its persisted value.
    #[must_use]
    pub fn durable_session(&self, user_id: UserId) -> Option<crate::DurableSession> {
        self.sessions
            .get(&user_id)
            .map(crate::DurableSession::from_state)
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

    /// Projects one channel into its persisted value.
    #[must_use]
    pub fn durable_channel(&self, channel_id: ChannelInstanceId) -> Option<DurableChannel> {
        self.channels
            .get(&channel_id)
            .map(DurableChannel::from_state)
    }

    /// Iterates every account projection in ascending Account ID order.
    pub fn durable_accounts(&self) -> impl Iterator<Item = DurableAccount> + '_ {
        self.accounts.values().map(DurableAccount::from_state)
    }

    /// Iterates every channel projection in ascending instance order.
    pub fn durable_channels(&self) -> impl Iterator<Item = DurableChannel> + '_ {
        self.channels.values().map(DurableChannel::from_state)
    }

    /// Finds the account holding a durable reservation for one canonical nickname.
    #[must_use]
    pub fn nickname_reserved_by(&self, nickname: &NicknameValue) -> Option<AccountId> {
        self.reserved_nicknames.get(nickname).copied()
    }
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
mod tests {
    use super::*;
    use agenc_relay_types::{AccountDevice, AccountRandomId};

    #[test]
    fn operational_limits_validate_hard_bounds_and_replace_atomically() -> Result<(), DomainError> {
        let lowered = OperationalLimits::new(OperationalLimitValues {
            sessions_per_account: 2,
            channels_per_session: 3,
            members_per_channel: 4,
            channels: 5,
            invites_per_channel: 6,
            invites_per_principal: 7,
            invites_global: 8,
            contacts_per_account: 9,
        })?;
        let mut state = DomainState::new()?;
        assert_eq!(state.operational_limits(), OperationalLimits::HARD_MAX);
        state.set_operational_limits(lowered);
        assert_eq!(state.operational_limits(), lowered);

        let mut invalid = lowered.values();
        invalid.sessions_per_account = 0;
        assert_eq!(
            OperationalLimits::new(invalid),
            Err(DomainError::InvalidArgument)
        );
        invalid = OperationalLimits::HARD_MAX.values();
        invalid.channels = MAX_CHANNELS.saturating_add(1);
        assert_eq!(
            OperationalLimits::new(invalid),
            Err(DomainError::InvalidArgument)
        );
        Ok(())
    }

    #[test]
    fn operational_usage_blocks_a_ceiling_below_live_state() -> Result<(), DomainError> {
        let mut state = DomainState::new()?;
        let account_id = account(1);
        state.accounts.insert(
            account_id,
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(0)?),
        );
        state.insert_session(session(1, Some(account_id))?);
        state.insert_session(session(2, Some(account_id))?);
        let usage = state.operational_usage()?;
        assert_eq!(usage.sessions_per_account, 2);
        assert!(OperationalLimits::HARD_MAX.admits(usage));

        let mut values = OperationalLimits::HARD_MAX.values();
        values.sessions_per_account = 1;
        let lowered = OperationalLimits::new(values)?;
        assert!(!lowered.admits(usage));
        Ok(())
    }

    #[path = "../../tests/model_reach.rs"]
    mod reach;

    fn id(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn account(seed: u8) -> AccountId {
        AccountId::from_random(AccountRandomId::from_bytes(id(seed)))
    }

    fn session(seed: u8, account_id: Option<AccountId>) -> Result<SessionState, DomainError> {
        Ok(SessionState::from_seed(SessionSeed {
            session_id: SessionId::from_bytes(id(seed)),
            user_id: UserId::from_bytes(id(seed.wrapping_add(64))),
            home_server_id: ServerId::from_bytes(id(240)),
            account_id,
            device: None,
            account_session_generation: Generation::new(u64::from(account_id.is_some()))?,
            nickname: NicknameValue::parse(&format!("user{seed}"))?,
            display_name: DisplayNameValue::prepare(&format!("User {seed}"))?,
            public_cloak: test_public_cloak(seed)?,
            created_at_utc: UtcSecond::from_unix_seconds(10),
            revision: Revision::new(1)?,
        }))
    }

    fn device(seed: u8) -> AccountDevice {
        AccountDevice {
            leaf_hash: [seed; 32],
            login_hash: [seed.wrapping_add(100); 32],
        }
    }

    fn channel(seed: u8, name: &str) -> Result<ChannelState, DomainError> {
        let user_id = UserId::from_bytes(id(seed.wrapping_add(64)));
        Ok(ChannelState::new_ephemeral(
            ChannelInstanceId::from_bytes(id(seed)),
            ChannelNameValue::parse(name)?,
            Principal::Guest(user_id),
            Membership::new(user_id, None, Role::Owner),
            UtcSecond::from_unix_seconds(10),
            Revision::new(1)?,
        ))
    }

    fn entry(seed: u8) -> Result<ListEntry, DomainError> {
        Ok(ListEntry::new(
            EntryId::from_bytes(id(seed)),
            TypedMask::parse("$n:blocked")?,
            Principal::Guest(UserId::from_bytes(id(seed))),
            UtcSecond::from_unix_seconds(10),
        ))
    }

    fn indexed_id(index: usize) -> Result<[u8; 16], DomainError> {
        let mut raw = [0_u8; 16];
        raw[..8].copy_from_slice(
            &u64::try_from(index)
                .map_err(|_| DomainError::Overflow)?
                .to_be_bytes(),
        );
        Ok(raw)
    }

    fn guest_channel_state(
        seed: u8,
        name: &str,
    ) -> Result<(DomainState, ChannelInstanceId, UserId), DomainError> {
        let mut state = DomainState::new()?;
        let mut live = session(seed, None)?;
        let value = channel(seed, name)?;
        let channel_id = value.channel_id;
        let user_id = live.user_id;
        live.joined_channels.insert(channel_id);
        state.insert_session(live);
        state.channel_names.insert(value.name.clone(), channel_id);
        state.insert_channel(value);
        state.validate()?;
        Ok((state, channel_id, user_id))
    }

    #[test]
    fn channel_validation_rejects_each_policy_and_role_invariant() -> Result<(), DomainError> {
        assert_eq!(channel(1, "#valid")?.validate(), Ok(()));

        let mut value = channel(1, "#history")?;
        value.history = HistoryPolicy::OneHour;
        assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
        value.persistence = PersistencePolicy::Registered;
        value.role_grants.insert(account(1), Role::Owner);
        value.visibility = Visibility::Unlisted;
        assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
        value.visibility = Visibility::Listed;
        assert_eq!(value.validate(), Ok(()));

        let mut value = channel(1, "#owner")?;
        value.persistence = PersistencePolicy::Registered;
        assert_eq!(value.validate(), Err(DomainError::InvariantViolation));

        let mut value = channel(1, "#roles")?;
        let membership = value
            .memberships
            .values_mut()
            .next()
            .ok_or(DomainError::InvariantViolation)?;
        membership.effective_role = Role::Member;
        assert_eq!(value.validate(), Err(DomainError::InvariantViolation));

        let mut value = channel(1, "#registered-session-role")?;
        let account_id = account(1);
        value.persistence = PersistencePolicy::Registered;
        value.role_grants.insert(account_id, Role::Owner);
        {
            let membership = value
                .memberships
                .values_mut()
                .next()
                .ok_or(DomainError::InvariantViolation)?;
            membership.account_id = Some(account_id);
            membership.session_role = Role::Owner;
            membership.effective_role = Role::Owner;
        }
        assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
        value
            .memberships
            .values_mut()
            .next()
            .ok_or(DomainError::InvariantViolation)?
            .session_role = Role::Member;
        assert_eq!(value.validate(), Ok(()));
        Ok(())
    }

    #[test]
    fn channel_limits_and_invite_matching_are_bounded() -> Result<(), DomainError> {
        let mut value = channel(2, "#lists")?;
        for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
            value.bans.push(entry(
                u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
            )?);
        }
        assert!(!value.identities_and_limits_are_valid());

        let mut value = channel(2, "#exceptions")?;
        for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
            value.exceptions.push(entry(
                u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
            )?);
        }
        assert!(!value.identities_and_limits_are_valid());

        let mut value = channel(2, "#invite-exceptions")?;
        for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
            value.invite_exceptions.push(entry(
                u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
            )?);
        }
        assert!(!value.identities_and_limits_are_valid());

        let mut value = channel(2, "#invites")?;
        let target = Principal::Guest(UserId::from_bytes(id(90)));
        for index in 0..=MAX_INVITES_PER_CHANNEL {
            let mut bytes = [0_u8; 16];
            bytes[..8].copy_from_slice(
                &u64::try_from(index)
                    .map_err(|_| DomainError::Overflow)?
                    .to_be_bytes(),
            );
            let invite_id = InviteId::from_bytes(bytes);
            value.invites.insert(
                invite_id,
                Invite {
                    invite_id,
                    target,
                    inviter: UserId::from_bytes(id(1)),
                    creation_revision: Revision::new(1)?,
                    expires_at: MonotonicTick::from_ticks(100),
                    expires_at_utc: UtcSecond::from_unix_seconds(610),
                },
            );
        }
        assert!(!value.identities_and_limits_are_valid());
        assert_eq!(
            value.matching_invite(target, MonotonicTick::from_ticks(100)),
            None
        );
        assert_eq!(
            value.matching_invite(
                Principal::Guest(UserId::from_bytes(id(91))),
                MonotonicTick::from_ticks(99),
            ),
            None
        );
        assert!(
            value
                .matching_invite(target, MonotonicTick::from_ticks(99))
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn domain_cross_indexes_fail_closed_for_each_mismatch() -> Result<(), DomainError> {
        let valid_session = session(3, None)?;
        let user_id = valid_session.user_id;
        let session_id = valid_session.session_id;
        let nickname = valid_session.nickname.clone();
        let public_cloak = valid_session.public_cloak;

        let mut state = DomainState::new()?;
        state.sessions.insert(user_id, valid_session);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.session_ids.insert(session_id, user_id);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.nicknames.insert(nickname.clone(), user_id);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.public_cloaks.insert(public_cloak, user_id);
        assert_eq!(state.validate(), Ok(()));
        state
            .session_ids
            .insert(session_id, UserId::from_bytes(id(99)));
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.session_ids.insert(session_id, user_id);
        state
            .nicknames
            .insert(nickname.clone(), UserId::from_bytes(id(98)));
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.nicknames.insert(nickname, user_id);
        state
            .public_cloaks
            .insert(public_cloak, UserId::from_bytes(id(97)));
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let value = channel(4, "#indexed")?;
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let value = channel(4, "#indexed")?;
        state
            .channel_names
            .insert(value.name.clone(), ChannelInstanceId::from_bytes(id(99)));
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let value = channel(4, "#wrong-channel-key")?;
        let wrong_id = ChannelInstanceId::from_bytes(id(98));
        state.channel_names.insert(value.name.clone(), wrong_id);
        state.count_channel(None, Some(value.visibility));
        state.channels.insert(wrong_id, value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn duplicate_live_public_cloaks_are_rejected_as_corrupt_state() -> Result<(), DomainError> {
        let first = session(5, None)?;
        let mut second = session(6, None)?;
        second.public_cloak = first.public_cloak;

        let mut state = DomainState::new()?;
        state.insert_session(first);
        state.insert_session(second);

        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn account_and_membership_invariants_reject_corrupt_value_state() -> Result<(), DomainError> {
        let account_id = account(5);
        let mut state = DomainState::new()?;
        state.accounts.insert(
            account(6),
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?),
        );
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let mut value = channel(5, "#membership")?;
        let user_id = value
            .memberships
            .keys()
            .next()
            .copied()
            .ok_or(DomainError::InvariantViolation)?;
        value
            .memberships
            .get_mut(&user_id)
            .ok_or(DomainError::InvariantViolation)?
            .account_id = Some(account_id);
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn history_and_large_channel_limits_cover_each_short_circuit() -> Result<(), DomainError> {
        let mut value = channel(7, "#history-matrix")?;
        assert!(HistoryPolicy::Off.is_allowed_for(&value));
        assert!(!HistoryPolicy::OneHour.is_allowed_for(&value));
        value.persistence = PersistencePolicy::Registered;
        value.role_grants.insert(account(7), Role::Owner);
        assert!(HistoryPolicy::OneHour.is_allowed_for(&value));
        value.visibility = Visibility::Secret;
        assert!(!HistoryPolicy::TwentyFourHours.is_allowed_for(&value));
        value.visibility = Visibility::Listed;
        assert!(HistoryPolicy::SevenDays.is_allowed_for(&value));

        let mut member_limited = channel(8, "#member-limit")?;
        for index in 0..=MAX_MEMBERS_PER_CHANNEL {
            let user_id = UserId::from_bytes(indexed_id(index)?);
            member_limited
                .memberships
                .insert(user_id, Membership::new(user_id, None, Role::Member));
        }
        assert!(!member_limited.identities_and_limits_are_valid());

        let mut grant_limited = channel(9, "#grant-limit")?;
        for index in 0..=MAX_ROLE_GRANTS_PER_CHANNEL {
            let account_id =
                AccountId::from_random(AccountRandomId::from_bytes(indexed_id(index)?));
            grant_limited.role_grants.insert(account_id, Role::Voice);
        }
        assert!(!grant_limited.collection_limits_are_valid());
        Ok(())
    }

    #[test]
    fn the_sessions_of_an_account_are_indexed() -> Result<(), DomainError> {
        let (one, other) = (account(21), account(22));
        let user = |seed: u8| UserId::from_bytes(id(seed + 64));
        let with_accounts = || -> Result<DomainState, DomainError> {
            let mut state = DomainState::new()?;
            for account in [one, other] {
                state.insert_account(AccountState::new(
                    account,
                    [1; 32],
                    Generation::new(1)?,
                    Revision::new(1)?,
                ));
            }
            Ok(state)
        };

        let mut state = with_accounts()?;
        for (seed, account) in [(1, Some(one)), (2, None), (3, Some(one)), (4, Some(other))] {
            assert!(state.insert_session(session(seed, account)?));
            assert_eq!(state.validate(), Ok(()));
        }
        assert_eq!(state.users_for_account(one), [user(1), user(3)]);
        assert_eq!(state.users_for_account(other), [user(4)]);
        for seed in 1..=4 {
            assert!(state.remove_session(user(seed)).is_some());
            assert_eq!(state.validate(), Ok(()));
        }
        assert!(state.account_sessions.is_empty());

        // A session that is missing in the index, or stands there under another account.
        let mut state = with_accounts()?;
        state.insert_session(session(1, Some(one))?);
        state.account_sessions.clear();
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        let users = state.account_sessions.entry(other).or_default();
        users.insert(user(1));
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn session_invariants_reject_each_corrupt_identity_and_authority_fence()
    -> Result<(), DomainError> {
        let valid = session(10, None)?;
        let mut state = DomainState::new()?;
        state.session_ids.insert(valid.session_id, valid.user_id);
        state
            .nicknames
            .insert(valid.nickname.clone(), valid.user_id);
        state
            .public_cloaks
            .insert(valid.public_cloak, valid.user_id);
        state.sessions.insert(UserId::from_bytes(id(250)), valid);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let mut value = session(11, None)?;
        value.account_session_generation = Generation::new(1)?;
        state.insert_session(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let registered = account(12);
        let mut state = DomainState::new()?;
        state.insert_session(session(12, Some(registered))?);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        state.accounts.insert(
            registered,
            AccountState::new(registered, [1; 32], Generation::new(2)?, Revision::new(1)?),
        );
        state.insert_session(session(12, Some(registered))?);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let mut value = session(13, None)?;
        value
            .joined_channels
            .insert(ChannelInstanceId::from_bytes(id(13)));
        state.insert_session(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let mut value = session(14, None)?;
        for index in 0..=MAX_CHANNELS_PER_SESSION {
            value
                .joined_channels
                .insert(ChannelInstanceId::from_bytes(indexed_id(index)?));
        }
        state.insert_session(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn channel_membership_and_account_indexes_reject_each_corrupt_relation()
    -> Result<(), DomainError> {
        let mut state = DomainState::new()?;
        let value = channel(15, "#missing-role-account")?;
        let channel_id = value.channel_id;
        let mut value = value;
        value.role_grants.insert(account(15), Role::Owner);
        value.persistence = PersistencePolicy::Registered;
        state.channel_names.insert(value.name.clone(), channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let value = channel(16, "#missing-member-session")?;
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        let live = session(17, None)?;
        let live_user = live.user_id;
        state.insert_session(live);
        let mut value = channel(18, "#member-key")?;
        let existing = value
            .memberships
            .values()
            .next()
            .copied()
            .ok_or(DomainError::InvariantViolation)?;
        value.memberships.clear();
        value.memberships.insert(live_user, existing);
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let account_id = account(19);
        let mut state = DomainState::new()?;
        state.accounts.insert(
            account_id,
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?),
        );
        let live = session(19, Some(account_id))?;
        let live_user = live.user_id;
        state.insert_session(live);
        let mut value = channel(20, "#member-account")?;
        value.memberships.clear();
        value
            .memberships
            .insert(live_user, Membership::new(live_user, None, Role::Member));
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        state.accounts.insert(
            account_id,
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?),
        );
        let live = session(20, Some(account_id))?;
        let live_user = live.user_id;
        state.insert_session(live);
        let mut value = channel(21, "#reverse-membership")?;
        value.memberships.clear();
        value.memberships.insert(
            live_user,
            Membership::new(live_user, Some(account_id), Role::Member),
        );
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // An invite whose guest target has no live session dangles.
        let mut state = DomainState::new()?;
        let live = session(23, None)?;
        let live_user = live.user_id;
        state.insert_session(live);
        let mut value = channel(23, "#dangling-invite")?;
        value.memberships.clear();
        value
            .memberships
            .insert(live_user, Membership::new(live_user, None, Role::Owner));
        value.invites.insert(
            InviteId::from_bytes(id(23)),
            Invite {
                invite_id: InviteId::from_bytes(id(23)),
                target: Principal::Guest(UserId::from_bytes(id(98))),
                inviter: live_user,
                creation_revision: Revision::new(1)?,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(100),
            },
        );
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // A membership stored under one live user but naming another user is
        // rejected by the channel-level identity check before the cross-index
        // relations are examined.
        let mut state = DomainState::new()?;
        let mut owner = session(24, None)?;
        let owner_user = owner.user_id;
        let mut member = session(25, None)?;
        let member_user = member.user_id;
        let mut value = channel(24, "#member-identity")?;
        owner.joined_channels.insert(value.channel_id);
        member.joined_channels.insert(value.channel_id);
        state.insert_session(owner);
        state.insert_session(member);
        value.memberships.clear();
        value
            .memberships
            .insert(owner_user, Membership::new(owner_user, None, Role::Owner));
        value.memberships.insert(
            member_user,
            Membership::new(UserId::from_bytes(id(99)), None, Role::Member),
        );
        state
            .channel_names
            .insert(value.name.clone(), value.channel_id);
        state.insert_channel(value);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn account_limits_reject_corrupt_state() -> Result<(), DomainError> {
        let account_id = account(22);
        let mut contact_limited =
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?);
        for index in 0..=MAX_CONTACTS_PER_ACCOUNT {
            contact_limited
                .contacts
                .insert(AccountId::from_random(AccountRandomId::from_bytes(
                    indexed_id(index)?,
                )));
        }
        let mut state = DomainState::new()?;
        state.accounts.insert(account_id, contact_limited);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut reservation_limited =
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?);
        for index in 0..=MAX_RESERVED_NICKNAMES {
            reservation_limited
                .reserved_nicknames
                .insert(NicknameValue::parse(&format!("reserve{index}"))?);
        }
        let mut state = DomainState::new()?;
        state.insert_account(reservation_limited);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let mut state = DomainState::new()?;
        state.accounts.insert(
            account_id,
            AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?),
        );
        for index in 0..=MAX_SESSIONS_PER_ACCOUNT {
            let value = session(
                u8::try_from(index + 30).map_err(|_| DomainError::Overflow)?,
                Some(account_id),
            )?;
            state.insert_session(value);
        }
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // The sessions of devices have their own limit, the list of devices.
        state
            .sessions
            .values_mut()
            .next()
            .ok_or(DomainError::InvariantViolation)?
            .device = Some(device(1).id());
        let listed = state
            .accounts
            .get_mut(&account_id)
            .ok_or(DomainError::InvariantViolation)?;
        listed.roster_number = 1;
        listed.devices = DeviceList::new(vec![device(1)])?;
        assert_eq!(state.validate(), Ok(()));
        assert_eq!(
            state.operational_usage()?.sessions_per_account,
            MAX_SESSIONS_PER_ACCOUNT
        );
        Ok(())
    }

    #[test]
    fn nickname_reservations_and_their_index_agree() -> Result<(), DomainError> {
        let first = account(23);
        let second = account(24);
        let reserved = NicknameValue::parse("reserved")?;
        let reserving = |account_id| {
            let mut value =
                AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?);
            value.reserved_nicknames.insert(reserved.clone());
            Ok::<_, DomainError>(value)
        };
        let valid = || {
            let mut state = DomainState::new()?;
            state.insert_account(reserving(first)?);
            state.insert_account(AccountState::new(
                second,
                [1; 32],
                Generation::new(1)?,
                Revision::new(1)?,
            ));
            Ok::<_, DomainError>(state)
        };
        assert_eq!(valid()?.validate(), Ok(()));
        assert_eq!(valid()?.nickname_reserved_by(&reserved), Some(first));

        // Two accounts reserve the same nickname.
        let mut state = valid()?;
        state.insert_account(reserving(second)?);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // The index misses a reservation, names a wrong account, or has one too many.
        let mut state = valid()?;
        state.reserved_nicknames.clear();
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.reserved_nicknames.insert(reserved.clone(), second);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        state.reserved_nicknames.insert(reserved.clone(), first);
        assert_eq!(state.validate(), Ok(()));
        state
            .reserved_nicknames
            .insert(NicknameValue::parse("nobodys")?, first);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // Only the account that reserves a nickname may use it.
        for (holder, expected) in [
            (Some(first), Ok(())),
            (Some(second), Err(DomainError::InvariantViolation)),
            (None, Err(DomainError::InvariantViolation)),
        ] {
            let mut state = valid()?;
            let mut live = session(25, holder)?;
            live.nickname = reserved.clone();
            state.insert_session(live);
            assert_eq!(state.validate(), expected);
        }
        Ok(())
    }

    #[test]
    fn devices_and_their_sessions_reject_each_corrupt_relation() -> Result<(), DomainError> {
        let account_id = account(40);
        let with_devices = |number, devices| {
            let mut value =
                AccountState::new(account_id, [1; 32], Generation::new(1)?, Revision::new(1)?);
            value.roster_number = number;
            value.devices = DeviceList::new(devices)?;
            let mut state = DomainState::new()?;
            state.insert_account(value);
            Ok::<_, DomainError>(state)
        };
        let of_device = |seed, device: AccountDevice| {
            let mut value = session(seed, Some(account_id))?;
            value.device = Some(device.id());
            Ok::<_, DomainError>(value)
        };

        // Devices come from a list, and every list has a number above zero.
        assert_eq!(with_devices(1, vec![device(1)])?.validate(), Ok(()));
        assert_eq!(with_devices(1, Vec::new())?.validate(), Ok(()));
        assert_eq!(
            with_devices(0, vec![device(1)])?.validate(),
            Err(DomainError::InvariantViolation)
        );

        let mut state = with_devices(1, vec![device(1), device(2)])?;
        state.insert_session(of_device(41, device(1))?);
        state.insert_session(of_device(42, device(2))?);
        assert_eq!(state.validate(), Ok(()));
        assert_eq!(state.operational_usage()?.sessions_per_account, 0);

        // A second session of the same device.
        state.insert_session(of_device(43, device(1))?);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // A session of a device that the account does not list.
        let mut state = with_devices(1, vec![device(1)])?;
        state.insert_session(of_device(44, device(3))?);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        // A guest with a device.
        let mut state = with_devices(1, vec![device(1)])?;
        let mut guest = session(45, None)?;
        guest.device = Some(device(1).id());
        state.insert_session(guest);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[test]
    fn monitored_nicknames_have_a_limit() -> Result<(), DomainError> {
        let mut monitored = session(26, None)?;
        let mut state = DomainState::new()?;
        for index in 0..=MAX_MONITORED_NICKNAMES {
            let nickname = NicknameValue::parse(&format!("watch{index}"))?;
            state.watchers.insert(&nickname, monitored.user_id);
            monitored.monitored_nicknames.insert(nickname);
        }
        state.insert_session(monitored);
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        Ok(())
    }

    #[test]
    fn network_invite_count_rejects_limit_excess_and_arithmetic_overflow() {
        assert_eq!(validate_network_invite_count([]), Ok(()));
        assert_eq!(
            validate_network_invite_count([MAX_INVITES_NETWORK_WIDE]),
            Ok(())
        );
        assert_eq!(
            validate_network_invite_count([MAX_INVITES_NETWORK_WIDE, 1]),
            Err(DomainError::InvariantViolation)
        );
        assert_eq!(
            validate_network_invite_count([1, usize::MAX]),
            Err(DomainError::InvariantViolation)
        );
    }

    #[test]
    fn channel_invites_reject_missing_guest_and_account_targets() -> Result<(), DomainError> {
        let (mut state, channel_id, _) = guest_channel_state(28, "#guest-invite")?;
        let invite_id = InviteId::from_bytes(id(28));
        state
            .channels
            .get_mut(&channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .invites
            .insert(
                invite_id,
                Invite {
                    invite_id,
                    target: Principal::Guest(UserId::from_bytes(id(250))),
                    inviter: UserId::from_bytes(id(28)),
                    creation_revision: state.revision,
                    expires_at: MonotonicTick::from_ticks(100),
                    expires_at_utc: UtcSecond::from_unix_seconds(610),
                },
            );
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

        let (mut state, channel_id, user_id) = guest_channel_state(29, "#account-invite")?;
        let invite_id = InviteId::from_bytes(id(29));
        state
            .channels
            .get_mut(&channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .invites
            .insert(
                invite_id,
                Invite {
                    invite_id,
                    target: Principal::Account(account(250)),
                    inviter: user_id,
                    creation_revision: state.revision,
                    expires_at: MonotonicTick::from_ticks(100),
                    expires_at_utc: UtcSecond::from_unix_seconds(610),
                },
            );
        assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
        Ok(())
    }

    #[path = "admin_fences.rs"]
    mod admin_fences;
}
