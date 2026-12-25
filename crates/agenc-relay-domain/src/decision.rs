//! Revision-fenced authorization, external requests, and pure plans.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ControlPolicy, DeviceId, EntryId, InviteId, MaskSubject,
    MessageId, MonotonicTick, Revision, TypedMask, UserId, UtcMillisecond, UtcSecond,
};

use crate::command::{CanonicalCommandData, MaskList, MessageTarget};
use crate::federation::record::ProjectedModeChange;
use crate::model::Invite;
use crate::modes::mode_changes;
use crate::persist::{
    DurableAccount, DurableChannel, DurableSession, DurableWrite, duplicate_typed_mask,
};
use crate::presence::{PlannedState, PresenceChange, presence_changes};
use crate::{
    AccountState, CanonicalCommand, ChannelCommand, ChannelNameValue, ChannelTopic,
    CommandEnvelope, DisplayNameValue, DomainCommandKind, DomainError, DomainState, HistoryPolicy,
    Membership, MessageKind, ModeChange, ModeCommand, ModeOperation, NicknameValue,
    PersistencePolicy, PresenceCommand, Principal, Role, SessionState, TopicText, Visibility,
    VisibilityMode,
};

mod accounts;

use accounts::AccountChange;

/// Lifetime of one channel invite in wall-clock seconds (10 minutes).
pub(crate) const INVITE_LIFETIME_SECONDS: u64 = 600;
/// The invite lifetime in monotonic milliseconds.
const INVITE_LIFETIME_MILLIS: u64 = INVITE_LIFETIME_SECONDS * 1_000;

/// One hierarchical admission bucket selected without peer-controlled text.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RateBucket {
    /// Per-session registered command bucket.
    RegisteredCommand(UserId),
    /// Stricter per-session guest message bucket.
    GuestMessage(UserId),
    /// Per-account message bucket.
    AccountMessage(AccountId),
    /// Per-channel message bucket.
    ChannelMessage(ChannelInstanceId),
    /// Per-session expensive query bucket.
    ExpensiveQuery(UserId),
}

/// One exact token charge assessed before semantic planning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateCharge {
    bucket: RateBucket,
    tokens: u64,
}

impl RateCharge {
    /// Returns the selected hierarchical bucket.
    #[must_use]
    pub const fn bucket(self) -> RateBucket {
        self.bucket
    }

    /// Returns the token count.
    #[must_use]
    pub const fn tokens(self) -> u64 {
        self.tokens
    }
}

/// Why a command is not authorized.
pub struct AuthorizationFailure {
    error: DomainError,
    silent: bool,
}

impl AuthorizationFailure {
    /// Returns the closed public-safe failure.
    #[must_use]
    pub const fn error(&self) -> DomainError {
        self.error
    }

    /// Reports whether NOTICE semantics suppress an automatic reply.
    #[must_use]
    pub const fn is_silent(&self) -> bool {
        self.silent
    }
}

/// A canonical command proven against the current session fence.
pub struct AuthorizedCommand {
    user_id: UserId,
    principal: Principal,
    expected_state_revision: Revision,
    command: CanonicalCommand,
}

impl AuthorizedCommand {
    /// Discards the authorization proof and returns the canonical command.
    /// The caller must authorize it again before planning at another revision.
    #[must_use]
    pub fn into_command(self) -> CanonicalCommand {
        self.command
    }

    /// Borrows the canonical command.
    #[must_use]
    pub const fn command(&self) -> &CanonicalCommand {
        &self.command
    }

    /// Returns the exact live user authority.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// Returns account or guest authority without conversion.
    #[must_use]
    pub const fn principal(&self) -> Principal {
        self.principal
    }
}

/// Purpose bound to one fresh random identifier request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyPurpose {
    /// A new channel creation at this target index.
    ChannelInstance(u8),
    /// A message to the target at this index, or a new topic.
    Message(u8),
    /// One single-use channel invitation.
    Invite,
    /// One new typed mask-list entry.
    MaskEntry(u8),
}

/// One explicit clock, entropy, or expensive verification request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalInputRequest {
    /// Obtain one trusted UTC second for display or retention state.
    UtcNow {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
    },
    /// Obtain one process-local monotonic tick for expiry policy.
    MonotonicNow {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
    },
    /// Fill one purpose-bound identifier from operating-system entropy.
    Entropy {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Domain purpose that prevents substitution.
        purpose: EntropyPurpose,
        /// Exact number of requested bytes.
        bytes: u8,
    },
    /// Run the real-or-dummy channel-key verification class.
    ChannelKeyVerification {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Canonical JOIN target position.
        target_index: u8,
    },
    /// Derive and return one verifier for a `MODE +k` change.
    ChannelKeyConstruction {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Canonical MODE change position.
        change_index: u8,
    },
}

impl ExternalInputRequest {
    /// Returns this request's stable identity inside the plan.
    #[must_use]
    pub const fn request_sequence(self) -> u16 {
        match self {
            Self::UtcNow { request_sequence }
            | Self::MonotonicNow { request_sequence }
            | Self::Entropy {
                request_sequence, ..
            }
            | Self::ChannelKeyVerification {
                request_sequence, ..
            }
            | Self::ChannelKeyConstruction {
                request_sequence, ..
            } => request_sequence,
        }
    }
}

/// Complete caller-supplied results for one external request vector.
#[derive(Default)]
pub struct ExternalInputs {
    /// The wall clock, when requested.
    pub utc_now: Option<UtcMillisecond>,
    /// Reports that a requested wall-clock read failed.
    pub wall_clock_unavailable: bool,
    /// Monotonic policy time, when requested.
    pub monotonic_now: Option<MonotonicTick>,
    /// Fresh channel identities in request order.
    pub channel_ids: Vec<ChannelInstanceId>,
    /// Fresh message identities in request order.
    pub message_ids: Vec<MessageId>,
    /// Fresh invitation identities in request order.
    pub invite_ids: Vec<InviteId>,
    /// Fresh list-entry identities in request order.
    pub entry_ids: Vec<EntryId>,
    /// Whether the keys of a JOIN fit, by the place of the channel. A key without a verdict was not
    /// tried, and the JOIN is refused for its channel.
    pub key_verdicts: BTreeMap<u8, bool>,
    /// Derived channel-key verifiers in mode-change order.
    pub key_verifiers: Vec<crate::ChannelKeyVerifier>,
    /// The names that encrypted channels have, of those that a JOIN names.
    pub encrypted_channels: BTreeSet<ChannelNameValue>,
    /// The time of the last message that a channel keeps.
    pub last_messages: BTreeMap<ChannelInstanceId, UtcMillisecond>,
}

/// Logical recipients in deterministic User-ID order.
pub struct RecipientSet(BTreeSet<UserId>);

impl RecipientSet {
    fn new() -> Self {
        Self(BTreeSet::new())
    }

    fn insert(&mut self, user_id: UserId) {
        self.0.insert(user_id);
    }

    /// Iterates recipients in canonical order.
    pub fn iter(&self) -> impl Iterator<Item = UserId> + '_ {
        self.0.iter().copied()
    }

    /// Returns the exact recipient count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether no protocol sink receives this result.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One immutable message route resolved at the command revision.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ResolvedMessageTarget {
    /// One immutable channel creation.
    Channel(ChannelInstanceId),
    /// One live user identity, unaffected by later nickname reuse.
    User(UserId),
}

/// One accepted target and its independently derived recipient set.
pub struct MessageRoute {
    message_id: MessageId,
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
    accepted_at: UtcMillisecond,
}

impl MessageRoute {
    /// Returns the immutable message identity allocated after policy acceptance.
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message_id
    }

    /// Returns the target identity resolved at the command revision.
    #[must_use]
    pub const fn target(&self) -> ResolvedMessageTarget {
        self.target
    }

    /// Borrows the exact logical recipients for this target.
    #[must_use]
    pub const fn recipients(&self) -> &RecipientSet {
        &self.recipients
    }

    /// The time of the message. In a channel it is never earlier than that of the message before,
    /// even if the clock was set back.
    #[must_use]
    pub const fn accepted_at(&self) -> UtcMillisecond {
        self.accepted_at
    }
}

/// Complete content and routing data for one accepted message command.
pub struct MessageBatch {
    kind: MessageKind,
    sender: UserId,
    body: Option<crate::MessageText>,
    routes: Vec<MessageRoute>,
}

impl MessageBatch {
    /// Returns ordinary, silent, or tag-only routing behavior.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Returns the immutable sending user.
    #[must_use]
    pub const fn sender(&self) -> UserId {
        self.sender
    }

    /// Borrows validated plaintext when the command carries it.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_ref().map(crate::MessageText::as_str)
    }

    /// Borrows accepted routes in canonical target order.
    #[must_use]
    pub fn routes(&self) -> &[MessageRoute] {
        &self.routes
    }
}

struct ResolvedMessageRoute {
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
}

/// One canonical target whose target-local policy check failed.
pub enum FailedTarget {
    /// A canonical channel name.
    Channel(ChannelNameValue),
    /// A canonical nickname.
    User(NicknameValue),
}

impl FailedTarget {
    /// Returns the channel name or nickname as it is shown to clients.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Channel(name) => name.presentation(),
            Self::User(nickname) => nickname.presentation(),
        }
    }

    /// Borrows a failed channel target when this is a channel operation.
    #[must_use]
    pub const fn channel(&self) -> Option<&ChannelNameValue> {
        match self {
            Self::Channel(name) => Some(name),
            Self::User(_) => None,
        }
    }

    /// Borrows a failed nickname target when this is a user operation.
    #[must_use]
    pub const fn user(&self) -> Option<&NicknameValue> {
        match self {
            Self::Channel(_) => None,
            Self::User(nickname) => Some(nickname),
        }
    }
}

/// One bounded per-target policy failure in canonical command order.
pub struct TargetFailure {
    target_index: u8,
    target: FailedTarget,
    error: DomainError,
}

impl TargetFailure {
    fn channel(
        target_index: usize,
        name: ChannelNameValue,
        error: DomainError,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            target_index: u8::try_from(target_index).map_err(|_| DomainError::Overflow)?,
            target: FailedTarget::Channel(name),
            error,
        })
    }

    fn message(
        target_index: usize,
        target: &MessageTarget,
        error: DomainError,
    ) -> Result<Self, DomainError> {
        let target = match target {
            MessageTarget::Channel(name) => FailedTarget::Channel(name.clone()),
            MessageTarget::User(nickname) => FailedTarget::User(nickname.clone()),
        };
        Ok(Self {
            target_index: u8::try_from(target_index).map_err(|_| DomainError::Overflow)?,
            target,
            error,
        })
    }

    fn user(
        target_index: usize,
        nickname: NicknameValue,
        error: DomainError,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            target_index: u8::try_from(target_index).map_err(|_| DomainError::Overflow)?,
            target: FailedTarget::User(nickname),
            error,
        })
    }

    /// Returns the target's stable position in the canonical command vector.
    #[must_use]
    pub const fn target_index(&self) -> u8 {
        self.target_index
    }

    /// Borrows the canonical target without exposing private lookup state.
    #[must_use]
    pub const fn target(&self) -> &FailedTarget {
        &self.target
    }

    /// Returns the closed target-local rejection class.
    #[must_use]
    pub const fn error(&self) -> DomainError {
        self.error
    }
}

/// A semantic event emitted only after a plan is applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainEvent {
    /// One immutable account authority entered the domain state.
    AccountCreated(AccountId),
    /// One independently identified session entered the state.
    SessionOpened(UserId),
    /// One account left the domain state. Its sessions are hidden in the same plan.
    AccountDeleted(AccountId),
    /// The password of one account changed. Its sessions are hidden in the same plan.
    AccountCredentialReplaced(AccountId),
    /// One account has a new root key. Its sessions are hidden in the same plan.
    AccountRootReplaced(AccountId),
    /// One device left the list of its account. Its session is hidden in the same plan.
    DeviceDropped(AccountId, DeviceId),
    /// One session and all live memberships were removed.
    SessionHidden(UserId),
    /// One nickname mapping changed without changing User ID.
    NicknameChanged(UserId),
    /// One prepared per-session display name changed without changing routing identity.
    DisplayNameChanged(UserId),
    /// One per-session away value changed.
    AwayChanged(UserId),
    /// One channel instance was created.
    ChannelCreated(ChannelInstanceId),
    /// One channel instance was destroyed and cannot be reused.
    ChannelDestroyed(ChannelInstanceId),
    /// One live membership was added.
    Joined(ChannelInstanceId, UserId),
    /// One live membership was removed.
    Parted(ChannelInstanceId, UserId),
    /// One plaintext topic assignment changed.
    TopicChanged(ChannelInstanceId, MessageId),
    /// One atomic channel-mode vector changed policy.
    ChannelModesChanged(ChannelInstanceId),
    /// One accepted message received an immutable identity.
    MessageAccepted(MessageId, UserId),
    /// One single-use invitation was created.
    InviteCreated(ChannelInstanceId, InviteId),
    /// One expired invitation was removed by bounded timer maintenance.
    InviteExpired(ChannelInstanceId, InviteId),
    /// One setting or the list of devices of an account changed.
    AccountUpdated(AccountId),
    /// One owner-controlled channel setting changed.
    ChannelPolicyChanged(ChannelInstanceId),
}

enum Mutation {
    InsertAccount(AccountState),
    InsertSession(SessionState),
    ChangeAccount {
        account_id: AccountId,
        change: AccountChange,
    },
    DeleteAccount(AccountId),
    Rename {
        user_id: UserId,
        nickname: NicknameValue,
    },
    SetAway {
        user_id: UserId,
        away: Option<crate::AwayText>,
    },
    SetMonitor {
        user_id: UserId,
        change: MonitorChange,
    },
    SetDisplayName {
        user_id: UserId,
        display_name: DisplayNameValue,
    },
    JoinNew(crate::ChannelState),
    JoinExisting {
        channel_id: ChannelInstanceId,
        membership: Membership,
        consumed_invite: Option<InviteId>,
    },
    Part {
        channel_id: ChannelInstanceId,
        user_id: UserId,
    },
    CloseSessions(Vec<UserId>),
    SetTopic {
        channel_id: ChannelInstanceId,
        topic: ChannelTopic,
    },
    ApplyModes {
        channel_id: ChannelInstanceId,
        setter: Principal,
        changes: Vec<ModeChange>,
        entry_ids: Vec<EntryId>,
        key_verifiers: Vec<crate::ChannelKeyVerifier>,
        created_at: Option<UtcSecond>,
    },
    ChannelSetting(ChannelCommand),
    CreateInvite {
        channel_id: ChannelInstanceId,
        invite: Invite,
        replaced: Vec<InviteId>,
    },
    ExpireInvites(ChannelInstanceId, Vec<InviteId>),
    EventOnly,
}

/// The persisted entities a mutation list can change.
struct TouchedEntities {
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    channels: BTreeSet<ChannelInstanceId>,
    role_targets: Vec<NicknameValue>,
}

impl TouchedEntities {
    fn collect(state: &DomainState, mutations: &[Mutation]) -> Self {
        let mut touched = Self {
            accounts: BTreeSet::new(),
            sessions: BTreeSet::new(),
            channels: BTreeSet::new(),
            role_targets: Vec::new(),
        };
        for mutation in mutations {
            touched.note(state, mutation);
        }
        touched
    }

    fn note(&mut self, state: &DomainState, mutation: &Mutation) {
        match mutation {
            Mutation::InsertAccount(account) => {
                self.accounts.insert(account.account_id);
            }
            Mutation::InsertSession(session) => {
                self.sessions.insert(session.user_id);
            }
            Mutation::ChangeAccount { account_id, .. } => {
                self.accounts.insert(*account_id);
            }
            Mutation::DeleteAccount(account_id) => {
                self.accounts.insert(*account_id);
                self.channels
                    .extend(state.channels.values().filter_map(|channel| {
                        (channel.role_grants.contains_key(account_id)
                            || channel
                                .invites
                                .values()
                                .any(|invite| invite.target == Principal::Account(*account_id)))
                        .then_some(channel.channel_id)
                    }));
            }
            Mutation::Rename { user_id, .. }
            | Mutation::SetAway { user_id, .. }
            | Mutation::SetDisplayName { user_id, .. } => {
                self.sessions.insert(*user_id);
            }
            Mutation::JoinNew(channel) => {
                self.channels.insert(channel.channel_id);
                self.sessions.extend(channel.memberships.keys().copied());
            }
            Mutation::JoinExisting {
                channel_id,
                membership,
                ..
            } => {
                self.channels.insert(*channel_id);
                self.sessions.insert(membership.user_id);
            }
            Mutation::Part {
                channel_id,
                user_id,
            } => {
                self.channels.insert(*channel_id);
                self.sessions.insert(*user_id);
            }
            Mutation::CloseSessions(users) => self.note_closed_sessions(state, users),
            Mutation::SetTopic { channel_id, .. }
            | Mutation::CreateInvite { channel_id, .. }
            | Mutation::ExpireInvites(channel_id, _) => {
                self.channels.insert(*channel_id);
            }
            Mutation::ApplyModes {
                channel_id,
                changes,
                ..
            } => self.note_mode_changes(*channel_id, changes),
            Mutation::ChannelSetting(command) => {
                self.channels.insert(channel_command_id(*command));
            }
            _ => {}
        }
    }

    fn note_closed_sessions(&mut self, state: &DomainState, users: &[UserId]) {
        self.sessions.extend(users);
        let mut guests = BTreeSet::new();
        for session in users.iter().filter_map(|user| state.sessions.get(user)) {
            self.channels.extend(&session.joined_channels);
            if session.account_id.is_none() {
                guests.insert(Principal::Guest(session.user_id));
            }
        }
        if guests.is_empty() {
            return;
        }
        let invites_one = |channel: &&crate::ChannelState| {
            let mut invites = channel.invites.values();
            invites.any(|invite| guests.contains(&invite.target))
        };
        let inviting = state.channels.values().filter(invites_one);
        self.channels
            .extend(inviting.map(|channel| channel.channel_id));
    }

    fn note_mode_changes(&mut self, channel_id: ChannelInstanceId, changes: &[ModeChange]) {
        self.channels.insert(channel_id);
        for change in changes {
            if let ModeChange::Role { target, .. } = change {
                self.role_targets.push(target.clone());
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.sessions.is_empty() && self.channels.is_empty()
    }

    /// Builds a state holding only duplicates of the touched entities and the
    /// nickname index entries the mode arms resolve.
    fn scratch(&self, state: &DomainState) -> Result<DomainState, DomainError> {
        let mut scratch = DomainState::at_revision(state.revision);
        for account_id in &self.accounts {
            if let Some(account) = state.accounts.get(account_id) {
                scratch.insert_account(account.clone());
            }
        }
        for user_id in &self.sessions {
            if let Some(session) = state.sessions.get(user_id) {
                scratch.insert_session(DurableSession::from_state(session).into_state()?);
            }
        }
        for channel_id in &self.channels {
            if let Some(channel) = state.channels.get(channel_id) {
                scratch.insert_channel(channel.duplicate()?);
            }
        }
        for target in &self.role_targets {
            if let Some(user_id) = state.nicknames.get(target) {
                scratch.nicknames.insert(target.clone(), *user_id);
            }
        }
        Ok(scratch)
    }

    fn writes(&self, before: &DomainState, after: &DomainState) -> Vec<DurableWrite> {
        let mut writes = Vec::new();
        for account_id in &self.accounts {
            let previous = before.durable_account(*account_id);
            let next = after.durable_account(*account_id);
            match (previous, next) {
                (previous, Some(next)) if account_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutAccount(next));
                }
                (Some(_), None) => writes.push(DurableWrite::DeleteAccount(*account_id)),
                _ => {}
            }
        }
        for user_id in &self.sessions {
            let previous = before.durable_session(*user_id);
            let next = after.durable_session(*user_id);
            match (previous, next) {
                (previous, Some(next)) if session_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutSession(next));
                }
                (Some(previous), None) => {
                    writes.push(DurableWrite::DeleteSession(previous.session_id));
                }
                _ => {}
            }
        }
        for channel_id in &self.channels {
            let previous = before.durable_channel(*channel_id);
            let next = after.durable_channel(*channel_id);
            match (previous, next) {
                (previous, Some(next)) if channel_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutChannel(next));
                }
                (Some(previous), None) => writes.push(DurableWrite::DeleteChannel {
                    channel_id: *channel_id,
                    name: previous.name,
                }),
                _ => {}
            }
        }
        writes
    }
}

/// The entities a plan writes to storage or retires there.
#[derive(Default)]
struct WrittenEntities {
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    channels: BTreeSet<ChannelInstanceId>,
}

impl WrittenEntities {
    fn collect(writes: &[DurableWrite]) -> Self {
        let mut written = Self::default();
        for write in writes {
            match write {
                DurableWrite::PutAccount(account) => written.accounts.insert(account.account_id),
                DurableWrite::DeleteAccount(account_id) => written.accounts.insert(*account_id),
                DurableWrite::PutSession(session) => written.sessions.insert(session.user_id),
                DurableWrite::PutChannel(channel) => written.channels.insert(channel.channel_id),
                DurableWrite::DeleteChannel { channel_id, .. } => {
                    written.channels.insert(*channel_id)
                }
                DurableWrite::DeleteSession(_) => false,
            };
        }
        written
    }
}

/// The revisions of the entities a plan touches but does not write.
///
/// Such an entity keeps its persisted content, so its live revision must stay
/// the persisted one: an edge that holds it learns of no change and names the
/// revision it holds in its next request.
struct HeldRevisions {
    accounts: Vec<(AccountId, Revision)>,
    sessions: Vec<(UserId, Revision)>,
    channels: Vec<(ChannelInstanceId, Revision)>,
}

fn account_differs(previous: Option<&DurableAccount>, next: &DurableAccount) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

fn session_differs(previous: Option<&DurableSession>, next: &DurableSession) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

fn channel_differs(previous: Option<&DurableChannel>, next: &DurableChannel) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

impl Mutation {
    /// Copies every arm that can change persisted state; process-local arms
    /// become no-ops in the projection scratch state.
    fn duplicate_for_projection(&self) -> Result<Self, DomainError> {
        Ok(match self {
            Self::InsertAccount(account) => Self::InsertAccount(account.clone()),
            Self::InsertSession(session) => {
                Self::InsertSession(DurableSession::from_state(session).into_state()?)
            }
            Self::ChangeAccount { account_id, change } => Self::ChangeAccount {
                account_id: *account_id,
                change: change.clone(),
            },
            Self::DeleteAccount(account_id) => Self::DeleteAccount(*account_id),
            Self::Rename { user_id, nickname } => Self::Rename {
                user_id: *user_id,
                nickname: nickname.clone(),
            },
            Self::SetAway { user_id, away } => Self::SetAway {
                user_id: *user_id,
                away: away
                    .as_ref()
                    .map(|away| {
                        crate::AwayText::try_from_str(
                            away.as_str(),
                            ControlPolicy::PermitHorizontalTab,
                        )
                    })
                    .transpose()?,
            },
            Self::SetDisplayName {
                user_id,
                display_name,
            } => Self::SetDisplayName {
                user_id: *user_id,
                display_name: display_name.clone(),
            },
            Self::JoinNew(channel) => Self::JoinNew(channel.duplicate()?),
            Self::JoinExisting {
                channel_id,
                membership,
                consumed_invite,
            } => Self::JoinExisting {
                channel_id: *channel_id,
                membership: *membership,
                consumed_invite: *consumed_invite,
            },
            Self::Part {
                channel_id,
                user_id,
            } => Self::Part {
                channel_id: *channel_id,
                user_id: *user_id,
            },
            Self::CloseSessions(users) => Self::CloseSessions(users.clone()),
            Self::CreateInvite {
                channel_id,
                invite,
                replaced,
            } => Self::CreateInvite {
                channel_id: *channel_id,
                invite: invite.clone(),
                replaced: replaced.clone(),
            },
            Self::SetTopic { channel_id, topic } => Self::SetTopic {
                channel_id: *channel_id,
                topic: topic.duplicate()?,
            },
            Self::ApplyModes {
                channel_id,
                setter,
                changes,
                entry_ids,
                key_verifiers,
                created_at,
            } => Self::ApplyModes {
                channel_id: *channel_id,
                setter: *setter,
                changes: changes
                    .iter()
                    .map(duplicate_mode_change)
                    .collect::<Result<Vec<_>, _>>()?,
                entry_ids: entry_ids.clone(),
                key_verifiers: key_verifiers.clone(),
                created_at: *created_at,
            },
            Self::ChannelSetting(command) => Self::ChannelSetting(*command),
            Self::ExpireInvites(channel_id, expired) => {
                Self::ExpireInvites(*channel_id, expired.clone())
            }
            _ => Self::EventOnly,
        })
    }
}

/// The sessions whose view of others, or others' view of them, a plan can
/// change. An account setting is delivered to every session of the account.
fn presence_subjects(mutations: &[Mutation], recipients: &RecipientSet) -> BTreeSet<UserId> {
    let mut subjects = BTreeSet::new();
    for mutation in mutations {
        match mutation {
            Mutation::InsertSession(session) => {
                subjects.insert(session.user_id);
            }
            Mutation::JoinExisting { membership, .. } => {
                subjects.insert(membership.user_id);
            }
            Mutation::Rename { user_id, .. } | Mutation::Part { user_id, .. } => {
                subjects.insert(*user_id);
            }
            Mutation::CloseSessions(users) => subjects.extend(users),
            Mutation::ChangeAccount {
                change:
                    AccountChange::Presence(_)
                    | AccountChange::ContactAdd(_)
                    | AccountChange::ContactRemove(_),
                ..
            } => subjects.extend(recipients.iter()),
            _ => {}
        }
    }
    subjects
}

fn duplicate_mode_change(change: &ModeChange) -> Result<ModeChange, DomainError> {
    Ok(match change {
        ModeChange::Visibility { operation, mode } => ModeChange::Visibility {
            operation: *operation,
            mode: *mode,
        },
        ModeChange::InviteOnly(value) => ModeChange::InviteOnly(*value),
        ModeChange::Moderated(value) => ModeChange::Moderated(*value),
        ModeChange::TopicProtected(value) => ModeChange::TopicProtected(*value),
        ModeChange::JoinKey(value) => ModeChange::JoinKey(*value),
        ModeChange::MemberLimit(value) => ModeChange::MemberLimit(*value),
        ModeChange::Role {
            operation,
            target,
            role,
        } => ModeChange::Role {
            operation: *operation,
            target: target.clone(),
            role: *role,
        },
        ModeChange::AddMask { list, mask } => ModeChange::AddMask {
            list: *list,
            mask: duplicate_typed_mask(mask)?,
        },
        ModeChange::RemoveMask { list, mask } => ModeChange::RemoveMask {
            list: *list,
            mask: duplicate_typed_mask(mask)?,
        },
    })
}

/// One atomic mode vector with the external inputs its mask and key arms consume.
struct ModeBatch {
    setter: Principal,
    changes: Vec<ModeChange>,
    entry_ids: Vec<EntryId>,
    key_verifiers: Vec<crate::ChannelKeyVerifier>,
    created_at: Option<UtcSecond>,
}
struct JoinPlanAccumulator {
    user_id: UserId,
    principal: Principal,
    utc: Option<UtcSecond>,
    monotonic: Option<MonotonicTick>,
    channel_ids: std::vec::IntoIter<ChannelInstanceId>,
    encrypted_channels: BTreeSet<ChannelNameValue>,
    new_channel_ids: BTreeSet<ChannelInstanceId>,
    accepted_joins: usize,
    mutations: Vec<Mutation>,
    events: Vec<DomainEvent>,
    recipients: RecipientSet,
}

/// Those of the nicknames that the session can watch: the ones that it watches, and others as long
/// as there is room. The rest become failures.
fn nicknames_with_room(
    session: &SessionState,
    targets: Vec<NicknameValue>,
    failures: &mut Vec<TargetFailure>,
) -> Result<Vec<NicknameValue>, DomainError> {
    let watched = &session.monitored_nicknames;
    let mut room = crate::model::MAX_MONITORED_NICKNAMES.saturating_sub(watched.len());
    let mut added = Vec::new();
    for (index, target) in targets.into_iter().enumerate() {
        if !watched.contains(&target) {
            if room == 0 {
                failures.push(TargetFailure::user(
                    index,
                    target,
                    DomainError::LimitExceeded,
                )?);
                continue;
            }
            room -= 1;
        }
        added.push(target);
    }
    Ok(added)
}

enum MonitorChange {
    Add(Vec<NicknameValue>),
    Remove(Vec<NicknameValue>),
    Clear,
}

/// A complete state transition with no runtime or storage handles.
pub struct MutationPlan {
    expected_revision: Revision,
    resulting_revision: Revision,
    mutations: Vec<Mutation>,
    events: Vec<DomainEvent>,
    recipients: RecipientSet,
    failures: Vec<TargetFailure>,
    message_batch: Option<MessageBatch>,
    effects: PlanEffects,
}

/// What follows from the mutations of a plan.
#[derive(Default)]
struct PlanEffects {
    durable_writes: Vec<DurableWrite>,
    presence_changes: Vec<PresenceChange>,
    mode_changes: Vec<ProjectedModeChange>,
}

/// Every field of a plan except the revisions and what follows from its mutations.
struct PlanParts {
    mutations: Vec<Mutation>,
    events: Vec<DomainEvent>,
    recipients: RecipientSet,
    failures: Vec<TargetFailure>,
    message_batch: Option<MessageBatch>,
}

impl MutationPlan {
    /// Borrows the logical persisted writes this plan produces, in canonical order.
    ///
    /// The set is derived from the same apply logic that later executes the plan,
    /// so a plan whose entities keep their persisted content yields nothing.
    #[must_use]
    pub fn durable_writes(&self) -> &[DurableWrite] {
        &self.effects.durable_writes
    }

    /// Borrows what the watchers of nicknames learn from this plan.
    #[must_use]
    pub fn presence_changes(&self) -> &[PresenceChange] {
        &self.effects.presence_changes
    }

    /// Borrows what a `MODE` changes on its channel, as the members see it.
    #[must_use]
    pub fn mode_changes(&self) -> &[ProjectedModeChange] {
        &self.effects.mode_changes
    }

    /// Returns the state revision this plan was validated against.
    #[must_use]
    pub const fn expected_revision(&self) -> Revision {
        self.expected_revision
    }

    /// Returns the exact successor revision.
    #[must_use]
    pub const fn resulting_revision(&self) -> Revision {
        self.resulting_revision
    }

    /// Borrows semantic events in final output order.
    #[must_use]
    pub fn events(&self) -> &[DomainEvent] {
        &self.events
    }

    /// Borrows the nickname that a user takes, if the plan gives it one.
    #[must_use]
    pub fn new_nickname(&self, user: UserId) -> Option<&NicknameValue> {
        self.mutations.iter().find_map(|mutation| match mutation {
            Mutation::Rename { user_id, nickname } if *user_id == user => Some(nickname),
            _ => None,
        })
    }

    /// Borrows deterministic logical recipients.
    #[must_use]
    pub const fn recipients(&self) -> &RecipientSet {
        &self.recipients
    }

    /// Borrows target-local policy failures in canonical command order.
    #[must_use]
    pub fn failures(&self) -> &[TargetFailure] {
        &self.failures
    }

    /// Borrows complete accepted message data when this is a message plan.
    #[must_use]
    pub const fn message_batch(&self) -> Option<&MessageBatch> {
        self.message_batch.as_ref()
    }
}

/// A read-only decision pinned to one immutable state revision.
pub struct QueryPlan {
    expected_revision: Revision,
    kind: DomainCommandKind,
    requester: UserId,
    command: CanonicalCommand,
}

/// A command with no authorized target and therefore no state transition.
pub struct RejectedPlan {
    expected_revision: Revision,
    kind: DomainCommandKind,
    failures: Vec<TargetFailure>,
    silent: bool,
}

impl RejectedPlan {
    /// Returns the immutable revision used for every target-local check.
    #[must_use]
    pub const fn expected_revision(&self) -> Revision {
        self.expected_revision
    }

    /// Returns the closed command family.
    #[must_use]
    pub const fn kind(&self) -> DomainCommandKind {
        self.kind
    }

    /// Borrows the complete nonempty canonical target-failure vector.
    #[must_use]
    pub fn failures(&self) -> &[TargetFailure] {
        &self.failures
    }

    /// Reports whether NOTICE suppresses automatic failure replies.
    #[must_use]
    pub const fn is_silent(&self) -> bool {
        self.silent
    }
}

impl QueryPlan {
    /// Returns the immutable revision read by this query.
    #[must_use]
    pub const fn expected_revision(&self) -> Revision {
        self.expected_revision
    }

    /// Returns the closed command family.
    #[must_use]
    pub const fn kind(&self) -> DomainCommandKind {
        self.kind
    }

    /// Returns the requesting live User ID.
    #[must_use]
    pub const fn requester(&self) -> UserId {
        self.requester
    }

    /// Borrows the complete canonical query, including its bounded selector.
    #[must_use]
    pub const fn command(&self) -> &CanonicalCommand {
        &self.command
    }
}

/// Planning result before any side effect occurs.
pub enum PlanDecision {
    /// The caller must satisfy this exact external request vector and retry.
    NeedsExternal(Vec<ExternalInputRequest>),
    /// A revision-bound state mutation is ready for runtime reservation.
    Mutation(MutationPlan),
    /// A revision-bound privacy-filtered query is ready.
    Query(QueryPlan),
    /// Every syntactically valid target failed target-local policy checks.
    Rejected(RejectedPlan),
}

/// What an applied plan has done.
pub struct ApplyReceipt {
    revision: Revision,
    events: Vec<DomainEvent>,
    failures: Vec<TargetFailure>,
    message_batch: Option<MessageBatch>,
}

impl ApplyReceipt {
    /// Returns the resulting authoritative revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Borrows emitted events in deterministic order.
    #[must_use]
    pub fn events(&self) -> &[DomainEvent] {
        &self.events
    }

    /// Borrows target-local failures committed alongside the successful subset.
    #[must_use]
    pub fn failures(&self) -> &[TargetFailure] {
        &self.failures
    }

    /// Borrows the committed message batch for renderer/storage handoff.
    #[must_use]
    pub const fn message_batch(&self) -> Option<&MessageBatch> {
        self.message_batch.as_ref()
    }
}

impl DomainState {
    /// Plans one revision-fenced account-service persistence checkpoint.
    ///
    /// The runtime must attach at least one validated account-service row to
    /// this plan before staging it. The marker keeps the domain revision and
    /// storage generation advancing together without inventing a domain
    /// entity for an authentication transaction or sealed response.
    pub fn plan_account_service_checkpoint(&self) -> Result<MutationPlan, DomainError> {
        self.assemble_plan(PlanParts {
            mutations: vec![Mutation::EventOnly],
            events: Vec::new(),
            recipients: RecipientSet::new(),
            failures: Vec::new(),
            message_batch: None,
        })
    }

    /// Plans to remove the invitations into one channel that have run out. `None` means that no
    /// channel has any.
    pub fn plan_expired_invites(
        &self,
        now: MonotonicTick,
    ) -> Result<Option<MutationPlan>, DomainError> {
        let next = self.channels.values().find_map(|channel| {
            let expired = channel.invites_that(|invite| invite.expires_at <= now);
            (!expired.is_empty()).then_some((channel.channel_id, expired))
        });
        let Some((channel_id, expired)) = next else {
            return Ok(None);
        };
        self.assemble_plan(PlanParts {
            events: expired_events(channel_id, &expired).collect(),
            mutations: vec![Mutation::ExpireInvites(channel_id, expired)],
            recipients: RecipientSet::new(),
            failures: Vec::new(),
            message_batch: None,
        })
        .map(Some)
    }

    /// Validates session fences and authorization. What the command costs is for the runtime to
    /// charge.
    pub fn authorize(
        &self,
        envelope: CommandEnvelope,
    ) -> Result<AuthorizedCommand, AuthorizationFailure> {
        let silent = command_is_silent(envelope.command());
        match self.authorize_inner(&envelope) {
            Ok(principal) => Ok(AuthorizedCommand {
                user_id: envelope.user_id(),
                principal,
                expected_state_revision: envelope.expected_state_revision(),
                command: envelope.into_command(),
            }),
            Err(error) => Err(AuthorizationFailure { error, silent }),
        }
    }

    /// Computes or completes a pure command plan from explicit external inputs.
    pub fn plan_authorized(
        &self,
        authorized: AuthorizedCommand,
        external: Option<ExternalInputs>,
    ) -> Result<PlanDecision, DomainError> {
        if authorized.expected_state_revision != self.revision {
            return Err(DomainError::StaleRevision);
        }
        if !self.session_authority_available(authorized.user_id) {
            return Err(DomainError::ServerBusy);
        }
        let requests = self.external_requests(&authorized.command)?;
        let Some(inputs) = external else {
            if requests.is_empty() {
                return self.plan_with_inputs(authorized, ExternalInputs::default());
            }
            return Ok(PlanDecision::NeedsExternal(requests));
        };
        validate_external_inputs(&requests, &inputs)?;
        self.plan_with_inputs(authorized, inputs)
    }

    /// Applies a plan that was made for this state.
    pub fn apply(&mut self, plan: MutationPlan) -> Result<ApplyReceipt, DomainError> {
        if plan.expected_revision != self.revision {
            return Err(DomainError::StaleRevision);
        }
        let held = self.held_revisions(&plan);
        for mutation in plan.mutations {
            self.apply_mutation(mutation, plan.resulting_revision);
        }
        self.keep_revisions(held);
        self.revision = plan.resulting_revision;
        Ok(ApplyReceipt {
            revision: plan.resulting_revision,
            events: plan.events,
            failures: plan.failures,
            message_batch: plan.message_batch,
        })
    }

    fn held_revisions(&self, plan: &MutationPlan) -> HeldRevisions {
        let touched = TouchedEntities::collect(self, &plan.mutations);
        let written = WrittenEntities::collect(&plan.effects.durable_writes);
        HeldRevisions {
            accounts: touched
                .accounts
                .difference(&written.accounts)
                .filter_map(|id| Some((*id, self.accounts.get(id)?.revision)))
                .collect(),
            sessions: touched
                .sessions
                .difference(&written.sessions)
                .filter_map(|id| Some((*id, self.sessions.get(id)?.revision)))
                .collect(),
            channels: touched
                .channels
                .difference(&written.channels)
                .filter_map(|id| Some((*id, self.durable_channel(*id)?.revision)))
                .collect(),
        }
    }

    fn keep_revisions(&mut self, held: HeldRevisions) {
        for (id, revision) in held.accounts {
            self.accounts
                .entry(id)
                .and_modify(|account| account.revision = revision);
        }
        for (id, revision) in held.sessions {
            self.sessions
                .entry(id)
                .and_modify(|session| session.revision = revision);
        }
        for (id, revision) in held.channels {
            self.channels
                .entry(id)
                .and_modify(|channel| channel.revision = revision);
        }
    }

    fn authorize_inner(&self, envelope: &CommandEnvelope) -> Result<Principal, DomainError> {
        if envelope.expected_state_revision() != self.revision {
            return Err(DomainError::StaleRevision);
        }
        let Some(session) = self.sessions.get(&envelope.user_id()) else {
            return Err(DomainError::NotFound);
        };
        if !self.session_authority_available(envelope.user_id()) {
            return Err(DomainError::ServerBusy);
        }
        if session.session_id != envelope.session_id() {
            return Err(DomainError::StaleGeneration);
        }
        self.authorize_command(session, envelope.command())?;
        Ok(session.principal())
    }

    fn authorize_command(
        &self,
        session: &SessionState,
        command: &CanonicalCommand,
    ) -> Result<(), DomainError> {
        match command.data() {
            CanonicalCommandData::AccountSettings
            | CanonicalCommandData::Account(_)
            | CanonicalCommandData::Channel(_) => require_account(session).map(|_| ()),
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(channel, _)) => {
                self.require_channel_role(session, channel, Role::HalfOperator)
            }
            CanonicalCommandData::Mode(
                ModeCommand::ChannelQuery(channel) | ModeCommand::ChannelList(channel, _),
            )
            | CanonicalCommandData::TopicQuery(channel) => {
                self.privacy_safe_channel(session, channel).map(|_| ())
            }
            CanonicalCommandData::Mode(ModeCommand::UserQuery(nickname))
                if nickname != &session.nickname =>
            {
                Err(DomainError::Forbidden)
            }
            CanonicalCommandData::Mode(ModeCommand::UserQuery(_)) => Ok(()),
            CanonicalCommandData::TopicSet(channel, _) => {
                self.authorize_topic_change(session, channel)
            }
            CanonicalCommandData::Invite(_, channel) => {
                self.require_channel_role(session, channel, Role::Operator)
            }
            CanonicalCommandData::Kick(channel, _, _) => {
                self.require_channel_role(session, channel, Role::HalfOperator)
            }
            CanonicalCommandData::Message(_) => Ok(()),
            CanonicalCommandData::Chathistory(channel_id, _) => {
                self.authorize_history(session, *channel_id)
            }
            _ => Ok(()),
        }
    }

    fn privacy_safe_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelNameValue,
    ) -> Result<&'a crate::ChannelState, DomainError> {
        let Some(channel_id) = self.channel_names.get(name) else {
            return Err(DomainError::SecretUnavailable);
        };
        if !self.channels.contains_key(channel_id) {
            return Err(DomainError::InvariantViolation);
        }
        self.channel_seen_by(session.user_id, *channel_id)
    }

    /// A channel as one user sees it: a hidden channel is absent for everyone
    /// outside it.
    fn channel_seen_by(
        &self,
        user_id: UserId,
        channel_id: ChannelInstanceId,
    ) -> Result<&crate::ChannelState, DomainError> {
        self.channels
            .get(&channel_id)
            .filter(|channel| {
                channel.visibility == Visibility::Listed
                    || channel.memberships.contains_key(&user_id)
            })
            .ok_or(DomainError::SecretUnavailable)
    }

    /// The channel of that name, when the session is in it.
    fn occupied_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelNameValue,
    ) -> Result<&'a crate::ChannelState, DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        if !channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::Forbidden);
        }
        Ok(channel)
    }

    fn require_channel_role(
        &self,
        session: &SessionState,
        name: &ChannelNameValue,
        required: Role,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        let Some(role) = channel.role_of(session.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if role < required {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    fn authorize_topic_change(
        &self,
        session: &SessionState,
        name: &ChannelNameValue,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        let Some(role) = channel.role_of(session.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if effective_mask(channel, session, true) {
            return Err(DomainError::Forbidden);
        }
        if channel.modes.topic_protected && role < Role::HalfOperator {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    fn authorize_channel_message(
        &self,
        sender: &SessionState,
        name: &ChannelNameValue,
        _kind: MessageKind,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(sender, name)?;
        let Some(role) = channel.role_of(sender.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if effective_mask(channel, sender, true) {
            return Err(DomainError::Forbidden);
        }
        if channel.modes.moderated && role < Role::Voice {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    fn authorize_direct_message(
        &self,
        sender: &SessionState,
        nickname: &NicknameValue,
        now: UtcSecond,
    ) -> Result<(), DomainError> {
        let Some(target_user) = self.nicknames.get(nickname) else {
            return Err(DomainError::NotFound);
        };
        let Some(target) = self.sessions.get(target_user) else {
            return Err(DomainError::InvariantViolation);
        };
        if !self.session_authority_available(*target_user) {
            return Err(DomainError::NotFound);
        }
        let Some(target_account) = target.account_id else {
            return Ok(());
        };
        if !self.accounts.contains_key(&target_account) {
            return Err(DomainError::InvariantViolation);
        }
        let accepted = match sender.account_id {
            Some(sender_account) => self.accepts(target_account, sender_account, now),
            None => self.accepts_guests(target_account, now),
        };
        if accepted {
            Ok(())
        } else {
            Err(DomainError::Forbidden)
        }
    }

    /// Checks that a session may read the retained history of a channel now.
    ///
    /// # Errors
    ///
    /// Returns `SecretUnavailable` for a channel that is absent or hidden from
    /// the session, `Forbidden` for a session outside the channel and
    /// `BadState` for a channel without history or one that an operator has closed.
    pub fn authorize_history(
        &self,
        session: &SessionState,
        channel_id: ChannelInstanceId,
    ) -> Result<(), DomainError> {
        let channel = self.channel_seen_by(session.user_id, channel_id)?;
        if !channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::Forbidden);
        }
        if channel.history == HistoryPolicy::Off || channel.admin_quarantined {
            return Err(DomainError::BadState);
        }
        if !history_setting_is_allowed(channel, channel.history) {
            return Err(DomainError::BadState);
        }
        Ok(())
    }

    /// What the runtime has to charge for a command.
    #[must_use]
    pub fn command_charges(&self, user_id: UserId, command: &CanonicalCommand) -> Vec<RateCharge> {
        let mut charges = Vec::new();
        charges.push(rate_charge(RateBucket::RegisteredCommand(user_id)));
        if let CanonicalCommandData::List(selected) = command.data() {
            // A LIST owes one query token per 20 records its bounded scan
            // will examine, assessed before the scan runs.
            charges.push(RateCharge {
                bucket: RateBucket::ExpensiveQuery(user_id),
                tokens: self.list_query_tokens(selected),
            });
        } else if is_expensive_query(command.kind()) {
            charges.push(rate_charge(RateBucket::ExpensiveQuery(user_id)));
        }
        if let CanonicalCommandData::Message(message) = command.data() {
            self.add_message_charges(user_id, message, &mut charges);
        }
        charges
    }

    fn add_message_charges(
        &self,
        user_id: UserId,
        message: &crate::MessageCommand,
        charges: &mut Vec<RateCharge>,
    ) {
        match self
            .sessions
            .get(&user_id)
            .and_then(|session| session.account_id)
        {
            Some(account_id) => charges.push(rate_charge(RateBucket::AccountMessage(account_id))),
            None => charges.push(rate_charge(RateBucket::GuestMessage(user_id))),
        }
        for target in message.targets() {
            let MessageTarget::Channel(name) = target else {
                continue;
            };
            if let Some(channel_id) = self.channel_names.get(name) {
                charges.push(rate_charge(RateBucket::ChannelMessage(*channel_id)));
            }
        }
    }

    fn external_requests(
        &self,
        command: &CanonicalCommand,
    ) -> Result<Vec<ExternalInputRequest>, DomainError> {
        let mut requests = Vec::new();
        match command.data() {
            CanonicalCommandData::Join(targets) => self.join_requests(targets, &mut requests)?,
            CanonicalCommandData::TopicSet(_, _) => topic_requests(&mut requests)?,
            CanonicalCommandData::Invite(_, _) => invite_requests(&mut requests)?,
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(_, changes)) => {
                mode_requests(changes, &mut requests)?;
            }
            CanonicalCommandData::Message(message) => {
                message_requests(message.targets().len(), &mut requests)?;
            }
            _ => {}
        }
        Ok(requests)
    }

    fn resolve_message_targets(
        &self,
        sender: &SessionState,
        message: &crate::MessageCommand,
        now: UtcSecond,
    ) -> Result<(Vec<ResolvedMessageRoute>, Vec<TargetFailure>), DomainError> {
        let mut accepted = Vec::new();
        let mut failures = Vec::new();
        for (index, target) in message.targets().iter().enumerate() {
            match self.authorize_message_target(sender, target, message, now) {
                Ok(()) => accepted.push(self.resolve_message_target(target)?),
                Err(error) if is_target_policy_failure(error) => {
                    failures.push(TargetFailure::message(index, target, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        accepted.sort_by_key(|route| route.target);
        Ok((accepted, failures))
    }

    fn authorize_message_target(
        &self,
        sender: &SessionState,
        target: &MessageTarget,
        message: &crate::MessageCommand,
        now: UtcSecond,
    ) -> Result<(), DomainError> {
        if let MessageTarget::Channel(name) = target
            && self
                .channel_names
                .get(name)
                .is_some_and(|channel_id| self.channel_is_quarantined(*channel_id))
        {
            return Err(DomainError::Forbidden);
        }
        match target {
            MessageTarget::Channel(name) => {
                self.authorize_channel_message(sender, name, message.kind())
            }
            MessageTarget::User(nickname) => self.authorize_direct_message(sender, nickname, now),
        }
    }

    fn join_requests(
        &self,
        targets: &[crate::ChannelTarget],
        requests: &mut Vec<ExternalInputRequest>,
    ) -> Result<(), DomainError> {
        if !targets.is_empty() {
            push_request(requests, RequestShape::Utc)?;
            // Only an invitation needs it. But while a key is compared somebody can be invited, or
            // the channel can be closed.
            push_request(requests, RequestShape::Monotonic)?;
        }
        for (index, target) in targets.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            if !self.channel_names.contains_key(target.name()) {
                push_request(
                    requests,
                    RequestShape::Entropy(EntropyPurpose::ChannelInstance(index), 16),
                )?;
            }
            if target.key_supplied() {
                push_request(requests, RequestShape::Key(index))?;
            }
        }
        Ok(())
    }

    fn plan_with_inputs(
        &self,
        authorized: AuthorizedCommand,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let AuthorizedCommand {
            user_id,
            principal,
            command,
            ..
        } = authorized;
        let kind = command.kind();
        match command.into_data() {
            CanonicalCommandData::Nick(nickname) => self.plan_nick(user_id, nickname),
            CanonicalCommandData::Quit(_) => self.plan_quit(user_id),
            CanonicalCommandData::Join(targets) => {
                self.plan_join(user_id, principal, targets, inputs)
            }
            CanonicalCommandData::Part(channels, _) => self.plan_part(user_id, channels),
            CanonicalCommandData::PartAll => self.plan_part_all(user_id),
            CanonicalCommandData::TopicSet(name, topic) => {
                self.plan_topic(user_id, name, topic, inputs)
            }
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(name, changes)) => {
                self.plan_modes(user_id, principal, name, changes, inputs)
            }
            CanonicalCommandData::Invite(target, channel) => {
                self.plan_invite(user_id, target, channel, inputs)
            }
            CanonicalCommandData::Kick(channel, targets, _) => {
                self.plan_kick(user_id, channel, targets)
            }
            CanonicalCommandData::Message(message) => self.plan_message(user_id, message, inputs),
            CanonicalCommandData::Presence(PresenceCommand::Away(away)) => {
                self.plan_away(user_id, away)
            }
            CanonicalCommandData::Presence(PresenceCommand::MonitorAdd(targets)) => {
                self.plan_monitor(user_id, MonitorChange::Add(targets))
            }
            CanonicalCommandData::Presence(PresenceCommand::MonitorRemove(targets)) => {
                self.plan_monitor(user_id, MonitorChange::Remove(targets))
            }
            CanonicalCommandData::Presence(PresenceCommand::MonitorClear) => {
                self.plan_monitor(user_id, MonitorChange::Clear)
            }
            CanonicalCommandData::Setname(display_name) => self.plan_setname(user_id, display_name),
            CanonicalCommandData::Account(change) => self.plan_account(principal, change),
            CanonicalCommandData::Channel(channel) => {
                self.plan_channel(user_id, principal, channel)
            }
            other => {
                if let CanonicalCommandData::Names(channels) = &other
                    && let Some(failure) = self.unavailable_names_target(user_id, channels)?
                {
                    return self.rejected_plan(kind, vec![failure], false);
                }
                Ok(PlanDecision::Query(QueryPlan {
                    expected_revision: self.revision,
                    kind,
                    requester: user_id,
                    command: CanonicalCommand::from_data(other),
                }))
            }
        }
    }

    /// The first channel of a NAMES that is absent or hidden from the requester.
    fn unavailable_names_target(
        &self,
        user_id: UserId,
        channels: &[ChannelNameValue],
    ) -> Result<Option<TargetFailure>, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        for (index, name) in channels.iter().enumerate() {
            match self.privacy_safe_channel(session, name) {
                Ok(_) => {}
                Err(error) if is_target_policy_failure(error) => {
                    return TargetFailure::channel(index, name.clone(), error).map(Some);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn plan_nick(
        &self,
        user_id: UserId,
        nickname: NicknameValue,
    ) -> Result<PlanDecision, DomainError> {
        let holder = self.nicknames.get(&nickname);
        if holder.is_some_and(|holder| *holder != user_id) {
            return Err(DomainError::BadState);
        }
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        if self
            .reserved_nicknames
            .get(&nickname)
            .is_some_and(|owner| Some(*owner) != session.account_id)
        {
            return Err(DomainError::Forbidden);
        }
        let mut recipients = self.session_recipients(user_id)?;
        recipients.insert(user_id);
        self.command_plan(
            vec![Mutation::Rename { user_id, nickname }],
            vec![DomainEvent::NicknameChanged(user_id)],
            recipients,
        )
    }

    fn plan_quit(&self, user_id: UserId) -> Result<PlanDecision, DomainError> {
        let parts = self.closing([user_id])?;
        self.assemble_plan(parts).map(PlanDecision::Mutation)
    }

    fn plan_join(
        &self,
        user_id: UserId,
        principal: Principal,
        targets: Vec<crate::ChannelTarget>,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let utc = inputs.utc_now.map(UtcMillisecond::second);
        let mut plan = JoinPlanAccumulator {
            user_id,
            principal,
            utc,
            monotonic: inputs.monotonic_now,
            channel_ids: inputs.channel_ids.into_iter(),
            encrypted_channels: inputs.encrypted_channels,
            new_channel_ids: BTreeSet::new(),
            accepted_joins: 0,
            mutations: Vec::new(),
            events: Vec::new(),
            recipients: RecipientSet::new(),
        };
        let mut failures = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let failed_name = target.name().clone();
            let place = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            let verdict = inputs.key_verdicts.get(&place).copied();
            if target.key_supplied() && verdict.is_none() {
                let busy = DomainError::ServerBusy;
                failures.push(TargetFailure::channel(index, failed_name, busy)?);
                continue;
            }
            match self.plan_join_target(target, verdict.unwrap_or(true), &mut plan) {
                Ok(()) => {}
                Err(error) if is_target_policy_failure(error) => {
                    failures.push(TargetFailure::channel(index, failed_name, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        if plan.mutations.is_empty() {
            return self.rejected_plan(DomainCommandKind::Join, failures, false);
        }
        self.command_plan_with_failures(plan.mutations, plan.events, plan.recipients, failures)
    }

    fn plan_join_target(
        &self,
        target: crate::ChannelTarget,
        key_ok: bool,
        plan: &mut JoinPlanAccumulator,
    ) -> Result<(), DomainError> {
        let existing_channel_id = self.channel_names.get(target.name()).copied();
        let new_channel_id = if existing_channel_id.is_none() {
            Some(
                plan.channel_ids
                    .next()
                    .ok_or(DomainError::ExternalInputMismatch)?,
            )
        } else {
            None
        };
        let session = self
            .sessions
            .get(&plan.user_id)
            .ok_or(DomainError::InvariantViolation)?;
        let resulting_memberships = session
            .joined_channels
            .len()
            .checked_add(plan.accepted_joins)
            .ok_or(DomainError::Overflow)?;
        if resulting_memberships >= self.operational_limits.channels_per_session() {
            return Err(DomainError::TooManyChannels);
        }
        if let Some(channel_id) = existing_channel_id {
            let channel = self
                .channels
                .get(&channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            let consumed_invite = self.check_join_existing(
                plan.user_id,
                plan.principal,
                channel,
                target.key_supplied(),
                key_ok,
                plan.monotonic,
            )?;
            let joined_at = plan.utc.ok_or(DomainError::ExternalInputMismatch)?;
            let membership = Membership::joined(
                plan.user_id,
                plan.principal.account_id(),
                Role::Member,
                crate::model::next_revision(self.revision)?,
                joined_at,
            );
            let mut membership = membership;
            membership.effective_role = channel.effective_role(membership);
            plan.mutations.push(Mutation::JoinExisting {
                channel_id,
                membership,
                consumed_invite,
            });
            plan.events
                .push(DomainEvent::Joined(channel_id, plan.user_id));
            for member in channel.memberships.keys().copied() {
                plan.recipients.insert(member);
            }
            plan.recipients.insert(plan.user_id);
            plan.accepted_joins = plan
                .accepted_joins
                .checked_add(1)
                .ok_or(DomainError::Overflow)?;
            return Ok(());
        }
        if plan.encrypted_channels.contains(target.name()) {
            return Err(DomainError::EncryptedChannel);
        }
        let channel_id = new_channel_id.ok_or(DomainError::InvariantViolation)?;
        if self.channels.contains_key(&channel_id) || !plan.new_channel_ids.insert(channel_id) {
            return Err(DomainError::ExternalInputMismatch);
        }
        let planned = plan
            .mutations
            .iter()
            .filter(|mutation| matches!(mutation, Mutation::JoinNew(_)))
            .count();
        let channels = self.channels.len().checked_add(planned);
        if channels.ok_or(DomainError::Overflow)? >= self.operational_limits.channels() {
            return Err(DomainError::LimitExceeded);
        }
        let created_at = plan.utc.ok_or(DomainError::ExternalInputMismatch)?;
        let revision = crate::model::next_revision(self.revision)?;
        let membership = Membership::joined(
            plan.user_id,
            plan.principal.account_id(),
            Role::Owner,
            revision,
            created_at,
        );
        let channel = crate::ChannelState::new_ephemeral(
            channel_id,
            target.into_name(),
            plan.principal,
            membership,
            created_at,
            revision,
        );
        plan.mutations.push(Mutation::JoinNew(channel));
        plan.events.push(DomainEvent::ChannelCreated(channel_id));
        plan.events
            .push(DomainEvent::Joined(channel_id, plan.user_id));
        plan.recipients.insert(plan.user_id);
        plan.accepted_joins = plan
            .accepted_joins
            .checked_add(1)
            .ok_or(DomainError::Overflow)?;
        Ok(())
    }

    fn check_join_existing(
        &self,
        user_id: UserId,
        principal: Principal,
        channel: &crate::ChannelState,
        key_supplied: bool,
        key_ok: bool,
        now: Option<MonotonicTick>,
    ) -> Result<Option<InviteId>, DomainError> {
        if channel.memberships.contains_key(&user_id) {
            return Err(DomainError::BadState);
        }
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        validate_guest_join(channel, principal)?;
        let matching_invite = matching_join_invite(channel, principal, now)?;
        validate_hidden_channel_join(channel, session, matching_invite, key_supplied, key_ok)?;
        if effective_mask(channel, session, false) {
            return Err(DomainError::Banned);
        }
        // The operational member ceiling is a channel-specific capacity
        // outcome that comes last, after visibility-safe lookup, account, ban,
        // invite and key: only a requester who may learn that the channel
        // exists learns that it is full.
        validate_join_admission(
            channel,
            session,
            matching_invite,
            key_supplied,
            key_ok,
            self.operational_limits.members_per_channel(),
        )?;
        Ok(matching_invite)
    }

    fn plan_part(
        &self,
        user_id: UserId,
        channels: Vec<ChannelNameValue>,
    ) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut channel_ids = Vec::new();
        let mut failures = Vec::new();
        channel_ids
            .try_reserve_exact(channels.len())
            .map_err(|_| DomainError::AllocationFailed)?;
        for (index, name) in channels.into_iter().enumerate() {
            match self.occupied_channel(session, &name) {
                Ok(channel) => channel_ids.push(channel.channel_id),
                Err(error) if is_target_policy_failure(error) => {
                    failures.push(TargetFailure::channel(index, name, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        if channel_ids.is_empty() {
            return self.rejected_plan(DomainCommandKind::Part, failures, false);
        }
        self.plan_part_ids(user_id, channel_ids, failures)
    }

    fn plan_part_all(&self, user_id: UserId) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut joined = BTreeMap::new();
        for channel_id in &session.joined_channels {
            let channel = self
                .channels
                .get(channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            joined.insert(&channel.name, *channel_id);
        }
        self.plan_part_ids(user_id, joined.into_values().collect(), Vec::new())
    }

    fn plan_part_ids(
        &self,
        user_id: UserId,
        channel_ids: Vec<ChannelInstanceId>,
        failures: Vec<TargetFailure>,
    ) -> Result<PlanDecision, DomainError> {
        let mut mutations = Vec::new();
        let mut events = Vec::new();
        let mut recipients = RecipientSet::new();
        for channel_id in channel_ids {
            let channel = self
                .channels
                .get(&channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            for member in channel.memberships.keys().copied() {
                recipients.insert(member);
            }
            mutations.push(Mutation::Part {
                channel_id,
                user_id,
            });
            events.push(DomainEvent::Parted(channel_id, user_id));
            if channel.memberships.len() == 1 && channel.persistence == PersistencePolicy::Ephemeral
            {
                events.push(DomainEvent::ChannelDestroyed(channel_id));
            }
        }
        self.command_plan_with_failures(mutations, events, recipients, failures)
    }

    fn plan_topic(
        &self,
        user_id: UserId,
        name: ChannelNameValue,
        text: TopicText,
        mut inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let message_id = take_one(&mut inputs.message_ids)?;
        let set_at = inputs.utc_now.ok_or(DomainError::ExternalInputMismatch)?;
        let topic = ChannelTopic {
            text,
            message_id,
            setter: user_id,
            set_at: set_at.second(),
        };
        let recipients = self.channel_recipients(channel_id)?;
        self.command_plan(
            vec![Mutation::SetTopic { channel_id, topic }],
            vec![DomainEvent::TopicChanged(channel_id, message_id)],
            recipients,
        )
    }

    fn plan_modes(
        &self,
        user_id: UserId,
        principal: Principal,
        name: ChannelNameValue,
        changes: Vec<ModeChange>,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        match validate_mode_vector(self, channel, user_id, &changes, &inputs.entry_ids) {
            Err(DomainError::NotFound) => {
                let failure = unresolved_role_target(self, channel, &changes)?;
                return self.rejected_plan(DomainCommandKind::Mode, vec![failure], false);
            }
            valid => valid?,
        }
        let recipients = self.channel_recipients(channel_id)?;
        self.command_plan(
            vec![Mutation::ApplyModes {
                channel_id,
                setter: principal,
                changes,
                entry_ids: inputs.entry_ids,
                key_verifiers: inputs.key_verifiers,
                created_at: inputs.utc_now.map(UtcMillisecond::second),
            }],
            vec![DomainEvent::ChannelModesChanged(channel_id)],
            recipients,
        )
    }

    fn plan_invite(
        &self,
        user_id: UserId,
        target: NicknameValue,
        name: ChannelNameValue,
        mut inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let actor = self
            .sessions
            .get(&user_id)
            .ok_or(DomainError::InvariantViolation)?;
        if effective_mask(channel, actor, true) {
            return Err(DomainError::Forbidden);
        }
        // The caller's channel visibility, mask and operator role have already been
        // authorized, so the invited person is all that can be refused.
        let invited = self.validate_invited(channel, &target)?;
        let (target_user, target_principal) = match invited {
            Ok(session) => (session.user_id, session.principal()),
            Err(error) => {
                let failure = TargetFailure::user(0, target, error)?;
                return self.rejected_plan(DomainCommandKind::Invite, vec![failure], false);
            }
        };
        let invite_id = take_one(&mut inputs.invite_ids)?;
        self.validate_new_invite_id(invite_id)?;
        let now = inputs
            .monotonic_now
            .ok_or(DomainError::ExternalInputMismatch)?;
        let expires_at = invite_expiry(now)?;
        let created_at_utc = inputs.utc_now.ok_or(DomainError::ExternalInputMismatch)?;
        let expires_at_utc = created_at_utc
            .second()
            .checked_add(INVITE_LIFETIME_SECONDS)?;
        let replaced = self.replaced_invites(channel, target_principal, now)?;
        let invite = Invite {
            invite_id,
            target: target_principal,
            inviter: user_id,
            creation_revision: crate::model::next_revision(self.revision)?,
            expires_at,
            expires_at_utc,
        };
        // Whoever may invite as well hears of the invitation.
        let mut recipients = RecipientSet::new();
        recipients.insert(user_id);
        recipients.insert(target_user);
        recipients.0.extend(
            channel
                .memberships
                .iter()
                .filter(|(_, membership)| membership.role() >= Role::Operator)
                .map(|(member, _)| *member),
        );
        let created = DomainEvent::InviteCreated(channel_id, invite_id);
        let events = expired_events(channel_id, &replaced)
            .chain([created])
            .collect();
        self.command_plan(
            vec![Mutation::CreateInvite {
                channel_id,
                invite,
                replaced,
            }],
            events,
            recipients,
        )
    }

    /// Finds the person whom an invitation would help into the channel. The inner error says why
    /// it would not.
    fn validate_invited(
        &self,
        channel: &crate::ChannelState,
        nickname: &NicknameValue,
    ) -> Result<Result<&SessionState, DomainError>, DomainError> {
        let Some(user_id) = self.nicknames.get(nickname) else {
            return Ok(Err(DomainError::NotFound));
        };
        if channel.memberships.contains_key(user_id) {
            return Ok(Err(DomainError::BadState));
        }
        let session = self.sessions.get(user_id);
        let session = session.ok_or(DomainError::InvariantViolation)?;
        if validate_guest_join(channel, session.principal()).is_err() {
            return Ok(Err(DomainError::RegistrationRequired));
        }
        Ok(Ok(session))
    }

    fn validate_new_invite_id(&self, invite_id: InviteId) -> Result<(), DomainError> {
        if self
            .channels
            .values()
            .any(|channel| channel.invites.contains_key(&invite_id))
        {
            return Err(DomainError::ExternalInputMismatch);
        }
        Ok(())
    }

    /// Finds the invitations into a channel that a new one for `target` replaces: the last one for
    /// the same person, who can join only once, and those that have run out. There must be room for
    /// the new one beside the others.
    fn replaced_invites(
        &self,
        channel: &crate::ChannelState,
        target: Principal,
        now: MonotonicTick,
    ) -> Result<Vec<InviteId>, DomainError> {
        let replaced =
            channel.invites_that(|invite| invite.target == target || invite.expires_at <= now);
        let others = || {
            let channels = self.channels.values();
            channels.filter(|other| other.channel_id != channel.channel_id)
        };
        let stay = channel.invites.len().saturating_sub(replaced.len());
        let elsewhere: usize = others().map(|other| other.invites.len()).sum();
        let of_target = others().filter(|other| other.matching_invite(target, now).is_some());
        let limits = &self.operational_limits;
        if stay >= limits.invites_per_channel()
            || stay.saturating_add(elsewhere) >= limits.invites_global()
            || of_target.count() >= limits.invites_per_principal()
        {
            return Err(DomainError::LimitExceeded);
        }
        Ok(replaced)
    }

    fn plan_kick(
        &self,
        user_id: UserId,
        name: ChannelNameValue,
        targets: Vec<NicknameValue>,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let actor_role = channel.role_of(user_id).ok_or(DomainError::Forbidden)?;
        let mut accepted = Vec::new();
        let mut failures = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let Some(target_user) = self.nicknames.get(&target).copied() else {
                failures.push(TargetFailure::user(index, target, DomainError::NotFound)?);
                continue;
            };
            let Some(target_role) = channel.role_of(target_user) else {
                failures.push(TargetFailure::user(index, target, DomainError::NotFound)?);
                continue;
            };
            if target_role >= actor_role {
                failures.push(TargetFailure::user(index, target, DomainError::Forbidden)?);
                continue;
            }
            accepted.push(target_user);
        }
        accepted.sort_unstable();
        if accepted.is_empty() {
            return self.rejected_plan(DomainCommandKind::Kick, failures, false);
        }
        let mut mutations = Vec::new();
        let mut events = Vec::new();
        for target_user in accepted {
            mutations.push(Mutation::Part {
                channel_id,
                user_id: target_user,
            });
            events.push(DomainEvent::Parted(channel_id, target_user));
        }
        let recipients = self.channel_recipients(channel_id)?;
        self.command_plan_with_failures(mutations, events, recipients, failures)
    }

    fn plan_message(
        &self,
        user_id: UserId,
        message: crate::MessageCommand,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let sender = self
            .sessions
            .get(&user_id)
            .ok_or(DomainError::InvariantViolation)?;
        let now = inputs.utc_now.ok_or(DomainError::ExternalInputMismatch)?;
        let (resolved_routes, failures) =
            self.resolve_message_targets(sender, &message, now.second())?;
        if inputs.message_ids.len() != message.targets().len()
            || contains_duplicate(&inputs.message_ids)
        {
            return Err(DomainError::ExternalInputMismatch);
        }
        let kind = match message.kind() {
            MessageKind::Privmsg => DomainCommandKind::Privmsg,
            MessageKind::Notice => DomainCommandKind::Notice,
            MessageKind::Tagmsg => DomainCommandKind::Tagmsg,
        };
        if resolved_routes.is_empty() {
            return self.rejected_plan(kind, failures, message.kind() == MessageKind::Notice);
        }
        let mut events = Vec::new();
        let mut recipients = RecipientSet::new();
        let mut routes = Vec::new();
        for (resolved, message_id) in resolved_routes.into_iter().zip(inputs.message_ids) {
            events.push(DomainEvent::MessageAccepted(message_id, user_id));
            for recipient in resolved.recipients.iter() {
                recipients.insert(recipient);
            }
            let last_message = match resolved.target {
                ResolvedMessageTarget::Channel(id) => inputs.last_messages.get(&id).copied(),
                ResolvedMessageTarget::User(_) => None,
            };
            routes.push(MessageRoute {
                message_id,
                target: resolved.target,
                recipients: resolved.recipients,
                accepted_at: last_message.map_or(now, |last| last.max(now)),
            });
        }
        recipients.insert(user_id);
        let (message_kind, body) = message.into_kind_and_body();
        self.message_plan(
            events,
            recipients,
            failures,
            MessageBatch {
                kind: message_kind,
                sender: user_id,
                body,
                routes,
            },
        )
    }

    fn resolve_message_target(
        &self,
        target: &MessageTarget,
    ) -> Result<ResolvedMessageRoute, DomainError> {
        let mut recipients = RecipientSet::new();
        let resolved = match target {
            MessageTarget::Channel(name) => {
                let channel_id = self.channel_names.get(name).ok_or(DomainError::NotFound)?;
                let channel = self
                    .channels
                    .get(channel_id)
                    .ok_or(DomainError::InvariantViolation)?;
                for user_id in channel.memberships.keys().copied() {
                    recipients.insert(user_id);
                }
                ResolvedMessageTarget::Channel(*channel_id)
            }
            MessageTarget::User(nickname) => {
                let user_id = *self.nicknames.get(nickname).ok_or(DomainError::NotFound)?;
                recipients.insert(user_id);
                ResolvedMessageTarget::User(user_id)
            }
        };
        Ok(ResolvedMessageRoute {
            target: resolved,
            recipients,
        })
    }

    fn plan_away(
        &self,
        user_id: UserId,
        away: Option<crate::AwayText>,
    ) -> Result<PlanDecision, DomainError> {
        let recipients = self.session_recipients(user_id)?;
        self.command_plan(
            vec![Mutation::SetAway { user_id, away }],
            vec![DomainEvent::AwayChanged(user_id)],
            recipients,
        )
    }

    fn plan_monitor(
        &self,
        user_id: UserId,
        change: MonitorChange,
    ) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut failures = Vec::new();
        let change = match change {
            MonitorChange::Add(targets) => {
                let added = nicknames_with_room(session, targets, &mut failures)?;
                if added.is_empty() {
                    let kind = DomainCommandKind::Monitor;
                    return self.rejected_plan(kind, failures, false);
                }
                MonitorChange::Add(added)
            }
            change => change,
        };
        let mut recipients = RecipientSet::new();
        recipients.insert(user_id);
        self.command_plan_with_failures(
            vec![Mutation::SetMonitor { user_id, change }],
            Vec::new(),
            recipients,
            failures,
        )
    }

    fn plan_setname(
        &self,
        user_id: UserId,
        display_name: DisplayNameValue,
    ) -> Result<PlanDecision, DomainError> {
        let mut recipients = self.session_recipients(user_id)?;
        recipients.insert(user_id);
        self.command_plan(
            vec![Mutation::SetDisplayName {
                user_id,
                display_name,
            }],
            vec![DomainEvent::DisplayNameChanged(user_id)],
            recipients,
        )
    }

    fn plan_channel(
        &self,
        user_id: UserId,
        principal: Principal,
        command: ChannelCommand,
    ) -> Result<PlanDecision, DomainError> {
        let account_id = principal
            .account_id()
            .ok_or(DomainError::RegistrationRequired)?;
        let channel_id = channel_command_id(command);
        validate_channel_setting(self, user_id, account_id, command)?;
        let recipients = self.channel_recipients(channel_id)?;
        let mut events = vec![DomainEvent::ChannelPolicyChanged(channel_id)];
        if matches!(command, ChannelCommand::Register(_))
            && self.channels.get(&channel_id).is_some_and(has_split_roles)
        {
            events.push(DomainEvent::ChannelModesChanged(channel_id));
        }
        self.command_plan(vec![Mutation::ChannelSetting(command)], events, recipients)
    }

    /// Fixes the revisions of one plan and derives what follows from its mutations.
    fn assemble_plan(&self, parts: PlanParts) -> Result<MutationPlan, DomainError> {
        let resulting_revision = crate::model::next_revision(self.revision)?;
        let effects = self.effects_of(&parts.mutations, &parts.recipients, resulting_revision)?;
        Ok(MutationPlan {
            expected_revision: self.revision,
            resulting_revision,
            mutations: parts.mutations,
            events: parts.events,
            recipients: parts.recipients,
            failures: parts.failures,
            message_batch: parts.message_batch,
            effects,
        })
    }

    /// Runs the persisted-entity arms of a plan against duplicated entities and
    /// reports every projection that changed, what the watchers of nicknames
    /// learn and what the members of a channel see of its modes.
    fn effects_of(
        &self,
        mutations: &[Mutation],
        recipients: &RecipientSet,
        revision: Revision,
    ) -> Result<PlanEffects, DomainError> {
        let touched = TouchedEntities::collect(self, mutations);
        if touched.is_empty() {
            return Ok(PlanEffects::default());
        }
        let mut scratch = touched.scratch(self)?;
        for mutation in mutations {
            scratch.apply_mutation(mutation.duplicate_for_projection()?, revision);
        }
        let durable_writes = touched.writes(self, &scratch);
        let planned = PlannedState {
            current: self,
            copies: &scratch,
            sessions: &touched.sessions,
            accounts: &touched.accounts,
        };
        Ok(PlanEffects {
            durable_writes,
            presence_changes: presence_changes(&planned, &presence_subjects(mutations, recipients)),
            mode_changes: self.changed_modes(&scratch, mutations),
        })
    }

    fn changed_modes(&self, after: &Self, mutations: &[Mutation]) -> Vec<ProjectedModeChange> {
        mutations
            .iter()
            .filter_map(|mutation| match mutation {
                Mutation::ApplyModes { channel_id, .. }
                | Mutation::ChannelSetting(ChannelCommand::Register(channel_id)) => self
                    .channels
                    .get(channel_id)
                    .zip(after.channels.get(channel_id)),
                _ => None,
            })
            .flat_map(|(before, after)| mode_changes(self, before, after))
            .collect()
    }

    fn command_plan(
        &self,
        mutations: Vec<Mutation>,
        events: Vec<DomainEvent>,
        recipients: RecipientSet,
    ) -> Result<PlanDecision, DomainError> {
        self.command_plan_with_failures(mutations, events, recipients, Vec::new())
    }

    fn command_plan_with_failures(
        &self,
        mutations: Vec<Mutation>,
        events: Vec<DomainEvent>,
        recipients: RecipientSet,
        failures: Vec<TargetFailure>,
    ) -> Result<PlanDecision, DomainError> {
        Ok(PlanDecision::Mutation(self.assemble_plan(PlanParts {
            mutations,
            events,
            recipients,
            failures,
            message_batch: None,
        })?))
    }

    fn rejected_plan(
        &self,
        kind: DomainCommandKind,
        failures: Vec<TargetFailure>,
        silent: bool,
    ) -> Result<PlanDecision, DomainError> {
        if failures.is_empty() {
            return Err(DomainError::InvariantViolation);
        }
        Ok(PlanDecision::Rejected(RejectedPlan {
            expected_revision: self.revision,
            kind,
            failures,
            silent,
        }))
    }

    fn message_plan(
        &self,
        events: Vec<DomainEvent>,
        recipients: RecipientSet,
        failures: Vec<TargetFailure>,
        message_batch: MessageBatch,
    ) -> Result<PlanDecision, DomainError> {
        Ok(PlanDecision::Mutation(self.assemble_plan(PlanParts {
            mutations: vec![Mutation::EventOnly],
            events,
            recipients,
            failures,
            message_batch: Some(message_batch),
        })?))
    }

    fn channel_recipients(
        &self,
        channel_id: ChannelInstanceId,
    ) -> Result<RecipientSet, DomainError> {
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(DomainError::NotFound)?;
        let mut recipients = RecipientSet::new();
        for user_id in channel.memberships.keys().copied() {
            recipients.insert(user_id);
        }
        Ok(recipients)
    }

    fn session_recipients(&self, user_id: UserId) -> Result<RecipientSet, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut recipients = RecipientSet::new();
        for channel_id in &session.joined_channels {
            let channel = self
                .channels
                .get(channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            for member in channel.memberships.keys().copied() {
                recipients.insert(member);
            }
        }
        Ok(recipients)
    }

    fn apply_mutation(&mut self, mutation: Mutation, revision: Revision) {
        match mutation {
            Mutation::InsertAccount(account) => self.apply_account(account, revision),
            Mutation::InsertSession(session) => self.apply_session(session, revision),
            Mutation::ChangeAccount { account_id, change } => {
                self.apply_account_change(account_id, change, revision);
            }
            Mutation::DeleteAccount(account_id) => {
                self.apply_account_deletion(account_id, revision);
            }
            Mutation::Rename { user_id, nickname } => self.apply_nick(user_id, nickname, revision),
            Mutation::SetAway { user_id, away } => self.apply_away(user_id, away, revision),
            Mutation::SetMonitor { user_id, change } => {
                self.apply_monitor(user_id, change, revision);
            }
            Mutation::SetDisplayName {
                user_id,
                display_name,
            } => {
                self.apply_display_name(user_id, display_name, revision);
            }
            Mutation::JoinNew(channel) => self.apply_join_new(channel, revision),
            Mutation::JoinExisting {
                channel_id,
                membership,
                consumed_invite,
            } => {
                self.apply_join_existing(channel_id, membership, consumed_invite, revision);
            }
            Mutation::Part {
                channel_id,
                user_id,
            } => self.apply_part(channel_id, user_id, revision),
            Mutation::CloseSessions(users) => self.apply_close_sessions(&users, revision),
            Mutation::SetTopic { channel_id, topic } => {
                self.apply_topic(channel_id, topic, revision);
            }
            Mutation::ApplyModes {
                channel_id,
                setter,
                changes,
                entry_ids,
                key_verifiers,
                created_at,
            } => {
                self.apply_modes(
                    channel_id,
                    ModeBatch {
                        setter,
                        changes,
                        entry_ids,
                        key_verifiers,
                        created_at,
                    },
                    revision,
                );
            }
            Mutation::ChannelSetting(command) => self.apply_channel_setting(command, revision),
            Mutation::CreateInvite {
                channel_id,
                invite,
                replaced,
            } => {
                if let Some(channel) = self.channels.get_mut(&channel_id) {
                    for other in &replaced {
                        channel.invites.remove(other);
                    }
                    channel.invites.insert(invite.invite_id, invite);
                    channel.revision = revision;
                }
            }
            Mutation::ExpireInvites(channel_id, expired) => {
                if let Some(channel) = self.channels.get_mut(&channel_id) {
                    for invite in &expired {
                        channel.invites.remove(invite);
                    }
                    channel.revision = revision;
                }
            }
            Mutation::EventOnly => {}
        }
    }

    fn apply_nick(&mut self, user_id: UserId, nickname: NicknameValue, revision: Revision) {
        let Some(session) = self.sessions.get_mut(&user_id) else {
            return;
        };
        self.nicknames.remove(&session.nickname);
        self.nicknames.insert(nickname.clone(), user_id);
        session.nickname = nickname;
        session.revision = revision;
    }

    fn apply_away(&mut self, user_id: UserId, away: Option<crate::AwayText>, revision: Revision) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.away = away;
            session.revision = revision;
        }
    }

    fn apply_monitor(&mut self, user_id: UserId, change: MonitorChange, _revision: Revision) {
        let Some(session) = self.sessions.get_mut(&user_id) else {
            return;
        };
        match change {
            MonitorChange::Add(targets) => {
                for target in targets {
                    self.watchers.insert(&target, user_id);
                    session.monitored_nicknames.insert(target);
                }
            }
            MonitorChange::Remove(targets) => {
                for target in targets {
                    self.watchers.remove(&target, user_id);
                    session.monitored_nicknames.remove(&target);
                }
            }
            MonitorChange::Clear => {
                for target in std::mem::take(&mut session.monitored_nicknames) {
                    self.watchers.remove(&target, user_id);
                }
            }
        }
    }

    fn apply_display_name(
        &mut self,
        user_id: UserId,
        display_name: DisplayNameValue,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.display_name = display_name;
            session.revision = revision;
        }
    }

    fn apply_join_new(&mut self, mut channel: crate::ChannelState, revision: Revision) {
        channel.revision = revision;
        let channel_id = channel.channel_id;
        let name = channel.name.clone();
        for user_id in channel.memberships.keys() {
            if let Some(session) = self.sessions.get_mut(user_id) {
                session.joined_channels.insert(channel_id);
                session.revision = revision;
            }
        }
        self.channel_names.insert(name, channel_id);
        self.insert_channel(channel);
    }

    fn apply_join_existing(
        &mut self,
        channel_id: ChannelInstanceId,
        membership: Membership,
        consumed_invite: Option<InviteId>,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&membership.user_id) {
            session.joined_channels.insert(channel_id);
            session.revision = revision;
        }
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            channel.memberships.insert(membership.user_id, membership);
            if let Some(invite_id) = consumed_invite {
                channel.invites.remove(&invite_id);
            }
            channel.revision = revision;
        }
    }

    fn apply_part(&mut self, channel_id: ChannelInstanceId, user_id: UserId, revision: Revision) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.joined_channels.remove(&channel_id);
            session.revision = revision;
        }
        let destroy = self.channels.get_mut(&channel_id).is_some_and(|channel| {
            channel.memberships.remove(&user_id);
            channel.revision = revision;
            channel.memberships.is_empty() && channel.persistence == PersistencePolicy::Ephemeral
        });
        if destroy {
            self.destroy_channel(channel_id);
        }
    }

    fn destroy_channel(&mut self, channel_id: ChannelInstanceId) {
        if let Some(channel) = self.channels.remove(&channel_id) {
            self.channel_names.remove(&channel.name);
            self.count_channel(Some(channel.visibility), None);
        }
    }

    fn apply_topic(
        &mut self,
        channel_id: ChannelInstanceId,
        topic: ChannelTopic,
        revision: Revision,
    ) {
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            channel.topic = (!topic.text.is_empty()).then_some(topic);
            channel.revision = revision;
        }
    }

    fn apply_modes(&mut self, channel_id: ChannelInstanceId, batch: ModeBatch, revision: Revision) {
        let ModeBatch {
            setter,
            changes,
            entry_ids,
            key_verifiers,
            created_at,
        } = batch;
        let mut entry_ids = entry_ids.into_iter();
        let mut key_verifiers = key_verifiers.into_iter();
        for change in changes {
            self.apply_mode_change(
                channel_id,
                setter,
                change,
                &mut entry_ids,
                &mut key_verifiers,
                created_at,
            );
        }
        self.recompute_channel_roles(channel_id, revision);
    }

    fn apply_mode_change(
        &mut self,
        channel_id: ChannelInstanceId,
        setter: Principal,
        change: ModeChange,
        entry_ids: &mut impl Iterator<Item = EntryId>,
        key_verifiers: &mut impl Iterator<Item = crate::ChannelKeyVerifier>,
        created_at: Option<UtcSecond>,
    ) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        match change {
            ModeChange::Visibility { operation, mode } => {
                let before = channel.visibility;
                let after = resulting_visibility(before, operation, mode);
                channel.visibility = after;
                self.count_channel(Some(before), Some(after));
            }
            ModeChange::InviteOnly(value) => channel.modes.invite_only = value,
            ModeChange::Moderated(value) => channel.modes.moderated = value,
            ModeChange::TopicProtected(value) => channel.modes.topic_protected = value,
            ModeChange::JoinKey(value) => {
                channel.key_verifier = if value { key_verifiers.next() } else { None };
                channel.modes.join_key = channel.key_verifier.is_some();
            }
            ModeChange::MemberLimit(value) => channel.member_limit = value,
            ModeChange::Role {
                operation,
                target,
                role,
            } => {
                apply_role_change(&self.nicknames, channel, operation, &target, role);
            }
            ModeChange::AddMask { list, mask } => {
                let created_at = created_at.unwrap_or(channel.created_at);
                let entries = mask_list_mut(channel, list);
                if let Some(entry_id) = entry_ids.next()
                    && !entries.iter().any(|entry| entry.mask == mask)
                {
                    // An entry records the principal that created it, the
                    // acting operator, not the channel creator.
                    entries.push(crate::ListEntry::new(entry_id, mask, setter, created_at));
                }
            }
            ModeChange::RemoveMask { list, mask } => {
                mask_list_mut(channel, list).retain(|entry| entry.mask != mask);
            }
        }
    }

    fn recompute_channel_roles(&mut self, channel_id: ChannelInstanceId, revision: Revision) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        for membership in channel.memberships.values_mut() {
            let grant = membership
                .account_id
                .and_then(|account_id| channel.role_grants.get(&account_id).copied())
                .unwrap_or(Role::Member);
            membership.effective_role = std::cmp::max(membership.session_role, grant);
        }
        channel.revision = revision;
    }

    fn apply_channel_setting(&mut self, command: ChannelCommand, revision: Revision) {
        let Some(channel) = self.channels.get_mut(&channel_command_id(command)) else {
            return;
        };
        match command {
            ChannelCommand::Register(_) => register_channel_roles(channel),
            ChannelCommand::Unregister(_) => unregister_channel_roles(channel),
            ChannelCommand::History(_, history) => channel.history = history,
            ChannelCommand::HistoryDefault(_) => return,
        }
        channel.revision = revision;
    }
}

/// Whether sessions of one account have different roles in the channel. When
/// the channel is registered, all sessions of an account get its highest role.
fn has_split_roles(channel: &crate::ChannelState) -> bool {
    let mut roles = BTreeMap::new();
    channel.memberships.values().any(|membership| {
        let role = membership.effective_role;
        membership
            .account_id
            .is_some_and(|account_id| *roles.entry(account_id).or_insert(role) != role)
    })
}

/// Gives each account the role its sessions hold. A plain member needs no
/// grant.
fn register_channel_roles(channel: &mut crate::ChannelState) {
    let ranked = channel
        .memberships
        .values()
        .filter(|membership| membership.effective_role > Role::Member);
    for membership in ranked {
        let Some(account_id) = membership.account_id else {
            continue;
        };
        channel
            .role_grants
            .entry(account_id)
            .and_modify(|role| *role = std::cmp::max(*role, membership.effective_role))
            .or_insert(membership.effective_role);
    }
    for membership in channel.memberships.values_mut() {
        let grant = membership
            .account_id
            .and_then(|account_id| channel.role_grants.get(&account_id).copied())
            .unwrap_or(Role::Member);
        if membership.account_id.is_some() {
            membership.session_role = Role::Member;
            membership.effective_role = grant;
        }
    }
    channel.persistence = PersistencePolicy::Registered;
}

fn unregister_channel_roles(channel: &mut crate::ChannelState) {
    for membership in channel.memberships.values_mut() {
        membership.session_role = membership.effective_role;
    }
    channel.role_grants.clear();
    channel.persistence = PersistencePolicy::Ephemeral;
    // Message history is retained only for registered channels, so an ephemeral
    // channel must not keep a retention policy the invariants forbid.
    channel.history = HistoryPolicy::Off;
}

fn require_account(session: &SessionState) -> Result<AccountId, DomainError> {
    session.account_id.ok_or(DomainError::RegistrationRequired)
}

fn command_is_silent(command: &CanonicalCommand) -> bool {
    matches!(command.data(), CanonicalCommandData::Message(message) if message.kind() == MessageKind::Notice)
}

fn rate_charge(bucket: RateBucket) -> RateCharge {
    RateCharge { bucket, tokens: 1 }
}

/// Returns whether one command kind belongs to the expensive query class.
///
/// These are exactly the kinds that owe a token from the session-keyed
/// expensive-query bucket, and therefore exactly the queries the
/// 80-percent overload class stops accepting. The predicate is
/// public so an overload owner refuses the same closed set the rate limiter
/// charges, rather than restating it.
#[must_use]
pub const fn is_expensive_query(kind: DomainCommandKind) -> bool {
    matches!(
        kind,
        DomainCommandKind::Names
            | DomainCommandKind::List
            | DomainCommandKind::Who
            | DomainCommandKind::Whois
            | DomainCommandKind::Whowas
            | DomainCommandKind::AcctSettings
            | DomainCommandKind::Chathistory
    )
}

enum RequestShape {
    Utc,
    Monotonic,
    Entropy(EntropyPurpose, u8),
    Key(u8),
    KeyConstruction(u8),
}

fn push_request(
    requests: &mut Vec<ExternalInputRequest>,
    shape: RequestShape,
) -> Result<(), DomainError> {
    let request_sequence = u16::try_from(requests.len()).map_err(|_| DomainError::Overflow)?;
    let request = match shape {
        RequestShape::Utc => ExternalInputRequest::UtcNow { request_sequence },
        RequestShape::Monotonic => ExternalInputRequest::MonotonicNow { request_sequence },
        RequestShape::Entropy(purpose, bytes) => ExternalInputRequest::Entropy {
            request_sequence,
            purpose,
            bytes,
        },
        RequestShape::Key(target_index) => ExternalInputRequest::ChannelKeyVerification {
            request_sequence,
            target_index,
        },
        RequestShape::KeyConstruction(change_index) => {
            ExternalInputRequest::ChannelKeyConstruction {
                request_sequence,
                change_index,
            }
        }
    };
    requests
        .try_reserve(1)
        .map_err(|_| DomainError::AllocationFailed)?;
    requests.push(request);
    Ok(())
}

fn topic_requests(requests: &mut Vec<ExternalInputRequest>) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Utc)?;
    push_request(
        requests,
        RequestShape::Entropy(EntropyPurpose::Message(0), 16),
    )
}

fn invite_requests(requests: &mut Vec<ExternalInputRequest>) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Monotonic)?;
    push_request(requests, RequestShape::Utc)?;
    push_request(requests, RequestShape::Entropy(EntropyPurpose::Invite, 16))
}

fn mode_requests(
    changes: &[ModeChange],
    requests: &mut Vec<ExternalInputRequest>,
) -> Result<(), DomainError> {
    let mut needs_utc = false;
    for (index, change) in changes.iter().enumerate() {
        if matches!(change, ModeChange::JoinKey(true)) {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            push_request(requests, RequestShape::KeyConstruction(index))?;
        }
        if matches!(change, ModeChange::AddMask { .. }) {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            push_request(
                requests,
                RequestShape::Entropy(EntropyPurpose::MaskEntry(index), 16),
            )?;
            needs_utc = true;
        }
    }
    if needs_utc {
        push_request(requests, RequestShape::Utc)?;
    }
    Ok(())
}

fn message_requests(
    targets: usize,
    requests: &mut Vec<ExternalInputRequest>,
) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Utc)?;
    for index in 0..targets {
        let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
        push_request(
            requests,
            RequestShape::Entropy(EntropyPurpose::Message(index), 16),
        )?;
    }
    Ok(())
}

fn is_target_policy_failure(error: DomainError) -> bool {
    matches!(
        error,
        DomainError::NotFound
            | DomainError::SecretUnavailable
            | DomainError::Forbidden
            | DomainError::RegistrationRequired
            | DomainError::LimitExceeded
            | DomainError::BadState
            | DomainError::Banned
            | DomainError::InviteOnly
            | DomainError::WrongKey
            | DomainError::ChannelFull
            | DomainError::TooManyChannels
            | DomainError::EncryptedChannel
    )
}

fn validate_external_inputs(
    requests: &[ExternalInputRequest],
    inputs: &ExternalInputs,
) -> Result<(), DomainError> {
    let expected_utc = requests
        .iter()
        .any(|request| matches!(request, ExternalInputRequest::UtcNow { .. }));
    let expected_monotonic = requests
        .iter()
        .any(|request| matches!(request, ExternalInputRequest::MonotonicNow { .. }));
    validate_requested_clocks(expected_utc, expected_monotonic, inputs)?;
    let counts = request_counts(requests);
    if inputs.channel_ids.len() != counts.channel_ids
        || inputs.message_ids.len() != counts.message_ids
        || inputs.invite_ids.len() != counts.invite_ids
        || inputs.entry_ids.len() != counts.entry_ids
        || inputs.key_verifiers.len() != counts.key_verifiers
        || !inputs
            .key_verdicts
            .keys()
            .all(|place| is_key_asked_for(requests, *place))
    {
        return Err(DomainError::ExternalInputMismatch);
    }
    Ok(())
}

fn is_key_asked_for(requests: &[ExternalInputRequest], place: u8) -> bool {
    requests.iter().any(|request| {
        matches!(
            request,
            ExternalInputRequest::ChannelKeyVerification { target_index, .. }
                if *target_index == place
        )
    })
}

fn validate_requested_clocks(
    expected_utc: bool,
    expected_monotonic: bool,
    inputs: &ExternalInputs,
) -> Result<(), DomainError> {
    if inputs.wall_clock_unavailable {
        if !expected_utc || inputs.utc_now.is_some() {
            return Err(DomainError::ExternalInputMismatch);
        }
        return Err(DomainError::WallClockUnavailable);
    }
    if expected_utc != inputs.utc_now.is_some()
        || expected_monotonic != inputs.monotonic_now.is_some()
    {
        return Err(DomainError::ExternalInputMismatch);
    }
    Ok(())
}

#[derive(Default)]
struct RequestCounts {
    channel_ids: usize,
    message_ids: usize,
    invite_ids: usize,
    entry_ids: usize,
    key_verifiers: usize,
}

fn request_counts(requests: &[ExternalInputRequest]) -> RequestCounts {
    let mut counts = RequestCounts::default();
    for request in requests {
        match request {
            ExternalInputRequest::Entropy { purpose, .. } => match purpose {
                EntropyPurpose::ChannelInstance(_) => counts.channel_ids += 1,
                EntropyPurpose::Message(_) => counts.message_ids += 1,
                EntropyPurpose::Invite => counts.invite_ids += 1,
                EntropyPurpose::MaskEntry(_) => counts.entry_ids += 1,
            },
            ExternalInputRequest::ChannelKeyConstruction { .. } => counts.key_verifiers += 1,
            ExternalInputRequest::UtcNow { .. }
            | ExternalInputRequest::MonotonicNow { .. }
            | ExternalInputRequest::ChannelKeyVerification { .. } => {}
        }
    }
    counts
}

fn take_one<Value>(values: &mut Vec<Value>) -> Result<Value, DomainError> {
    if values.len() != 1 {
        return Err(DomainError::ExternalInputMismatch);
    }
    values.pop().ok_or(DomainError::ExternalInputMismatch)
}

fn contains_duplicate<Value: Eq>(values: &[Value]) -> bool {
    values.iter().enumerate().any(|(index, value)| {
        values
            .get(index + 1..)
            .is_some_and(|remaining| remaining.contains(value))
    })
}

fn invite_expiry(now: MonotonicTick) -> Result<MonotonicTick, DomainError> {
    let ticks = now
        .get()
        .checked_add(INVITE_LIFETIME_MILLIS)
        .ok_or(DomainError::Overflow)?;
    Ok(MonotonicTick::from_ticks(ticks))
}

/// The events of invitations into a channel that are no longer valid.
fn expired_events(
    channel_id: ChannelInstanceId,
    invites: &[InviteId],
) -> impl Iterator<Item = DomainEvent> {
    invites
        .iter()
        .map(move |invite| DomainEvent::InviteExpired(channel_id, *invite))
}

fn validate_guest_join(
    channel: &crate::ChannelState,
    principal: Principal,
) -> Result<(), DomainError> {
    if principal.account_id().is_none() && channel.visibility != Visibility::Listed {
        return Err(DomainError::SecretUnavailable);
    }
    Ok(())
}

fn matching_join_invite(
    channel: &crate::ChannelState,
    principal: Principal,
    now: Option<MonotonicTick>,
) -> Result<Option<InviteId>, DomainError> {
    if !channel.modes.invite_only && channel.invites.is_empty() {
        return Ok(None);
    }
    let now = now.ok_or(DomainError::ExternalInputMismatch)?;
    Ok(channel.matching_invite(principal, now))
}

// A non-member joins an unlisted or secret channel only through a matching
// invite, a matching invite exception, or the channel's own verified key.
// Every other non-member gets the nonexistent-channel failure, so this runs
// before the ban and limit checks that would otherwise confirm existence.
fn validate_hidden_channel_join(
    channel: &crate::ChannelState,
    session: &SessionState,
    matching_invite: Option<InviteId>,
    key_supplied: bool,
    key_ok: bool,
) -> Result<(), DomainError> {
    if channel.visibility == Visibility::Listed {
        return Ok(());
    }
    let invited =
        matching_invite.is_some() || matches_mask_list(&channel.invite_exceptions, session);
    let keyed = channel.modes.join_key && key_supplied && key_ok;
    if invited || keyed {
        return Ok(());
    }
    Err(DomainError::SecretUnavailable)
}

fn validate_join_admission(
    channel: &crate::ChannelState,
    session: &SessionState,
    matching_invite: Option<InviteId>,
    key_supplied: bool,
    key_ok: bool,
    member_ceiling: usize,
) -> Result<(), DomainError> {
    if channel.modes.invite_only
        && matching_invite.is_none()
        && !matches_mask_list(&channel.invite_exceptions, session)
    {
        return Err(DomainError::InviteOnly);
    }
    if channel.modes.join_key && (!key_supplied || !key_ok) {
        return Err(DomainError::WrongKey);
    }
    if channel_is_full(channel, member_ceiling) {
        return Err(DomainError::ChannelFull);
    }
    Ok(())
}

/// Whether the channel's own `+l` limit or the configured member ceiling is
/// reached. Only a requester already admitted to learn the channel exists
/// reaches this check.
fn channel_is_full(channel: &crate::ChannelState, member_ceiling: usize) -> bool {
    let members = channel.memberships.len();
    channel
        .member_limit
        .is_some_and(|limit| members >= usize::from(limit))
        || members >= member_ceiling
}

fn validate_mode_vector(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor: UserId,
    changes: &[ModeChange],
    entry_ids: &[EntryId],
) -> Result<(), DomainError> {
    let actor_role = channel.role_of(actor).ok_or(DomainError::Forbidden)?;
    let actor_account = state
        .sessions
        .get(&actor)
        .ok_or(DomainError::InvariantViolation)?
        .account_id;
    let expected_entries = changes
        .iter()
        .filter(|change| matches!(change, ModeChange::AddMask { .. }))
        .count();
    if expected_entries != entry_ids.len() {
        return Err(DomainError::ExternalInputMismatch);
    }
    for (index, entry_id) in entry_ids.iter().enumerate() {
        if entry_ids
            .iter()
            .take(index)
            .any(|previous| previous == entry_id)
            || channel
                .bans
                .iter()
                .chain(&channel.exceptions)
                .chain(&channel.invite_exceptions)
                .any(|entry| entry.entry_id == *entry_id)
        {
            return Err(DomainError::ExternalInputMismatch);
        }
    }
    let mut validation = ModeValidationState::new(channel, changes.len())?;
    for change in changes {
        validation.validate_and_apply(state, channel, actor_role, actor_account, change)?;
    }
    validation.validate_final(channel)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ModeRoleSubject {
    Account(AccountId),
    Session(UserId),
}

struct ModeRoleState {
    subject: ModeRoleSubject,
    role: Role,
    grant_present: bool,
}

struct ModeValidationState<'a> {
    visibility: Visibility,
    roles: Vec<ModeRoleState>,
    bans: Vec<&'a TypedMask>,
    exceptions: Vec<&'a TypedMask>,
    invite_exceptions: Vec<&'a TypedMask>,
}

impl<'a> ModeValidationState<'a> {
    fn new(channel: &'a crate::ChannelState, change_count: usize) -> Result<Self, DomainError> {
        let mut roles = Vec::new();
        roles
            .try_reserve_exact(change_count)
            .map_err(|_| DomainError::AllocationFailed)?;
        let masks = |list| {
            let entries = mask_list(channel, list).iter();
            entries.map(|entry| &entry.mask).collect()
        };
        Ok(Self {
            visibility: channel.visibility,
            roles,
            bans: masks(MaskList::Ban),
            exceptions: masks(MaskList::Exception),
            invite_exceptions: masks(MaskList::InviteException),
        })
    }

    fn validate_and_apply(
        &mut self,
        state: &DomainState,
        channel: &'a crate::ChannelState,
        actor_role: Role,
        actor_account: Option<AccountId>,
        change: &'a ModeChange,
    ) -> Result<(), DomainError> {
        validate_mode_authority(actor_role, actor_account, change)?;
        match change {
            ModeChange::Visibility { operation, mode } => {
                self.visibility = resulting_visibility(self.visibility, *operation, *mode);
            }
            ModeChange::Role {
                operation,
                target,
                role,
            } => self.apply_role_change(state, channel, *operation, target, *role)?,
            ModeChange::AddMask { list, mask } => {
                let masks = self.masks(*list);
                if !masks.contains(&mask) {
                    masks.push(mask);
                }
            }
            ModeChange::RemoveMask { list, mask } => {
                self.masks(*list).retain(|kept| *kept != mask);
            }
            ModeChange::InviteOnly(_)
            | ModeChange::Moderated(_)
            | ModeChange::TopicProtected(_)
            | ModeChange::JoinKey(_)
            | ModeChange::MemberLimit(_) => {}
        }
        Ok(())
    }

    fn apply_role_change(
        &mut self,
        state: &DomainState,
        channel: &crate::ChannelState,
        operation: ModeOperation,
        target: &NicknameValue,
        role: Role,
    ) -> Result<(), DomainError> {
        let (subject, initial_role, grant_present) =
            resolve_mode_role_subject(state, channel, target)?;
        let role_state = if let Some(index) = self
            .roles
            .iter()
            .position(|current| current.subject == subject)
        {
            self.roles
                .get_mut(index)
                .ok_or(DomainError::InvariantViolation)?
        } else {
            self.roles.push(ModeRoleState {
                subject,
                role: initial_role,
                grant_present,
            });
            self.roles
                .last_mut()
                .ok_or(DomainError::InvariantViolation)?
        };
        role_state.role = resulting_role(role_state.role, operation, role)?;
        if matches!(subject, ModeRoleSubject::Account(_)) {
            role_state.grant_present = role_state.role != Role::Member;
        }
        Ok(())
    }

    fn masks(&mut self, list: MaskList) -> &mut Vec<&'a TypedMask> {
        match list {
            MaskList::Ban => &mut self.bans,
            MaskList::Exception => &mut self.exceptions,
            MaskList::InviteException => &mut self.invite_exceptions,
        }
    }

    fn validate_final(&self, channel: &crate::ChannelState) -> Result<(), DomainError> {
        let lists = [&self.bans, &self.exceptions, &self.invite_exceptions];
        if lists
            .iter()
            .any(|masks| masks.len() > crate::model::MAX_MASK_ENTRIES_PER_LIST)
        {
            return Err(DomainError::LimitExceeded);
        }
        if channel.history != HistoryPolicy::Off && self.visibility != Visibility::Listed {
            return Err(DomainError::BadState);
        }
        self.validate_registered_roles(channel)
    }

    fn validate_registered_roles(&self, channel: &crate::ChannelState) -> Result<(), DomainError> {
        if channel.persistence != PersistencePolicy::Registered {
            return Ok(());
        }
        let mut grants = channel.role_grants.len();
        let mut owners = channel
            .role_grants
            .values()
            .filter(|role| **role == Role::Owner)
            .count();
        for role_state in &self.roles {
            let ModeRoleSubject::Account(account_id) = role_state.subject else {
                continue;
            };
            let initial = channel.role_grants.get(&account_id).copied();
            match (initial.is_some(), role_state.grant_present) {
                (true, false) => {
                    grants = grants
                        .checked_sub(1)
                        .ok_or(DomainError::InvariantViolation)?;
                }
                (false, true) => {
                    grants = grants.checked_add(1).ok_or(DomainError::Overflow)?;
                }
                (true, true) | (false, false) => {}
            }
            if initial == Some(Role::Owner) {
                owners = owners
                    .checked_sub(1)
                    .ok_or(DomainError::InvariantViolation)?;
            }
            if role_state.grant_present && role_state.role == Role::Owner {
                owners = owners.checked_add(1).ok_or(DomainError::Overflow)?;
            }
        }
        if grants > crate::model::MAX_ROLE_GRANTS_PER_CHANNEL {
            return Err(DomainError::LimitExceeded);
        }
        if owners == 0 {
            return Err(DomainError::BadState);
        }
        Ok(())
    }
}

fn validate_mode_authority(
    actor_role: Role,
    actor_account: Option<AccountId>,
    change: &ModeChange,
) -> Result<(), DomainError> {
    match change {
        ModeChange::Visibility {
            operation: ModeOperation::Add,
            mode: VisibilityMode::Secret,
        } => validate_secret_visibility(actor_role, actor_account),
        ModeChange::MemberLimit(Some(0)) => Err(DomainError::InvalidArgument),
        ModeChange::Visibility { .. }
        | ModeChange::InviteOnly(_)
        | ModeChange::Moderated(_)
        | ModeChange::JoinKey(_)
        | ModeChange::MemberLimit(_) => require_role(actor_role, Role::Operator),
        ModeChange::TopicProtected(_) => require_role(actor_role, Role::HalfOperator),
        ModeChange::Role { role, .. } => {
            if *role == Role::Member {
                return Err(DomainError::InvalidArgument);
            }
            if !actor_role.can_grant(*role) {
                return Err(DomainError::Forbidden);
            }
            Ok(())
        }
        ModeChange::AddMask { list, mask } | ModeChange::RemoveMask { list, mask } => {
            if mask.is_quiet() && *list != MaskList::Ban {
                return Err(DomainError::InvalidMask);
            }
            let required = if mask.is_quiet() {
                Role::Operator
            } else {
                Role::HalfOperator
            };
            require_role(actor_role, required)
        }
    }
}

/// The first role change whose nickname has no member in the channel.
fn unresolved_role_target(
    state: &DomainState,
    channel: &crate::ChannelState,
    changes: &[ModeChange],
) -> Result<TargetFailure, DomainError> {
    let target = changes.iter().find_map(|change| match change {
        ModeChange::Role { target, .. } => resolve_mode_role_subject(state, channel, target)
            .is_err_and(|error| error == DomainError::NotFound)
            .then_some(target),
        _ => None,
    });
    let nickname = target.ok_or(DomainError::InvariantViolation)?.clone();
    TargetFailure::user(0, nickname, DomainError::NotFound)
}

fn resolve_mode_role_subject(
    state: &DomainState,
    channel: &crate::ChannelState,
    target: &NicknameValue,
) -> Result<(ModeRoleSubject, Role, bool), DomainError> {
    let user_id = state
        .nicknames
        .get(target)
        .copied()
        .ok_or(DomainError::NotFound)?;
    let membership = channel
        .memberships
        .get(&user_id)
        .ok_or(DomainError::NotFound)?;
    let session = state
        .sessions
        .get(&user_id)
        .ok_or(DomainError::InvariantViolation)?;
    if membership.account_id != session.account_id {
        return Err(DomainError::InvariantViolation);
    }
    if channel.persistence == PersistencePolicy::Registered
        && let Some(account_id) = session.account_id
    {
        let grant = channel.role_grants.get(&account_id).copied();
        let role = grant.unwrap_or(Role::Member);
        if membership.session_role != Role::Member || membership.effective_role != role {
            return Err(DomainError::InvariantViolation);
        }
        return Ok((ModeRoleSubject::Account(account_id), role, grant.is_some()));
    }
    Ok((
        ModeRoleSubject::Session(user_id),
        membership.effective_role,
        false,
    ))
}

pub(crate) fn resulting_role(
    current: Role,
    operation: ModeOperation,
    requested: Role,
) -> Result<Role, DomainError> {
    match operation {
        ModeOperation::Add => Ok(std::cmp::max(current, requested)),
        ModeOperation::Remove if requested == current => {
            current.next_lower().ok_or(DomainError::RoleNotHeld)
        }
        ModeOperation::Remove => Err(DomainError::RoleNotHeld),
    }
}

fn resulting_visibility(
    current: Visibility,
    operation: ModeOperation,
    mode: VisibilityMode,
) -> Visibility {
    match (operation, mode) {
        (ModeOperation::Add, VisibilityMode::Unlisted) => Visibility::Unlisted,
        (ModeOperation::Add, VisibilityMode::Secret) => Visibility::Secret,
        (ModeOperation::Remove, VisibilityMode::Unlisted) if current == Visibility::Unlisted => {
            Visibility::Listed
        }
        (ModeOperation::Remove, VisibilityMode::Secret) if current == Visibility::Secret => {
            Visibility::Listed
        }
        (ModeOperation::Remove, VisibilityMode::Unlisted | VisibilityMode::Secret) => current,
    }
}

fn require_role(actual: Role, required: Role) -> Result<(), DomainError> {
    if actual < required {
        return Err(DomainError::Forbidden);
    }
    Ok(())
}

fn validate_secret_visibility(
    actor_role: Role,
    actor_account: Option<AccountId>,
) -> Result<(), DomainError> {
    if actor_account.is_none() {
        return Err(DomainError::RegistrationRequired);
    }
    require_role(actor_role, Role::Owner)
}

#[cfg(test)]
fn validate_mode_change(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor_role: Role,
    actor_account: Option<AccountId>,
    change: &ModeChange,
) -> Result<(), DomainError> {
    let mut validation = ModeValidationState::new(channel, 1)?;
    validation.validate_and_apply(state, channel, actor_role, actor_account, change)?;
    validation.validate_final(channel)
}

#[cfg(test)]
fn validate_role_change(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor_role: Role,
    operation: ModeOperation,
    target: &NicknameValue,
    role: Role,
) -> Result<(), DomainError> {
    validate_mode_authority(
        actor_role,
        None,
        &ModeChange::Role {
            operation,
            target: target.clone(),
            role,
        },
    )?;
    let (_, current, _) = resolve_mode_role_subject(state, channel, target)?;
    resulting_role(current, operation, role).map(|_| ())
}

#[cfg(test)]
fn validate_role_vector_final(
    state: &DomainState,
    channel: &crate::ChannelState,
    changes: &[ModeChange],
) -> Result<(), DomainError> {
    let mut validation = ModeValidationState::new(channel, changes.len())?;
    for change in changes {
        let ModeChange::Role {
            operation,
            target,
            role,
        } = change
        else {
            continue;
        };
        validation.apply_role_change(state, channel, *operation, target, *role)?;
    }
    validation.validate_final(channel)
}

#[cfg(test)]
fn validate_role_grant_capacity(
    state: &DomainState,
    channel: &crate::ChannelState,
    changes: &[ModeChange],
) -> Result<(), DomainError> {
    validate_role_vector_final(state, channel, changes)
}

#[cfg(test)]
fn validate_owner_continuity(
    state: &DomainState,
    channel: &crate::ChannelState,
    changes: &[ModeChange],
) -> Result<(), DomainError> {
    validate_role_vector_final(state, channel, changes)
}

fn apply_role_change(
    nicknames: &BTreeMap<NicknameValue, UserId>,
    channel: &mut crate::ChannelState,
    operation: ModeOperation,
    target: &NicknameValue,
    role: Role,
) {
    let Some(user_id) = nicknames.get(target).copied() else {
        return;
    };
    let Some(membership) = channel.memberships.get(&user_id) else {
        return;
    };
    let account_id = membership.account_id;
    if channel.persistence != PersistencePolicy::Registered || account_id.is_none() {
        let current = membership.effective_role;
        let Ok(next) = resulting_role(current, operation, role) else {
            return;
        };
        let Some(membership) = channel.memberships.get_mut(&user_id) else {
            return;
        };
        membership.session_role = next;
        membership.effective_role = next;
        return;
    }
    let Some(account_id) = account_id else {
        return;
    };
    let current = channel
        .role_grants
        .get(&account_id)
        .copied()
        .unwrap_or(Role::Member);
    let Ok(next) = resulting_role(current, operation, role) else {
        return;
    };
    if next == Role::Member {
        channel.role_grants.remove(&account_id);
    } else {
        channel.role_grants.insert(account_id, next);
    }
    for current in channel.memberships.values_mut() {
        if current.account_id == Some(account_id) {
            current.session_role = Role::Member;
            current.effective_role = next;
        }
    }
}

fn effective_mask(channel: &crate::ChannelState, session: &SessionState, quiet: bool) -> bool {
    let strongest_ban = channel
        .bans
        .iter()
        .filter(|entry| entry.mask.is_quiet() == quiet)
        .filter_map(|entry| mask_strength(&entry.mask, session))
        .max();
    let strongest_exception = channel
        .exceptions
        .iter()
        .filter_map(|entry| mask_strength(&entry.mask, session))
        .max();
    strongest_ban.is_some_and(|ban| strongest_exception.is_none_or(|exception| exception < ban))
}

fn matches_mask_list(entries: &[crate::ListEntry], session: &SessionState) -> bool {
    entries
        .iter()
        .any(|entry| mask_strength(&entry.mask, session).is_some())
}

fn mask_strength(mask: &TypedMask, session: &SessionState) -> Option<u8> {
    match mask.subject() {
        MaskSubject::Account(account) => {
            (session.account_id.map(AccountId::random) == Some(*account)).then_some(4)
        }
        MaskSubject::User(user_id) => (session.user_id == *user_id).then_some(3),
        MaskSubject::Nickname(glob) => glob.is_match(session.nickname.canonical()).then_some(2),
        MaskSubject::Cloak(glob) => {
            let mut rendered = [0_u8; 26];
            rendered[..2].copy_from_slice(b"h-");
            rendered[2..18].copy_from_slice(session.public_cloak.host_component());
            rendered[18..].copy_from_slice(b".invalid");
            std::str::from_utf8(&rendered)
                .is_ok_and(|cloak| glob.is_match(cloak))
                .then_some(1)
        }
    }
}

fn mask_list(channel: &crate::ChannelState, list: MaskList) -> &[crate::ListEntry] {
    match list {
        MaskList::Ban => &channel.bans,
        MaskList::Exception => &channel.exceptions,
        MaskList::InviteException => &channel.invite_exceptions,
    }
}

fn mask_list_mut(channel: &mut crate::ChannelState, list: MaskList) -> &mut Vec<crate::ListEntry> {
    match list {
        MaskList::Ban => &mut channel.bans,
        MaskList::Exception => &mut channel.exceptions,
        MaskList::InviteException => &mut channel.invite_exceptions,
    }
}

fn channel_command_id(command: ChannelCommand) -> ChannelInstanceId {
    match command {
        ChannelCommand::Register(channel_id)
        | ChannelCommand::Unregister(channel_id)
        | ChannelCommand::History(channel_id, _)
        | ChannelCommand::HistoryDefault(channel_id) => channel_id,
    }
}

fn validate_channel_setting(
    state: &DomainState,
    user_id: UserId,
    account_id: AccountId,
    command: ChannelCommand,
) -> Result<(), DomainError> {
    let channel_id = channel_command_id(command);
    let channel = state.channel_seen_by(user_id, channel_id)?;
    if channel.role_of(user_id) != Some(Role::Owner) {
        return Err(DomainError::Forbidden);
    }
    match command {
        ChannelCommand::Register(_) => {
            if channel.persistence != PersistencePolicy::Ephemeral
                || channel.creator != Principal::Account(account_id)
            {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::Unregister(_) => {
            if channel.persistence != PersistencePolicy::Registered {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::History(_, history) => {
            if !history_setting_is_allowed(channel, history) {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::HistoryDefault(_) => return Err(DomainError::BadState),
    }
    Ok(())
}

fn history_setting_is_allowed(channel: &crate::ChannelState, history: HistoryPolicy) -> bool {
    history == HistoryPolicy::Off
        || (channel.visibility == Visibility::Listed
            && channel.persistence == PersistencePolicy::Registered)
}

#[cfg(test)]
mod projection_tests {
    use agenc_relay_types::{Revision, UserId};

    use super::{MonitorChange, Mutation, RecipientSet};
    use crate::{DomainError, DomainState};

    fn revision(value: u64) -> Result<Revision, DomainError> {
        Ok(Revision::new(value)?)
    }

    #[test]
    fn process_local_arms_project_to_no_write() -> Result<(), DomainError> {
        let state = DomainState::new()?;
        let user_id = UserId::from_bytes([1; 16]);
        let mutations = [
            Mutation::SetMonitor {
                user_id,
                change: MonitorChange::Clear,
            },
            Mutation::EventOnly,
        ];
        for mutation in &mutations {
            assert!(matches!(
                mutation.duplicate_for_projection()?,
                Mutation::EventOnly
            ));
        }
        let effects = state.effects_of(&mutations, &RecipientSet::new(), revision(1)?)?;
        assert!(effects.durable_writes.is_empty());
        assert!(effects.presence_changes.is_empty());
        assert!(effects.mode_changes.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::next_revision;
    use crate::{AccountCommand, MessageCommand, MessageText, PresencePolicy, SessionSeed};
    use agenc_relay_types::{AccountRandomId, ControlPolicy, ServerId, SessionId};

    fn mutation_of(decision: PlanDecision) -> Result<MutationPlan, DomainError> {
        match decision {
            PlanDecision::Mutation(plan) => Ok(plan),
            _ => Err(DomainError::InvariantViolation),
        }
    }

    fn external_of(decision: PlanDecision) -> Result<Vec<ExternalInputRequest>, DomainError> {
        match decision {
            PlanDecision::NeedsExternal(requests) => Ok(requests),
            _ => Err(DomainError::InvariantViolation),
        }
    }

    fn rejected_of(decision: PlanDecision) -> Result<RejectedPlan, DomainError> {
        match decision {
            PlanDecision::Rejected(rejected) => Ok(rejected),
            _ => Err(DomainError::InvariantViolation),
        }
    }

    fn role_change_parts(
        change: ModeChange,
    ) -> Result<(ModeOperation, NicknameValue, Role), DomainError> {
        match change {
            ModeChange::Role {
                operation,
                target,
                role,
            } => Ok((operation, target, role)),
            _ => Err(DomainError::InvariantViolation),
        }
    }

    #[path = "../../tests/decision_reach.rs"]
    mod reach;

    struct Fixture {
        state: DomainState,
        owner: SessionState,
        member: SessionState,
        outsider: SessionState,
        owner_account: AccountId,
        member_account: AccountId,
        channel_id: ChannelInstanceId,
        name: ChannelNameValue,
    }

    fn bytes(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn account_id(seed: u8) -> AccountId {
        AccountId::from_random(AccountRandomId::from_bytes(bytes(seed)))
    }

    fn session(seed: u8, account_id: Option<AccountId>) -> Result<SessionState, DomainError> {
        Ok(SessionState::from_seed(session_seed(
            seed,
            account_id,
            u64::from(account_id.is_some()),
        )?))
    }

    fn session_seed(
        seed: u8,
        account_id: Option<AccountId>,
        account_generation: u64,
    ) -> Result<SessionSeed, DomainError> {
        Ok(SessionSeed {
            session_id: SessionId::from_bytes(bytes(seed)),
            user_id: UserId::from_bytes(bytes(seed.wrapping_add(64))),
            home_server_id: ServerId::from_bytes(bytes(240)),
            account_id,
            device: None,
            account_session_generation: agenc_relay_types::Generation::new(account_generation)?,
            nickname: NicknameValue::parse(&format!("test{seed}"))?,
            display_name: DisplayNameValue::prepare(&format!("Test {seed}"))?,
            public_cloak: crate::model::test_public_cloak(seed)?,
            created_at_utc: UtcSecond::from_unix_seconds(10),
            revision: Revision::new(1)?,
        })
    }

    /// Replaces the fixture's channels with `count` listed channels, each
    /// created by its own guest, and returns their names in creation order.
    fn listed_channels(f: &mut Fixture, count: u32) -> Result<Vec<ChannelNameValue>, DomainError> {
        f.state.channels.clear();
        f.state.channel_names.clear();
        let mut names = Vec::new();
        for n in 1..=count {
            let mut raw = [0_u8; 16];
            raw.get_mut(12..)
                .ok_or(DomainError::InvariantViolation)?
                .copy_from_slice(&n.to_be_bytes());
            let id = ChannelInstanceId::from_bytes(raw);
            let name = ChannelNameValue::parse(&format!("#list-{n}"))?;
            // Seeds wrap past 240 creators; a repeated creator only replaces
            // its earlier session, which these scans never depend on.
            let seed = u8::try_from(
                n.checked_rem(240)
                    .ok_or(DomainError::Overflow)?
                    .saturating_add(10),
            )
            .map_err(|_| DomainError::Overflow)?;
            let mut creator = session(seed, None)?;
            creator.joined_channels.insert(id);
            let channel = crate::ChannelState::new_ephemeral(
                id,
                name.clone(),
                creator.principal(),
                Membership::new(creator.user_id, None, Role::Owner),
                UtcSecond::from_unix_seconds(10),
                Revision::new(1)?,
            );
            f.state.apply_session(creator, Revision::new(1)?);
            f.state.channel_names.insert(name.clone(), id);
            f.state.insert_channel(channel);
            names.push(name);
        }
        Ok(names)
    }

    fn expensive_query_tokens(f: &Fixture, command: &CanonicalCommand) -> u64 {
        f.state
            .command_charges(f.owner.user_id, command)
            .iter()
            .filter(|charge| charge.bucket() == RateBucket::ExpensiveQuery(f.owner.user_id))
            .map(|charge| charge.tokens())
            .sum()
    }

    #[test]
    fn list_selection_resolves_a_late_listed_channel_before_the_result_ceiling()
    -> Result<(), DomainError> {
        let mut f = fixture()?;
        let names = listed_channels(&mut f, 201)?;
        let first = names
            .first()
            .cloned()
            .ok_or(DomainError::InvariantViolation)?;
        let last = names
            .last()
            .cloned()
            .ok_or(DomainError::InvariantViolation)?;
        // The unselected page holds the first 200 channels and not the last.
        let page = f.state.select_channel_list(&[])?;
        assert_eq!(page.rows().len(), 200);
        assert_eq!(page.scanned_records(), 200);
        assert_eq!(
            page.rows().iter().filter(|row| row.name() == &last).count(),
            0
        );
        // An explicit name resolves wherever the channel sorts.
        let selected = f.state.select_channel_list(std::slice::from_ref(&last))?;
        assert_eq!(selected.rows().len(), 1);
        assert!(selected.rows().first().map(|row| row.name()) == Some(&last));
        assert_eq!(selected.scanned_records(), 1);
        let both = f
            .state
            .select_channel_list(&[first.clone(), last.clone()])?;
        assert_eq!(both.rows().len(), 2);
        assert_eq!(both.scanned_records(), 2);
        // Exactly 199 and 200 channels fill the page without truncation.
        for count in [199_u32, 200] {
            let names = listed_channels(&mut f, count)?;
            let page = f.state.select_channel_list(&[])?;
            assert_eq!(
                page.rows().len(),
                usize::try_from(count).map_err(|_| DomainError::Overflow)?
            );
            let last = names.last().ok_or(DomainError::InvariantViolation)?;
            assert!(page.rows().iter().any(|row| row.name() == last));
        }
        Ok(())
    }

    #[test]
    fn list_selection_hides_secret_unlisted_and_absent_names_identically() -> Result<(), DomainError>
    {
        let mut f = fixture()?;
        let names = listed_channels(&mut f, 3)?;
        let [listed, unlisted, secret]: [ChannelNameValue; 3] = names
            .try_into()
            .map_err(|_| DomainError::InvariantViolation)?;
        let (listed, unlisted, secret) = (&listed, &unlisted, &secret);
        for (name, visibility) in [
            (unlisted, Visibility::Unlisted),
            (secret, Visibility::Secret),
        ] {
            let id = *f
                .state
                .channel_names
                .get(name)
                .ok_or(DomainError::InvariantViolation)?;
            f.state
                .channels
                .get_mut(&id)
                .ok_or(DomainError::InvariantViolation)?
                .visibility = visibility;
        }
        let absent = ChannelNameValue::parse("#list-absent")?;
        let mixed = f.state.select_channel_list(&[
            absent.clone(),
            secret.clone(),
            unlisted.clone(),
            listed.clone(),
        ])?;
        assert_eq!(mixed.rows().len(), 1);
        assert!(mixed.rows().first().map(|row| row.name()) == Some(listed));
        assert_eq!(mixed.scanned_records(), 4);
        // Hidden and absent selections are indistinguishable: empty results
        // with the same scan count and no row shape.
        let hidden = f.state.select_channel_list(std::slice::from_ref(secret))?;
        let missing = f.state.select_channel_list(std::slice::from_ref(&absent))?;
        assert!(hidden.rows().is_empty());
        assert!(missing.rows().is_empty());
        assert_eq!(hidden.scanned_records(), missing.scanned_records());
        // The unselected scan examines hidden records but never returns them.
        let page = f.state.select_channel_list(&[])?;
        assert_eq!(page.rows().len(), 1);
        assert_eq!(page.scanned_records(), 3);
        // Duplicate names never reach selection and a canonical form is one name.
        assert_eq!(
            CanonicalCommand::list(vec![listed.clone(), listed.clone()]).err(),
            Some(DomainError::DuplicateTarget)
        );
        let upper = ChannelNameValue::parse("#LIST-1")?;
        assert_eq!(
            CanonicalCommand::list(vec![listed.clone(), upper]).err(),
            Some(DomainError::DuplicateTarget)
        );
        Ok(())
    }

    #[test]
    fn list_scan_tokens_charge_one_per_twenty_examined_records_before_the_scan()
    -> Result<(), DomainError> {
        let mut f = fixture()?;
        for (count, expected) in [
            (0_u32, 1_u64),
            (1, 1),
            (19, 1),
            (20, 1),
            (21, 2),
            (40, 2),
            (41, 3),
            (200, 10),
            (201, 10),
            (250, 10),
        ] {
            let names = listed_channels(&mut f, count)?;
            let unselected = CanonicalCommand::list(Vec::new())?;
            assert_eq!(
                f.state.list_scan_bound(&[]),
                usize::try_from(count.min(200)).map_err(|_| DomainError::Overflow)?
            );
            assert_eq!(
                expensive_query_tokens(&f, &unselected),
                expected,
                "{count} channels"
            );
            // The scan never examines more records than it was charged for.
            let scanned = f.state.select_channel_list(&[])?.scanned_records();
            assert!(scanned <= f.state.list_scan_bound(&[]));
            assert!(
                u64::try_from(scanned.div_ceil(20).max(1)).map_err(|_| DomainError::Overflow)?
                    <= expected
            );
            if let Some(last) = names.last() {
                let named = CanonicalCommand::list(vec![last.clone()])?;
                assert_eq!(
                    expensive_query_tokens(&f, &named),
                    1,
                    "{count} channels, one name"
                );
            }
        }
        // Twenty explicit names are one token; every other expensive query
        // keeps its single token.
        let names = listed_channels(&mut f, 20)?;
        assert_eq!(
            expensive_query_tokens(&f, &CanonicalCommand::list(names)?),
            1
        );
        assert_eq!(
            expensive_query_tokens(&f, &CanonicalCommand::names(Vec::new())?),
            1
        );
        Ok(())
    }

    fn fixture() -> Result<Fixture, DomainError> {
        let owner_account = account_id(1);
        let member_account = account_id(2);
        let owner = session(1, Some(owner_account))?;
        let member = session(2, Some(member_account))?;
        let outsider = session(3, None)?;
        let channel_id = ChannelInstanceId::from_bytes(bytes(20));
        let name = ChannelNameValue::parse("#test")?;
        let mut state = DomainState::at_revision(Revision::new(1)?);
        state.apply_account(
            AccountState::new(
                owner_account,
                [1; 32],
                agenc_relay_types::Generation::new(1)?,
                Revision::new(1)?,
            ),
            Revision::new(1)?,
        );
        state.apply_account(
            AccountState::new(
                member_account,
                [1; 32],
                agenc_relay_types::Generation::new(1)?,
                Revision::new(1)?,
            ),
            Revision::new(1)?,
        );
        state.apply_session(session(1, Some(owner_account))?, Revision::new(1)?);
        state.apply_session(session(2, Some(member_account))?, Revision::new(1)?);
        state.apply_session(session(3, None)?, Revision::new(1)?);
        let channel = crate::ChannelState::new_ephemeral(
            channel_id,
            name.clone(),
            Principal::Account(owner_account),
            Membership::new(owner.user_id, Some(owner_account), Role::Owner),
            UtcSecond::from_unix_seconds(10),
            Revision::new(1)?,
        );
        state.apply_join_new(channel, Revision::new(1)?);
        state.apply_join_existing(
            channel_id,
            Membership::new(member.user_id, Some(member_account), Role::Member),
            None,
            Revision::new(1)?,
        );
        Ok(Fixture {
            state,
            owner,
            member,
            outsider,
            owner_account,
            member_account,
            channel_id,
            name,
        })
    }

    /// A full hidden channel still hides its existence from a
    /// guest and from an authenticated non-member at, below and above a
    /// lowered operational member ceiling, while a listed channel keeps its
    /// capacity outcome for the same requester.
    #[test]
    fn hidden_full_channel_still_hides_existence() -> Result<(), DomainError> {
        for visibility in [Visibility::Secret, Visibility::Unlisted] {
            for ceiling in [1_usize, 2, 3] {
                let mut f = fixture()?;
                let stranger_account = account_id(3);
                f.state.apply_account(
                    AccountState::new(
                        stranger_account,
                        [1; 32],
                        agenc_relay_types::Generation::new(1)?,
                        Revision::new(1)?,
                    ),
                    Revision::new(1)?,
                );
                let stranger = session(4, Some(stranger_account))?;
                f.state
                    .apply_session(session(4, Some(stranger_account))?, Revision::new(1)?);
                let mut limits = crate::OperationalLimits::HARD_MAX.values();
                limits.members_per_channel = ceiling;
                f.state
                    .set_operational_limits(crate::OperationalLimits::new(limits)?);
                f.state
                    .channels
                    .get_mut(&f.channel_id)
                    .ok_or(DomainError::InvariantViolation)?
                    .visibility = visibility;
                for (user_id, principal) in [
                    (f.outsider.user_id, f.outsider.principal()),
                    (stranger.user_id, stranger.principal()),
                ] {
                    let result = f.state.check_join_existing(
                        user_id,
                        principal,
                        f.state
                            .channel(f.channel_id)
                            .ok_or(DomainError::InvariantViolation)?,
                        false,
                        false,
                        None,
                    );
                    assert_eq!(
                        result,
                        Err(DomainError::SecretUnavailable),
                        "{visibility:?} at ceiling {ceiling}"
                    );
                }
                // The same population on a listed channel reports capacity to
                // the authenticated non-member exactly when it is full.
                f.state
                    .channels
                    .get_mut(&f.channel_id)
                    .ok_or(DomainError::InvariantViolation)?
                    .visibility = Visibility::Listed;
                let listed = f.state.check_join_existing(
                    stranger.user_id,
                    stranger.principal(),
                    f.state
                        .channel(f.channel_id)
                        .ok_or(DomainError::InvariantViolation)?,
                    false,
                    false,
                    None,
                );
                if ceiling <= 2 {
                    assert_eq!(listed, Err(DomainError::ChannelFull), "ceiling {ceiling}");
                } else {
                    assert_eq!(listed, Ok(None), "ceiling {ceiling}");
                }
            }
        }
        Ok(())
    }

    fn complete_external_inputs() -> ExternalInputs {
        ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
            monotonic_now: Some(MonotonicTick::from_ticks(1)),
            channel_ids: vec![ChannelInstanceId::from_bytes(bytes(1))],
            message_ids: vec![MessageId::from_bytes(bytes(2))],
            invite_ids: vec![InviteId::from_bytes(bytes(3))],
            entry_ids: vec![EntryId::from_bytes(bytes(4))],
            key_verdicts: BTreeMap::from([(0, true)]),
            key_verifiers: vec![crate::ChannelKeyVerifier::new(bytes(6), [7; 32])],
            encrypted_channels: BTreeSet::new(),
            last_messages: BTreeMap::new(),
            wall_clock_unavailable: false,
        }
    }

    fn envelope(
        session: &SessionState,
        revision: Revision,
        command: CanonicalCommand,
    ) -> CommandEnvelope {
        CommandEnvelope::new(session.session_id, session.user_id, revision, command)
    }

    /// The inputs that a message with this many targets asks for.
    fn message_inputs(targets: u8) -> ExternalInputs {
        ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(30_000)),
            message_ids: (0..targets)
                .map(|index| MessageId::from_bytes(bytes(92 + index)))
                .collect(),
            ..ExternalInputs::default()
        }
    }

    fn rejected_message_error(
        state: &DomainState,
        session: &SessionState,
        command: CanonicalCommand,
    ) -> Result<DomainError, DomainError> {
        let authorized = state
            .authorize(envelope(session, state.revision, command))
            .map_err(|failure| failure.error())?;
        let rejected = rejected_of(state.plan_authorized(authorized, Some(message_inputs(1)))?)?;
        rejected
            .failures()
            .first()
            .map(TargetFailure::error)
            .ok_or(DomainError::InvariantViolation)
    }

    fn account_command_plan(
        state: &DomainState,
        session: &SessionState,
        command: AccountCommand,
    ) -> Result<PlanDecision, DomainError> {
        let authorized = state
            .authorize(envelope(
                session,
                state.revision,
                CanonicalCommand::account(command),
            ))
            .map_err(|failure| failure.error())?;
        state.plan_authorized(authorized, None)
    }

    #[test]
    fn admission_and_authorization_reject_each_fence_and_role_failure() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let state = &mut fixture.state;
        let stale = CommandEnvelope::new(
            fixture.owner.session_id,
            fixture.owner.user_id,
            Revision::new(0)?,
            CanonicalCommand::list(Vec::new())?,
        );
        assert_eq!(
            state.authorize(stale).err().map(|failure| failure.error()),
            Some(DomainError::StaleRevision)
        );
        let unknown = session(9, None)?;
        assert_eq!(
            state
                .authorize(envelope(
                    &unknown,
                    state.revision,
                    CanonicalCommand::list(Vec::new())?,
                ),)
                .err()
                .map(|failure| failure.error()),
            Some(DomainError::NotFound)
        );
        let wrong_session = CommandEnvelope::new(
            SessionId::from_bytes(bytes(99)),
            fixture.owner.user_id,
            state.revision,
            CanonicalCommand::list(Vec::new())?,
        );
        assert_eq!(
            state
                .authorize(wrong_session)
                .err()
                .map(|failure| failure.error()),
            Some(DomainError::StaleGeneration)
        );
        let missing = ChannelNameValue::parse("#missing")?;
        for command in [
            CanonicalCommand::mode(missing.clone(), vec![ModeChange::Moderated(true)])?,
            CanonicalCommand::topic_set(
                missing.clone(),
                TopicText::try_from_str("topic", ControlPolicy::RejectAll)?,
            ),
            CanonicalCommand::invite(fixture.member.nickname.clone(), missing.clone()),
            CanonicalCommand::kick(missing, vec![fixture.member.nickname.clone()], None)?,
        ] {
            assert_eq!(
                state
                    .authorize(envelope(&fixture.owner, state.revision, command),)
                    .err()
                    .map(|failure| failure.error()),
                Some(DomainError::SecretUnavailable)
            );
        }
        assert_eq!(
            state
                .authorize(envelope(
                    &fixture.member,
                    state.revision,
                    CanonicalCommand::mode(
                        fixture.name.clone(),
                        vec![ModeChange::Moderated(true)],
                    )?,
                ),)
                .err()
                .map(|failure| failure.error()),
            Some(DomainError::Forbidden)
        );
        assert_eq!(
            state
                .authorize(envelope(
                    &fixture.outsider,
                    state.revision,
                    CanonicalCommand::topic_set(
                        fixture.name.clone(),
                        TopicText::try_from_str("topic", ControlPolicy::RejectAll)?,
                    ),
                ),)
                .err()
                .map(|failure| failure.error()),
            Some(DomainError::Forbidden)
        );
        Ok(())
    }

    #[test]
    fn message_kick_history_and_join_policy_errors_are_closed() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let state = &mut fixture.state;
        let missing_name = ChannelNameValue::parse("#missing")?;
        let missing_message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(missing_name)],
            Some(MessageText::parse("x")?),
        )?;
        assert_eq!(
            rejected_message_error(
                state,
                &fixture.owner,
                CanonicalCommand::message(missing_message),
            )?,
            DomainError::SecretUnavailable
        );
        let outsider_message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(fixture.name.clone())],
            Some(MessageText::parse("x")?),
        )?;
        assert_eq!(
            rejected_message_error(
                state,
                &fixture.outsider,
                CanonicalCommand::message(outsider_message),
            )?,
            DomainError::Forbidden
        );

        let channel = state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.modes.moderated = true;
        let member_message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(fixture.name.clone())],
            Some(MessageText::parse("x")?),
        )?;
        assert_eq!(
            rejected_message_error(
                state,
                &fixture.member,
                CanonicalCommand::message(member_message),
            )?,
            DomainError::Forbidden
        );
        for (session, authorized) in [
            (&fixture.owner, Ok(())),
            (&fixture.outsider, Err(DomainError::Forbidden)),
            (&fixture.member, Err(DomainError::Forbidden)),
        ] {
            assert_eq!(
                state.require_channel_role(session, &fixture.name, Role::HalfOperator),
                authorized
            );
        }
        assert_eq!(
            state.authorize_history(&fixture.member, ChannelInstanceId::from_bytes(bytes(99))),
            Err(DomainError::SecretUnavailable)
        );
        assert_eq!(
            state.authorize_history(&fixture.outsider, fixture.channel_id),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            state.authorize_history(&fixture.member, fixture.channel_id),
            Err(DomainError::BadState)
        );

        state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .modes
            .join_key = true;
        let channel = state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        assert_eq!(
            state.check_join_existing(
                fixture.member.user_id,
                Principal::Account(fixture.member_account),
                channel,
                true,
                true,
                None,
            ),
            Err(DomainError::BadState)
        );
        assert_eq!(
            state.check_join_existing(
                fixture.outsider.user_id,
                Principal::Guest(fixture.outsider.user_id),
                channel,
                false,
                false,
                None,
            ),
            Err(DomainError::WrongKey)
        );
        let channel = state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.modes.join_key = false;
        channel.member_limit = Some(2);
        assert_eq!(
            state.check_join_existing(
                fixture.outsider.user_id,
                Principal::Guest(fixture.outsider.user_id),
                state
                    .channels
                    .get(&fixture.channel_id)
                    .ok_or(DomainError::InvariantViolation)?,
                false,
                true,
                None,
            ),
            Err(DomainError::ChannelFull)
        );
        Ok(())
    }

    #[test]
    fn committed_admin_policy_suspends_accounts_and_quarantines_delivery() -> Result<(), DomainError>
    {
        let mut fixture = fixture()?;
        let initial_state_revision = fixture.state.revision();
        let expires_at = UtcSecond::from_unix_seconds(100);
        fixture
            .state
            .admin_suspend_account(fixture.owner_account, expires_at)?;
        assert_eq!(
            fixture.state.revision(),
            next_revision(initial_state_revision)?
        );
        assert_eq!(
            fixture
                .state
                .account(fixture.owner_account)
                .ok_or(DomainError::NotFound)?
                .revision(),
            next_revision(initial_state_revision)?
        );
        assert!(
            fixture
                .state
                .account_is_suspended(fixture.owner_account, UtcSecond::from_unix_seconds(99))
        );
        assert!(
            !fixture
                .state
                .account_is_suspended(fixture.owner_account, expires_at)
        );
        assert_eq!(
            fixture.state.users_for_account(fixture.owner_account),
            vec![fixture.owner.user_id]
        );
        fixture.state.admin_restore_account(fixture.owner_account)?;
        assert_eq!(
            fixture.state.revision(),
            next_revision(next_revision(initial_state_revision)?)?
        );
        assert_eq!(
            fixture
                .state
                .account(fixture.owner_account)
                .ok_or(DomainError::NotFound)?
                .revision(),
            next_revision(next_revision(initial_state_revision)?)?
        );
        assert!(
            !fixture
                .state
                .account_has_admin_suspension(fixture.owner_account)
        );

        assert_eq!(
            fixture.state.admin_quarantine_channel(fixture.channel_id),
            Err(DomainError::NotFound)
        );
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::NotFound)?;
        register_channel_roles(channel);
        fixture.state.admin_quarantine_channel(fixture.channel_id)?;
        let message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(fixture.name.clone())],
            Some(MessageText::parse("x")?),
        )?;
        assert_eq!(
            rejected_message_error(
                &fixture.state,
                &fixture.owner,
                CanonicalCommand::message(message),
            )?,
            DomainError::Forbidden
        );
        Ok(())
    }

    #[test]
    fn external_input_validation_covers_every_shape_and_clock_combination()
    -> Result<(), DomainError> {
        let requests = vec![
            ExternalInputRequest::UtcNow {
                request_sequence: 0,
            },
            ExternalInputRequest::MonotonicNow {
                request_sequence: 1,
            },
            ExternalInputRequest::Entropy {
                request_sequence: 2,
                purpose: EntropyPurpose::ChannelInstance(0),
                bytes: 16,
            },
            ExternalInputRequest::Entropy {
                request_sequence: 3,
                purpose: EntropyPurpose::Message(0),
                bytes: 16,
            },
            ExternalInputRequest::Entropy {
                request_sequence: 4,
                purpose: EntropyPurpose::Invite,
                bytes: 16,
            },
            ExternalInputRequest::Entropy {
                request_sequence: 5,
                purpose: EntropyPurpose::MaskEntry(0),
                bytes: 16,
            },
            ExternalInputRequest::ChannelKeyVerification {
                request_sequence: 6,
                target_index: 0,
            },
            ExternalInputRequest::ChannelKeyConstruction {
                request_sequence: 7,
                change_index: 0,
            },
        ];
        let valid = complete_external_inputs();
        assert_eq!(validate_external_inputs(&requests, &valid), Ok(()));
        let mut invalid = complete_external_inputs();
        invalid.channel_ids.clear();
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        let mut invalid = complete_external_inputs();
        invalid.key_verifiers.clear();
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        let mut invalid = complete_external_inputs();
        invalid.message_ids.clear();
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        let mut invalid = complete_external_inputs();
        invalid.invite_ids.clear();
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        let mut invalid = complete_external_inputs();
        invalid.entry_ids.clear();
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        // A key without a verdict was not tried, but none can be tried that nobody asked for.
        let mut untried = complete_external_inputs();
        untried.key_verdicts.clear();
        assert_eq!(validate_external_inputs(&requests, &untried), Ok(()));
        let mut invalid = complete_external_inputs();
        invalid.key_verdicts.insert(1, true);
        assert_eq!(
            validate_external_inputs(&requests, &invalid),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_requested_clocks(false, false, &ExternalInputs::default()),
            Ok(())
        );
        assert_eq!(
            validate_requested_clocks(
                true,
                false,
                &ExternalInputs {
                    wall_clock_unavailable: true,
                    ..ExternalInputs::default()
                },
            ),
            Err(DomainError::WallClockUnavailable)
        );
        assert_eq!(
            validate_requested_clocks(
                false,
                false,
                &ExternalInputs {
                    wall_clock_unavailable: true,
                    ..ExternalInputs::default()
                },
            ),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_requested_clocks(
                true,
                false,
                &ExternalInputs {
                    wall_clock_unavailable: true,
                    utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
                    ..ExternalInputs::default()
                },
            ),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_requested_clocks(true, false, &ExternalInputs::default()),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_requested_clocks(false, true, &ExternalInputs::default()),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_requested_clocks(
                true,
                true,
                &ExternalInputs {
                    utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
                    ..ExternalInputs::default()
                },
            ),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            take_one::<u8>(&mut Vec::new()),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            take_one(&mut vec![1_u8, 2]),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(take_one(&mut vec![7_u8]), Ok(7));
        Ok(())
    }

    #[test]
    fn mode_and_channel_validators_cover_rejections() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let state = &mut fixture.state;
        let channel = state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        assert_eq!(
            validate_mode_change(
                state,
                channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Secret,
                },
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                state,
                channel,
                Role::Member,
                Some(fixture.owner_account),
                &ModeChange::TopicProtected(false),
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                state,
                channel,
                Role::Owner,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse("$q:$n:test")?,
                },
            ),
            Err(DomainError::InvalidMask)
        );
        assert_eq!(
            validate_mode_change(
                state,
                channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$q:$n:test")?,
                },
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_role_change(
                state,
                channel,
                Role::Member,
                ModeOperation::Add,
                &fixture.member.nickname,
                Role::Voice,
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_role_change(
                state,
                channel,
                Role::Owner,
                ModeOperation::Add,
                &NicknameValue::parse("missing")?,
                Role::Voice,
            ),
            Err(DomainError::NotFound)
        );
        assert_eq!(
            validate_role_change(
                state,
                channel,
                Role::Owner,
                ModeOperation::Add,
                &fixture.outsider.nickname,
                Role::Voice,
            ),
            Err(DomainError::NotFound)
        );
        assert_eq!(
            validate_role_change(
                state,
                channel,
                Role::Owner,
                ModeOperation::Add,
                &fixture.owner.nickname,
                Role::Owner,
            ),
            Ok(())
        );
        assert_eq!(
            validate_role_change(
                state,
                channel,
                Role::Owner,
                ModeOperation::Remove,
                &fixture.member.nickname,
                Role::Member,
            ),
            Err(DomainError::InvalidArgument)
        );

        assert_eq!(
            validate_channel_setting(
                state,
                fixture.outsider.user_id,
                fixture.owner_account,
                ChannelCommand::Register(fixture.channel_id),
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::Unregister(fixture.channel_id),
            ),
            Err(DomainError::BadState)
        );
        Ok(())
    }

    #[test]
    fn mutation_helpers_ignore_missing_targets_without_corrupting_indexes()
    -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let missing_user = UserId::from_bytes(bytes(99));
        let missing_channel = ChannelInstanceId::from_bytes(bytes(99));
        fixture.state.apply_nick(
            missing_user,
            NicknameValue::parse("new")?,
            Revision::new(2)?,
        );
        fixture
            .state
            .apply_away(missing_user, None, Revision::new(2)?);
        fixture.state.apply_display_name(
            missing_user,
            DisplayNameValue::prepare("new")?,
            Revision::new(2)?,
        );
        fixture.state.apply_join_existing(
            missing_channel,
            Membership::new(missing_user, None, Role::Member),
            None,
            Revision::new(2)?,
        );
        fixture
            .state
            .apply_part(missing_channel, missing_user, Revision::new(2)?);
        fixture
            .state
            .apply_close_sessions(&[missing_user], Revision::new(2)?);
        fixture.state.apply_topic(
            missing_channel,
            ChannelTopic {
                text: TopicText::try_from_str("x", ControlPolicy::RejectAll)?,
                message_id: MessageId::from_bytes(bytes(1)),
                setter: missing_user,
                set_at: UtcSecond::from_unix_seconds(1),
            },
            Revision::new(2)?,
        );
        fixture
            .state
            .recompute_channel_roles(missing_channel, Revision::new(2)?);
        fixture.state.apply_account_change(
            account_id(99),
            AccountChange::Presence(PresencePolicy::Public),
            Revision::new(2)?,
        );
        fixture
            .state
            .apply_account_deletion(account_id(99), Revision::new(2)?);
        fixture.state.apply_channel_setting(
            ChannelCommand::History(missing_channel, HistoryPolicy::Off),
            Revision::new(2)?,
        );
        assert_eq!(fixture.state.validate(), Ok(()));
        Ok(())
    }

    #[test]
    fn public_plan_helpers_cover_closed_variants() -> Result<(), DomainError> {
        let guest = session(11, None)?;
        let sender_account_id = account_id(12);
        let sender = session(12, Some(sender_account_id))?;

        for (index, request) in [
            ExternalInputRequest::UtcNow {
                request_sequence: 1,
            },
            ExternalInputRequest::MonotonicNow {
                request_sequence: 2,
            },
            ExternalInputRequest::Entropy {
                request_sequence: 3,
                purpose: EntropyPurpose::Invite,
                bytes: 16,
            },
            ExternalInputRequest::ChannelKeyVerification {
                request_sequence: 4,
                target_index: 0,
            },
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                request.request_sequence(),
                u16::try_from(index + 1).map_err(|_| DomainError::Overflow)?
            );
        }

        let mut recipients = RecipientSet::new();
        recipients.insert(guest.user_id);
        recipients.insert(guest.user_id);
        assert_eq!(recipients.len(), 1);
        assert!(!recipients.is_empty());
        assert_eq!(recipients.iter().collect::<Vec<_>>(), vec![guest.user_id]);

        let channel_failure = TargetFailure::channel(
            0,
            ChannelNameValue::parse("#failed")?,
            DomainError::Forbidden,
        )?;
        assert_eq!(channel_failure.target_index(), 0);
        assert_eq!(channel_failure.error(), DomainError::Forbidden);
        assert!(channel_failure.target().channel().is_some());
        assert!(channel_failure.target().user().is_none());
        let user_target = MessageTarget::User(NicknameValue::parse("failed")?);
        let user_failure = TargetFailure::message(1, &user_target, DomainError::NotFound)?;
        assert!(user_failure.target().channel().is_none());
        assert!(user_failure.target().user().is_some());

        assert_eq!(
            require_account(&guest),
            Err(DomainError::RegistrationRequired)
        );
        assert_eq!(require_account(&sender), Ok(sender_account_id));
        assert!(is_expensive_query(DomainCommandKind::Whois));
        assert!(!is_expensive_query(DomainCommandKind::Privmsg));
        Ok(())
    }

    #[test]
    fn mode_validation_and_role_application_cover_every_authority_class() -> Result<(), DomainError>
    {
        let mut fixture = fixture()?;
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let state = &fixture.state;

        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Owner,
                None,
                &ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Secret,
                },
            ),
            Err(DomainError::RegistrationRequired)
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Member,
                Some(fixture.owner_account),
                &ModeChange::Visibility {
                    operation: ModeOperation::Remove,
                    mode: VisibilityMode::Secret,
                },
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::MemberLimit(Some(0)),
            ),
            Err(DomainError::InvalidArgument)
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Member,
                Some(fixture.owner_account),
                &ModeChange::MemberLimit(Some(10)),
            ),
            Err(DomainError::Forbidden)
        );

        let plain_mask = TypedMask::parse("$n:blocked*")?;
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: plain_mask,
                },
            ),
            Ok(())
        );
        let quiet_mask = || TypedMask::parse("$q:$n:quiet*");
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Operator,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: quiet_mask()?,
                },
            ),
            Err(DomainError::InvalidMask)
        );
        let quiet_id = EntryId::from_bytes(bytes(80));
        channel.bans.push(crate::ListEntry::new(
            quiet_id,
            quiet_mask()?,
            Principal::Account(fixture.owner_account),
            UtcSecond::from_unix_seconds(10),
        ));
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: quiet_mask()?,
                },
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Operator,
                Some(fixture.owner_account),
                &ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: quiet_mask()?,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Member,
                Some(fixture.owner_account),
                &ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:missing")?,
                },
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Owner,
                Some(fixture.owner_account),
                &ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:missing")?,
                },
            ),
            Ok(())
        );

        assert_eq!(
            validate_mode_vector(
                state,
                &channel,
                fixture.owner.user_id,
                &[ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse("$n:one")?,
                }],
                &[],
            ),
            Err(DomainError::ExternalInputMismatch)
        );
        let repeated_id = EntryId::from_bytes(bytes(82));
        assert_eq!(
            validate_mode_vector(
                state,
                &channel,
                fixture.owner.user_id,
                &[
                    ModeChange::AddMask {
                        list: MaskList::Exception,
                        mask: TypedMask::parse("$n:one")?,
                    },
                    ModeChange::AddMask {
                        list: MaskList::InviteException,
                        mask: TypedMask::parse("$n:two")?,
                    },
                ],
                &[repeated_id, repeated_id],
            ),
            Err(DomainError::ExternalInputMismatch)
        );
        assert_eq!(
            validate_mode_vector(
                state,
                &channel,
                fixture.owner.user_id,
                &[ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse("$n:three")?,
                }],
                &[quiet_id],
            ),
            Err(DomainError::ExternalInputMismatch)
        );

        channel.persistence = PersistencePolicy::Registered;
        channel
            .role_grants
            .insert(fixture.owner_account, Role::Owner);
        for membership in channel.memberships.values_mut() {
            let Some(account_id) = membership.account_id else {
                continue;
            };
            membership.session_role = Role::Member;
            membership.effective_role = channel
                .role_grants
                .get(&account_id)
                .copied()
                .unwrap_or(Role::Member);
        }
        let remove_owner = ModeChange::Role {
            operation: ModeOperation::Remove,
            target: fixture.owner.nickname.clone(),
            role: Role::Owner,
        };
        assert_eq!(
            validate_owner_continuity(state, &channel, &[remove_owner]),
            Err(DomainError::BadState)
        );
        let add_owner = ModeChange::Role {
            operation: ModeOperation::Add,
            target: fixture.member.nickname.clone(),
            role: Role::Owner,
        };
        assert_eq!(
            validate_owner_continuity(state, &channel, &[add_owner]),
            Ok(())
        );

        apply_role_change(
            &state.nicknames,
            &mut channel,
            ModeOperation::Add,
            &NicknameValue::parse("missing")?,
            Role::Voice,
        );
        channel.memberships.insert(
            fixture.outsider.user_id,
            Membership::new(fixture.outsider.user_id, None, Role::Member),
        );
        apply_role_change(
            &state.nicknames,
            &mut channel,
            ModeOperation::Add,
            &fixture.outsider.nickname,
            Role::Voice,
        );
        assert_eq!(channel.role_of(fixture.outsider.user_id), Some(Role::Voice));
        apply_role_change(
            &state.nicknames,
            &mut channel,
            ModeOperation::Add,
            &fixture.member.nickname,
            Role::Operator,
        );
        assert_eq!(
            channel.role_of(fixture.member.user_id),
            Some(Role::Operator)
        );

        channel.bans.clear();
        for index in 0..crate::model::MAX_MASK_ENTRIES_PER_LIST {
            let mut raw = [0_u8; 16];
            raw[..8].copy_from_slice(
                &u64::try_from(index)
                    .map_err(|_| DomainError::Overflow)?
                    .to_be_bytes(),
            );
            channel.bans.push(crate::ListEntry::new(
                EntryId::from_bytes(raw),
                TypedMask::parse("$n:full")?,
                Principal::Account(fixture.owner_account),
                UtcSecond::from_unix_seconds(10),
            ));
        }
        assert_eq!(
            validate_mode_change(
                state,
                &channel,
                Role::Owner,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:overflow")?,
                },
            ),
            Err(DomainError::LimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn mode_vectors_simulate_client_order_and_check_only_the_final_state() -> Result<(), DomainError>
    {
        {
            let fixture = fixture()?;
            let channel = fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            let private_then_secret = [
                ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Unlisted,
                },
                ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Secret,
                },
            ];
            validate_mode_vector(
                &fixture.state,
                channel,
                fixture.owner.user_id,
                &private_then_secret,
                &[],
            )?;
            let final_visibility = private_then_secret.iter().fold(
                channel.visibility,
                |current, change| match change {
                    ModeChange::Visibility { operation, mode } => {
                        resulting_visibility(current, *operation, *mode)
                    }
                    _ => current,
                },
            );
            assert_eq!(final_visibility, Visibility::Secret);
        }

        {
            let mut fixture = fixture()?;
            let mut channel = fixture
                .state
                .channels
                .remove(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            let raise_without_demotion = [
                ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: fixture.member.nickname.clone(),
                    role: Role::Operator,
                },
                ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: fixture.member.nickname.clone(),
                    role: Role::Voice,
                },
            ];
            validate_mode_vector(
                &fixture.state,
                &channel,
                fixture.owner.user_id,
                &raise_without_demotion,
                &[],
            )?;
            for change in raise_without_demotion {
                let (operation, target, role) = role_change_parts(change)?;
                apply_role_change(
                    &fixture.state.nicknames,
                    &mut channel,
                    operation,
                    &target,
                    role,
                );
            }
            assert_eq!(
                channel.role_of(fixture.member.user_id),
                Some(Role::Operator)
            );
        }

        {
            let mut fixture = fixture()?;
            let mut channel = fixture
                .state
                .channels
                .remove(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            register_channel_roles(&mut channel);
            let transfer = [
                ModeChange::Role {
                    operation: ModeOperation::Remove,
                    target: fixture.owner.nickname.clone(),
                    role: Role::Owner,
                },
                ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: fixture.member.nickname.clone(),
                    role: Role::Owner,
                },
            ];
            validate_mode_vector(
                &fixture.state,
                &channel,
                fixture.owner.user_id,
                &transfer,
                &[],
            )?;
            for change in transfer {
                let (operation, target, role) = role_change_parts(change)?;
                apply_role_change(
                    &fixture.state.nicknames,
                    &mut channel,
                    operation,
                    &target,
                    role,
                );
            }
            assert_eq!(
                channel.role_grants.get(&fixture.owner_account),
                Some(&Role::Administrator)
            );
            assert_eq!(
                channel.role_grants.get(&fixture.member_account),
                Some(&Role::Owner)
            );
            channel.validate()?;

            channel.memberships.insert(
                fixture.outsider.user_id,
                Membership::new(fixture.outsider.user_id, None, Role::Member),
            );
            validate_mode_vector(
                &fixture.state,
                &channel,
                fixture.member.user_id,
                &[ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: fixture.outsider.nickname.clone(),
                    role: Role::Voice,
                }],
                &[],
            )?;

            channel.history = HistoryPolicy::OneHour;
            assert_eq!(
                validate_mode_vector(
                    &fixture.state,
                    &channel,
                    fixture.member.user_id,
                    &[ModeChange::Visibility {
                        operation: ModeOperation::Add,
                        mode: VisibilityMode::Unlisted,
                    }],
                    &[],
                ),
                Err(DomainError::BadState)
            );
        }

        {
            let mut fixture = fixture()?;
            let channel = fixture
                .state
                .channels
                .get_mut(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            for index in 0..crate::model::MAX_MASK_ENTRIES_PER_LIST {
                let index = u64::try_from(index).map_err(|_| DomainError::Overflow)?;
                let mut raw = [0_u8; 16];
                raw[..8].copy_from_slice(&index.to_be_bytes());
                channel.bans.push(crate::ListEntry::new(
                    EntryId::from_bytes(raw),
                    TypedMask::parse(&format!("$n:bounded{index}"))?,
                    fixture.owner.principal(),
                    UtcSecond::from_unix_seconds(10),
                ));
            }
            let first_mask = || TypedMask::parse("$n:bounded0");
            let channel = fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            validate_mode_vector(
                &fixture.state,
                channel,
                fixture.owner.user_id,
                &[
                    ModeChange::AddMask {
                        list: MaskList::Ban,
                        mask: TypedMask::parse("$n:temporary")?,
                    },
                    ModeChange::RemoveMask {
                        list: MaskList::Ban,
                        mask: first_mask()?,
                    },
                ],
                &[EntryId::from_bytes([0xff_u8; 16])],
            )?;
            validate_mode_vector(
                &fixture.state,
                channel,
                fixture.owner.user_id,
                &[
                    ModeChange::RemoveMask {
                        list: MaskList::Ban,
                        mask: first_mask()?,
                    },
                    ModeChange::AddMask {
                        list: MaskList::Ban,
                        mask: first_mask()?,
                    },
                ],
                &[EntryId::from_bytes([0xfe_u8; 16])],
            )?;
        }
        Ok(())
    }

    #[test]
    fn stale_plans_are_refused() -> Result<(), DomainError> {
        let mut stale_fixture = fixture()?;
        let authorized = stale_fixture
            .state
            .authorize(envelope(
                &stale_fixture.owner,
                stale_fixture.state.revision,
                CanonicalCommand::information(crate::InformationQuery::Motd),
            ))
            .map_err(|failure| failure.error())?;
        stale_fixture.state.revision = Revision::new(2)?;
        assert_eq!(
            stale_fixture.state.plan_authorized(authorized, None).err(),
            Some(DomainError::StaleRevision)
        );

        let new_account = account_id(93);
        let mut stale_apply = DomainState::new()?;
        let plan = stale_apply.plan_account_created(AccountState::new(
            new_account,
            [1; 32],
            agenc_relay_types::Generation::new(1)?,
            Revision::new(0)?,
        ))?;
        stale_apply.revision = Revision::new(1)?;
        assert_eq!(
            stale_apply.apply(plan).err(),
            Some(DomainError::StaleRevision)
        );
        Ok(())
    }

    #[test]
    fn authorization_helpers_cover_invariant_quiet_and_success_paths() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let missing_channel_id = ChannelInstanceId::from_bytes(bytes(200));
        let broken_name = ChannelNameValue::parse("#broken")?;
        fixture
            .state
            .channel_names
            .insert(broken_name.clone(), missing_channel_id);
        assert_eq!(
            fixture
                .state
                .authorize_topic_change(&fixture.owner, &broken_name),
            Err(DomainError::InvariantViolation)
        );
        assert_eq!(
            fixture
                .state
                .require_channel_role(&fixture.owner, &broken_name, Role::HalfOperator),
            Err(DomainError::InvariantViolation)
        );
        assert_eq!(
            fixture.state.authorize_channel_message(
                &fixture.owner,
                &broken_name,
                MessageKind::Privmsg,
            ),
            Err(DomainError::InvariantViolation)
        );

        assert_eq!(
            fixture
                .state
                .require_channel_role(&fixture.owner, &fixture.name, Role::Owner),
            Ok(())
        );
        assert_eq!(
            fixture
                .state
                .authorize_topic_change(&fixture.owner, &fixture.name),
            Ok(())
        );
        assert_eq!(
            fixture.state.authorize_channel_message(
                &fixture.owner,
                &fixture.name,
                MessageKind::Privmsg,
            ),
            Ok(())
        );

        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .bans
            .push(crate::ListEntry::new(
                EntryId::from_bytes(bytes(201)),
                TypedMask::parse("$q:$n:test2")?,
                Principal::Account(fixture.owner_account),
                UtcSecond::from_unix_seconds(10),
            ));
        assert_eq!(
            fixture
                .state
                .authorize_topic_change(&fixture.member, &fixture.name),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            fixture.state.authorize_channel_message(
                &fixture.member,
                &fixture.name,
                MessageKind::Privmsg,
            ),
            Err(DomainError::Forbidden)
        );
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.bans.clear();
        channel.modes.topic_protected = true;
        assert_eq!(
            fixture
                .state
                .authorize_topic_change(&fixture.member, &fixture.name),
            Err(DomainError::Forbidden)
        );

        let missing_target = NicknameValue::parse("missing-direct")?;
        let now = UtcSecond::from_unix_seconds(20);
        assert_eq!(
            fixture
                .state
                .authorize_direct_message(&fixture.owner, &missing_target, now),
            Err(DomainError::NotFound)
        );
        fixture
            .state
            .nicknames
            .insert(missing_target.clone(), UserId::from_bytes(bytes(202)));
        assert_eq!(
            fixture
                .state
                .authorize_direct_message(&fixture.owner, &missing_target, now),
            Err(DomainError::InvariantViolation)
        );
        assert_eq!(
            fixture
                .state
                .authorize_direct_message(&fixture.owner, &fixture.outsider.nickname, now),
            Ok(())
        );
        fixture.state.accounts.remove(&fixture.member_account);
        assert_eq!(
            fixture
                .state
                .authorize_direct_message(&fixture.owner, &fixture.member.nickname, now),
            Err(DomainError::InvariantViolation)
        );

        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.history = HistoryPolicy::OneHour;
        channel.persistence = PersistencePolicy::Registered;
        assert_eq!(
            fixture
                .state
                .authorize_history(&fixture.member, fixture.channel_id),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn channel_policy_matrix_covers_success_and_limits() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let state = &mut fixture.state;

        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::Register(ChannelInstanceId::from_bytes(bytes(199))),
            ),
            Err(DomainError::SecretUnavailable)
        );
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::Register(fixture.channel_id),
            ),
            Ok(())
        );
        state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .creator = Principal::Guest(fixture.owner.user_id);
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::Register(fixture.channel_id),
            ),
            Err(DomainError::BadState)
        );
        let channel = state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.creator = Principal::Account(fixture.owner_account);
        channel.persistence = PersistencePolicy::Registered;
        channel
            .role_grants
            .insert(fixture.owner_account, Role::Owner);
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::Unregister(fixture.channel_id),
            ),
            Ok(())
        );
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::History(fixture.channel_id, HistoryPolicy::OneHour),
            ),
            Ok(())
        );
        state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .visibility = Visibility::Unlisted;
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::History(fixture.channel_id, HistoryPolicy::OneHour),
            ),
            Err(DomainError::BadState)
        );
        let channel = state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.visibility = Visibility::Listed;
        channel.persistence = PersistencePolicy::Ephemeral;
        assert_eq!(
            validate_channel_setting(
                state,
                fixture.owner.user_id,
                fixture.owner_account,
                ChannelCommand::History(fixture.channel_id, HistoryPolicy::Off),
            ),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn mutation_application_covers_optional_cleanup_and_destroy_paths() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let revision = Revision::new(2)?;
        let invite_id = InviteId::from_bytes(bytes(210));
        let expired_id = InviteId::from_bytes(bytes(211));
        let invite = Invite {
            invite_id,
            target: fixture.outsider.principal(),
            inviter: fixture.owner.user_id,
            creation_revision: revision,
            expires_at: MonotonicTick::from_ticks(100),
            expires_at_utc: UtcSecond::from_unix_seconds(610),
        };
        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .invites
            .insert(
                expired_id,
                Invite {
                    invite_id: expired_id,
                    ..invite
                },
            );
        fixture.state.apply_mutation(
            Mutation::CreateInvite {
                channel_id: fixture.channel_id,
                invite,
                replaced: vec![expired_id],
            },
            revision,
        );
        assert!(
            fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?
                .invites
                .contains_key(&invite_id)
        );
        fixture.state.apply_mutation(
            Mutation::CreateInvite {
                channel_id: ChannelInstanceId::from_bytes(bytes(212)),
                invite: Invite {
                    invite_id: InviteId::from_bytes(bytes(212)),
                    target: fixture.outsider.principal(),
                    inviter: fixture.owner.user_id,
                    creation_revision: revision,
                    expires_at: MonotonicTick::from_ticks(100),
                    expires_at_utc: UtcSecond::from_unix_seconds(610),
                },
                replaced: Vec::new(),
            },
            revision,
        );

        let missing_channel = ChannelInstanceId::from_bytes(bytes(214));
        fixture.state.apply_join_existing(
            fixture.channel_id,
            Membership::new(fixture.outsider.user_id, None, Role::Member),
            Some(invite_id),
            revision,
        );
        fixture
            .state
            .apply_part(fixture.channel_id, fixture.outsider.user_id, revision);
        assert!(fixture.state.channels.contains_key(&fixture.channel_id));

        let temporary_id = ChannelInstanceId::from_bytes(bytes(215));
        let temporary = crate::ChannelState::new_ephemeral(
            temporary_id,
            ChannelNameValue::parse("#temporary")?,
            fixture.outsider.principal(),
            Membership::new(fixture.outsider.user_id, None, Role::Owner),
            UtcSecond::from_unix_seconds(10),
            revision,
        );
        fixture.state.apply_join_new(temporary, revision);
        fixture
            .state
            .apply_part(temporary_id, fixture.outsider.user_id, revision);
        assert!(!fixture.state.channels.contains_key(&temporary_id));

        fixture.state.apply_mode_change(
            missing_channel,
            Principal::Account(fixture.owner_account),
            ModeChange::Moderated(true),
            &mut Vec::<EntryId>::new().into_iter(),
            &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
            None,
        );
        fixture.state.apply_mode_change(
            fixture.channel_id,
            Principal::Account(fixture.owner_account),
            ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:no-id")?,
            },
            &mut Vec::<EntryId>::new().into_iter(),
            &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
            None,
        );
        fixture.state.apply_mode_change(
            fixture.channel_id,
            Principal::Account(fixture.owner_account),
            ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:with-id")?,
            },
            &mut vec![EntryId::from_bytes(bytes(216))].into_iter(),
            &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
            Some(UtcSecond::from_unix_seconds(20)),
        );
        fixture.state.apply_mode_change(
            fixture.channel_id,
            Principal::Account(fixture.owner_account),
            ModeChange::RemoveMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:with-id")?,
            },
            &mut Vec::<EntryId>::new().into_iter(),
            &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
            None,
        );

        let removed_account = account_id(217);
        fixture.state.accounts.insert(
            removed_account,
            AccountState::new(
                removed_account,
                [1; 32],
                agenc_relay_types::Generation::new(1)?,
                revision,
            ),
        );
        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .role_grants
            .insert(removed_account, Role::Voice);
        fixture
            .state
            .apply_account_deletion(removed_account, revision);
        assert!(!fixture.state.accounts.contains_key(&removed_account));

        fixture
            .state
            .apply_close_sessions(&[fixture.member.user_id], revision);
        assert!(!fixture.state.sessions.contains_key(&fixture.member.user_id));
        fixture.state.apply_mutation(Mutation::EventOnly, revision);
        Ok(())
    }

    #[test]
    fn hidden_channel_join_admits_non_members_only_by_invite_exception_or_key()
    -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let visitor_account = account_id(4);
        fixture.state.apply_account(
            AccountState::new(
                visitor_account,
                [1; 32],
                agenc_relay_types::Generation::new(1)?,
                Revision::new(1)?,
            ),
            Revision::new(1)?,
        );
        fixture
            .state
            .apply_session(session(4, Some(visitor_account))?, Revision::new(1)?);
        let visitor = session(4, Some(visitor_account))?;
        let owner_principal = fixture.owner.principal();
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let visitor_entry = |seed: u8| -> Result<crate::ListEntry, DomainError> {
            Ok(crate::ListEntry::new(
                EntryId::from_bytes(bytes(seed)),
                TypedMask::parse("$n:test4")?,
                owner_principal,
                UtcSecond::from_unix_seconds(10),
            ))
        };
        let join = |state: &DomainState,
                    target: &crate::ChannelState,
                    key_supplied: bool,
                    key_ok: bool,
                    now: Option<MonotonicTick>| {
            state.check_join_existing(
                visitor.user_id,
                visitor.principal(),
                target,
                key_supplied,
                key_ok,
                now,
            )
        };

        assert_eq!(join(&fixture.state, &channel, false, true, None), Ok(None));
        for visibility in [Visibility::Unlisted, Visibility::Secret] {
            channel.visibility = visibility;
            assert_eq!(
                join(&fixture.state, &channel, false, true, None),
                Err(DomainError::SecretUnavailable)
            );
        }

        channel.bans.push(visitor_entry(230)?);
        assert_eq!(
            join(&fixture.state, &channel, false, true, None),
            Err(DomainError::SecretUnavailable)
        );
        channel.invite_exceptions.push(visitor_entry(231)?);
        assert_eq!(
            join(&fixture.state, &channel, false, true, None),
            Err(DomainError::Banned)
        );
        channel.bans.clear();
        assert_eq!(join(&fixture.state, &channel, false, true, None), Ok(None));
        channel.invite_exceptions.clear();

        let invite_id = InviteId::from_bytes(bytes(232));
        channel.invites.insert(
            invite_id,
            Invite {
                invite_id,
                target: visitor.principal(),
                inviter: fixture.owner.user_id,
                creation_revision: Revision::new(1)?,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
        assert_eq!(
            join(
                &fixture.state,
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(50)),
            ),
            Ok(Some(invite_id))
        );
        assert_eq!(
            join(
                &fixture.state,
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(100)),
            ),
            Err(DomainError::SecretUnavailable)
        );
        channel.invites.clear();

        assert_eq!(
            join(&fixture.state, &channel, true, true, None),
            Err(DomainError::SecretUnavailable)
        );
        channel.modes.join_key = true;
        assert_eq!(
            join(&fixture.state, &channel, false, true, None),
            Err(DomainError::SecretUnavailable)
        );
        assert_eq!(
            join(&fixture.state, &channel, true, false, None),
            Err(DomainError::SecretUnavailable)
        );
        assert_eq!(join(&fixture.state, &channel, true, true, None), Ok(None));
        channel.modes.join_key = false;
        channel.visibility = Visibility::Listed;
        fixture.state.channels.insert(fixture.channel_id, channel);
        Ok(())
    }

    #[test]
    fn join_and_part_planners_cover_masks_invites_keys_and_identity_collisions()
    -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.member.user_id,
                fixture.member.principal(),
                &channel,
                false,
                true,
                None,
            ),
            Err(DomainError::BadState)
        );

        channel.visibility = Visibility::Unlisted;
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                None,
            ),
            Err(DomainError::SecretUnavailable)
        );
        channel.visibility = Visibility::Listed;
        channel.bans.push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(220)),
            TypedMask::parse("$n:test3")?,
            fixture.owner.principal(),
            UtcSecond::from_unix_seconds(10),
        ));
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                None,
            ),
            Err(DomainError::Banned)
        );
        channel.exceptions.push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(221)),
            TypedMask::parse("$n:test3")?,
            fixture.owner.principal(),
            UtcSecond::from_unix_seconds(10),
        ));
        assert!(!effective_mask(&channel, &fixture.outsider, false));
        channel.bans.clear();
        channel.exceptions.clear();

        channel.modes.invite_only = true;
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(10)),
            ),
            Err(DomainError::InviteOnly)
        );
        channel.invite_exceptions.push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(222)),
            TypedMask::parse("$n:test3")?,
            fixture.owner.principal(),
            UtcSecond::from_unix_seconds(10),
        ));
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(10)),
            ),
            Ok(None)
        );
        channel.invite_exceptions.clear();
        let invite_id = InviteId::from_bytes(bytes(223));
        channel.invites.insert(
            invite_id,
            Invite {
                invite_id,
                target: fixture.outsider.principal(),
                inviter: fixture.owner.user_id,
                creation_revision: Revision::new(1)?,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(50)),
            ),
            Ok(Some(invite_id))
        );
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                Some(MonotonicTick::from_ticks(100)),
            ),
            Err(DomainError::InviteOnly)
        );
        channel.modes.invite_only = false;
        channel.invites.clear();

        channel.modes.join_key = true;
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                None,
            ),
            Err(DomainError::WrongKey)
        );
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                true,
                false,
                None,
            ),
            Err(DomainError::WrongKey)
        );
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                true,
                true,
                None,
            ),
            Ok(None)
        );
        channel.modes.join_key = false;
        channel.member_limit = Some(2);
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                &channel,
                false,
                true,
                None,
            ),
            Err(DomainError::ChannelFull)
        );
        channel.member_limit = None;
        fixture.state.channels.insert(fixture.channel_id, channel);

        let mut requests = Vec::new();
        fixture.state.join_requests(
            &[
                crate::ChannelTarget::new(ChannelNameValue::parse("#new-request")?, true),
                crate::ChannelTarget::new(fixture.name.clone(), false),
            ],
            &mut requests,
        )?;
        assert!(requests.iter().any(|request| matches!(
            request,
            ExternalInputRequest::Entropy {
                purpose: EntropyPurpose::ChannelInstance(0),
                ..
            }
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            ExternalInputRequest::ChannelKeyVerification {
                target_index: 0,
                ..
            }
        )));

        let colliding = fixture.state.plan_join(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            vec![crate::ChannelTarget::new(
                ChannelNameValue::parse("#collision")?,
                false,
            )],
            ExternalInputs {
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                channel_ids: vec![fixture.channel_id],
                ..ExternalInputs::default()
            },
        );
        assert_eq!(colliding.err(), Some(DomainError::ExternalInputMismatch));

        let repeated_id = ChannelInstanceId::from_bytes(bytes(224));
        let repeated = fixture.state.plan_join(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            vec![
                crate::ChannelTarget::new(ChannelNameValue::parse("#new-one")?, false),
                crate::ChannelTarget::new(ChannelNameValue::parse("#new-two")?, false),
            ],
            ExternalInputs {
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                channel_ids: vec![repeated_id, repeated_id],
                ..ExternalInputs::default()
            },
        );
        assert_eq!(repeated.err(), Some(DomainError::ExternalInputMismatch));

        let missing_part = fixture.state.plan_part(
            fixture.outsider.user_id,
            vec![ChannelNameValue::parse("#missing-part")?],
        )?;
        assert!(matches!(missing_part, PlanDecision::Rejected(_)));
        let forbidden_part = fixture
            .state
            .plan_part(fixture.outsider.user_id, vec![fixture.name.clone()])?;
        assert!(matches!(forbidden_part, PlanDecision::Rejected(_)));
        Ok(())
    }

    #[test]
    fn remaining_plan_guards_cover_owner_continuity_part_scope_and_extra_entropy()
    -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        assert_eq!(
            fixture
                .state
                .validate_account_deletion_roles(fixture.owner_account),
            Ok(())
        );
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.persistence = PersistencePolicy::Registered;
        channel
            .role_grants
            .insert(fixture.owner_account, Role::Owner);
        assert_eq!(
            fixture
                .state
                .validate_account_deletion_roles(fixture.owner_account),
            Err(DomainError::BadState)
        );
        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .role_grants
            .insert(fixture.member_account, Role::Owner);
        assert_eq!(
            fixture
                .state
                .validate_account_deletion_roles(fixture.owner_account),
            Ok(())
        );

        assert_eq!(
            fixture
                .state
                .plan_nick(fixture.owner.user_id, fixture.member.nickname.clone(),)
                .err(),
            Some(DomainError::BadState)
        );
        let reserved = NicknameValue::parse("member-reserved")?;
        fixture.state.apply_account_change(
            fixture.member_account,
            AccountChange::NickReserve(reserved.clone()),
            Revision::new(1)?,
        );
        for stranger in [fixture.owner.user_id, fixture.outsider.user_id] {
            assert_eq!(
                fixture.state.plan_nick(stranger, reserved.clone()).err(),
                Some(DomainError::Forbidden)
            );
        }
        assert!(matches!(
            fixture.state.plan_nick(fixture.member.user_id, reserved)?,
            PlanDecision::Mutation(_)
        ));
        assert!(matches!(
            fixture.state.plan_nick(
                fixture.owner.user_id,
                NicknameValue::parse("available-nick")?,
            )?,
            PlanDecision::Mutation(_)
        ));

        assert_eq!(
            fixture
                .state
                .rejected_plan(DomainCommandKind::Part, Vec::new(), false)
                .err(),
            Some(DomainError::InvariantViolation)
        );

        let first_id = ChannelInstanceId::from_bytes(bytes(230));
        let second_id = ChannelInstanceId::from_bytes(bytes(231));
        for (channel_id, name) in [(first_id, "#first-part"), (second_id, "#second-part")] {
            let channel = crate::ChannelState::new_ephemeral(
                channel_id,
                ChannelNameValue::parse(name)?,
                fixture.outsider.principal(),
                Membership::new(fixture.outsider.user_id, None, Role::Owner),
                UtcSecond::from_unix_seconds(10),
                Revision::new(1)?,
            );
            fixture.state.apply_join_new(channel, Revision::new(1)?);
        }
        let part_plan = mutation_of(fixture.state.plan_part_all(fixture.outsider.user_id)?)?;
        for channel_id in [first_id, second_id] {
            assert!(
                part_plan
                    .events()
                    .contains(&DomainEvent::ChannelDestroyed(channel_id))
            );
        }

        let message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::User(fixture.member.nickname.clone())],
            Some(MessageText::parse("extra")?),
        )?;
        assert_eq!(
            fixture
                .state
                .plan_message(
                    fixture.owner.user_id,
                    message,
                    ExternalInputs {
                        utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                        message_ids: vec![
                            MessageId::from_bytes(bytes(232)),
                            MessageId::from_bytes(bytes(233)),
                        ],
                        ..ExternalInputs::default()
                    },
                )
                .err(),
            Some(DomainError::ExternalInputMismatch)
        );
        Ok(())
    }

    #[test]
    fn message_planning_rejects_duplicate_external_ids_without_state_change()
    -> Result<(), DomainError> {
        let fixture = fixture()?;
        let message = MessageCommand::new(
            MessageKind::Privmsg,
            vec![
                MessageTarget::User(fixture.member.nickname.clone()),
                MessageTarget::User(fixture.outsider.nickname.clone()),
            ],
            Some(MessageText::parse("duplicate ID")?),
        )?;
        let duplicate = MessageId::from_bytes(bytes(239));
        let before_revision = fixture.state.revision;
        let before_sessions = fixture.state.session_count();

        assert_eq!(
            fixture
                .state
                .plan_message(
                    fixture.owner.user_id,
                    message,
                    ExternalInputs {
                        utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                        message_ids: vec![duplicate, duplicate],
                        ..ExternalInputs::default()
                    },
                )
                .err(),
            Some(DomainError::ExternalInputMismatch)
        );
        assert_eq!(fixture.state.revision, before_revision);
        assert_eq!(fixture.state.session_count(), before_sessions);
        fixture.state.validate()
    }

    #[test]
    fn an_invitation_needs_an_identifier_of_its_own() -> Result<(), DomainError> {
        let make_inputs = |invite_id, now| ExternalInputs {
            monotonic_now: Some(MonotonicTick::from_ticks(now)),
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(10_000)),
            invite_ids: vec![invite_id],
            ..ExternalInputs::default()
        };

        let mut collision = fixture()?;
        let collision_id = InviteId::from_bytes(bytes(240));
        collision
            .state
            .channels
            .get_mut(&collision.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .invites
            .insert(
                collision_id,
                Invite {
                    invite_id: collision_id,
                    target: collision.outsider.principal(),
                    inviter: collision.owner.user_id,
                    creation_revision: Revision::new(1)?,
                    expires_at: MonotonicTick::from_ticks(100),
                    expires_at_utc: UtcSecond::from_unix_seconds(610),
                },
            );
        assert_eq!(
            collision
                .state
                .plan_invite(
                    collision.owner.user_id,
                    collision.outsider.nickname.clone(),
                    collision.name.clone(),
                    make_inputs(collision_id, 10),
                )
                .err(),
            Some(DomainError::ExternalInputMismatch)
        );
        Ok(())
    }

    #[test]
    fn network_membership_and_role_caps_reject_the_next_entry() -> Result<(), DomainError> {
        {
            let mut fixture = fixture()?;
            let channel = fixture
                .state
                .channels
                .get_mut(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            channel.memberships.clear();
            for index in 0..crate::model::MAX_MEMBERS_PER_CHANNEL {
                let mut raw = [0_u8; 16];
                raw[..8].copy_from_slice(
                    &u64::try_from(index)
                        .map_err(|_| DomainError::Overflow)?
                        .to_be_bytes(),
                );
                raw[15] = 77;
                let user_id = UserId::from_bytes(raw);
                channel
                    .memberships
                    .insert(user_id, Membership::new(user_id, None, Role::Member));
            }
            assert_eq!(
                fixture.state.check_join_existing(
                    fixture.outsider.user_id,
                    fixture.outsider.principal(),
                    fixture
                        .state
                        .channels
                        .get(&fixture.channel_id)
                        .ok_or(DomainError::InvariantViolation)?,
                    false,
                    true,
                    None,
                ),
                Err(DomainError::ChannelFull)
            );
        }

        {
            let mut fixture = fixture()?;
            let channel = fixture
                .state
                .channels
                .get_mut(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            channel.persistence = PersistencePolicy::Registered;
            channel.role_grants.clear();
            for index in 0..crate::model::MAX_ROLE_GRANTS_PER_CHANNEL {
                let mut raw = [0_u8; 16];
                raw[..8].copy_from_slice(
                    &u64::try_from(index)
                        .map_err(|_| DomainError::Overflow)?
                        .to_be_bytes(),
                );
                raw[15] = 88;
                channel.role_grants.insert(
                    AccountId::from_random(AccountRandomId::from_bytes(raw)),
                    Role::Voice,
                );
            }
            let channel = fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?;
            assert_eq!(
                validate_role_grant_capacity(
                    &fixture.state,
                    channel,
                    &[ModeChange::Role {
                        operation: ModeOperation::Add,
                        target: fixture.member.nickname.clone(),
                        role: Role::Voice,
                    }],
                ),
                Err(DomainError::LimitExceeded)
            );
        }
        Ok(())
    }

    #[test]
    fn remaining_mode_and_request_helpers_cover_successful_fallthroughs() -> Result<(), DomainError>
    {
        let mut fixture = fixture()?;
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let duplicate_mask = TypedMask::parse("$n:duplicate-mask")?;
        channel.bans.push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(250)),
            duplicate_mask,
            fixture.owner.principal(),
            UtcSecond::from_unix_seconds(10),
        ));
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::Owner,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:duplicate-mask")?,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::Owner,
                Some(fixture.owner_account),
                &ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Secret,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::Operator,
                Some(fixture.owner_account),
                &ModeChange::Moderated(true),
            ),
            Ok(())
        );
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::MemberLimit(Some(10)),
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::Operator,
                Some(fixture.owner_account),
                &ModeChange::MemberLimit(Some(10)),
            ),
            Ok(())
        );
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::Operator,
                Some(fixture.owner_account),
                &ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$q:$n:quiet-success")?,
                },
            ),
            Ok(())
        );
        channel.exceptions.push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(251)),
            TypedMask::parse("$n:removable")?,
            fixture.owner.principal(),
            UtcSecond::from_unix_seconds(10),
        ));
        assert_eq!(
            validate_mode_change(
                &fixture.state,
                &channel,
                Role::HalfOperator,
                Some(fixture.owner_account),
                &ModeChange::RemoveMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse("$n:removable")?,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_role_change(
                &fixture.state,
                &channel,
                Role::Owner,
                ModeOperation::Add,
                &fixture.member.nickname,
                Role::Voice,
            ),
            Ok(())
        );
        channel
            .memberships
            .get_mut(&fixture.member.user_id)
            .ok_or(DomainError::InvariantViolation)?
            .effective_role = Role::Voice;
        assert_eq!(
            validate_role_change(
                &fixture.state,
                &channel,
                Role::Owner,
                ModeOperation::Remove,
                &fixture.member.nickname,
                Role::Voice,
            ),
            Ok(())
        );
        assert_eq!(
            validate_role_change(
                &fixture.state,
                &channel,
                Role::Owner,
                ModeOperation::Remove,
                &fixture.member.nickname,
                Role::Operator,
            ),
            Err(DomainError::RoleNotHeld)
        );
        channel
            .memberships
            .get_mut(&fixture.member.user_id)
            .ok_or(DomainError::InvariantViolation)?
            .effective_role = Role::Member;
        assert_eq!(
            validate_role_change(
                &fixture.state,
                &channel,
                Role::Owner,
                ModeOperation::Remove,
                &fixture.member.nickname,
                Role::Member,
            ),
            Err(DomainError::InvalidArgument)
        );
        assert_eq!(
            validate_owner_continuity(&fixture.state, &channel, &[ModeChange::Moderated(true)],),
            Ok(())
        );
        apply_role_change(
            &fixture.state.nicknames,
            &mut channel,
            ModeOperation::Add,
            &fixture.member.nickname,
            Role::Voice,
        );
        assert_eq!(channel.role_of(fixture.member.user_id), Some(Role::Voice));

        let mut requests = Vec::new();
        mode_requests(&[ModeChange::Moderated(true)], &mut requests)?;
        assert!(requests.is_empty());
        mode_requests(
            &[ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:request")?,
            }],
            &mut requests,
        )?;
        assert_eq!(requests.len(), 2);
        let mut message_inputs = Vec::new();
        message_requests(2, &mut message_inputs)?;
        assert_eq!(message_inputs.len(), 3);
        Ok(())
    }

    #[test]
    fn closed_guards_and_missing_mutation_targets_are_observable() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        assert_eq!(
            fixture.state.require_channel_role(
                &fixture.outsider,
                &fixture.name,
                Role::HalfOperator,
            ),
            Err(DomainError::Forbidden)
        );

        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .visibility = Visibility::Unlisted;
        assert_eq!(
            validate_guest_join(
                fixture
                    .state
                    .channels
                    .get(&fixture.channel_id)
                    .ok_or(DomainError::InvariantViolation)?,
                fixture.outsider.principal(),
            ),
            Err(DomainError::SecretUnavailable)
        );

        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.visibility = Visibility::Listed;
        channel.modes.moderated = true;
        let member = channel
            .memberships
            .get_mut(&fixture.member.user_id)
            .ok_or(DomainError::InvariantViolation)?;
        member.session_role = Role::Member;
        member.effective_role = Role::Voice;
        assert_eq!(
            fixture.state.authorize_channel_message(
                &fixture.member,
                &fixture.name,
                MessageKind::Privmsg,
            ),
            Ok(())
        );

        assert!(matches!(
            fixture.state.plan_kick(
                fixture.owner.user_id,
                fixture.name.clone(),
                vec![fixture.outsider.nickname.clone()],
            ),
            Ok(PlanDecision::Rejected(_))
        ));

        let missing_user = UserId::from_bytes(bytes(99));
        let missing_channel = ChannelInstanceId::from_bytes(bytes(98));
        let revision = Revision::new(2)?;
        fixture
            .state
            .apply_monitor(missing_user, MonitorChange::Clear, revision);
        fixture.state.destroy_channel(missing_channel);
        fixture
            .state
            .apply_close_sessions(&[fixture.outsider.user_id], revision);
        fixture
            .state
            .apply_account_deletion(fixture.member_account, revision);
        Ok(())
    }

    #[test]
    fn registered_role_removal_updates_grants_and_ignores_nonmembers() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let nicknames = fixture.state.nicknames.clone();
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.persistence = PersistencePolicy::Registered;
        channel
            .role_grants
            .insert(fixture.owner_account, Role::Owner);
        channel
            .role_grants
            .insert(fixture.member_account, Role::Voice);
        for membership in channel.memberships.values_mut() {
            let Some(account_id) = membership.account_id else {
                continue;
            };
            membership.session_role = Role::Member;
            membership.effective_role = channel
                .role_grants
                .get(&account_id)
                .copied()
                .unwrap_or(Role::Member);
        }

        let removal = ModeChange::Role {
            operation: ModeOperation::Remove,
            target: fixture.member.nickname.clone(),
            role: Role::Voice,
        };
        assert_eq!(
            validate_role_grant_capacity(
                &fixture.state,
                fixture
                    .state
                    .channels
                    .get(&fixture.channel_id)
                    .ok_or(DomainError::InvariantViolation)?,
                std::slice::from_ref(&removal),
            ),
            Ok(())
        );

        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        apply_role_change(
            &nicknames,
            channel,
            ModeOperation::Remove,
            &fixture.member.nickname,
            Role::Voice,
        );
        apply_role_change(
            &nicknames,
            channel,
            ModeOperation::Add,
            &fixture.outsider.nickname,
            Role::Voice,
        );
        assert!(!channel.role_grants.contains_key(&fixture.member_account));
        Ok(())
    }

    #[test]
    fn nickname_and_display_name_changes_emit_distinct_events() -> Result<(), DomainError> {
        let fixture = fixture()?;
        let nickname = mutation_of(
            fixture
                .state
                .plan_nick(fixture.owner.user_id, NicknameValue::parse("renamed")?)?,
        )?;
        assert_eq!(
            nickname.events(),
            &[DomainEvent::NicknameChanged(fixture.owner.user_id)]
        );
        let display_name = mutation_of(fixture.state.plan_setname(
            fixture.owner.user_id,
            DisplayNameValue::prepare("Renamed Display")?,
        )?)?;
        assert_eq!(
            display_name.events(),
            &[DomainEvent::DisplayNameChanged(fixture.owner.user_id)]
        );
        Ok(())
    }

    #[test]
    fn user_modes_and_channel_privacy_cover_each_outcome() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        for (session, refusal) in [
            (&fixture.owner, None),
            (&fixture.member, Some(DomainError::Forbidden)),
        ] {
            let command = CanonicalCommand::user_mode_query(session.nickname.clone());
            let authorized =
                fixture
                    .state
                    .authorize(envelope(&fixture.owner, fixture.state.revision, command));
            assert_eq!(authorized.err().map(|failure| failure.error()), refusal);
        }

        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .visibility = Visibility::Unlisted;
        assert_eq!(
            fixture
                .state
                .privacy_safe_channel(&fixture.outsider, &fixture.name)
                .err(),
            Some(DomainError::SecretUnavailable)
        );
        assert!(
            fixture
                .state
                .privacy_safe_channel(&fixture.owner, &fixture.name)
                .is_ok()
        );

        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.visibility = Visibility::Listed;
        channel.modes.topic_protected = false;
        assert_eq!(
            fixture
                .state
                .require_channel_role(&fixture.outsider, &fixture.name, Role::Member),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            fixture
                .state
                .authorize_topic_change(&fixture.member, &fixture.name),
            Ok(())
        );

        fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .persistence = PersistencePolicy::Registered;
        assert_eq!(
            fixture
                .state
                .validate_account_deletion_roles(fixture.owner_account),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn mask_list_entries_record_the_operator_that_added_them() -> Result<(), DomainError> {
        let mut fixture = fixture()?;
        let state = &mut fixture.state;
        let channel = state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::NotFound)?;
        let membership = channel
            .memberships
            .get_mut(&fixture.member.user_id)
            .ok_or(DomainError::NotFound)?;
        membership.session_role = Role::Operator;
        membership.effective_role = Role::Operator;
        let command = CanonicalCommand::mode(
            fixture.name.clone(),
            vec![ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:troll")?,
            }],
        )?;
        let authorized = state
            .authorize(envelope(&fixture.member, state.revision, command))
            .map_err(|failure| failure.error())?;
        let inputs = ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
            entry_ids: vec![EntryId::from_bytes(bytes(90))],
            ..ExternalInputs::default()
        };
        let plan = mutation_of(state.plan_authorized(authorized, Some(inputs))?)?;
        state.apply(plan)?;
        let entry = state
            .channel(fixture.channel_id)
            .and_then(|channel| channel.mask_list(MaskList::Ban).first())
            .ok_or(DomainError::NotFound)?;
        assert_eq!(entry.setter(), Principal::Account(fixture.member_account));
        assert_ne!(entry.setter(), Principal::Account(fixture.owner_account));
        assert_eq!(entry.created_at(), UtcSecond::from_unix_seconds(20));
        Ok(())
    }
    #[test]
    fn history_authorization_rechecks_membership_and_every_channel_guard() -> Result<(), DomainError>
    {
        let mut fixture = fixture()?;
        let id = fixture.channel_id;
        assert_eq!(
            fixture
                .state
                .authorize_history(&fixture.member, ChannelInstanceId::from_bytes([255; 16])),
            Err(DomainError::SecretUnavailable)
        );
        assert_eq!(
            fixture.state.authorize_history(&fixture.outsider, id),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            fixture.state.authorize_history(&fixture.member, id),
            Err(DomainError::BadState)
        );
        for variant in 0..4 {
            let channel = fixture
                .state
                .channels
                .get_mut(&id)
                .ok_or(DomainError::NotFound)?;
            channel.history = HistoryPolicy::OneHour;
            channel.admin_quarantined = variant == 2;
            channel.visibility = if variant == 0 {
                Visibility::Secret
            } else {
                Visibility::Listed
            };
            channel.persistence = if variant == 1 {
                PersistencePolicy::Ephemeral
            } else {
                PersistencePolicy::Registered
            };
            let expected = match variant {
                0..3 => Err(DomainError::BadState),
                _ => Ok(()),
            };
            assert_eq!(
                fixture.state.authorize_history(&fixture.member, id),
                expected
            );
        }
        Ok(())
    }

    #[path = "accounts.rs"]
    mod accounts;
    #[path = "authority_fences.rs"]
    mod authority_fences;
    #[path = "presence_changes.rs"]
    mod presence_changes;
}

#[cfg(test)]
#[path = "decision/tests/advertised_scans.rs"]
mod advertised_scans;
