//! What a command changes.
//!
//! The state says first whether somebody may do it ([`DomainState::authorize`]). Then it says what
//! the change needs from outside, or gives a plan ([`DomainState::plan_authorized`]). A plan
//! changes nothing by itself: whoever asked for it stores what it writes and then applies it
//! ([`DomainState::apply`]). That works only if nothing else has changed the state meanwhile.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, DeviceId, InviteId, MessageId, Revision, UserId,
};

use crate::command::{CanonicalCommandData, MessageTarget};
use crate::federation::record::ProjectedModeChange;
use crate::persist::DurableWrite;
use crate::presence::PresenceChange;
use crate::{
    CanonicalCommand, ChannelNameValue, ChannelTopic, DomainCommandKind, DomainError, DomainState,
    ModeCommand, NicknameValue, PresenceCommand, TopicText,
};

mod accounts;
mod authority;
mod channel_modes;
mod charges;
mod invitations;
mod joining;
mod masks;
mod messages;
mod mutation;
mod people;
mod requests;
mod settings;

pub use authority::{AuthorizationFailure, AuthorizedCommand};
pub use charges::{RateBucket, RateCharge, is_expensive_query};
pub(crate) use invitations::INVITE_LIFETIME_SECONDS;
use messages::is_target_policy_failure;
pub use messages::{MessageBatch, MessageRoute, ResolvedMessageTarget};
use mutation::{MonitorChange, Mutation};
pub use requests::{EntropyPurpose, ExternalInputRequest, ExternalInputs};
use requests::{take_one, validate_external_inputs};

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
}

#[cfg(test)]
mod tests;
