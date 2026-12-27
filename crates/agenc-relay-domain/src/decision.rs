//! What a command changes.
//!
//! The state says first whether somebody may do it ([`DomainState::authorize`]). Then it says what
//! the change needs from outside, or gives a plan ([`DomainState::plan_authorized`]). A plan
//! changes nothing by itself: whoever asked for it stores what it writes and then applies it
//! ([`DomainState::apply`]). That works only if nothing else has changed the state meanwhile.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, DeviceId, InviteId, MessageId, Nickname, Revision,
    UserId,
};

use crate::command::{CanonicalCommandData, MessageTarget};
use crate::federation::record::ProjectedModeChange;
use crate::persist::DurableWrite;
use crate::presence::PresenceChange;
use crate::{
    CanonicalCommand, ChannelTopic, DomainError, DomainState, ModeCommand, PresenceCommand,
    TopicText,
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

pub use authority::AuthorizedCommand;
pub use charges::{RateBucket, RateCharge, is_expensive_query};
pub(crate) use invitations::INVITE_LIFETIME_SECONDS;
use messages::concerns_one_target;
pub use messages::{MessageBatch, MessageRoute, ResolvedMessageTarget};
use mutation::{MonitorChange, Mutation};
use requests::validate_external_inputs;
pub use requests::{EntropyPurpose, ExternalInputRequest, ExternalInputs};

/// Who gets to know of a change, in the order of the user IDs.
pub struct RecipientSet(BTreeSet<UserId>);

impl RecipientSet {
    fn new() -> Self {
        Self(BTreeSet::new())
    }

    fn insert(&mut self, user_id: UserId) {
        self.0.insert(user_id);
    }

    /// One after the other.
    pub fn iter(&self) -> impl Iterator<Item = UserId> + '_ {
        self.0.iter().copied()
    }
}

/// A target for which a command is refused.
pub enum FailedTarget {
    /// A channel.
    Channel(ChannelName),
    /// A person.
    User(Nickname),
}

impl FailedTarget {
    /// The name as clients see it.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Channel(name) => name.presentation(),
            Self::User(nickname) => nickname.presentation(),
        }
    }

    /// The nickname, if it is a person.
    #[must_use]
    pub const fn user(&self) -> Option<&Nickname> {
        match self {
            Self::Channel(_) => None,
            Self::User(nickname) => Some(nickname),
        }
    }
}

/// A target for which a command is refused, and why. The others may be all right.
pub struct TargetFailure {
    target_index: u8,
    target: FailedTarget,
    error: DomainError,
}

impl TargetFailure {
    fn channel(
        target_index: usize,
        name: ChannelName,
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
        nickname: Nickname,
        error: DomainError,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            target_index: u8::try_from(target_index).map_err(|_| DomainError::Overflow)?,
            target: FailedTarget::User(nickname),
            error,
        })
    }

    /// Which target of the command it is, counted from 0.
    #[must_use]
    pub const fn target_index(&self) -> u8 {
        self.target_index
    }

    /// The target.
    #[must_use]
    pub const fn target(&self) -> &FailedTarget {
        &self.target
    }

    /// Why it is refused.
    #[must_use]
    pub const fn error(&self) -> DomainError {
        self.error
    }
}

/// One thing that a plan does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainEvent {
    /// There is a new account.
    AccountCreated(AccountId),
    /// There is a new session.
    SessionOpened(UserId),
    /// An account is gone. The same plan ends its sessions.
    AccountDeleted(AccountId),
    /// An account has a new password. The same plan ends its sessions.
    AccountCredentialReplaced(AccountId),
    /// An account has a new root key. The same plan ends its sessions.
    AccountRootReplaced(AccountId),
    /// A device is no longer in the list of its account. The same plan ends its session.
    DeviceDropped(AccountId, DeviceId),
    /// A session is gone, and its memberships with it.
    SessionHidden(UserId),
    /// Somebody has another nickname.
    NicknameChanged(UserId),
    /// Somebody has another real name.
    DisplayNameChanged(UserId),
    /// Somebody is away, or back.
    AwayChanged(UserId),
    /// There is a new channel.
    ChannelCreated(ChannelInstanceId),
    /// A channel is gone.
    ChannelDestroyed(ChannelInstanceId),
    /// Somebody has joined a channel.
    Joined(ChannelInstanceId, UserId),
    /// Somebody is no longer in a channel.
    Parted(ChannelInstanceId, UserId),
    /// Somebody has set the topic of a channel.
    TopicChanged(ChannelInstanceId, MessageId),
    /// Somebody has changed the modes of a channel.
    ChannelModesChanged(ChannelInstanceId),
    /// Somebody has sent a message.
    MessageAccepted(MessageId, UserId),
    /// Somebody is invited into a channel.
    InviteCreated(ChannelInstanceId, InviteId),
    /// An invitation has run out.
    InviteExpired(ChannelInstanceId, InviteId),
    /// A setting of an account is different, or its list of devices.
    AccountUpdated(AccountId),
    /// A channel is registered or no longer registered, or keeps its messages for another time.
    ChannelPolicyChanged(ChannelInstanceId),
}

/// A change that is allowed. Nothing has changed yet.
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
    /// The rows that have to be stored with it. They come from carrying out the plan on a copy, so
    /// a row that stays as it is is not among them.
    #[must_use]
    pub fn durable_writes(&self) -> &[DurableWrite] {
        &self.effects.durable_writes
    }

    /// What the watchers of nicknames learn from it.
    #[must_use]
    pub fn presence_changes(&self) -> &[PresenceChange] {
        &self.effects.presence_changes
    }

    /// What a `MODE` changes in its channel, as the members see it.
    #[must_use]
    pub fn mode_changes(&self) -> &[ProjectedModeChange] {
        &self.effects.mode_changes
    }

    /// The revision of the state that it was made for.
    #[must_use]
    pub const fn expected_revision(&self) -> Revision {
        self.expected_revision
    }

    /// The revision that the state has afterwards.
    #[must_use]
    pub const fn resulting_revision(&self) -> Revision {
        self.resulting_revision
    }

    /// What it does, one thing after the other.
    #[must_use]
    pub fn events(&self) -> &[DomainEvent] {
        &self.events
    }

    /// The nickname that somebody takes with it.
    #[must_use]
    pub fn new_nickname(&self, user: UserId) -> Option<&Nickname> {
        self.mutations.iter().find_map(|mutation| match mutation {
            Mutation::Rename { user_id, nickname } if *user_id == user => Some(nickname),
            _ => None,
        })
    }

    /// Who gets to know of it.
    #[must_use]
    pub const fn recipients(&self) -> &RecipientSet {
        &self.recipients
    }

    /// The targets for which the command is refused.
    #[must_use]
    pub fn failures(&self) -> &[TargetFailure] {
        &self.failures
    }

    /// The message, if it is one.
    #[must_use]
    pub const fn message_batch(&self) -> Option<&MessageBatch> {
        self.message_batch.as_ref()
    }
}

/// A question that is allowed. The answer is read from the state.
pub struct QueryPlan {
    expected_revision: Revision,
    requester: UserId,
    command: CanonicalCommand,
}

/// A command that is refused for each of its targets.
pub struct RejectedPlan {
    failures: Vec<TargetFailure>,
}

impl RejectedPlan {
    /// All targets, and why each is refused.
    #[must_use]
    pub fn failures(&self) -> &[TargetFailure] {
        &self.failures
    }
}

impl QueryPlan {
    /// The revision of the state that has allowed it.
    #[must_use]
    pub const fn expected_revision(&self) -> Revision {
        self.expected_revision
    }

    /// Who asks.
    #[must_use]
    pub const fn requester(&self) -> UserId {
        self.requester
    }

    /// The question.
    #[must_use]
    pub const fn command(&self) -> &CanonicalCommand {
        &self.command
    }
}

/// What becomes of a command that somebody may give.
pub enum PlanDecision {
    /// It needs these things from outside. The caller gets them and asks again.
    NeedsExternal(Vec<ExternalInputRequest>),
    /// It changes something.
    Mutation(MutationPlan),
    /// It only reads.
    Query(QueryPlan),
    /// It is refused for each of its targets.
    Rejected(RejectedPlan),
}

/// What an applied plan has done.
pub struct ApplyReceipt {
    revision: Revision,
    events: Vec<DomainEvent>,
}

impl ApplyReceipt {
    /// The revision that the state has now.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// What it has done, one thing after the other.
    #[must_use]
    pub fn events(&self) -> &[DomainEvent] {
        &self.events
    }
}

impl DomainState {
    /// A plan that changes nothing here. It gives the next revision to rows that the service for
    /// accounts stores and that this state does not have.
    pub fn plan_account_service_checkpoint(&self) -> Result<MutationPlan, DomainError> {
        self.assemble_plan(PlanParts {
            mutations: vec![Mutation::EventOnly],
            events: Vec::new(),
            recipients: RecipientSet::new(),
            failures: Vec::new(),
            message_batch: None,
        })
    }

    /// Makes a plan of a command, or says what it needs from outside for that.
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
        match command.into_data() {
            CanonicalCommandData::Nick(nickname) => self.plan_nick(user_id, nickname),
            CanonicalCommandData::Join(targets) => self.plan_join(user_id, targets, inputs),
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
                    return rejected_plan(vec![failure]);
                }
                Ok(PlanDecision::Query(QueryPlan {
                    expected_revision: self.revision,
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
        channels: &[ChannelName],
    ) -> Result<Option<TargetFailure>, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        for (index, name) in channels.iter().enumerate() {
            match self.privacy_safe_channel(session, name) {
                Ok(_) => {}
                Err(error) if concerns_one_target(error) => {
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
        name: ChannelName,
        text: TopicText,
        mut inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let message_id = inputs.message_ids.pop();
        let message_id = message_id.ok_or(DomainError::ExternalInputMismatch)?;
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

    /// Gives a plan its revisions and finds out what follows from its mutations.
    fn assemble_plan(&self, parts: PlanParts) -> Result<MutationPlan, DomainError> {
        let resulting_revision = crate::model::next_revision(self.revision)?;
        let effects = self.effects_of(&parts.mutations, &parts.recipients, resulting_revision);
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

fn rejected_plan(failures: Vec<TargetFailure>) -> Result<PlanDecision, DomainError> {
    if failures.is_empty() {
        return Err(DomainError::InvariantViolation);
    }
    Ok(PlanDecision::Rejected(RejectedPlan { failures }))
}

#[cfg(test)]
mod tests;
