//! Coming into channels and leaving them.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    ChannelInstanceId, ChannelName, InviteId, MonotonicTick, Nickname, Revision, UserId,
    UtcMillisecond, UtcSecond,
};

use super::masks::{effective_mask, matches_mask_list};
use super::messages::concerns_one_target;
use super::mutation::Mutation;
use super::requests::{ExternalInputs, contains_duplicate};
use super::{DomainEvent, PlanDecision, RecipientSet, TargetFailure, rejected_plan};
use crate::model::next_revision;
use crate::{
    ChannelState, DomainError, DomainState, Membership, PersistencePolicy, Role, SessionState,
    Visibility,
};

/// What a `JOIN` has to go by, and what its channels so far do.
struct JoinPlan<'a> {
    session: &'a SessionState,
    now: UtcSecond,
    tick: MonotonicTick,
    revision: Revision,
    channel_ids: std::vec::IntoIter<ChannelInstanceId>,
    encrypted_channels: BTreeSet<ChannelName>,
    /// One for each channel that is joined.
    mutations: Vec<Mutation>,
    events: Vec<DomainEvent>,
    recipients: RecipientSet,
}

impl JoinPlan<'_> {
    fn membership(&self, role: Role) -> Membership {
        let SessionState {
            user_id,
            account_id,
            ..
        } = *self.session;
        Membership::joined(user_id, account_id, role, self.revision, self.now)
    }
}

impl DomainState {
    pub(super) fn plan_join(
        &self,
        user_id: UserId,
        targets: Vec<crate::ChannelTarget>,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let missing = DomainError::ExternalInputMismatch;
        let new_ids = &inputs.channel_ids;
        if contains_duplicate(new_ids) || new_ids.iter().any(|id| self.channels.contains_key(id)) {
            return Err(missing);
        }
        let mut plan = JoinPlan {
            session: self.sessions.get(&user_id).ok_or(DomainError::NotFound)?,
            now: inputs.utc_now.map(UtcMillisecond::second).ok_or(missing)?,
            tick: inputs.monotonic_now.ok_or(missing)?,
            revision: next_revision(self.revision)?,
            channel_ids: inputs.channel_ids.into_iter(),
            encrypted_channels: inputs.encrypted_channels,
            mutations: Vec::new(),
            events: Vec::new(),
            recipients: RecipientSet::new(),
        };
        plan.recipients.insert(user_id);
        let mut failures = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let name = target.name().clone();
            let place = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            let verdict = inputs.key_verdicts.get(&place).copied();
            let outcome = if target.key_supplied() && verdict.is_none() {
                // Nobody has tried the key.
                Err(DomainError::ServerBusy)
            } else {
                self.plan_join_target(target.into_name(), verdict == Some(true), &mut plan)
            };
            match outcome {
                Ok(()) => {}
                Err(error) if concerns_one_target(error) => {
                    failures.push(TargetFailure::channel(index, name, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        if plan.mutations.is_empty() {
            return rejected_plan(failures);
        }
        self.command_plan_with_failures(plan.mutations, plan.events, plan.recipients, failures)
    }

    fn plan_join_target(
        &self,
        name: ChannelName,
        has_key: bool,
        plan: &mut JoinPlan<'_>,
    ) -> Result<(), DomainError> {
        let joined = plan.session.joined_channels.len() + plan.mutations.len();
        if joined >= self.operational_limits.channels_per_session() {
            return Err(DomainError::TooManyChannels);
        }
        let Some(channel_id) = self.channel_names.get(&name) else {
            return self.plan_new_channel(name, plan);
        };
        let channel = self.channels.get(channel_id);
        let channel = channel.ok_or(DomainError::InvariantViolation)?;
        let consumed_invite = self.check_join(channel, plan.session, has_key, plan.tick)?;
        let mut membership = plan.membership(Role::Member);
        membership.effective_role = channel.effective_role(membership);
        plan.mutations.push(Mutation::JoinExisting {
            channel_id: *channel_id,
            membership,
            consumed_invite,
        });
        plan.events
            .push(DomainEvent::Joined(*channel_id, membership.user_id));
        plan.recipients.0.extend(channel.members());
        Ok(())
    }

    fn plan_new_channel(
        &self,
        name: ChannelName,
        plan: &mut JoinPlan<'_>,
    ) -> Result<(), DomainError> {
        if plan.encrypted_channels.contains(&name) {
            return Err(DomainError::EncryptedChannel);
        }
        let new = plan.mutations.iter();
        let new = new.filter(|mutation| matches!(mutation, Mutation::JoinNew(_)));
        if self.channels.len() + new.count() >= self.operational_limits.channels() {
            return Err(DomainError::LimitExceeded);
        }
        let channel_id = plan.channel_ids.next();
        let channel_id = channel_id.ok_or(DomainError::ExternalInputMismatch)?;
        let founder = plan.membership(Role::Owner);
        plan.mutations
            .push(Mutation::JoinNew(ChannelState::new_ephemeral(
                channel_id,
                name,
                plan.session.principal(),
                founder,
                plan.now,
                plan.revision,
            )));
        plan.events.extend([
            DomainEvent::ChannelCreated(channel_id),
            DomainEvent::Joined(channel_id, founder.user_id),
        ]);
        Ok(())
    }

    /// Whether somebody can come into a channel, and with which invitation. The first reason
    /// against it is the one that they get, so a hidden channel comes before a ban, and only
    /// somebody who could join otherwise learns that it is full.
    fn check_join(
        &self,
        channel: &ChannelState,
        session: &SessionState,
        has_key: bool,
        now: MonotonicTick,
    ) -> Result<Option<InviteId>, DomainError> {
        if channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::BadState);
        }
        let invitation = channel.matching_invite(session.principal(), now);
        let is_expected =
            invitation.is_some() || matches_mask_list(&channel.invite_exceptions, session);
        let needs_key = channel.modes.join_key;
        if channel.visibility != Visibility::Listed {
            let may_know = is_expected || (needs_key && has_key);
            if session.account_id.is_none() || !may_know {
                return Err(DomainError::SecretUnavailable);
            }
        }
        if effective_mask(channel, session, false) {
            return Err(DomainError::Banned);
        }
        if channel.modes.invite_only && !is_expected {
            return Err(DomainError::InviteOnly);
        }
        if needs_key && !has_key {
            return Err(DomainError::WrongKey);
        }
        let members = channel.memberships.len();
        let limit = channel.member_limit.map_or(usize::MAX, usize::from);
        if members >= limit || members >= self.operational_limits.members_per_channel() {
            return Err(DomainError::ChannelFull);
        }
        Ok(invitation)
    }

    pub(super) fn plan_part(
        &self,
        user_id: UserId,
        channels: Vec<ChannelName>,
    ) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut left = Vec::new();
        let mut failures = Vec::new();
        for (index, name) in channels.into_iter().enumerate() {
            match self.occupied_channel(session, &name) {
                Ok(channel) => left.push(channel),
                Err(error) if concerns_one_target(error) => {
                    failures.push(TargetFailure::channel(index, name, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        if left.is_empty() {
            return rejected_plan(failures);
        }
        self.plan_departure(user_id, left, failures)
    }

    /// Leaves all channels, in the order of their names.
    pub(super) fn plan_part_all(&self, user_id: UserId) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut left = BTreeMap::new();
        for channel_id in &session.joined_channels {
            let channel = self.channels.get(channel_id);
            let channel = channel.ok_or(DomainError::InvariantViolation)?;
            left.insert(&channel.name, channel);
        }
        self.plan_departure(user_id, left.into_values().collect(), Vec::new())
    }

    fn plan_departure(
        &self,
        user_id: UserId,
        channels: Vec<&ChannelState>,
        failures: Vec<TargetFailure>,
    ) -> Result<PlanDecision, DomainError> {
        let mut mutations = Vec::new();
        let mut events = Vec::new();
        let mut recipients = RecipientSet::new();
        for channel in channels {
            let channel_id = channel.channel_id;
            mutations.push(Mutation::Part {
                channel_id,
                user_id,
            });
            events.push(DomainEvent::Parted(channel_id, user_id));
            let is_last = channel.memberships.len() == 1;
            if is_last && channel.persistence == PersistencePolicy::Ephemeral {
                events.push(DomainEvent::ChannelDestroyed(channel_id));
            }
            recipients.0.extend(channel.members());
        }
        self.command_plan_with_failures(mutations, events, recipients, failures)
    }

    pub(super) fn plan_kick(
        &self,
        user_id: UserId,
        name: ChannelName,
        targets: Vec<Nickname>,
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
        let mut mutations = Vec::new();
        let mut events = Vec::new();
        let mut failures = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let member = self.nicknames.get(&target);
            let refusal = match member.and_then(|user_id| channel.membership(*user_id)) {
                None => DomainError::NotFound,
                Some(member) if member.effective_role >= actor_role => DomainError::Forbidden,
                Some(Membership { user_id, .. }) => {
                    mutations.push(Mutation::Part {
                        channel_id,
                        user_id,
                    });
                    events.push(DomainEvent::Parted(channel_id, user_id));
                    continue;
                }
            };
            failures.push(TargetFailure::user(index, target, refusal)?);
        }
        if mutations.is_empty() {
            return rejected_plan(failures);
        }
        let recipients = self.channel_recipients(channel_id)?;
        self.command_plan_with_failures(mutations, events, recipients, failures)
    }
}
