//! Coming into channels and leaving them.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    ChannelInstanceId, InviteId, MonotonicTick, UserId, UtcMillisecond, UtcSecond,
};

use super::masks::{effective_mask, matches_mask_list};
use super::messages::is_target_policy_failure;
use super::mutation::Mutation;
use super::requests::ExternalInputs;
use super::{DomainEvent, PlanDecision, RecipientSet, TargetFailure};
use crate::{
    ChannelNameValue, DomainCommandKind, DomainError, DomainState, Membership, NicknameValue,
    PersistencePolicy, Principal, Role, SessionState, Visibility,
};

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

pub(super) fn validate_guest_join(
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

impl DomainState {
    pub(super) fn plan_join(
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

    pub(super) fn check_join_existing(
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

    pub(super) fn plan_part(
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

    pub(super) fn plan_part_all(&self, user_id: UserId) -> Result<PlanDecision, DomainError> {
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

    pub(super) fn plan_part_ids(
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

    pub(super) fn plan_kick(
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
}
