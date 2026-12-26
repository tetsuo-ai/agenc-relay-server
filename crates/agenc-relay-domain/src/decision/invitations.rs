//! Invitations into channels.

use agenc_relay_types::{ChannelInstanceId, InviteId, MonotonicTick, UserId};

use super::joining::validate_guest_join;
use super::masks::effective_mask;
use super::mutation::Mutation;
use super::requests::{ExternalInputs, take_one};
use super::{DomainEvent, MutationPlan, PlanDecision, PlanParts, RecipientSet, TargetFailure};
use crate::model::Invite;
use crate::{
    ChannelNameValue, DomainCommandKind, DomainError, DomainState, NicknameValue, Principal, Role,
    SessionState,
};

/// Lifetime of one channel invite in wall-clock seconds (10 minutes).
pub(crate) const INVITE_LIFETIME_SECONDS: u64 = 600;

/// The invite lifetime in monotonic milliseconds.
pub(super) const INVITE_LIFETIME_MILLIS: u64 = INVITE_LIFETIME_SECONDS * 1_000;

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

impl DomainState {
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

    pub(super) fn plan_invite(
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

    pub(super) fn validate_new_invite_id(&self, invite_id: InviteId) -> Result<(), DomainError> {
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
    pub(super) fn replaced_invites(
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
}
