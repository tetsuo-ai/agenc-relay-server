//! Tests of the decisions about commands.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountRandomId, ControlPolicy, EntryId, MonotonicTick, ServerId, SessionId, TypedMask,
    UtcMillisecond, UtcSecond,
};

use super::accounts::AccountChange;
use super::authority::require_account;
use super::channel_modes::{
    ModeValidationState, apply_role_change, register_channel_roles, resolve_mode_role_subject,
    resulting_role, validate_mode_authority, validate_mode_vector,
};
use super::charges::{RateBucket, is_expensive_query};
use super::invitations::INVITE_LIFETIME_MILLIS;
use super::joining::validate_guest_join;
use super::masks::effective_mask;
use super::requests::{
    EntropyPurpose, ExternalInputRequest, ExternalInputs, message_requests, mode_requests,
    validate_requested_clocks,
};
use super::settings::{resulting_visibility, validate_channel_setting};
use super::*;
use crate::command::MaskList;
use crate::model::{Invite, next_revision};
use crate::{
    AccountCommand, AccountState, ChannelCommand, CommandEnvelope, DisplayNameValue, HistoryPolicy,
    Membership, MessageCommand, MessageKind, MessageText, ModeChange, ModeOperation,
    PersistencePolicy, PresencePolicy, Principal, Role, SessionSeed, SessionState, Visibility,
    VisibilityMode,
};

mod accounts;
mod advertised_scans;
mod authority_fences;
mod authorization;
mod channel_lists;
mod joining;
mod messages;
mod modes;
mod mutations;
mod plans;
mod presence_changes;
mod reach;
mod requests;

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
        account_session_generation: agenc_relay_types::Generation::new(account_generation),
        nickname: NicknameValue::parse(&format!("test{seed}"))?,
        display_name: DisplayNameValue::prepare(&format!("Test {seed}"))?,
        public_cloak: crate::model::test_public_cloak(seed)?,
        created_at_utc: UtcSecond::from_unix_seconds(10),
        revision: Revision::new(1),
    })
}

fn fixture() -> Result<Fixture, DomainError> {
    let owner_account = account_id(1);
    let member_account = account_id(2);
    let owner = session(1, Some(owner_account))?;
    let member = session(2, Some(member_account))?;
    let outsider = session(3, None)?;
    let channel_id = ChannelInstanceId::from_bytes(bytes(20));
    let name = ChannelNameValue::parse("#test")?;
    let mut state = DomainState::at_revision(Revision::new(1));
    state.apply_account(
        AccountState::new(
            owner_account,
            [1; 32],
            agenc_relay_types::Generation::new(1),
            Revision::new(1),
        ),
        Revision::new(1),
    );
    state.apply_account(
        AccountState::new(
            member_account,
            [1; 32],
            agenc_relay_types::Generation::new(1),
            Revision::new(1),
        ),
        Revision::new(1),
    );
    state.apply_session(session(1, Some(owner_account))?, Revision::new(1));
    state.apply_session(session(2, Some(member_account))?, Revision::new(1));
    state.apply_session(session(3, None)?, Revision::new(1));
    let channel = crate::ChannelState::new_ephemeral(
        channel_id,
        name.clone(),
        Principal::Account(owner_account),
        Membership::new(owner.user_id, Some(owner_account), Role::Owner),
        UtcSecond::from_unix_seconds(10),
        Revision::new(1),
    );
    state.apply_join_new(channel, Revision::new(1));
    state.apply_join_existing(
        channel_id,
        Membership::new(member.user_id, Some(member_account), Role::Member),
        None,
        Revision::new(1),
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
