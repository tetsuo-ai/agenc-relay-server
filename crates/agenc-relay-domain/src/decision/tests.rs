//! Tests of the decisions about commands.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountRandomId, DisplayName, EntryId, MonotonicTick, ServerId, SessionId, UtcMillisecond,
    UtcSecond,
};

use super::charges::RateBucket;
use super::requests::{EntropyPurpose, ExternalInputRequest, ExternalInputs};
use super::*;
use crate::model::Invite;
use crate::{
    AccountCommand, AccountState, CommandEnvelope, Membership, PersistencePolicy, PresencePolicy,
    Principal, Role, SessionSeed, SessionState, Visibility,
};

mod accounts;
mod channel_lists;
mod presence_changes;
mod requests;

fn mutation_of(decision: PlanDecision) -> Result<MutationPlan, DomainError> {
    match decision {
        PlanDecision::Mutation(plan) => Ok(plan),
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
    name: ChannelName,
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
        nickname: Nickname::parse(&format!("test{seed}"))?,
        display_name: DisplayName::prepare(&format!("Test {seed}"))?,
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
    let name = ChannelName::parse("#test")?;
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

fn envelope(
    session: &SessionState,
    revision: Revision,
    command: CanonicalCommand,
) -> CommandEnvelope {
    CommandEnvelope::new(session.session_id, session.user_id, revision, command)
}

fn account_command_plan(
    state: &DomainState,
    session: &SessionState,
    command: AccountCommand,
) -> Result<PlanDecision, DomainError> {
    let authorized = state.authorize(envelope(
        session,
        state.revision,
        CanonicalCommand::account(command),
    ))?;
    state.plan_authorized(authorized, None)
}
