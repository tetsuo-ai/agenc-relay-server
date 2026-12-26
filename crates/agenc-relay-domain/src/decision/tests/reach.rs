//! Planner outcomes reached only by suspended peers, channel ceilings,
//! duplicate mask adds, corrupted role state and direct helper calls.
#![forbid(unsafe_code)]

use super::*;
use crate::model::{
    MAX_CHANNELS_PER_SESSION, MAX_INVITES_NETWORK_WIDE, MAX_MEMBERS_PER_CHANNEL,
    MAX_SESSIONS_PER_ACCOUNT, OperationalLimitValues,
};
use crate::{ChannelTarget, MaskList, ModeChange, OperationalLimits, PlanDecision};
use agenc_relay_types::{TypedMask, UtcMillisecond};

fn plan_for(
    state: &DomainState,
    actor: &SessionState,
    command: CanonicalCommand,
    inputs: Option<ExternalInputs>,
) -> Result<PlanDecision, DomainError> {
    let authorized = state
        .authorize(envelope(actor, state.revision, command))
        .map_err(|failure| failure.error())?;
    state.plan_authorized(authorized, inputs)
}

fn describe(outcome: Result<PlanDecision, DomainError>) -> String {
    match outcome {
        Ok(PlanDecision::Mutation(_)) => "mutation".to_owned(),
        Ok(PlanDecision::NeedsExternal(requests)) => format!("external:{}", requests.len()),
        Ok(PlanDecision::Query(_)) => "query".to_owned(),
        Ok(PlanDecision::Rejected(rejected)) => {
            format!(
                "rejected:{:?}",
                rejected
                    .failures
                    .iter()
                    .map(TargetFailure::error)
                    .collect::<Vec<_>>()
            )
        }
        Err(error) => format!("err:{error:?}"),
    }
}

fn join_inputs(seeds: &[u8]) -> ExternalInputs {
    ExternalInputs {
        utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
        monotonic_now: Some(MonotonicTick::from_ticks(20)),
        channel_ids: seeds
            .iter()
            .map(|seed| ChannelInstanceId::from_bytes(bytes(*seed)))
            .collect(),
        ..ExternalInputs::default()
    }
}

#[test]
fn a_session_behind_a_suspended_peer_cannot_plan() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    fixture
        .state
        .suspend_federation_peer(ServerId::from_bytes(bytes(240)));
    let join = CanonicalCommand::join(vec![ChannelTarget::new(
        ChannelNameValue::parse("#elsewhere")?,
        false,
    )])?;
    assert_eq!(
        plan_for(&fixture.state, &fixture.outsider, join, None).err(),
        Some(DomainError::ServerBusy)
    );
    Ok(())
}

/// Lets the network have this many channels.
fn admit_channels(fixture: &mut Fixture, channels: usize) -> Result<(), DomainError> {
    let limits = OperationalLimits::new(OperationalLimitValues {
        sessions_per_account: MAX_SESSIONS_PER_ACCOUNT,
        channels_per_session: MAX_CHANNELS_PER_SESSION,
        members_per_channel: MAX_MEMBERS_PER_CHANNEL,
        channels,
        invites_per_channel: crate::model::MAX_INVITES_PER_CHANNEL,
        invites_per_principal: crate::model::MAX_INVITES_PER_PRINCIPAL,
        invites_global: MAX_INVITES_NETWORK_WIDE,
        contacts_per_account: crate::model::MAX_CONTACTS_PER_ACCOUNT,
    })?;
    fixture.state.set_operational_limits(limits);
    Ok(())
}

#[test]
fn a_join_creating_a_channel_beyond_the_ceiling_of_the_network_is_refused()
-> Result<(), DomainError> {
    let mut fixture = fixture()?;
    admit_channels(&mut fixture, 1)?;
    let join = CanonicalCommand::join(vec![ChannelTarget::new(
        ChannelNameValue::parse("#second")?,
        false,
    )])?;
    assert_eq!(
        describe(plan_for(
            &fixture.state,
            &fixture.outsider,
            join,
            Some(join_inputs(&[31]))
        )),
        "rejected:[LimitExceeded]"
    );
    Ok(())
}

#[test]
fn a_join_creating_two_channels_gets_only_the_one_for_which_there_is_room()
-> Result<(), DomainError> {
    let mut fixture = fixture()?;
    admit_channels(&mut fixture, 2)?;
    let targets = ["#second", "#third"].map(ChannelNameValue::parse);
    let targets = targets.into_iter().collect::<Result<Vec<_>, _>>()?;
    let targets = targets
        .into_iter()
        .map(|name| ChannelTarget::new(name, false));
    let join = CanonicalCommand::join(targets.collect())?;
    let inputs = Some(join_inputs(&[31, 32]));
    let PlanDecision::Mutation(plan) = plan_for(&fixture.state, &fixture.outsider, join, inputs)?
    else {
        return Err(DomainError::InvariantViolation);
    };
    let failures = plan.failures().iter().map(TargetFailure::error);
    assert_eq!(failures.collect::<Vec<_>>(), [DomainError::LimitExceeded]);
    Ok(())
}

#[test]
fn a_membership_disagreeing_with_its_session_is_an_invariant_violation() -> Result<(), DomainError>
{
    let mut fixture = fixture()?;
    let nickname = fixture.member.nickname().clone();
    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::NotFound)?;
    let membership = channel
        .memberships
        .get_mut(&fixture.member.user_id)
        .ok_or(DomainError::NotFound)?;
    membership.account_id = Some(account_id(77));
    let channel = fixture
        .state
        .channels
        .get(&fixture.channel_id)
        .ok_or(DomainError::NotFound)?;
    assert_eq!(
        resolve_mode_role_subject(&fixture.state, channel, &nickname).err(),
        Some(DomainError::InvariantViolation)
    );
    Ok(())
}

#[test]
fn a_registered_member_with_a_session_role_or_ungranted_role_is_an_invariant_violation()
-> Result<(), DomainError> {
    for (session_role, effective_role) in
        [(Role::Operator, Role::Member), (Role::Member, Role::Voice)]
    {
        let mut fixture = fixture()?;
        let nickname = fixture.member.nickname().clone();
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::NotFound)?;
        register_channel_roles(channel);
        let membership = channel
            .memberships
            .get_mut(&fixture.member.user_id)
            .ok_or(DomainError::NotFound)?;
        membership.session_role = session_role;
        membership.effective_role = effective_role;
        let channel = fixture
            .state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::NotFound)?;
        assert_eq!(
            resolve_mode_role_subject(&fixture.state, channel, &nickname).err(),
            Some(DomainError::InvariantViolation)
        );
    }
    Ok(())
}

#[test]
fn join_requests_without_targets_request_nothing() -> Result<(), DomainError> {
    let fixture = fixture()?;
    let mut requests = Vec::new();
    fixture.state.join_requests(&[], &mut requests)?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn a_mode_vector_may_not_carry_more_entry_ids_than_its_mask_additions() -> Result<(), DomainError> {
    let fixture = fixture()?;
    let channel = fixture
        .state
        .channels
        .get(&fixture.channel_id)
        .ok_or(DomainError::NotFound)?;
    let changes = vec![ModeChange::AddMask {
        list: MaskList::Ban,
        mask: TypedMask::parse("$n:troll")?,
    }];
    let surplus = [
        EntryId::from_bytes(bytes(90)),
        EntryId::from_bytes(bytes(91)),
    ];
    assert_eq!(
        validate_mode_vector(
            &fixture.state,
            channel,
            fixture.owner.user_id,
            &changes,
            &surplus
        )
        .err(),
        Some(DomainError::ExternalInputMismatch)
    );
    let exact = [EntryId::from_bytes(bytes(90))];
    assert!(
        validate_mode_vector(
            &fixture.state,
            channel,
            fixture.owner.user_id,
            &changes,
            &exact
        )
        .is_ok()
    );
    Ok(())
}
