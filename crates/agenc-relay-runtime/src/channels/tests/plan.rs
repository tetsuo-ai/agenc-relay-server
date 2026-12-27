//! What a command needs besides the state before it can be planned.

use agenc_relay_domain::{EntropyPurpose, ExternalInputRequest};

use super::super::plan::{crypto_requests, satisfy_external};
use super::support::{SECRET, locked_channel, plan};
use super::*;
use crate::test_support::{StateCoreFixture, TestResult, bound, seed_account, seed_session};

const PURPOSES: [EntropyPurpose; 4] = [
    EntropyPurpose::ChannelInstance,
    EntropyPurpose::Message,
    EntropyPurpose::Invite,
    EntropyPurpose::MaskEntry,
];

#[test]
fn only_the_work_on_keys_is_for_the_workers() {
    let about_keys = [
        ExternalInputRequest::ChannelKeyVerification(0),
        ExternalInputRequest::ChannelKeyConstruction(1),
    ];
    let mut requests = vec![
        ExternalInputRequest::UtcNow,
        ExternalInputRequest::MonotonicNow,
        ExternalInputRequest::Entropy(EntropyPurpose::Invite),
    ];
    assert_eq!(crypto_requests(&requests), []);
    requests.extend(about_keys);
    assert_eq!(crypto_requests(&requests), about_keys);
}

#[tokio::test]
async fn random_numbers_become_what_they_were_asked_for() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 64])?;
    let context = fixture.context_mut()?;
    for (place, purpose) in PURPOSES.into_iter().enumerate() {
        let inputs = satisfy_external(context, &[ExternalInputRequest::Entropy(purpose)]);
        let inputs = inputs.map_err(|_| "there are random numbers")?;
        let counts = [
            inputs.channel_ids.len(),
            inputs.message_ids.len(),
            inputs.invite_ids.len(),
            inputs.entry_ids.len(),
        ];
        let expected = [0, 1, 2, 3].map(|other| usize::from(other == place));
        assert_eq!(counts, expected, "{purpose:?}");
    }
    let without = satisfy_external(context, &[ExternalInputRequest::Entropy(PURPOSES[0])]);
    assert_eq!(without.err(), Some(RuntimeError::InvalidValue));
    Ok(())
}

#[test]
fn a_fault_of_the_relay_is_not_told_as_a_refusal() {
    for error in [
        DomainError::ExternalInputMismatch,
        DomainError::InvariantViolation,
    ] {
        assert!(matches!(
            domain_plan_error(error),
            SessionCommandError::Internal(RuntimeError::InvalidValue)
        ));
    }
    assert!(matches!(
        domain_plan_error(DomainError::Forbidden),
        SessionCommandError::Public(DomainError::Forbidden)
    ));
}

#[tokio::test]
async fn a_join_with_a_key_waits_for_one_comparison() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let _owner = locked_channel(context)?;
    let account = seed_account(context, 51, 1)?;
    let joiner = bound(seed_session(context, 52, "Joiner", Some(account))?);
    let line = format!("JOIN #locked {SECRET}");
    let (planned, _) = plan(context, joiner, &line)?;
    let PlannedCommand::Crypto(plan) = planned else {
        return Err("the key is not compared".into());
    };
    assert_eq!(plan.requests.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_new_channel_is_planned_at_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 51, 1)?;
    let creator = bound(seed_session(context, 52, "Creator", Some(account))?);
    assert!(matches!(
        plan(context, creator, "JOIN #locked")?.0,
        PlannedCommand::Ready(PlanDecision::Mutation(_))
    ));
    Ok(())
}
