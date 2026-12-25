//! What a command needs besides the state before it can be planned.

use agenc_relay_domain::{EntropyPurpose, ExternalInputRequest, ExternalInputs};

use super::super::plan::{crypto_requests, push_entropy, satisfy_external, satisfy_one};
use super::support::{SECRET, locked_channel, plan, typed};
use super::*;
use crate::test_support::{StateCoreFixture, TestResult, bound, seed_account, seed_session};

fn entropy(purpose: EntropyPurpose, bytes: u8) -> ExternalInputRequest {
    ExternalInputRequest::Entropy {
        request_sequence: 0,
        purpose,
        bytes,
    }
}

#[test]
fn only_the_work_on_keys_is_for_the_workers() -> TestResult {
    let requests = [
        ExternalInputRequest::UtcNow {
            request_sequence: 0,
        },
        ExternalInputRequest::MonotonicNow {
            request_sequence: 1,
        },
        entropy(EntropyPurpose::Invite, 16),
        ExternalInputRequest::ChannelKeyVerification {
            request_sequence: 3,
            target_index: 0,
        },
        ExternalInputRequest::ChannelKeyConstruction {
            request_sequence: 4,
            change_index: 0,
        },
    ];
    assert_eq!(crypto_requests(&requests)?.len(), 2);
    assert!(crypto_requests(&requests[..3])?.is_empty());
    Ok(())
}

#[test]
fn random_numbers_become_what_they_were_asked_for() -> TestResult {
    let mut inputs = ExternalInputs::default();
    for purpose in [
        EntropyPurpose::ChannelInstance(0),
        EntropyPurpose::Message(1),
        EntropyPurpose::Invite,
        EntropyPurpose::MaskEntry(2),
    ] {
        push_entropy(&mut inputs, purpose, [9; 16])?;
    }
    assert_eq!(inputs.channel_ids.len(), 1);
    assert_eq!(inputs.message_ids.len(), 1);
    assert_eq!(inputs.invite_ids.len(), 1);
    assert_eq!(inputs.entry_ids.len(), 1);
    Ok(())
}

#[tokio::test]
async fn external_entropy_is_refused_at_any_other_width_or_when_exhausted() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 8])?;
    let context = fixture.context_mut()?;
    let mut inputs = ExternalInputs::default();
    let narrow = entropy(EntropyPurpose::Invite, 8);
    assert_eq!(
        satisfy_one(context, &mut inputs, narrow).err(),
        Some(RuntimeError::InvalidValue)
    );
    let exhausted = entropy(EntropyPurpose::Invite, 16);
    assert_eq!(
        satisfy_external(context, &[exhausted]).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert!(inputs.invite_ids.is_empty());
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
        SessionCommandError::Public {
            error: DomainError::Forbidden,
            silent: false,
        }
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
    let (planned, message) = plan(context, joiner, &line)?;
    let PlannedCommand::Crypto(plan) = planned else {
        return Err("the key is not compared".into());
    };
    assert_eq!(plan.requests.len(), 1);

    let (kind, _) = typed(&line)?;
    let command = TypedCommand {
        kind,
        message: &message,
    };
    let command = command.convert(context)?;
    let without_text = plan_session_command(context, joiner, command, None, Metered::No);
    assert!(matches!(
        without_text,
        Err(SessionCommandError::Internal(RuntimeError::InvalidValue))
    ));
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
