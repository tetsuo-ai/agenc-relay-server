//! The core ends if it cannot tell what is stored, and goes on if storage has refused a change.
#![forbid(unsafe_code)]

use agenc_relay_storage::{CommitOutcome, StorageError};
use agenc_relay_types::TransactionId;

use super::support::{account_plan, first_receipt, observe, submit_audit};
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, IndeterminateCause, StagedOrigin, StateCore};

/// A change that nobody has made.
const FOREIGN: TransactionId = TransactionId::from_bytes([0xEE; 16]);

fn exit_cause(exit: Option<StateCoreExit>) -> Option<IndeterminateCause> {
    match exit {
        Some(StateCoreExit::Indeterminate(cause)) => Some(cause),
        _ => None,
    }
}

/// Gives storage a change of a client.
fn submit_observed_batch(state: &mut StateCore) -> TestResult<TransactionId> {
    let plan = account_plan(&state.context, 7)?;
    let origin = StagedOrigin::silent(ConnectionGeneration::new(1))
        .with_observation(Some(CommandObservation::command()));
    state
        .context
        .stage_durable(plan, FanoutRequest::empty(), Some(origin))
        .map_err(|refused| format!("{refused:?}"))?;
    if !matches!(state.context.submit_batch(), Ok(None)) {
        return Err("batch was not submitted".into());
    }
    Ok(state
        .context
        .pending
        .as_ref()
        .and_then(|batch| batch.transaction_id())
        .ok_or("no transaction in flight")?)
}

#[test]
fn an_answer_that_nobody_waits_for_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let state = fixture.state_mut()?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: FOREIGN,
        outcome: CommitOutcome::Committed(first_receipt(FOREIGN)),
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::UnexpectedCompletion)
    ));
    Ok(())
}

#[test]
fn an_answer_for_another_change_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let _submitted = submit_observed_batch(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: FOREIGN,
        outcome: CommitOutcome::Committed(first_receipt(FOREIGN)),
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::TransactionMismatch)
    ));
    assert_eq!(state.context.domain().revision().get(), 0);
    assert_eq!(observed.rate("client_commands_failed_60s")?, 1);
    Ok(())
}

#[test]
fn an_answer_with_the_receipt_of_another_change_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let transaction_id = submit_observed_batch(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Committed(first_receipt(FOREIGN)),
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::TransactionMismatch)
    ));
    assert_eq!(state.context.domain().revision().get(), 0);
    assert_eq!(observed.rate("client_commands_failed_60s")?, 1);
    Ok(())
}

#[test]
fn a_change_that_may_be_stored_or_not_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let transaction_id = submit_observed_batch(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Indeterminate,
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::StorageIndeterminate)
    ));
    assert_eq!(observed.rate("client_commands_failed_60s")?, 1);
    Ok(())
}

#[test]
fn a_command_that_storage_refuses_is_counted_by_the_reason() -> TestResult {
    for (error, figure) in [
        (StorageError::QueueFull, "client_commands_busy_60s"),
        (StorageError::LimitExceeded, "client_commands_rejected_60s"),
        (StorageError::Unavailable, "client_commands_failed_60s"),
    ] {
        let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
        let observed = observe(fixture.state_mut()?);
        let state = fixture.state_mut()?;
        let transaction_id = submit_observed_batch(state)?;
        let exit = state.step_completion(StorageCompletionMessage {
            transaction_id,
            outcome: CommitOutcome::Rejected(error),
        });
        assert_eq!(exit, None, "{error:?}");
        assert!(!state.context.is_storing(), "{error:?}");
        assert_eq!(state.context.domain().revision().get(), 0, "{error:?}");
        assert_eq!(observed.rate(figure)?, 1, "{error:?}");
        assert_eq!(observed.rate("client_commands_60s")?, 1, "{error:?}");
    }
    Ok(())
}

#[test]
fn an_answer_for_another_change_than_that_of_an_operator_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let (_transaction_id, mut response) = submit_audit(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: FOREIGN,
        outcome: CommitOutcome::Committed(first_receipt(FOREIGN)),
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::TransactionMismatch)
    ));
    assert!(response.try_recv().is_err(), "nobody can tell");
    Ok(())
}

#[test]
fn an_operators_change_with_the_receipt_of_another_one_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let head = state.context.head;
    let (transaction_id, _response) = submit_audit(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Committed(first_receipt(FOREIGN)),
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::TransactionMismatch)
    ));
    assert_eq!(state.context.head, head);
    Ok(())
}

#[test]
fn an_operator_hears_that_storage_has_refused_the_change() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let (transaction_id, mut response) = submit_audit(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Rejected(StorageError::LimitExceeded),
    });
    assert_eq!(exit, None);
    assert_eq!(
        response.try_recv()?,
        Err(AdminCoreFailure::StorageUnavailable)
    );
    assert!(state.context.admin_commit.is_none());
    Ok(())
}

#[test]
fn an_operators_change_that_may_be_stored_or_not_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let (transaction_id, _response) = submit_audit(state)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Indeterminate,
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::StorageIndeterminate)
    ));
    Ok(())
}
