//! A storage receipt that does not answer the one transaction in flight ends
//! the core instead of being applied.
#![forbid(unsafe_code)]

use agenc_relay_storage::{CommitOutcome, StorageError};
use agenc_relay_types::TransactionId;

use super::support::{account_plan, first_receipt, observe, submit_audit};
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, IndeterminateCause, StagedOrigin, StateCore};

const FOREIGN: TransactionId = TransactionId::from_bytes([0xEE; 16]);

fn exit_cause(exit: Option<StateCoreExit>) -> Option<IndeterminateCause> {
    match exit {
        Some(StateCoreExit::Indeterminate(cause)) => Some(cause),
        _ => None,
    }
}

/// Stages one observed account creation and hands it to storage.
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
fn a_commit_receipt_with_nothing_in_flight_is_an_unexpected_completion() -> TestResult {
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
fn a_receipt_for_a_foreign_transaction_is_a_mismatch_observed_as_an_error() -> TestResult {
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
fn a_committed_receipt_naming_another_transaction_is_never_applied() -> TestResult {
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
fn an_indeterminate_commit_ends_the_core_and_observes_the_command_as_an_error() -> TestResult {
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
fn a_rejected_batch_observes_its_command_by_the_storage_error_class() -> TestResult {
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
fn an_admin_receipt_nobody_waits_for_is_an_unexpected_completion() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let exit = state.step_admin_completion(StorageCompletionMessage {
        transaction_id: FOREIGN,
        outcome: CommitOutcome::Indeterminate,
    });
    assert!(matches!(
        exit_cause(exit),
        Some(IndeterminateCause::UnexpectedCompletion)
    ));
    Ok(())
}

#[test]
fn an_admin_receipt_for_a_foreign_transaction_is_a_mismatch() -> TestResult {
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
    assert!(
        response.try_recv().is_err(),
        "the operator is never told it committed"
    );
    Ok(())
}

#[test]
fn an_admin_commit_receipt_naming_another_transaction_is_never_applied() -> TestResult {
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
fn a_rejected_admin_commit_tells_the_operator_storage_is_unavailable() -> TestResult {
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
fn an_indeterminate_admin_commit_ends_the_core() -> TestResult {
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
