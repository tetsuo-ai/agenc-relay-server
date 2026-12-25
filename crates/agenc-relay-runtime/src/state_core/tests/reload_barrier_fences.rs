//! The barrier of an audited reload falls only for the activation, the state and the outcome that
//! it was raised with.
#![forbid(unsafe_code)]

use agenc_relay_storage::{CommitOutcome, StorageError};
use agenc_relay_types::TransactionId;

use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::runtime_config::{
    AuditedReloadResult, AuditedReloadStart, ConfigRevision, PreparedReload, ReloadActivation,
    ReloadCoreRequest, ReloadRejection, RuntimeConfigHandle,
};
use crate::state_core::{CorruptionCause, IndeterminateCause, StateCore};
use crate::test_support::audit::rehash_outcomes;
use crate::test_support::{golden_config, golden_parts, golden_snapshot};

const FOREIGN: ReloadActivation = ReloadActivation {
    revision: ConfigRevision::INITIAL,
    transaction_id: TransactionId::from_bytes([0xEE; 16]),
    changes_live_state: true,
};

/// A fixture holding one provisional audited reload of the message of the day.
pub(super) fn provisional() -> TestResult<(StateCoreFixture, ReloadActivation)> {
    // Distinct bytes per draw, so the two reserved outcomes differ in identity.
    let entropy = (0_u32..4_096)
        .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
        .collect();
    let mut fixture = StateCoreFixture::new(entropy)?;
    let activation = begin_audited_reload(&mut fixture)?;
    Ok((fixture, activation))
}

/// Begins an audited reload of the message of the day, whose outcome is open.
pub(super) fn begin_audited_reload(fixture: &mut StateCoreFixture) -> TestResult<ReloadActivation> {
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let _port = fixture.install_reload_port(handle.clone())?;
    let prepared = PreparedReload::new(
        &handle.load(),
        golden_config()?,
        golden_parts("AgenC", Some("Audited"))?,
    )?;
    let state = fixture.state_mut()?;
    let (reply, mut response) = oneshot::channel();
    let (success, failure) = rehash_outcomes()?;
    let _exit = state.step_reload_request(ReloadCoreRequest::ActivateAudited {
        prepared: Box::new(prepared),
        success_event: Box::new(success),
        failure_event: Box::new(failure),
        reply,
    });
    if state.activate_pending_reload().is_some() {
        return Err("the audited reload ended the core".into());
    }
    let AuditedReloadStart::Provisional(activation) = response.try_recv()? else {
        return Err("the audited reload was not provisional".into());
    };
    Ok(activation)
}

fn commit(state: &mut StateCore, activation: ReloadActivation) -> Option<StateCoreExit> {
    let (reply, _response) = oneshot::channel();
    state.step_reload_request(ReloadCoreRequest::CommitOutcome { activation, reply })
}

#[test]
fn a_committed_reload_outcome_must_match_the_barrier_it_was_reserved_under() -> TestResult {
    let (mut fixture, activation) = provisional()?;
    let state = fixture.state_mut()?;
    let is_apply_failure = |result: Result<(), StateCoreExit>| {
        matches!(
            result,
            Err(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))
        )
    };
    assert!(
        is_apply_failure(
            state.mark_reload_outcome_durable(activation, AuditedReloadResult::Success)
        ),
        "the outcome was never submitted"
    );
    assert!(commit(state, activation).is_none());
    assert!(is_apply_failure(state.mark_reload_outcome_durable(
        FOREIGN,
        AuditedReloadResult::Success
    )));
    assert!(is_apply_failure(state.mark_reload_outcome_durable(
        activation,
        AuditedReloadResult::Failure(ReloadRejection::Busy)
    )));
    assert!(
        state
            .mark_reload_outcome_durable(activation, AuditedReloadResult::Success)
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn a_rejected_success_outcome_falls_back_to_the_reserved_failure_outcome() -> TestResult {
    let (mut fixture, activation) = provisional()?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    assert!(commit(state, activation).is_none());
    // Storage settles the success outcome; the core is told it was rejected.
    let settled = parts.storage.recv().await.ok_or("storage closed")?;
    assert_eq!(settled.transaction_id, activation.transaction_id);
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: activation.transaction_id,
        outcome: CommitOutcome::Rejected(StorageError::LimitExceeded),
    });
    assert_eq!(exit, None);
    let fallback = state
        .context
        .admin_commit
        .as_ref()
        .map(|pending| pending.transaction_id)
        .ok_or("the failure outcome was not submitted")?;
    assert_ne!(fallback, activation.transaction_id);

    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: fallback,
        outcome: CommitOutcome::Rejected(StorageError::LimitExceeded),
    });
    assert_eq!(
        exit,
        Some(StateCoreExit::Indeterminate(
            IndeterminateCause::StorageIndeterminate,
        )),
        "a failure outcome that cannot be recorded is never reported as settled"
    );
    Ok(())
}
