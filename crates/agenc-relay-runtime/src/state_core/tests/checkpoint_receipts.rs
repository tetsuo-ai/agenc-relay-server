//! The answer to an integrity checkpoint advances the head only when it proves the exact successor
//! of the committed head.
#![forbid(unsafe_code)]

use agenc_relay_crypto::StorageDigest;
use agenc_relay_storage::{CheckpointOutcome, CheckpointReceipt, StorageError};

use super::support::{account_plan, observe};
use super::*;
use crate::bridge::{StorageCheckpointCompletionMessage, StorageCheckpointId};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{IndeterminateCause, StateCore};

const CHECKPOINT: StorageCheckpointId = StorageCheckpointId::new(77);

/// Gives the core this answer to a checkpoint that it has asked for.
fn complete(state: &mut StateCore, outcome: CheckpointOutcome) -> Option<StateCoreExit> {
    state.checkpoint_pending = Some(CHECKPOINT);
    let exit = state.step_checkpoint_completion(StorageCheckpointCompletionMessage {
        checkpoint_id: CHECKPOINT,
        outcome,
    });
    assert_eq!(state.checkpoint_pending, None);
    exit
}

/// The receipt storage would issue for the very next checkpoint of `state`.
fn successor_receipt(state: &StateCore) -> TestResult<CheckpointReceipt> {
    let head = state.context.head;
    Ok(CheckpointReceipt {
        cut_manifest_sequence: 3,
        installation_manifest_sequence: 4,
        storage_commit_sequence: head
            .storage_commit_sequence
            .checked_add(1)
            .ok_or("commit sequence")?,
        state_generation: head.state_generation,
        logical_database_bytes: head.logical_database_bytes,
        backup_stream_bytes: head.backup_stream_bytes,
        rollback_guard_hash: StorageDigest::from_bytes([5; 32]),
    })
}

const fn ends_with(cause: IndeterminateCause) -> Option<StateCoreExit> {
    Some(StateCoreExit::Indeterminate(cause))
}

#[test]
fn an_answer_that_nobody_waits_for_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let answer = || StorageCheckpointCompletionMessage {
        checkpoint_id: CHECKPOINT,
        outcome: CheckpointOutcome::NotNeeded,
    };
    assert_eq!(
        state.step_checkpoint_completion(answer()),
        ends_with(IndeterminateCause::UnexpectedCompletion)
    );
    state.checkpoint_pending = Some(StorageCheckpointId::new(78));
    assert_eq!(
        state.step_checkpoint_completion(answer()),
        ends_with(IndeterminateCause::TransactionMismatch),
        "it is the answer to another request"
    );
    Ok(())
}

#[test]
fn an_unneeded_checkpoint_changes_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let head = state.context.head;
    assert_eq!(complete(state, CheckpointOutcome::NotNeeded), None);
    assert_eq!(state.context.head, head);
    Ok(())
}

#[test]
fn an_installed_successor_receipt_advances_the_head() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let mut receipt = successor_receipt(state)?;
    receipt.logical_database_bytes += 1;
    receipt.backup_stream_bytes += 2;
    assert_eq!(complete(state, CheckpointOutcome::Installed(receipt)), None);
    let head = state.context.head;
    assert_eq!(
        head.storage_commit_sequence,
        receipt.storage_commit_sequence
    );
    assert_eq!(head.logical_database_bytes, receipt.logical_database_bytes);
    assert_eq!(head.backup_stream_bytes, receipt.backup_stream_bytes);
    Ok(())
}

/// The checkpoint is what makes room again.
#[test]
fn a_checkpoint_is_accepted_above_the_limits_of_the_storage() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let receipt = successor_receipt(state)?;
    state.context.ceilings.database_max_bytes = receipt.logical_database_bytes - 1;
    state.context.ceilings.backup_max_bytes = receipt.backup_stream_bytes - 1;
    assert_eq!(complete(state, CheckpointOutcome::Installed(receipt)), None);
    assert_eq!(
        state.context.head.storage_commit_sequence,
        receipt.storage_commit_sequence
    );
    Ok(())
}

fn forged_receipts(state: &StateCore) -> TestResult<Vec<(&'static str, CheckpointReceipt)>> {
    let good = successor_receipt(state)?;
    Ok(vec![
        (
            "commit sequence",
            CheckpointReceipt {
                storage_commit_sequence: good.storage_commit_sequence + 1,
                ..good
            },
        ),
        (
            "state generation",
            CheckpointReceipt {
                state_generation: good.state_generation + 1,
                ..good
            },
        ),
        (
            "cut after installation",
            CheckpointReceipt {
                cut_manifest_sequence: good.installation_manifest_sequence + 1,
                ..good
            },
        ),
    ])
}

#[test]
fn a_receipt_that_is_not_the_exact_successor_never_moves_the_head() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let head = state.context.head;
    for (field, receipt) in forged_receipts(state)? {
        let exit = complete(state, CheckpointOutcome::Installed(receipt));
        assert_eq!(
            exit,
            ends_with(IndeterminateCause::TransactionMismatch),
            "{field}"
        );
        assert_eq!(state.context.head, head, "{field}");
    }
    Ok(())
}

#[test]
fn a_commit_sequence_at_its_ceiling_cannot_accept_any_checkpoint_receipt() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let receipt = successor_receipt(state)?;
    state.context.head.storage_commit_sequence = u64::MAX;
    assert_eq!(
        complete(state, CheckpointOutcome::Installed(receipt)),
        ends_with(IndeterminateCause::TransactionMismatch)
    );
    assert_eq!(state.context.head.storage_commit_sequence, u64::MAX);
    Ok(())
}

#[test]
fn an_installation_without_a_known_end_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    assert_eq!(
        complete(state, CheckpointOutcome::Indeterminate),
        ends_with(IndeterminateCause::StorageIndeterminate)
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_checkpoint_is_logged_with_its_cause() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let head = state.context.head;
    let causes = [
        (StorageError::StaleState, "storage_damaged"),
        (StorageError::AuthenticationFailed, "storage_damaged"),
        (StorageError::InvalidEncoding, "storage_damaged"),
        (StorageError::UnsupportedVersion, "storage_damaged"),
        (StorageError::LimitExceeded, "limit_exceeded"),
        (StorageError::DatabaseRejected, "storage_unavailable"),
    ];
    for (error, _) in causes {
        assert_eq!(complete(state, CheckpointOutcome::Rejected(error)), None);
    }
    assert_eq!(state.context.head, head);
    drop(fixture);
    let lines = observed.log().await;
    assert_eq!(lines.len(), causes.len(), "{lines:?}");
    for (line, (error, cause)) in lines.iter().zip(causes) {
        assert!(
            line.contains("event=integrity_checkpoint_refused")
                && line.contains("severity=error")
                && line.contains(&format!("error={cause}")),
            "{error:?}: {line}"
        );
    }
    Ok(())
}

/// The end of a connection can stage a batch at any time.
#[test]
fn a_batch_that_is_staged_during_a_checkpoint_goes_to_storage_afterwards() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.checkpoint_pending = Some(CHECKPOINT);
    let plan = account_plan(&state.context, 7)?;
    let staged = state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    assert!(!state.has_batch_to_submit());
    assert_eq!(complete(state, CheckpointOutcome::NotNeeded), None);
    assert!(state.has_batch_to_submit());
    Ok(())
}
