//! What the log says about the changes that the storage takes and refuses, and about reads that fail.
#![forbid(unsafe_code)]

use agenc_relay_storage::{CommitOutcome, FilesystemCause, StorageError};

use super::support::{account_plan, observe, run_parts, submit_audit};
use super::*;
use crate::bridge::{StorageCompletionMessage, StorageReadCompletionMessage, StorageReadId};
use crate::state_core::StateCore;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{Observed, varied_entropy};

const DISK_FULL: StorageError =
    StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);

/// The lines about the storage: the event, its error and its count.
async fn storage_lines(observed: Observed) -> Vec<String> {
    let lines = observed.log().await;
    let about_storage = lines
        .iter()
        .filter(|line| line.starts_with("event=storage_"));
    about_storage
        .map(|line| {
            let fields = line.split(' ').filter(|field| {
                ["event=", "error=", "count="]
                    .iter()
                    .any(|name| field.starts_with(name))
            });
            fields.collect::<Vec<_>>().join(" ")
        })
        .collect()
}

/// Has a new account wait for the storage.
fn stage(state: &mut StateCore) -> TestResult {
    let plan = account_plan(&state.context, 7)?;
    let staged = state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None);
    staged
        .map(|_| ())
        .map_err(|refused| format!("{refused:?}").into())
}

/// The storage has got the staged change, and this is its answer.
fn refuse(state: &mut StateCore, error: StorageError) -> TestResult {
    let transaction_id = match &state.context.admin_commit {
        Some(commit) => Some(commit.transaction_id),
        None => state
            .context
            .pending
            .as_ref()
            .and_then(|batch| batch.transaction_id()),
    };
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id: transaction_id.ok_or("nothing is with the storage")?,
        outcome: CommitOutcome::Rejected(error),
    });
    assert_eq!(exit, None);
    Ok(())
}

#[tokio::test]
async fn the_log_says_why_nothing_is_stored_and_when_that_is_over() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let room = state.context.ceilings;
    state.fill_fixture_database();
    stage(state)?;
    state.submit_fixture_batch()?;
    // The same a minute later.
    let later = state.context.now().get() + 60_000;
    state.context.set_monotonic_for_test(later);
    stage(state)?;
    state.submit_fixture_batch()?;

    state.context.ceilings = room;
    stage(state)?;
    fixture.commit_staged_batch().await?;
    drop(fixture);
    let lines = storage_lines(observed).await;
    assert_eq!(
        lines[..3],
        [
            "event=storage_refused error=limit_exceeded count=le_1",
            "event=storage_refused error=limit_exceeded count=le_1",
            "event=storage_resumed",
        ]
    );
    assert!(
        lines[3].starts_with("event=storage_batch count="),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 4, "{lines:?}");
    Ok(())
}

/// Nothing is stored before the storage has said so.
#[tokio::test]
async fn a_change_that_the_storage_has_got_and_refused_is_not_called_stored() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    stage(state)?;
    state.submit_fixture_batch()?;
    refuse(state, DISK_FULL)?;
    let later = state.context.now().get() + 60_000;
    state.context.set_monotonic_for_test(later);
    let (_, mut answer) = submit_audit(state)?;
    refuse(state, DISK_FULL)?;
    assert_eq!(
        answer.try_recv()?,
        Err(AdminCoreFailure::StorageUnavailable)
    );
    drop(fixture);
    assert_eq!(
        storage_lines(observed).await,
        ["event=storage_refused error=filesystem_insufficient_capacity count=le_1"; 2]
    );
    Ok(())
}

/// Without room every change is refused, so a line for each would fill the log.
#[tokio::test]
async fn refused_changes_have_one_line_a_minute() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let start = state.context.now().get();
    for seconds in [0, 1, 2, 59, 60, 61, 119, 125] {
        state
            .context
            .set_monotonic_for_test(start + seconds * 1_000);
        state.context.change_refused(DISK_FULL);
    }
    drop(fixture);
    let line = |count: &str| {
        format!("event=storage_refused error=filesystem_insufficient_capacity count={count}")
    };
    // At 0, 60 and 125 seconds. The second line stands for four changes, the third for three.
    assert_eq!(
        storage_lines(observed).await,
        [line("le_1"), line("le_10"), line("le_10")]
    );
    Ok(())
}

/// A database that is nearly full takes small changes and refuses large ones.
#[tokio::test]
async fn a_storage_that_refuses_now_and_then_does_not_fill_the_log() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let start = state.context.now().get();
    for seconds in [0, 1, 2, 60] {
        state
            .context
            .set_monotonic_for_test(start + seconds * 1_000);
        state.context.change_refused(StorageError::LimitExceeded);
        state.context.head_stored(state.context.head);
    }
    drop(fixture);
    let mut lines = storage_lines(observed).await;
    lines.retain(|line| !line.starts_with("event=storage_batch"));
    // The second line stands for three changes.
    assert_eq!(
        lines,
        [
            "event=storage_refused error=limit_exceeded count=le_1",
            "event=storage_resumed",
            "event=storage_refused error=limit_exceeded count=le_10",
            "event=storage_resumed",
        ]
    );
    Ok(())
}

/// What the storage answers if it cannot read a page.
fn failed_read() -> StorageReadCompletionMessage {
    StorageReadCompletionMessage {
        read_id: StorageReadId::new(1),
        result: Err(StorageError::InvalidEncoding),
    }
}

/// Whoever wants something from a lost page asks for it again and again.
#[tokio::test]
async fn failed_reads_have_one_line_a_minute() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    fixture.occupy_storage()?;
    let read = fixture.next_storage_read().await?;
    assert!(read.result.is_ok());
    let context = fixture.context_mut()?;
    let start = context.now().get();
    context.change_refused(DISK_FULL);
    for seconds in [0, 1, 59, 60, 61] {
        context.set_monotonic_for_test(start + seconds * 1_000);
        context.storage_result_taken(&failed_read());
    }
    drop(fixture);
    // At 0 and 60 seconds.
    assert_eq!(
        storage_lines(observed).await,
        [
            "event=storage_refused error=filesystem_insufficient_capacity count=le_1",
            "event=storage_read_failed error=storage_damaged count=le_1",
            "event=storage_read_failed error=storage_damaged count=le_10",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_running_relay_reports_a_failed_read() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let mut parts = fixture.take_run_parts()?;
    let (storage, results) = mpsc::channel(1);
    parts.storage_reads = results;
    let (_exit, _inbox, state) = run_parts(parts, |controls| async move {
        storage.send(failed_read()).await?;
        // The loop has taken the first one when there is room for another one.
        let _room = storage.reserve().await?;
        controls.token.cancel();
        Ok(controls.inbox)
    })
    .await?;
    drop(state);
    assert_eq!(
        storage_lines(observed).await,
        ["event=storage_read_failed error=storage_damaged count=le_1"]
    );
    Ok(())
}

/// A batch that only deletes something has no size.
#[tokio::test]
async fn a_stored_batch_is_as_large_as_the_growth_of_the_database() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let mut head = state.context.head;
    head.logical_database_bytes += 1_000_000;
    state.context.head_stored(head);
    head.logical_database_bytes += 50;
    state.context.head_stored(head);
    head.logical_database_bytes -= 500_000;
    state.context.head_stored(head);
    drop(fixture);
    assert_eq!(
        storage_lines(observed).await,
        ["gt_100k", "le_100", "le_1"].map(|count| format!("event=storage_batch count={count}"))
    );
    Ok(())
}
