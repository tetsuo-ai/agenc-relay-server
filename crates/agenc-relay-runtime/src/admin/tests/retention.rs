//! The events that are too old go, and a checkpoint takes their place.
#![forbid(unsafe_code)]

use std::iter::repeat_n;
use std::time::Duration;

use agenc_relay_admin::AdminAuditPhase::{Intent, Observed, OutcomeFailure, OutcomeSuccess};
use agenc_relay_admin::{AdminAuditCheckpoint, AdminAuditCheckpointTbs};
use agenc_relay_storage::StorageError;

use super::super::owner::{after_checkpoint, after_failure};
use super::super::*;
use super::running::Running;
use super::support::{NOW, Relay, TestResult, soon};
use super::tap::Step;
use crate::state_core::admin::AdminCoreFailure;
use crate::test_support::audit::{audit_key, relay};

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// For so long the usual configuration keeps the events.
const KEPT: u64 = 30 * DAY;

/// Lets this time pass. The result is what the owner has asked for meanwhile.
async fn after(seconds: u64, running: &Running) -> TestResult<Vec<Step>> {
    tokio::time::pause();
    // A timer goes off with the next full millisecond.
    tokio::time::advance(Duration::from_secs(seconds) + Duration::from_millis(1)).await;
    tokio::time::resume();
    asked(running).await
}

/// What the owner has asked for. When it is time to look for old events, it does so before it
/// lets anybody in.
async fn asked(running: &Running) -> TestResult<Vec<Step>> {
    running.operator().await?;
    Ok(running.tap.steps())
}

#[tokio::test]
async fn a_start_deletes_what_is_too_old() -> TestResult {
    let mut relay = Relay::with_history([NOW, NOW, NOW + DAY])?;
    relay.clock.set(NOW + KEPT + 1);
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    assert_eq!(running.tap.steps(), [Step::Checkpoint]);
    let answer = operator.ask("AUDIT EXPORT 0 100").await?;
    let last = "NOTE AUDIT OK :1 checkpoints, 2 events".to_owned();
    assert_eq!(answer.last(), Some(&last));
    running.stop().await?;

    let running = relay.restart()?;
    let mut operator = running.operator().await?;
    let answer = operator.ask("AUDIT EXPORT 0 100").await?;
    let last = "NOTE AUDIT OK :1 checkpoints, 3 events".to_owned();
    assert_eq!(answer.last(), Some(&last));
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn the_owner_looks_every_hour_and_deletes_once_a_day() -> TestResult {
    let mut relay = Relay::with_history([NOW, NOW + MINUTE])?;
    let start = NOW + KEPT;
    relay.clock.set(start);
    let running = relay.start()?;
    assert_eq!(asked(&running).await?, []);

    relay.wait_until(start + 1)?;
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    assert_eq!(after(10 * MINUTE, &running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?.len(), 1);
    // Now the second event is too old as well.
    relay.wait_until(start + DAY)?;
    assert_eq!(after(HOUR, &running).await?, []);
    relay.wait_until(start + DAY + 1)?;
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    assert_eq!(after(10 * MINUTE, &running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?, []);
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn nothing_goes_without_a_clock() -> TestResult {
    let mut relay = Relay::with_history([NOW])?;
    let running = relay.start()?;
    assert_eq!(asked(&running).await?, []);
    relay.wait_until(NOW + KEPT + 1)?;
    relay.clock.set(0);
    assert_eq!(after(HOUR, &running).await?, []);
    relay.clock.set(NOW + KEPT + 1);
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    assert_eq!(after(10 * MINUTE, &running).await?, [Step::Checkpoint]);
    running.stop().await?;
    Ok(())
}

/// The clock says that a month has passed, but the relay has run for less than that.
#[tokio::test]
async fn nothing_goes_when_the_clock_has_jumped() -> TestResult {
    let mut relay = Relay::with_history([NOW])?;
    let running = relay.start()?;
    assert_eq!(asked(&running).await?, []);
    relay.clock.set(NOW + KEPT + 1);
    assert_eq!(after(HOUR, &running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?.len(), 1);
    let log = running.stop().await?.log().await;
    assert_eq!(refusals(&log), 0, "{log:?}");
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_that_is_not_stored_changes_nothing() -> TestResult {
    let mut relay = Relay::with_history([NOW])?;
    relay.clock.set(NOW + KEPT + 1);
    let running = relay.start()?;
    running
        .tap
        .refuse(Step::Checkpoint, AdminCoreFailure::StorageUnavailable);
    assert_eq!(asked(&running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?.len(), 1);
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    assert_eq!(after(10 * MINUTE, &running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?, []);
    let log = running.stop().await?.log().await;
    assert_eq!(refusals(&log), 1, "{log:?}");
    Ok(())
}

/// How often the log says that a checkpoint was refused.
fn refusals(log: &[String]) -> usize {
    let refused = |line: &&String| {
        line.contains("event=audit_checkpoint_refused")
            && line.contains("severity=error")
            && line.contains("error=storage_unavailable")
    };
    log.iter().filter(refused).count()
}

#[tokio::test]
async fn a_checkpoint_that_has_to_wait_is_not_logged() -> TestResult {
    for failure in [AdminCoreFailure::Busy, AdminCoreFailure::Quiescing] {
        let mut relay = Relay::with_history([NOW])?;
        relay.clock.set(NOW + KEPT + 1);
        let running = relay.start()?;
        running.tap.refuse(Step::Checkpoint, failure);
        assert_eq!(asked(&running).await?, [Step::Checkpoint]);
        let log = running.stop().await?.log().await;
        assert_eq!(refusals(&log), 0, "{failure:?}: {log:?}");
    }
    Ok(())
}

#[tokio::test]
async fn the_configuration_says_how_long_a_relay_keeps_the_events() -> TestResult {
    let mut relay = Relay::with_history([NOW])?;
    relay.configure(|config, _| {
        config.moderation.audit_retention_days = 31;
        Ok(())
    })?;
    relay.clock.set(NOW + KEPT + 1);
    let running = relay.start()?;
    assert_eq!(asked(&running).await?, []);
    running.stop().await?;

    relay.configure(|_, _| Ok(()))?;
    let running = relay.restart()?;
    assert_eq!(asked(&running).await?, [Step::Checkpoint]);
    running.stop().await?;
    Ok(())
}

/// A checkpoint can only stand for actions whose outcome is known.
#[tokio::test]
async fn the_log_is_settled_before_anything_goes() -> TestResult {
    let mut relay = Relay::with_history([NOW])?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let stored = running.tap.swallow(Step::Event(Intent));
    operator.give("KILL BgYGBgYGBgYGBgYGBgYGBg :spam").await?;
    assert_eq!(soon(stored).await??, Ok(()));
    running.crash().await;

    relay.clock.set(NOW + KEPT + 1);
    let running = relay.restart()?;
    let steps = [Step::Kill, Step::Event(OutcomeSuccess), Step::Checkpoint];
    assert_eq!(asked(&running).await?, steps);
    let phases: Vec<_> = relay.log()?.into_iter().map(|(phase, _)| phase).collect();
    assert_eq!(phases, [Intent, OutcomeSuccess]);
    running.stop().await?;
    Ok(())
}

/// Nobody may give a command for a long time.
#[tokio::test]
async fn an_outcome_that_could_not_be_stored_is_added_within_the_hour() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let outcome = Step::Event(OutcomeFailure);
    let failure = AdminCoreFailure::StorageUnavailable;
    running.tap.refuse(outcome, failure);
    operator.ask("KILL BgYGBgYGBgYGBgYGBgYGBg :spam").await?;
    running.tap.steps();
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    running.tap.refuse(outcome, failure);
    assert_eq!(after(10 * MINUTE, &running).await?, [outcome]);
    assert_eq!(relay.log()?.len(), 1);
    assert_eq!(after(HOUR, &running).await?, [outcome]);
    assert_eq!(after(HOUR, &running).await?, []);
    running.stop().await?;
    let phases: Vec<_> = relay.log()?.into_iter().map(|(phase, _)| phase).collect();
    assert_eq!(phases, [Intent, OutcomeFailure]);
    Ok(())
}

#[tokio::test]
async fn old_events_that_cannot_be_read_stay_and_the_relay_goes_on() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    // The first event gets lost.
    running.tap.answer(Step::Event(Observed), Ok(()));
    operator.ask("VERSION").await?;
    operator.ask("VERSION").await?;
    running.tap.steps();
    relay.wait_until(NOW + KEPT + 1)?;
    assert_eq!(after(HOUR, &running).await?, []);
    assert_eq!(after(50 * MINUTE, &running).await?, []);
    assert_eq!(relay.log()?.len(), 1);
    let errors = running.stop().await?.logged("storage_read_failed", "error");
    assert_eq!(errors.await, ["storage_damaged"]);
    Ok(())
}

/// Most events that one checkpoint stands for.
const MOST: u16 = 2_048;

#[test]
fn the_owner_looks_again_soon_when_there_can_be_more() -> TestResult {
    let (hour, minute) = (Duration::from_secs(HOUR), Duration::from_secs(MINUTE));
    let key = audit_key();
    let checkpoint = |count: u16| -> TestResult<_> {
        let tbs = AdminAuditCheckpointTbs {
            relay: relay(),
            audit_key_fingerprint: key.public_key().fingerprint(),
            checkpoint_sequence: 0,
            created_at: NOW,
            deleted_first_sequence: 0,
            deleted_last_sequence: u64::from(count - 1),
            deleted_count: count.into(),
            deleted_last_event_hash: [1; 32],
            next_retained_sequence: count.into(),
            previous_checkpoint_hash: [0; 32],
        };
        Ok(AdminAuditCheckpoint::sign(tbs, &key)?)
    };
    assert_eq!(after_checkpoint(&checkpoint(MOST)?), minute);
    assert_eq!(after_checkpoint(&checkpoint(MOST / 2)?), hour);

    let failure = |error| after_failure(RuntimeError::Storage(error));
    assert_eq!(failure(StorageError::QueueFull), minute);
    assert_eq!(failure(StorageError::AllocationFailed), minute);
    assert_eq!(failure(StorageError::StaleState), hour);
    Ok(())
}

#[tokio::test]
#[ignore = "signs thousands of events, which takes minutes"]
async fn the_rest_of_very_many_events_goes_a_minute_later() -> TestResult {
    let mut relay = Relay::with_history(repeat_n(NOW, usize::from(MOST) + 1))?;
    relay.clock.set(NOW + KEPT + 1);
    let running = relay.start()?;
    assert_eq!(asked(&running).await?, [Step::Checkpoint]);
    let rest = [(Observed, "VERSION".to_owned())];
    assert_eq!(relay.log()?, rest);
    assert_eq!(after(20, &running).await?, []);
    assert_eq!(after(40, &running).await?, [Step::Checkpoint]);
    assert_eq!(relay.log()?, []);
    running.stop().await?;
    Ok(())
}
