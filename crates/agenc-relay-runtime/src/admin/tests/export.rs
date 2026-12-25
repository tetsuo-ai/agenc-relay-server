//! `AUDIT EXPORT`: an operator reads the log.
#![forbid(unsafe_code)]

use std::iter::repeat_n;

use agenc_relay_admin::AdminAuditPhase::Observed;
use agenc_relay_admin::{
    AdminRefusal, MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_AUDIT_EVENT_BYTES, encode_base64url,
};
use agenc_relay_storage::StorageError;
use tokio::io::AsyncReadExt as _;

use super::super::commands::{Failure, export_failure, storage_refusal};
use super::super::*;
use super::operator::{BUSY, TOO_LARGE, refused};
use super::support::{NOW, Relay, TestResult};
use super::tap::Step;
use crate::budget::{MemoryBudget, MemoryCharge};
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// A budget that has just enough memory for an export of so many records.
fn memory_for(records: usize) -> TestResult<Arc<MemoryBudget>> {
    let line = MAX_AUDIT_EVENT_BYTES + MAX_ADMIN_OUTPUT_LINE_BYTES;
    // The last line needs as much as a record.
    let bytes = u64::try_from((records + 1) * line)?;
    let charge = MemoryCharge::allocation(bytes)?;
    Ok(Arc::new(MemoryBudget::new(charge.bytes())))
}

#[tokio::test]
async fn an_export_shows_the_events_as_they_are_stored() -> TestResult {
    let mut relay = Relay::with_history([NOW; 3])?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let everything = operator.ask("AUDIT EXPORT 0 100").await?;
    let part = operator.ask("AUDIT EXPORT 1 2").await?;
    let nothing = operator.ask("AUDIT EXPORT 50 100").await?;
    running.stop().await?;

    let events = relay.events()?;
    assert_eq!(events.len(), 6);
    let events = events.iter().map(|event| {
        let record = encode_base64url(&event.encode());
        format!("NOTE AUDIT EVENT {record}")
    });
    let events: Vec<_> = events.collect();
    let answer = |events: &[String]| {
        let last = format!("NOTE AUDIT OK :0 checkpoints, {} events", events.len());
        [events, &[last]].concat()
    };
    // The export itself is the fourth event.
    assert_eq!(everything, answer(&events[..4]));
    assert_eq!(part, answer(&events[1..3]));
    assert_eq!(nothing, answer(&[]));
    Ok(())
}

#[tokio::test]
async fn an_export_takes_memory_until_the_operator_has_read_it() -> TestResult {
    // This is more than fits into a connection.
    let count = 10;
    let mut relay = Relay::with_history(repeat_n(NOW, count))?;
    relay.budget = memory_for(count + 1)?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut colleague = running.operator().await?;
    let export = "AUDIT EXPORT 0 10";
    operator.give(export).await?;
    // His first line comes when the whole answer is on its way.
    let mut first = [0; 4];
    operator.wire.stream.read_exact(&mut first).await?;
    assert_eq!(&first, b"NOTE");
    running.tap.steps();
    assert_eq!(colleague.ask(export).await?, refused(export, BUSY));
    assert_eq!(running.tap.steps(), []);

    let mut line = String::new();
    while !line.contains(" OK ") {
        line = operator.wire.line().await?;
    }
    let answer = colleague.ask("AUDIT EXPORT 0 9").await?;
    assert_eq!(answer.len(), count + 1);
    assert_eq!(running.tap.steps(), [Step::Event(Observed)]);
    running.stop().await?;
    assert_eq!(relay.budget.charged(), 0);
    Ok(())
}

#[tokio::test]
async fn an_operator_has_to_ask_for_less_when_an_export_can_never_fit() -> TestResult {
    let mut relay = Relay::with_history([NOW; 3])?;
    relay.budget = memory_for(3)?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let export = "AUDIT EXPORT 0 100";
    assert_eq!(operator.ask(export).await?, refused(export, TOO_LARGE));
    let answer = operator.ask("AUDIT EXPORT 0 2").await?;
    let last = "NOTE AUDIT OK :0 checkpoints, 3 events".to_owned();
    assert_eq!(answer.last(), Some(&last));
    running.stop().await?;
    assert_eq!(relay.log()?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn a_relay_that_cannot_read_its_log_stops() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    // The storage ends with it.
    drop(relay);
    operator.give("AUDIT EXPORT 0 100").await?;
    let end = operator.wire.end().await?;
    assert_eq!(end, (String::new(), CloseReason::Shutdown));
    let (result, observed) = running.ended().await?;
    let gone = RuntimeError::Storage(StorageError::Unavailable);
    assert_eq!(result, Err(gone));
    assert_eq!(observed.rate("operator_commands_rejected_60s")?, 1);
    Ok(())
}

#[test]
fn each_failure_of_the_storage_has_its_refusal() {
    let storage = RuntimeError::Storage;
    let busy = [StorageError::QueueFull, StorageError::AllocationFailed].map(storage);
    let broken = [StorageError::Unavailable, StorageError::StaleState].map(storage);
    for error in busy {
        assert_eq!(storage_refusal(error), AdminRefusal::Busy);
        assert_eq!(export_failure(error), AdminRefusal::Busy.into());
    }
    for error in broken {
        assert_eq!(storage_refusal(error), AdminRefusal::StorageUnavailable);
        assert_eq!(export_failure(error), Failure::Fatal(error));
    }
    let too_large = AdminRefusal::TooLarge.into();
    assert_eq!(export_failure(RuntimeError::LimitExceeded), too_large);
}

#[tokio::test]
#[ignore = "signs thousands of events, which takes minutes"]
async fn a_very_long_log_is_exported_in_parts() -> TestResult {
    let mut relay = Relay::with_history(repeat_n(NOW, 6_001))?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let export = "AUDIT EXPORT 0 6000";
    assert_eq!(operator.ask(export).await?, refused(export, TOO_LARGE));
    // The first export is the event after these, and the second one the event after that.
    for (export, count) in [
        ("AUDIT EXPORT 1 6000", 6_000),
        ("AUDIT EXPORT 6000 9000", 3),
    ] {
        let answer = operator.ask(export).await?;
        let last = format!("NOTE AUDIT OK :0 checkpoints, {count} events");
        assert_eq!(answer.last(), Some(&last));
    }
    running.stop().await?;
    Ok(())
}
