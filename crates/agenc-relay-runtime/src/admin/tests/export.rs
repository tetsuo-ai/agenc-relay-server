//! `AUDIT EXPORT`: an operator reads the log.
#![forbid(unsafe_code)]

use std::iter::{once, repeat_n};

use agenc_relay_admin::AdminAuditPhase::Observed;
use agenc_relay_admin::{
    AdminRefusal, MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_AUDIT_EVENT_BYTES, encode_base64url,
};
use agenc_relay_storage::StorageError;
use tokio::io::AsyncReadExt as _;

use super::super::commands::export_refusal;
use super::super::owner::read_fault;
use super::super::*;
use super::operator::{BUSY, STORAGE_UNAVAILABLE, TOO_LARGE, refused};
use super::support::{NOW, Relay, TestResult};
use super::tap::Step;
use crate::budget::{MemoryBudget, allocation_charge};
use crate::sync::Arc;

/// A budget that has just enough memory for an export of so many records.
fn memory_for(records: usize) -> TestResult<Arc<MemoryBudget>> {
    let line = MAX_AUDIT_EVENT_BYTES + MAX_ADMIN_OUTPUT_LINE_BYTES;
    // The last line needs as much as a record.
    let charge = allocation_charge((records + 1) * line);
    Ok(Arc::new(MemoryBudget::new(charge)))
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
async fn a_relay_that_cannot_read_its_log_says_so_and_goes_on() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    // This event gets lost.
    running.tap.answer(Step::Event(Observed), Ok(()));
    operator.ask("VERSION").await?;
    let export = "AUDIT EXPORT 0 100";
    let refusal = refused(export, STORAGE_UNAVAILABLE);
    assert_eq!(operator.ask(export).await?, refusal);
    assert_eq!(operator.ask("VERSION").await?.len(), 1);
    let errors = running.stop().await?.logged("storage_read_failed", "error");
    assert_eq!(errors.await, ["storage_damaged"]);
    Ok(())
}

#[test]
fn a_busy_storage_and_a_long_range_are_no_faults_of_the_log() {
    let storage = RuntimeError::Storage;
    for (error, refusal, fault) in [
        (storage(StorageError::QueueFull), AdminRefusal::Busy, None),
        (
            storage(StorageError::AllocationFailed),
            AdminRefusal::Busy,
            None,
        ),
        (RuntimeError::LimitExceeded, AdminRefusal::TooLarge, None),
        (
            storage(StorageError::Unavailable),
            AdminRefusal::StorageUnavailable,
            Some(StorageError::Unavailable),
        ),
        // An event that is not one of this log.
        (
            RuntimeError::InvalidValue,
            AdminRefusal::StorageUnavailable,
            Some(StorageError::StaleState),
        ),
    ] {
        let found = (export_refusal(error), read_fault(error));
        assert_eq!(found, (refusal, fault), "{error}");
    }
}

/// A checkpoint and the event of the export itself take the place of a record too.
#[tokio::test]
#[ignore = "signs thousands of events, which takes minutes"]
async fn a_very_long_log_is_exported_in_parts() -> TestResult {
    let later = NOW + 31 * 24 * 60 * 60;
    let mut relay = Relay::with_history(once(NOW).chain(repeat_n(later, 5_999)))?;
    relay.clock.set(later);
    // The start puts a checkpoint in the place of the first event.
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let export = "AUDIT EXPORT 0 9000";
    assert_eq!(operator.ask(export).await?, refused(export, TOO_LARGE));
    for (export, records) in [
        ("AUDIT EXPORT 0 5999", "1 checkpoints, 5999 events"),
        ("AUDIT EXPORT 1 6000", "0 checkpoints, 6000 events"),
        // The event of this export comes after those of the two before it.
        ("AUDIT EXPORT 6000 9000", "0 checkpoints, 3 events"),
    ] {
        let answer = operator.ask(export).await?;
        let last = format!("NOTE AUDIT OK :{records}");
        assert_eq!(answer.last(), Some(&last));
    }
    let export = "AUDIT EXPORT 1 6001";
    assert_eq!(operator.ask(export).await?, refused(export, TOO_LARGE));
    running.stop().await?;
    Ok(())
}
