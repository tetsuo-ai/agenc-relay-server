//! The wait before a client reads that there is no such channel.
#![forbid(unsafe_code)]

use super::*;
use crate::state_core::inbox::SourceAddressKey;
use crate::sync::Arc;
use crate::test_support::{FrameSink, StateCoreFixture, TestResult};

fn generation(value: u64) -> ConnectionGeneration {
    ConnectionGeneration::new(value)
}

fn tick(value: u64) -> MonotonicTick {
    MonotonicTick::from_ticks(value)
}

fn frame() -> Result<WireMessage, Box<dyn std::error::Error>> {
    Ok(WireMessage::new(
        "server.example",
        "NOTICE",
        &["nick"],
        Some("No such channel #secret"),
    )?)
}

fn open_sink(
    context: &mut crate::state_core::StateCoreContext,
    value: u64,
) -> TestResult<Arc<FrameSink>> {
    let generation = generation(value);
    let sink = FrameSink::new(generation, true);
    context.sessions_mut().open(
        generation,
        crate::purpose::ListenerPurpose::ClientTls,
        SourceAddressKey::onion_listener(),
        Arc::clone(&sink) as Arc<dyn crate::connection::ClientSink>,
    )?;
    Ok(sink)
}

#[test]
fn the_wait_begins_with_the_command_and_not_with_the_answer() {
    let mut floor = SecretFloor::new(5);
    floor.begin(generation(1), tick(100));
    for (now, deadline) in [
        (100, Some(tick(105))),
        (104, Some(tick(105))),
        (105, None),
        (500, None),
    ] {
        assert_eq!(floor.deadline(generation(1), tick(now)), deadline);
    }
    // The command of another client says nothing about this one.
    assert_eq!(floor.deadline(generation(2), tick(104)), Some(tick(109)));
    floor.discard(generation(1));
    assert_eq!(floor.deadline(generation(1), tick(104)), Some(tick(109)));
    let mut switched_off = SecretFloor::new(0);
    switched_off.begin(generation(1), tick(100));
    assert_eq!(switched_off.deadline(generation(1), tick(100)), None);
}

#[tokio::test]
async fn a_held_answer_goes_out_once_when_its_time_has_come() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![0; 4_096])?;
    let sink = open_sink(fixture.context_mut()?, 1)?;
    let context = fixture.context_mut()?;
    context.set_monotonic_for_test(100);
    context.begin_secret_floor(generation(1));
    assert!(
        context
            .hold_secret_floor(generation(1), vec![frame()?])
            .is_ok()
    );
    assert!(context.secret_floor_pending(generation(1)));
    assert!(sink.lines().is_empty());
    // One client waits for one answer.
    let second = context.hold_secret_floor(generation(1), vec![frame()?]);
    assert_eq!(second.err().map(|frames| frames.len()), Some(1));
    assert!(context.timers_mut().pop_due(tick(104)).is_none());
    let due = context
        .timers_mut()
        .pop_due(tick(105))
        .ok_or("the floor timer")?;
    assert_eq!(due.kind, TimerKind::SecretChannelFloor);
    assert_eq!(due.id, TimedId::Connection(generation(1)));
    context.set_monotonic_for_test(104);
    assert!(!context.release_secret_floor(generation(1))?);
    assert!(sink.lines().is_empty());
    // What the relay says meanwhile comes behind it.
    assert!(context.send_to(generation(1), vec![frame()?]).is_ok());
    assert!(sink.lines().is_empty());
    context.set_monotonic_for_test(105);
    assert!(context.release_secret_floor(generation(1))?);
    assert_eq!(sink.lines().len(), 2);
    assert!(
        sink.lines()
            .first()
            .is_some_and(|line| line.contains("NOTICE") && line.contains("#secret"))
    );
    // Afterwards the client hears everything at once again.
    assert!(!context.secret_floor_pending(generation(1)));
    assert!(!context.release_secret_floor(generation(1))?);
    assert!(context.send_to(generation(1), vec![frame()?]).is_ok());
    assert_eq!(sink.lines().len(), 3);
    Ok(())
}

#[tokio::test]
async fn a_slow_answer_does_not_wait_and_a_client_that_has_left_gets_none() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![0; 4_096])?;
    let sink = open_sink(fixture.context_mut()?, 1)?;
    let context = fixture.context_mut()?;
    context.set_monotonic_for_test(100);
    context.begin_secret_floor(generation(1));
    context.set_monotonic_for_test(120);
    let frames = context
        .hold_secret_floor(generation(1), vec![frame()?])
        .err()
        .ok_or("the answer waits")?;
    assert_eq!(frames.len(), 1);
    assert!(!context.secret_floor_pending(generation(1)));
    assert!(sink.lines().is_empty());
    context.set_monotonic_for_test(200);
    context.begin_secret_floor(generation(1));
    assert!(
        context
            .hold_secret_floor(generation(1), vec![frame()?])
            .is_ok()
    );
    context.discard_secret_floor(generation(1));
    assert!(!context.secret_floor_pending(generation(1)));
    context.set_monotonic_for_test(300);
    assert!(!context.release_secret_floor(generation(1))?);
    assert!(sink.lines().is_empty());
    Ok(())
}
