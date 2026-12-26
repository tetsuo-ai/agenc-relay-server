//! A client has to register in time and to answer when it was silent for long.
#![forbid(unsafe_code)]

use std::time::Duration;

use agenc_relay_config::RateKey;

use super::support::{Harness, Role, TestResult, saw};
use super::*;
use crate::admission::BucketKey;
use crate::test_support::FrameSink;

#[tokio::test]
async fn a_client_that_does_not_register_in_time_is_turned_away() -> TestResult {
    for role in [Role::Plain, Role::Hosted, Role::Edge] {
        let mut harness = Harness::new(role)?;
        let sink = harness.open(1, true)?;
        harness.line(1, "NICK slow")?;
        assert_eq!(harness.fire_timers_at(REGISTRATION_TIMEOUT_MILLIS - 1)?, 0);
        assert!(sink.lines().is_empty());
        assert!(harness.fire_timers_at(REGISTRATION_TIMEOUT_MILLIS + 10)? >= 1);
        assert!(saw(&sink, " ERROR :"), "{:?}", sink.lines());
        assert_eq!(sink.closed(), Some(CloseReason::Deadline));
        assert!(matches!(harness.state(1)?.deadline, DeadlineState::None));
        assert!(harness.state(1)?.lease.is_none());
        assert!(harness.router.leases.is_empty());
    }
    Ok(())
}

/// The time that the listener needed counts as well.
#[test]
fn the_time_to_register_starts_when_the_connection_is_accepted() {
    for (now, elapsed, window) in [
        (100_000, 0, Some((100_000, 160_000))),
        (100_000, 4_999, Some((95_001, 155_001))),
        (100_000, 59_999, Some((40_001, 100_001))),
        (100_000, 60_000, None),
        (100_000, u64::MAX, None),
        (1, 2, None),
        (u64::MAX, 0, None),
    ] {
        let found = registration_window(MonotonicTick::from_ticks(now), elapsed);
        let found = found.map(|(started, deadline)| (started, deadline.get()));
        assert_eq!(found, window, "{elapsed} of {now}");
    }
}

#[tokio::test]
async fn a_silent_client_is_asked_whether_it_is_there() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let sink = harness.register(1, "idler").await?;
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + 10)?;
    assert!(saw(&sink, " PING "), "{:?}", sink.lines());
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Pong));
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 20)?;
    assert!(saw(&sink, " ERROR :"), "{:?}", sink.lines());
    assert_eq!(sink.closed(), Some(CloseReason::Deadline));
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::None));
    Ok(())
}

/// Registers a client that is silent until the relay asks. The text is what the relay wants to
/// hear with `PONG`.
async fn asked_client(harness: &mut Harness) -> TestResult<(Arc<FrameSink>, String)> {
    let sink = harness.register(1, "ponger").await?;
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + 10)?;
    let lines = sink.lines();
    let ping = lines.iter().find(|line| line.contains(" PING "));
    let (_, token) = ping.and_then(|ping| ping.rsplit_once(':')).ok_or("PING")?;
    Ok((sink, token.to_owned()))
}

/// How many lines the client may send now.
fn lines_left(harness: &mut Harness) -> TestResult<u64> {
    let user = harness.state(1)?.bound.ok_or("no session")?.user_id;
    let context = harness.fixture.context_mut()?;
    let (now, key) = (context.now(), BucketKey::Session(user));
    let buckets = context.buckets_mut();
    Ok(buckets.available(now, RateKey::RegisteredCommand, key))
}

#[tokio::test]
async fn the_answer_to_a_ping_costs_nothing_and_does_not_wait() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let (_sink, token) = asked_client(&mut harness).await?;
    while lines_left(&mut harness)? > 1 {
        harness.send(1, "PONG :something else")?;
    }
    assert!(harness.state(1)?.registration.has_outstanding_ping());
    harness.send(1, "JOIN #room")?;
    assert_eq!(lines_left(&mut harness)?, 0);

    harness.send(1, "PONG :something else")?;
    assert!(!harness.state(1)?.held.is_empty());
    harness.send(1, &format!("PONG :{token}"))?;
    assert!(!harness.state(1)?.registration.has_outstanding_ping());
    Ok(())
}

/// The answer to the question may be behind lines that the relay has not read yet.
#[tokio::test]
async fn a_client_whose_lines_wait_need_not_answer_in_time() -> TestResult {
    let late = KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 20;
    for timer_fires in [true, false] {
        let mut harness = Harness::new(Role::Hosted)?;
        let (sink, token) = asked_client(&mut harness).await?;
        harness.send(1, "JOIN #room")?;
        harness.send(1, "TIME")?;
        if timer_fires {
            harness.fire_timers_at(late)?;
        } else {
            harness.fixture.context_mut()?.set_monotonic_for_test(late);
        }
        harness.settle().await?;
        assert!(saw(&sink, " 391 ponger "), "{:?}", sink.lines());
        assert_eq!(sink.closed(), None);

        // It is still the answer, though the relay no longer waits for it.
        let before = lines_left(&mut harness)?;
        harness.send(1, &format!("PONG :{token}"))?;
        assert_eq!(lines_left(&mut harness)?, before);
        harness.send(1, &format!("PONG :{token}"))?;
        assert_eq!(lines_left(&mut harness)?, before - 1);
    }
    Ok(())
}

/// While the storage is at work, the state owner takes no lines. The answer may be among them.
#[tokio::test]
async fn a_client_whose_lines_nobody_has_taken_need_not_answer_in_time() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let (sink, _) = asked_client(&mut harness).await?;
    sink.set_unread_lines(1);
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 20)?;
    assert_eq!(sink.closed(), None, "{:?}", sink.lines());
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));
    Ok(())
}

/// The question may be among the lines that it has not read yet.
#[tokio::test]
async fn a_client_for_which_lines_wait_need_not_answer_in_time() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let (sink, _) = asked_client(&mut harness).await?;
    sink.set_congested(true);
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 20)?;
    assert_eq!(sink.closed(), None, "{:?}", sink.lines());
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));
    Ok(())
}

#[tokio::test]
async fn a_client_that_answers_the_question_may_be_silent_again() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let (_sink, token) = asked_client(&mut harness).await?;
    harness.line(1, "CAP LIST")?;
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Pong));
    harness.line(1, &format!("PONG {token}"))?;
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));
    assert!(!harness.sink_gone(1)?);
    Ok(())
}

/// Its lines do not reach the router, and still it is not silent.
#[tokio::test]
async fn a_client_that_sends_a_long_request_is_there() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let sink = harness.register(1, "sender").await?;
    sink.set_request_silence(Duration::from_secs(119));
    harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + 10)?;
    assert!(!saw(&sink, " PING "), "{:?}", sink.lines());
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));

    // It has finished its request, and then there was nothing for two minutes.
    sink.set_request_silence(Duration::from_secs(121));
    harness.fire_timers_at(2 * KEEPALIVE_IDLE_MILLIS + 20)?;
    assert!(saw(&sink, " PING "), "{:?}", sink.lines());
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Pong));

    // Its answer waits behind the next request.
    sink.set_request_silence(Duration::from_secs(29));
    harness.fire_timers_at(2 * KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 30)?;
    assert_eq!(sink.closed(), None);
    assert!(matches!(harness.state(1)?.deadline, DeadlineState::Idle));
    Ok(())
}

/// The state owner may see an answer that comes late before it sees that the time is over.
#[tokio::test]
async fn an_answer_behind_a_long_request_is_not_too_late() -> TestResult {
    for (silence, is_there) in [(1, true), (31, false)] {
        let mut harness = Harness::new(Role::Hosted)?;
        let sink = harness.register(1, "sender").await?;
        harness.fire_timers_at(KEEPALIVE_IDLE_MILLIS + 10)?;
        assert!(harness.state(1)?.registration.has_outstanding_ping());
        sink.set_request_silence(Duration::from_secs(silence));
        let late = KEEPALIVE_IDLE_MILLIS + KEEPALIVE_PONG_MILLIS + 20;
        harness.fixture.context_mut()?.set_monotonic_for_test(late);
        let outcome = harness.line(1, "PONG :whatever")?;
        let goes_on = matches!(outcome, RouteOutcome::Continue);
        assert_eq!(goes_on, is_there, "{silence}");
    }
    Ok(())
}

#[tokio::test]
async fn a_connection_without_room_for_its_timer_on_the_clock_ends() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = harness.open(1, true)?;
    let context = harness.fixture.context_mut()?;
    context.set_monotonic_for_test(u64::MAX - 5);
    let generation = ConnectionGeneration::new(1);
    schedule_connection_timer(context, generation, TimerKind::Ping, KEEPALIVE_IDLE_MILLIS);
    assert!(harness.sink_gone(1)?);

    let _sink = harness.open(2, true)?;
    assert!(harness.sink_gone(2)?);
    assert!(harness.state(2).is_err());
    Ok(())
}
