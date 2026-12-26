//! Single inbox steps: default replies, dropped lines, refused opens and
//! close notices the session table never admitted.
#![forbid(unsafe_code)]

use std::fs;

use agenc_relay_client_wire::CapabilityState;
use agenc_relay_config::RateKey;
use agenc_relay_types::{ServerId, WallClock as _};

use super::support::{account_plan, observe};
use super::*;
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::CorrelationSource;
use crate::observe::log::{FileLogOwner, SECONDS_PER_HOUR};
use crate::observe::metrics::Metrics;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{CloseReason, PhysicalCloseNotice};
use crate::state_core::{
    CommandObservation, CorruptionCause, StagedOrigin, StateCore, client_input,
};
use crate::test_support::{SteppedClock, bind_live_session, seed_session};

fn line(text: &str) -> TestResult<agenc_relay_client_wire::ParsedMessage> {
    Ok(parse_message(FramedLine::new(text)?)?.ok_or("empty line")?)
}

fn open(
    state: &mut StateCore,
    generation: u64,
    admit: bool,
) -> TestResult<(Arc<FrameSink>, ConnectionOpenOutcome)> {
    let generation = ConnectionGeneration::new(generation);
    let sink = FrameSink::new(generation, admit);
    let (acknowledgement, mut accepted) = oneshot::channel();
    let exit = state.step_message(StateCoreMessage::Opened {
        generation,
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink: Arc::clone(&sink) as Arc<dyn ClientSink>,
        acknowledgement,
    });
    if exit.is_some() {
        return Err(format!("open ended the core: {exit:?}").into());
    }
    Ok((sink, accepted.try_recv()?))
}

/// The end of a connection that has sent nothing.
fn close_notice(generation: u64) -> TestResult<PhysicalCloseNotice> {
    let generation = ConnectionGeneration::new(generation);
    crate::test_support::close_notice(generation, CloseReason::TransportLoss, 0)
}

fn is_connection_state_failure(exit: Option<StateCoreExit>) -> bool {
    matches!(
        exit,
        Some(StateCoreExit::Corrupt(
            CorruptionCause::ConnectionStateFailed
        ))
    )
}

#[test]
fn the_default_router_tells_a_registered_session_its_command_is_unknown() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let identity = seed_session(fixture.context_mut()?, 5, "quill", None)?;
    let sink = bind_live_session(
        fixture.context_mut()?,
        1,
        identity,
        CapabilityState::default(),
        true,
    )?;
    let state = fixture.state_mut()?;
    assert!(
        state
            .route_line(ConnectionGeneration::new(1), 1, line("BOGUS now")?, None)
            .is_none()
    );
    assert_eq!(
        sink.lines(),
        [":server.example 421 * BOGUS :Unknown command"]
    );
    Ok(())
}

/// Charges the whole remaining memory budget, largest pieces first.
fn exhaust_budget(state: &StateCore) -> Vec<crate::budget::MemoryPermit> {
    (0..40_u32)
        .rev()
        .filter_map(|shift| state.context.reserve_output_backing(1_usize << shift).ok())
        .collect()
}

#[test]
fn a_default_reply_the_memory_budget_cannot_hold_is_observed_busy() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let (sink, outcome) = open(state, 1, true)?;
    assert!(matches!(outcome, ConnectionOpenOutcome::Accepted));
    let hog = exhaust_budget(state);
    assert!(!hog.is_empty());
    assert!(
        state
            .route_line(ConnectionGeneration::new(1), 1, line("PING :probe")?, None)
            .is_none()
    );
    assert!(sink.lines().is_empty());
    assert_eq!(observed.rate("client_commands_busy_60s")?, 1);
    assert_eq!(observed.rate("client_commands_60s")?, 1);
    Ok(())
}

/// It has waited too long, and nobody tells the state owner that it has ended.
#[test]
fn a_connection_that_has_given_up_waiting_is_not_kept() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let generation = ConnectionGeneration::new(1);
    let (acknowledgement, _) = oneshot::channel();
    let exit = state.step_message(StateCoreMessage::Opened {
        generation,
        purpose: ListenerPurpose::ClientTls,
        source: SourceAddressKey::ipv4([192, 0, 2, 1]).prefix_key(),
        sink: FrameSink::new(generation, true),
        acknowledgement,
    });
    assert!(exit.is_none());
    assert!(state.context.sessions.is_empty());
    Ok(())
}

#[test]
fn a_line_is_dropped_unrouted_once_the_core_quiesces() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let (sink, _outcome) = open(state, 1, true)?;
    state.context.quiescing = true;
    assert!(
        state
            .route_line(ConnectionGeneration::new(1), 1, line("PING :late")?, None)
            .is_none()
    );
    assert!(sink.lines().is_empty());
    assert_eq!(observed.rate("client_commands_60s")?, 0);
    Ok(())
}

#[test]
fn a_line_for_a_connection_nobody_opened_is_dropped() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    assert!(
        state
            .route_line(ConnectionGeneration::new(9), 1, line("PING :ghost")?, None)
            .is_none()
    );
    assert_eq!(observed.rate("client_commands_60s")?, 0);
    Ok(())
}

#[test]
fn an_open_beyond_the_client_input_capacity_is_refused() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.client_inputs = Some(client_input::ClientInputs::new(
        1,
        state.context.backing_reservations(),
    )?);
    let (_first_sink, first) = open(state, 1, true)?;
    assert!(matches!(first, ConnectionOpenOutcome::AcceptedInput(_)));
    let (_second_sink, second) = open(state, 2, true)?;
    assert!(matches!(second, ConnectionOpenOutcome::Refused));
    assert_eq!(state.context.sessions().len(), 1);
    drop(first);
    Ok(())
}

#[test]
fn a_second_open_of_a_live_generation_is_refused() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let (_sink, first) = open(state, 1, true)?;
    assert!(matches!(first, ConnectionOpenOutcome::Accepted));
    let (_duplicate, second) = open(state, 1, true)?;
    assert!(matches!(second, ConnectionOpenOutcome::Refused));
    assert_eq!(state.context.sessions().len(), 1);
    Ok(())
}

#[test]
fn a_close_notice_for_a_connection_nobody_opened_ends_the_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    assert!(is_connection_state_failure(
        state.step_physical_close(close_notice(9)?)
    ));
    assert!(is_connection_state_failure(
        state.finish_physical_close(close_notice(9)?)
    ));
    Ok(())
}

#[test]
fn a_close_notice_releases_its_connection_exactly_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let (_sink, _outcome) = open(state, 1, true)?;
    assert!(state.step_physical_close(close_notice(1)?).is_none());
    assert_eq!(state.context.sessions().len(), 0);
    assert!(is_connection_state_failure(
        state.step_physical_close(close_notice(1)?)
    ));
    Ok(())
}

#[tokio::test]
async fn a_batch_goes_to_storage_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4_096])?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    assert!(state.step_batch().is_none());
    assert_eq!(state.context.bridge.jobs(), 0, "nothing is staged");
    let plan = account_plan(&state.context, 7)?;
    let staged = state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    for _ in 0..2 {
        assert!(state.step_batch().is_none());
        assert!(state.context.is_storing());
        assert!(!state.has_batch_to_submit());
    }
    assert!(parts.storage.recv().await.is_some());
    drop(parts.state);
    assert!(
        parts.storage.recv().await.is_none(),
        "it has been there twice"
    );
    Ok(())
}

#[test]
fn a_batch_without_transaction_entropy_ends_the_core_as_an_observed_error() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let plan = account_plan(&state.context, 7)?;
    let origin = StagedOrigin::silent(ConnectionGeneration::new(1))
        .with_observation(Some(CommandObservation::command()));
    state
        .context
        .stage_durable(plan, FanoutRequest::empty(), Some(origin))
        .map_err(|refused| format!("{refused:?}"))?;
    assert!(matches!(
        state.step_batch(),
        Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed))
    ));
    assert!(!state.context.is_storing());
    assert_eq!(observed.rate("client_commands_failed_60s")?, 1);
    Ok(())
}

/// A clock that cannot be read is trusted for five minutes more.
#[tokio::test]
async fn a_clock_that_goes_wrong_is_noticed_when_the_clocks_are_compared() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let clock = SteppedClock::start();
    fixture.context_mut()?.use_clock_for_test(&clock)?;
    let state = fixture.state_mut()?;
    let observed = observe(state);
    clock.lose_date();
    state.step_maintenance(MaintenanceEvent::Minute);
    clock.step(300);
    for (event, is_trusted) in [
        (MaintenanceEvent::Hour, true),
        (MaintenanceEvent::Minute, false),
    ] {
        state.step_maintenance(event);
        assert_eq!(state.context.drift().wall_trusted(), is_trusted);
    }
    drop(fixture);
    let log = observed.log().await;
    let told = log.iter().filter(|line| line.contains("clock_distrusted"));
    assert_eq!(told.count(), 1, "{log:?}");
    Ok(())
}

/// A quiet relay may write no line for days.
#[tokio::test]
async fn old_log_files_go_also_if_nothing_happens() -> TestResult {
    let directory = crate::test_support::TestDirectory::create()?;
    let hour = SystemWallClock.utc_now()?.get() / SECONDS_PER_HOUR;
    let [old, young] = [26, 22].map(|age| directory.0.join(format!("arcd-{}.log", hour - age)));
    for file in [&old, &young] {
        fs::write(file, "")?;
    }
    let (server_id, correlation) = (ServerId::from_bytes([9; 16]), CorrelationSource::new(1));
    let correlation = Arc::new(correlation);
    let (owner, log) =
        FileLogOwner::start(directory.0.clone(), 24, server_id, Arc::clone(&correlation))?;
    let (clock, metrics) = (SystemMonotonicClock::start(), Arc::new(Metrics::new()));
    let observer = RuntimeObserver::new(server_id, clock, correlation, log, metrics);
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_observer(Arc::new(observer));

    state.step_maintenance(MaintenanceEvent::Minute);
    // The log has done everything by its end.
    drop(owner);
    assert!(!old.exists());
    assert!(young.exists());
    assert_eq!(
        fs::read_dir(&directory.0)?.count(),
        1,
        "nothing was written"
    );
    Ok(())
}

/// A network cannot get round a slow rate by staying away for a while.
#[test]
fn a_rate_goes_on_after_the_last_connection_of_a_network() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let clock = SteppedClock::start();
    fixture.context_mut()?.use_clock_for_test(&clock)?;
    let state = fixture.state_mut()?;
    let (_sink, _outcome) = open(state, 1, true)?;
    let connection = state
        .context
        .sessions
        .connection(ConnectionGeneration::new(1));
    let network = connection.ok_or("no connection")?.source_bucket();
    let kind = RateKey::AccountCreation;
    while state.context.charge(kind, network) {}
    assert!(state.step_physical_close(close_notice(1)?).is_none());
    for _ in 0..11 {
        clock.step(60);
        state.step_maintenance(MaintenanceEvent::Minute);
    }
    assert!(
        !state.context.charge(kind, network),
        "the next one comes after 12 minutes"
    );
    clock.step(60);
    assert!(state.context.charge(kind, network));

    // Five times 12 minutes later the bucket is full.
    for minutes in [59, 1] {
        assert_eq!(state.context.buckets.len(), 1);
        clock.step(60 * minutes);
        state.step_maintenance(MaintenanceEvent::Minute);
    }
    assert_eq!(state.context.buckets.len(), 0, "nothing is known about it");
    Ok(())
}
