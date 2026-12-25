//! Requests for the encrypted chats beside the lines of the chat.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use agenc_relay_admin::StatsSelector;
use agenc_relay_types::{MonotonicTick, ServerId};

use super::run_loop_barriers::motd_reload;
use super::support::{account_plan, run_parts};
use super::*;
use crate::connection::{ServiceObject, ServiceRequest};
use crate::federation::{FederationInbound, LinkEvent, LinkId};
use crate::runtime_config::{ReloadOutcome, RuntimeConfigHandle};
use crate::state_core::client_input::ClientInputPort;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{CloseReason, SERVICE_REQUEST_CAPACITY, connection_close_channel};
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};
use crate::state_core::{
    CommandObservation, CommandRouter, RouteOutcome, StateCore, StateCoreContext,
};
use crate::test_support::{RunParts, golden_snapshot, report_closed, varied_entropy};

const CONNECTION: ConnectionGeneration = ConnectionGeneration::new(1);
const OTHER_CONNECTION: ConnectionGeneration = ConnectionGeneration::new(2);
/// How many lines come before the requests if none of them stages a batch.
const LINES_PER_TURN: usize = 64;

/// What the loop did, as the router saw it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Line,
    Request(u32),
    Work,
    /// The batch that was staged last is stored.
    Stored,
    Timer,
}

/// A router that notes what the loop gives it.
struct Diary {
    events: mpsc::Sender<Event>,
    /// Which events stage a batch.
    stages: fn(Event) -> bool,
    /// How many pieces of work there are.
    work: usize,
    next_account: u8,
    /// A reload has to wait until a timer has fired.
    awaits_timer: Arc<AtomicBool>,
}

impl Diary {
    fn note(&mut self, context: &mut StateCoreContext, event: Event) {
        let _sent = self.events.try_send(event);
        if (self.stages)(event) {
            self.next_account += 1;
            assert!(stage(context, self.next_account).is_ok());
        }
    }
}

fn stage(context: &mut StateCoreContext, account: u8) -> TestResult {
    let plan = account_plan(context, account)?;
    let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
    staged
        .map(|_| ())
        .map_err(|refused| format!("{refused:?}").into())
}

impl CommandRouter for Diary {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        self.note(context, Event::Line);
        crate::state_core::DefaultRouter.route(context, generation, message, observation)
    }

    fn requested(&mut self, context: &mut StateCoreContext, request: ServiceRequest) {
        self.note(context, Event::Request(request.number));
    }

    fn has_work(&self, _context: &StateCoreContext) -> bool {
        self.work > 0
    }

    fn work(&mut self, context: &mut StateCoreContext) {
        self.work -= 1;
        self.note(context, Event::Work);
    }

    fn batch_applied(&mut self, _context: &mut StateCoreContext) {
        let _sent = self.events.try_send(Event::Stored);
    }

    fn timer_fired(&mut self, context: &mut StateCoreContext, _entry: TimerEntry) {
        self.awaits_timer.store(false, Ordering::SeqCst);
        self.note(context, Event::Timer);
    }

    fn reload_ready(&self) -> bool {
        !self.awaits_timer.load(Ordering::SeqCst)
    }
}

/// A state owner that has not started. It has two connections, since a single one can have only 128
/// lines waiting.
struct Prepared {
    fixture: StateCoreFixture,
    ports: [ClientInputPort; 2],
    lines: usize,
    requests: mpsc::Sender<ServiceRequest>,
    events: mpsc::Receiver<Event>,
    awaits_timer: Arc<AtomicBool>,
}

fn open(state: &mut StateCore, generation: ConnectionGeneration) -> TestResult<ClientInputPort> {
    let (acknowledgement, mut accepted) = oneshot::channel();
    let opened = StateCoreMessage::Opened {
        generation,
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink: FrameSink::new(generation, true),
        acknowledgement,
    };
    assert!(state.step_message(opened).is_none());
    match accepted.try_recv()? {
        ConnectionOpenOutcome::AcceptedInput(port) => Ok(port),
        _ => Err("the connection has no input".into()),
    }
}

impl Prepared {
    fn new(work: usize, stages: fn(Event) -> bool) -> TestResult<Self> {
        let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
        let state = fixture.state_mut()?;
        state.install_client_inputs()?;
        let (requests, receiver) = mpsc::channel(2 * SERVICE_REQUEST_CAPACITY);
        state.requests = Some(receiver);
        let (events, observed) = mpsc::channel(4_096);
        let awaits_timer = Arc::default();
        state.router = Box::new(Diary {
            events,
            stages,
            work,
            next_account: 0,
            awaits_timer: Arc::clone(&awaits_timer),
        });
        let ports = [open(state, CONNECTION)?, open(state, OTHER_CONNECTION)?];
        Ok(Self {
            fixture,
            ports,
            lines: 0,
            requests,
            events: observed,
            awaits_timer,
        })
    }

    fn send_lines(&mut self, count: usize) -> TestResult {
        for _ in 0..count {
            let connections = [CONNECTION, OTHER_CONNECTION].into_iter().zip(&self.ports);
            let (generation, port) = connections.cycle().nth(self.lines % 2).ok_or("no port")?;
            let line = FramedLine::new("PING :here")?;
            port.send(StateCoreMessage::Line {
                generation,
                sequence: u64::try_from(self.lines / 2 + 1)?,
                message: Box::new(parse_message(line)?.ok_or("no line")?),
                place: None,
            })?;
            self.lines += 1;
        }
        Ok(())
    }

    fn send_request(&mut self, generation: ConnectionGeneration, number: u32) -> TestResult {
        let memory = self.fixture.context_mut()?.backing_reservations();
        let request = ServiceRequest {
            generation,
            number,
            object: Some(ServiceObject::new([1], Some(memory.reserve(1)?))),
        };
        Ok(self.requests.try_send(request).map_err(|_| "no room")?)
    }

    fn send_requests(&mut self, count: usize) -> TestResult {
        for number in 1..=u32::try_from(count)? {
            self.send_request(CONNECTION, number)?;
        }
        Ok(())
    }

    /// Schedules a timer that fires after this time.
    fn send_timer(&mut self, delay: Duration) -> TestResult {
        let context = self.fixture.context_mut()?;
        let due = context.now().get() + u64::try_from(delay.as_millis())?;
        let due = MonotonicTick::from_ticks(due);
        let timers = context.timers_mut();
        let id = TimedId::Sequence(u64::try_from(timers.len())?);
        timers.schedule(due, TimerKind::Batch, id)?;
        Ok(())
    }

    /// Asks for a reload that cannot take effect before a timer has fired.
    async fn send_reload(&mut self) -> TestResult<impl Future<Output = ReloadOutcome> + use<>> {
        self.awaits_timer.store(true, Ordering::SeqCst);
        let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
        let (port, _admission) = self.fixture.install_reload_port(handle.clone())?;
        let new = motd_reload(&handle, "New")?;
        let mut reload = Box::pin(async move { port.activate_signal(new).await });
        // The first poll sends it.
        let sent = std::future::poll_fn(|context| Poll::Ready(reload.as_mut().poll(context)));
        assert!(sent.await.is_pending());
        Ok(reload)
    }

    /// Lets the state owner run until it has done so much.
    async fn run(mut self, count: usize) -> TestResult<Vec<Event>> {
        let parts = self.fixture.take_run_parts()?;
        Box::pin(run(parts, self.events, count)).await
    }
}

/// The same for a state owner that was taken out of its fixture.
async fn run(
    parts: RunParts,
    mut events: mpsc::Receiver<Event>,
    count: usize,
) -> TestResult<Vec<Event>> {
    let running = run_parts(parts, |controls| async move {
        // The state owner stops when nobody can send it anything any more.
        let controls = controls;
        let mut seen = Vec::new();
        while seen.len() < count {
            let next = tokio::time::timeout(Duration::from_secs(60), events.recv());
            seen.push(next.await?.ok_or("the state owner has stopped")?);
        }
        let stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        stopped.map_err(|_| "stop")?;
        Ok(seen)
    });
    let (exit, seen, _state) = Box::pin(running).await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(seen)
}

/// The same events again and again.
fn repeated(events: &[Event], count: usize) -> Vec<Event> {
    events.repeat(count)
}

fn requests(numbers: std::ops::RangeInclusive<u32>) -> Vec<Event> {
    numbers.map(Event::Request).collect()
}

#[tokio::test]
async fn neither_side_waits_for_more_than_one_batch_of_the_other() -> TestResult {
    let stages = |event| event != Event::Stored;
    let mut prepared = Prepared::new(20, stages)?;
    prepared.send_lines(20)?;
    let turn = [Event::Line, Event::Stored, Event::Work, Event::Stored];
    assert_eq!(prepared.run(80).await?, repeated(&turn, 20));

    // Requests that stage something by themselves are no different from other work.
    let mut prepared = Prepared::new(0, stages)?;
    prepared.send_lines(5)?;
    prepared.send_requests(5)?;
    let expected: Vec<Event> = (1..=5)
        .flat_map(|number| {
            [
                Event::Line,
                Event::Stored,
                Event::Request(number),
                Event::Stored,
            ]
        })
        .collect();
    assert_eq!(prepared.run(20).await?, expected);
    Ok(())
}

#[tokio::test]
async fn many_lines_that_store_nothing_pass_in_one_turn() -> TestResult {
    let mut prepared = Prepared::new(3, |event| event == Event::Work)?;
    prepared.send_lines(3 * LINES_PER_TURN + 5)?;
    let mut turn = vec![Event::Line; LINES_PER_TURN];
    turn.extend([Event::Work, Event::Stored]);
    let mut expected = repeated(&turn, 3);
    expected.extend([Event::Line; 5]);
    assert_eq!(prepared.run(expected.len()).await?, expected);
    Ok(())
}

/// So their messages can be stored together.
#[tokio::test]
async fn requests_that_came_during_a_batch_are_taken_together() -> TestResult {
    let mut prepared = Prepared::new(1, |event| event == Event::Work)?;
    stage(prepared.fixture.context_mut()?, 200)?;
    prepared.send_requests(100)?;
    prepared.send_lines(1)?;
    let mut expected = vec![Event::Stored, Event::Line];
    expected.extend(requests(1..=100));
    expected.extend([Event::Work, Event::Stored]);
    assert_eq!(prepared.run(expected.len()).await?, expected);
    Ok(())
}

#[tokio::test]
async fn lines_do_not_wait_for_an_endless_number_of_requests() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    let taken = u32::try_from(SERVICE_REQUEST_CAPACITY)?;
    prepared.send_requests(SERVICE_REQUEST_CAPACITY + 10)?;
    prepared.send_lines(LINES_PER_TURN + 1)?;
    let mut expected = vec![Event::Line; LINES_PER_TURN];
    expected.extend(requests(1..=taken));
    expected.push(Event::Line);
    expected.extend(requests(taken + 1..=taken + 10));
    assert_eq!(prepared.run(expected.len()).await?, expected);
    Ok(())
}

/// Otherwise nobody would notice on a busy relay that a client is gone.
#[tokio::test]
async fn a_timer_does_not_wait_until_there_is_nothing_else_to_do() -> TestResult {
    let mut prepared = Prepared::new(5, |_| false)?;
    prepared.send_lines(10)?;
    prepared.send_requests(10)?;
    prepared.send_timer(Duration::ZERO)?;
    prepared.send_timer(Duration::ZERO)?;
    let mut expected = vec![Event::Timer; 2];
    expected.extend([Event::Line; 10]);
    expected.extend(requests(1..=10));
    expected.extend([Event::Work; 5]);
    assert_eq!(prepared.run(expected.len()).await?, expected);
    Ok(())
}

/// The timer may want to store something itself.
#[tokio::test]
async fn a_batch_that_is_stored_comes_before_a_timer() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    stage(prepared.fixture.context_mut()?, 200)?;
    prepared.send_timer(Duration::ZERO)?;
    let mut parts = prepared.fixture.take_run_parts()?;
    while parts.storage.is_empty() {
        assert!(parts.state.step_batch().is_none());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let events = run(parts, prepared.events, 2).await?;
    assert_eq!(events, [Event::Stored, Event::Timer]);
    Ok(())
}

/// The router may stage a plan while it takes a request. Then its other work has to wait.
#[tokio::test]
async fn nothing_is_staged_beside_the_batch_of_a_request() -> TestResult {
    let mut prepared = Prepared::new(2, |event| event != Event::Stored)?;
    prepared.send_requests(2)?;
    let turns = [
        Event::Request(1),
        Event::Request(2),
        Event::Work,
        Event::Work,
    ];
    let expected: Vec<Event> = turns
        .into_iter()
        .flat_map(|event| [event, Event::Stored])
        .collect();
    assert_eq!(prepared.run(expected.len()).await?, expected);
    Ok(())
}

/// Nothing new begins between a reload and the moment when it takes effect.
#[tokio::test]
async fn requests_and_work_wait_for_a_reload() -> TestResult {
    let mut prepared = Prepared::new(1, |_| false)?;
    prepared.send_requests(1)?;
    prepared.send_timer(Duration::from_millis(50))?;
    let reload = prepared.send_reload().await?;
    let expected = [Event::Timer, Event::Request(1), Event::Work];
    assert_eq!(prepared.run(expected.len()).await?, expected);
    assert!(matches!(reload.await, ReloadOutcome::Applied(_)));
    Ok(())
}

/// An operator sees from it that the state owner does not keep up.
#[tokio::test]
async fn an_operator_sees_how_many_lines_and_requests_wait() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    prepared.send_lines(5)?;
    prepared.send_requests(6)?;
    let _reload = prepared.send_reload().await?;
    let admin = prepared.fixture.install_admin_port()?;
    let parts = prepared.fixture.take_run_parts()?;
    let (exit, shown, _state) = run_parts(parts, |controls| async move {
        let shown = admin.snapshot().await;
        let stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        stopped.map_err(|_| "stop")?;
        Ok(shown.map_err(|failure| format!("{failure:?}"))?)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert_eq!(shown.values(StatsSelector::Queues).first(), Some(&11));
    Ok(())
}

#[test]
fn everything_that_comes_in_counts_while_it_waits() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    let (links, messages) = mpsc::channel(1);
    let state = prepared.fixture.state_mut()?;
    state.install_federation_inbox(messages)?;
    let (inbox, lines) = mpsc::channel(1);
    let (closes, ends) = connection_close_channel();
    let mut waiting = Vec::new();
    let mut count = |prepared: &mut Prepared| -> TestResult {
        waiting.push(prepared.fixture.state_mut()?.waiting_input(&lines, &ends));
        Ok(())
    };
    count(&mut prepared)?;
    prepared.send_lines(1)?;
    count(&mut prepared)?;
    let message = parse_message(FramedLine::new("PING :here")?)?;
    inbox.try_send(StateCoreMessage::Line {
        generation: CONNECTION,
        sequence: 2,
        message: Box::new(message.ok_or("no line")?),
        place: None,
    })?;
    count(&mut prepared)?;
    prepared.send_requests(1)?;
    count(&mut prepared)?;
    report_closed(&closes, OTHER_CONNECTION, CloseReason::TransportLoss, 0)?;
    count(&mut prepared)?;
    let message = FederationInbound {
        link: LinkId::new(1),
        peer: ServerId::from_bytes([2; 16]),
        event: LinkEvent::Closed,
        charge: None,
    };
    links.try_send(message).map_err(|_| "no room")?;
    count(&mut prepared)?;
    assert_eq!(waiting, [0, 1, 2, 3, 4, 5]);
    Ok(())
}

#[tokio::test]
async fn a_request_of_a_connection_that_has_ended_is_dropped() -> TestResult {
    let mut prepared = Prepared::new(1, |_| false)?;
    let budget = prepared.fixture.context_mut()?.backing_budget_for_test();
    let unknown = ConnectionGeneration::new(3);
    prepared.send_request(unknown, 1)?;
    prepared.send_request(CONNECTION, 2)?;
    prepared.send_request(unknown, 3)?;
    assert_eq!(prepared.run(2).await?, [Event::Request(2), Event::Work]);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

/// The client gets no answer. Its connection ends soon.
#[tokio::test]
async fn requests_are_dropped_when_the_node_shuts_down() -> TestResult {
    let mut prepared = Prepared::new(1, |_| false)?;
    let budget = prepared.fixture.context_mut()?.backing_budget_for_test();
    prepared.send_requests(3)?;
    prepared.fixture.context_mut()?.quiescing = true;
    assert_eq!(prepared.run(1).await?, [Event::Work]);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

/// The requests of a connection that is being closed are those of one that has ended.
#[tokio::test]
async fn a_connection_that_is_being_closed_makes_no_more_requests() -> TestResult {
    let mut prepared = Prepared::new(1, |_| false)?;
    prepared.send_requests(3)?;
    let context = prepared.fixture.context_mut()?;
    context.close_connection(CONNECTION, CloseReason::EndedByOperator);
    assert_eq!(prepared.run(1).await?, [Event::Work]);
    Ok(())
}
