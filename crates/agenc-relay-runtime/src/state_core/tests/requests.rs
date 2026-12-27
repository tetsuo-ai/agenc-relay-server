//! Requests for the encrypted chats beside the lines of the chat.
#![forbid(unsafe_code)]

use agenc_relay_admin::StatsSelector;
use agenc_relay_types::{MonotonicTick, ServerId};

use super::support::account_plan;
use super::*;
use crate::connection::{ServiceObject, ServiceRequest};
use crate::federation::{FederationInbound, LinkEvent, LinkId};
use crate::runtime_config::{RuntimeConfigHandle, RuntimeConfigSnapshot};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{CloseReason, SERVICE_REQUEST_CAPACITY, connection_close_channel};
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};
use crate::state_core::{CommandObservation, CommandRouter, RouteOutcome, StateCoreContext};
use crate::test_support::{RunParts, begun, golden_snapshot, report_closed};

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
    Reload,
}

/// A router that notes what the loop gives it.
struct Diary {
    events: mpsc::Sender<Event>,
    /// Which events stage a batch.
    stages: fn(Event) -> bool,
    /// How many pieces of work there are.
    work: usize,
    next_account: u8,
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
        self.note(context, Event::Timer);
    }

    fn config_reloaded(&mut self, context: &mut StateCoreContext, _next: &RuntimeConfigSnapshot) {
        self.note(context, Event::Reload);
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
}

impl Prepared {
    fn new(work: usize, stages: fn(Event) -> bool) -> TestResult<Self> {
        let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
        let state = fixture.state_mut()?;
        state.install_client_inputs()?;
        let (requests, receiver) = mpsc::channel(2 * SERVICE_REQUEST_CAPACITY);
        state.requests = Some(receiver);
        let (events, observed) = mpsc::channel(4_096);
        state.router = Box::new(Diary {
            events,
            stages,
            work,
            next_account: 0,
        });
        let ports = [
            open_input(state, CONNECTION)?,
            open_input(state, OTHER_CONNECTION)?,
        ];
        Ok(Self {
            fixture,
            ports,
            lines: 0,
            requests,
            events: observed,
        })
    }

    fn send_lines(&mut self, count: usize) -> TestResult {
        for _ in 0..count {
            let connections = [CONNECTION, OTHER_CONNECTION].into_iter().zip(&self.ports);
            let (generation, port) = connections.cycle().nth(self.lines % 2).ok_or("no port")?;
            let sequence = u64::try_from(self.lines / 2 + 1)?;
            port.send(line(generation, sequence, "PING :here")?)?;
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

    /// Lets the state owner run until it has done so much.
    async fn run(mut self, count: usize) -> TestResult<Vec<Event>> {
        run(self.fixture.take_run_parts()?, self.events, count).await
    }
}

/// The same for a state owner that was taken out of its fixture.
async fn run(
    parts: RunParts,
    mut events: mpsc::Receiver<Event>,
    count: usize,
) -> TestResult<Vec<Event>> {
    let (seen, _state) = serve(parts, async |_controls| {
        let mut seen = Vec::new();
        while seen.len() < count {
            let next = tokio::time::timeout(PATIENCE, events.recv()).await?;
            seen.push(next.ok_or("the state owner has stopped")?);
        }
        Ok(seen)
    })
    .await?;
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

/// Neither for what is there already nor for a batch that is with storage.
#[tokio::test]
async fn a_reload_waits_for_nothing() -> TestResult {
    let mut prepared = Prepared::new(1, |_| false)?;
    stage(prepared.fixture.context_mut()?, 200)?;
    prepared.send_lines(1)?;
    prepared.send_requests(1)?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let (port, _admission) = prepared.fixture.install_reload_port(handle)?;
    let next = golden_snapshot("AgenC", Some("Welcome"))?;
    let reload = begun(async move { port.apply(next).await }).await;
    let mut parts = prepared.fixture.take_run_parts()?;
    assert!(parts.state.step_batch().is_none());
    let events = run(parts, prepared.events, 5).await?;
    let others = [Event::Stored, Event::Line, Event::Request(1), Event::Work];
    assert_eq!(events[0], Event::Reload);
    assert_eq!(events[1..], others);
    assert_eq!(reload.await, Ok(()));
    Ok(())
}

/// An operator sees from it that the state owner does not keep up.
#[tokio::test]
async fn an_operator_sees_how_many_lines_and_requests_wait() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    prepared.send_lines(5)?;
    prepared.send_requests(6)?;
    let admin = prepared.fixture.install_admin_port()?;
    let question = begun(async move { admin.snapshot().await }).await;
    let parts = prepared.fixture.take_run_parts()?;
    let (shown, _state) = serve(parts, async |_controls| Ok(question.await)).await?;
    let shown = shown.map_err(|failure| format!("{failure:?}"))?;
    assert_eq!(shown.figure(StatsSelector::Queues, "waiting_input")?, 11);
    Ok(())
}

#[test]
fn everything_that_comes_in_counts_while_it_waits() -> TestResult {
    let mut prepared = Prepared::new(0, |_| false)?;
    let (links, messages) = mpsc::channel(1);
    let state = prepared.fixture.state_mut()?;
    state.install_federation_inbox(messages);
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
    inbox.try_send(line(CONNECTION, 2, "PING :here")?)?;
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
