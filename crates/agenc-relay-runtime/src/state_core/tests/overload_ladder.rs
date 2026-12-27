//! What a relay does whose memory gets short. From 80% on it takes no new guests and answers no
//! large questions, from 90% on it takes no new connections and makes no new channels, and from
//! 95% on it closes the connections with the largest queues.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use agenc_relay_config::RateTable;

use super::*;
use crate::admission::TransportAdmission;
use crate::budget::{MemoryBudget, MemoryPermit};
use crate::connection::sink::{
    ClientQueueDemand, ClientQueueReservation, QueueAllocationError, SharedClientFrame,
    SinkReserveError, TentativeClientQueueReservation,
};
use crate::listener::{AcceptAdmission as _, AdmissionVerdict};
use crate::state_core::inbox::CloseReason;
use crate::sync::{Mutex, lock};
use crate::test_support::observer;

/// A connection whose queue takes memory from the pool of the relay. It comes back when the
/// connection is closed at once, as with a real queue.
struct LadderSink {
    inner: Arc<FrameSink>,
    budget: Arc<MemoryBudget>,
    lines: AtomicU64,
    objects: AtomicU64,
    charge: Mutex<Option<MemoryPermit>>,
    closed: AtomicBool,
    /// The connections that were closed at once, in this order.
    order: Arc<Mutex<Vec<u64>>>,
}

impl LadderSink {
    fn new(generation: u64, budget: &Arc<MemoryBudget>, order: &Arc<Mutex<Vec<u64>>>) -> Arc<Self> {
        Arc::new(Self {
            inner: FrameSink::new(ConnectionGeneration::new(generation), true),
            budget: Arc::clone(budget),
            lines: AtomicU64::new(0),
            objects: AtomicU64::new(0),
            charge: Mutex::new(None),
            closed: AtomicBool::new(false),
            order: Arc::clone(order),
        })
    }

    /// Lets so many bytes of lines and of objects for the encrypted chats wait.
    fn fill(&self, lines: u64, objects: u64) -> TestResult {
        self.hold(lines + objects)?;
        self.lines.store(lines, Ordering::SeqCst);
        self.objects.store(objects, Ordering::SeqCst);
        Ok(())
    }

    /// Takes so much memory, and says nothing of it.
    fn hold(&self, bytes: u64) -> TestResult {
        *lock(&self.charge) = Some(self.budget.try_acquire(bytes)?);
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl ClientSink for LadderSink {
    fn generation(&self) -> ConnectionGeneration {
        self.inner.generation()
    }

    fn try_reserve(
        &self,
        demand: ClientQueueDemand,
    ) -> Result<TentativeClientQueueReservation, SinkReserveError> {
        self.inner.try_reserve(demand)
    }

    fn prepare(
        &self,
        tentative: TentativeClientQueueReservation,
        backing: Option<MemoryPermit>,
    ) -> Result<ClientQueueReservation, QueueAllocationError> {
        self.inner.prepare(tentative, backing)
    }

    fn commit(&self, reservation: ClientQueueReservation, frames: Vec<SharedClientFrame>) {
        self.inner.commit(reservation, frames);
    }

    fn close_at_once(&self, reason: CloseReason) {
        self.closed.store(true, Ordering::SeqCst);
        lock(&self.order).push(self.inner.generation().get());
        self.lines.store(0, Ordering::SeqCst);
        self.objects.store(0, Ordering::SeqCst);
        drop(lock(&self.charge).take());
        self.inner.close_at_once(reason);
    }

    fn close_after_flush(&self, reason: CloseReason) {
        self.inner.close_after_flush(reason);
    }

    fn queue_snapshot(&self) -> crate::connection::ClientQueueSnapshot {
        self.inner.queue_snapshot()
    }

    fn line_bytes(&self) -> u64 {
        self.lines.load(Ordering::SeqCst)
    }

    fn object_bytes(&self) -> u64 {
        self.objects.load(Ordering::SeqCst)
    }
}

/// The answer to a guest who wants to come in while memory is short.
const NO_GUESTS: &[&str] = &[
    ":server.example FAIL * REGISTRATION_REQUIRED :Only clients with an account can connect for now",
    ":server.example ERROR :Registration rejected",
];

/// Clients that talk to one relay while its memory gets short.
struct Ladder<'a> {
    inbox: &'a mpsc::Sender<StateCoreMessage>,
    sinks: Vec<Arc<LadderSink>>,
    /// How many lines each of them has sent.
    sequences: Vec<u64>,
}

impl<'a> Ladder<'a> {
    fn new(inbox: &'a mpsc::Sender<StateCoreMessage>, sinks: Vec<Arc<LadderSink>>) -> Self {
        Self {
            inbox,
            sequences: vec![0; sinks.len()],
            sinks,
        }
    }

    fn sink(&self, connection: u64) -> TestResult<&Arc<LadderSink>> {
        let index = usize::try_from(connection)? - 1;
        Ok(self.sinks.get(index).ok_or("unknown sink")?)
    }

    async fn open(&self, connection: u64) -> TestResult {
        let (message, outcome) = opened(Arc::clone(self.sink(connection)?) as Arc<dyn ClientSink>);
        send(self.inbox, message).await?;
        assert!(matches!(outcome.await?, ConnectionOpenOutcome::Accepted));
        Ok(())
    }

    async fn say(&mut self, connection: u64, text: &str) -> TestResult {
        let index = usize::try_from(connection)? - 1;
        let sequence = self.sequences.get_mut(index).ok_or("unknown sink")?;
        *sequence += 1;
        let line = line(ConnectionGeneration::new(connection), *sequence, text)?;
        send(self.inbox, line).await
    }

    /// Sends a line of a connection that is gone. It changes nothing, but after every input the
    /// core closes connections if memory is short.
    async fn stray_line(&self) -> TestResult {
        let line = line(ConnectionGeneration::new(99), 1, "PING :gone")?;
        send(self.inbox, line).await
    }

    async fn wait(&self, connection: u64, text: &str) -> TestResult {
        let sink = &self.sink(connection)?.inner;
        let has_come = async {
            while !sink.has_line(text) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let ended = tokio::time::timeout(PATIENCE, has_come).await;
        ended.map_err(|_| format!("{connection} never got {text:?}: {:?}", sink.lines()).into())
    }

    /// Sends a command and requires that these lines are the whole answer.
    async fn assert_answer(&mut self, connection: u64, text: &str, lines: &[&str]) -> TestResult {
        let before = self.sink(connection)?.inner.lines().len();
        self.say(connection, text).await?;
        self.wait(connection, lines.last().ok_or("no answer")?)
            .await?;
        assert_eq!(self.sink(connection)?.inner.lines()[before..], *lines);
        Ok(())
    }

    /// Does all for a registration but the last step.
    async fn introduce(&mut self, connection: u64, nickname: &str) -> TestResult {
        self.open(connection).await?;
        for line in [
            // The refusals carry a code only for those who ask for it.
            "CAP REQ :standard-replies".to_owned(),
            format!("NICK {nickname}"),
            format!("USER {nickname} 0 * :{nickname}"),
        ] {
            self.say(connection, &line).await?;
        }
        self.wait(connection, " CAP * ACK ").await
    }

    async fn register(&mut self, connection: u64, nickname: &str) -> TestResult {
        self.introduce(connection, nickname).await?;
        self.say(connection, "CAP END").await?;
        self.wait(connection, " 001 ").await
    }
}

/// Takes memory from the pool until so many percent of it are used.
fn charge_to(budget: &Arc<MemoryBudget>, percent: u64) -> TestResult<MemoryPermit> {
    let target = (budget.capacity() * percent).div_ceil(100);
    let missing = target.checked_sub(budget.charged());
    Ok(budget.try_acquire(missing.ok_or("more is used already")?)?)
}

/// What the listeners ask before they take a connection. It looks at the same pool.
fn transport(budget: &Arc<MemoryBudget>) -> TransportAdmission {
    TransportAdmission::new(
        RateTable::defaults(),
        16,
        Arc::clone(budget),
        Box::new(agenc_relay_testkit::DeterministicMonotonicClock::at(0)),
    )
}

fn accepts(admission: &TransportAdmission) -> bool {
    admission.admit(
        ListenerPurpose::ClientOnion,
        SourceAddressKey::onion_listener(),
    ) == AdmissionVerdict::Admit
}

#[tokio::test]
async fn a_relay_refuses_first_guests_and_large_questions_then_connections_and_channels()
-> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let budget = Arc::clone(&fixture.context_mut()?.budget);
    let gate = transport(&budget);
    serve(fixture.take_run_parts()?, async |controls| {
        let order = Arc::default();
        let sinks = (1..=4).map(|number| LadderSink::new(number, &budget, &order));
        let mut ladder = Ladder::new(&controls.inbox, sinks.collect());
        ladder.register(1, "alice").await?;
        ladder.register(2, "bob").await?;
        ladder.say(1, "JOIN #ladder").await?;
        ladder.wait(1, " 366 ").await?;
        assert!(accepts(&gate));

        let eighty = charge_to(&budget, 80)?;
        ladder.introduce(3, "carol").await?;
        ladder.assert_answer(3, "CAP END", NO_GUESTS).await?;
        for (command, name) in [
            ("LIST", "LIST"),
            ("WHO #ladder", "WHO"),
            ("NAMES #ladder", "NAMES"),
            ("WHOIS alice", "WHOIS"),
        ] {
            let refusal = format!(":server.example FAIL {name} SERVER_BUSY :Server is busy");
            ladder.assert_answer(1, command, &[&refusal]).await?;
        }
        // Those who are there can go on.
        ladder.say(1, "AWAY :still-here").await?;
        ladder.wait(1, " 306 ").await?;
        ladder.say(1, "TOPIC #ladder :still-open").await?;
        ladder.wait(1, " TOPIC #ladder :still-open").await?;
        assert!(accepts(&gate));

        let ninety = charge_to(&budget, 90)?;
        ladder.say(2, "JOIN #ladder").await?;
        ladder.wait(2, " JOIN #ladder").await?;
        let refusal = ":server.example FAIL JOIN SERVER_BUSY :Server is busy";
        ladder.assert_answer(1, "JOIN #fresh", &[refusal]).await?;
        assert!(!accepts(&gate));

        // With enough memory everything is as before.
        drop((ninety, eighty));
        assert!(accepts(&gate));
        ladder.say(1, "LIST").await?;
        ladder.wait(1, " 323 ").await?;
        let sink = &ladder.sink(1)?.inner;
        assert!(sink.has_line(" 322 alice #ladder "));
        assert!(!sink.has_line("#fresh"), "{:?}", sink.lines());
        ladder.say(1, "JOIN #fresh").await?;
        ladder.wait(1, " JOIN #fresh").await?;
        ladder.register(4, "dave").await
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn at_95_percent_the_connections_with_the_largest_queues_end_until_it_is_below_85()
-> TestResult {
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let budget = Arc::clone(&fixture.context_mut()?.budget);
    let percent = |share: u64| budget.capacity() * share / 100;
    serve(fixture.take_run_parts()?, async |controls| {
        let sinks = (1..=6).map(|number| LadderSink::new(number, &budget, &order));
        let mut ladder = Ladder::new(&controls.inbox, sinks.collect());
        ladder.register(1, "alice").await?;
        for connection in 2..=4 {
            ladder.open(connection).await?;
        }
        // It does not matter whether lines or objects wait.
        ladder.sink(2)?.fill(percent(6), 0)?;
        ladder.sink(3)?.fill(percent(3), percent(4))?;
        ladder.sink(4)?.fill(0, percent(3))?;
        let rest = charge_to(&budget, 95)?;

        ladder.stray_line().await?;
        let is_closed = async {
            while lock(&order).len() < 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(PATIENCE, is_closed).await?;
        // What is left is 95 - 7 - 6 = 82 percent, so another line closes nobody.
        ladder.stray_line().await?;
        ladder.introduce(5, "erin").await?;
        assert_eq!(*lock(&order), [3, 2]);
        let reason = ladder.sink(3)?.inner.closed();
        assert_eq!(
            reason,
            Some(CloseReason::Overload),
            "whatever the client reads"
        );

        // That is still too much for a guest.
        ladder.assert_answer(5, "CAP END", NO_GUESTS).await?;
        drop(rest);
        ladder.register(6, "frank").await
    })
    .await?;
    Ok(())
}

/// The listeners look how full the pool is, and so does the state core.
#[tokio::test]
async fn a_change_of_the_class_is_logged_once_whoever_notices_it() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let budget = Arc::clone(&fixture.context_mut()?.budget);
    let (observer, observed) = observer();
    let gate = transport(&budget).with_observer(Arc::clone(&observer));
    fixture.state_mut()?.install_observer(observer);

    let full = charge_to(&budget, 90)?;
    assert!(!accepts(&gate));
    fixture.state_mut()?.step_work();
    drop(full);
    fixture.state_mut()?.step_work();
    assert!(accepts(&gate));
    let guests = charge_to(&budget, 80)?;
    fixture.state_mut()?.step_work();
    let _rest = charge_to(&budget, 95)?;
    fixture.state_mut()?.step_work();
    assert!(!accepts(&gate));
    drop((gate, fixture, guests));
    assert_eq!(
        observed.logged("overload_class_changed", "class").await,
        ["no_new_connections", "normal", "no_guests", "evict"]
    );
    Ok(())
}

fn open(state: &mut StateCore, sink: &Arc<LadderSink>) {
    let (message, _outcome) = opened(Arc::clone(sink) as Arc<dyn ClientSink>);
    assert!(state.step_message(message).is_none());
}

/// The answers to requests and what a timer sends take memory too, and nobody may be talking.
#[tokio::test]
async fn other_work_than_lines_closes_connections_as_well() -> TestResult {
    for step in [StateCore::step_work, StateCore::step_wake] {
        let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
        let budget = Arc::clone(&fixture.context_mut()?.budget);
        let sink = LadderSink::new(1, &budget, &Arc::new(Mutex::new(Vec::new())));
        let state = fixture.state_mut()?;
        open(state, &sink);

        sink.fill(0, budget.capacity() / 10)?;
        step(state);
        assert!(!sink.is_closed(), "there is enough memory");
        let _pin = charge_to(&budget, 95)?;
        step(state);
        assert!(sink.is_closed());
    }
    Ok(())
}

/// A connection only knows roughly how much memory waits for its client.
#[tokio::test]
async fn nobody_is_closed_once_the_pool_has_recovered() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let budget = Arc::clone(&fixture.context_mut()?.budget);
    let order = Arc::new(Mutex::new(Vec::new()));
    let sinks = [1, 2, 3, 4].map(|generation| LadderSink::new(generation, &budget, &order));
    let state = fixture.state_mut()?;
    for sink in &sinks {
        open(state, sink);
    }
    for sink in sinks.iter().skip(1) {
        sink.fill(1, 0)?;
        sink.hold(budget.capacity() * 6 / 100)?;
    }
    let _pin = charge_to(&budget, 95)?;
    state.step_work();
    assert_eq!(*lock(&order), [2, 3], "95 - 2 * 6 is less than 85");
    Ok(())
}
