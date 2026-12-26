//! Two ways to drive the router. A [`Harness`] owns it beside a live state core, so that a test
//! can call each of its functions. A [`Node`] is the whole state core, one step at a time.
#![forbid(unsafe_code)]

use std::io::Cursor;
use std::sync::atomic::AtomicU64;

use agenc_relay_admin::AdminAuditPhase;
use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_client_wire::{MAX_LOGIN_MESSAGE_BYTES, PayloadJoiner, split_payload};
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::login::DeviceLoginChallenge;
use agenc_relay_conversations::service::{Answer, Operation, Request};
use agenc_relay_domain::federation::{ProjectedEvent, SessionEventView, SessionRecord};
use agenc_relay_storage::StorageError;
use agenc_relay_testkit::deterministic_cloak;
use agenc_relay_types::{AccountId, DisplayName, LoginMechanism, Revision, SessionId};
use tokio::sync::mpsc;

use super::*;
use crate::cancel::CancellationToken;
use crate::connection::reader::run_reader;
use crate::connection::sink::ClientSink;
use crate::connection::{ReaderLimits, ServiceObject};
use crate::federation::PeerIdentity;
use crate::federation::edge::EdgeCompletion;
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::{MAX_REQUESTS_PER_CONNECTION, SourceAddressKey, StateCoreMessage};
use crate::test_support::{
    AccountClient, Asked, FinishedWork, FrameSink, LoginDevice, Observed, StateCoreFixture,
    close_notice, command_executor, edge_router, federation_coordinator, observer, received,
    registration_config, varied_entropy,
};

use crate::state_core::{AdminCoreResult, StateCore};
pub(super) use crate::test_support::TestResult;
use crate::test_support::audit::{audit_event_of, signed_command};

/// The name of every node under test.
pub(super) const NODE: &str = "server.example";

/// The password of every account that a test creates.
pub(super) const PASSWORD: &str = "correct horse battery staple";

/// What the node with the router under test is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    /// A node that has no account service.
    Plain,
    /// A node on its own.
    Hosted,
    /// An edge whose link to the coordinator is down.
    Edge,
    /// A coordinator without peers.
    Coordinator,
}

/// What a test can change about the router.
pub(super) struct Options {
    pub(super) role: Role,
    pub(super) allow_guests: bool,
    pub(super) access_token: Option<[u8; 32]>,
    pub(super) has_history: bool,
    pub(super) entropy: Vec<u8>,
}

impl Options {
    pub(super) fn role(role: Role) -> Self {
        Self {
            role,
            allow_guests: true,
            access_token: None,
            has_history: false,
            entropy: varied_entropy(),
        }
    }
}

/// The router under test and the state core whose context it borrows.
pub(super) struct Harness {
    pub(super) fixture: StateCoreFixture,
    pub(super) router: RegistrationRouter,
}

fn coordinator_identity() -> PeerIdentity {
    PeerIdentity::new(
        ServerId::from_bytes([90; 16]),
        "hub.example",
        [12; 32],
        [13; 32],
    )
}

/// Whether the client got a line with this text.
pub(super) fn saw(sink: &FrameSink, text: &str) -> bool {
    line_index(&sink.lines(), text).is_some()
}

/// The first line with this text.
pub(super) fn line_index(lines: &[String], text: &str) -> Option<usize> {
    lines.iter().position(|line| line.contains(text))
}

/// The lines from number `from` on, up to the first with this text.
pub(super) fn lines_through(lines: &[String], from: usize, last: &str) -> TestResult<Vec<String>> {
    let lines = lines.get(from..).ok_or("too few lines")?;
    let end = line_index(lines, last).ok_or_else(|| format!("no {last:?}: {lines:?}"))?;
    Ok(lines.iter().take(end + 1).cloned().collect())
}

/// The name of the batch that this line opens as the answer to `label`.
pub(super) fn batch_opened_with<'a>(opening: &'a str, label: &str) -> TestResult<&'a str> {
    let name = opening
        .strip_prefix(&format!("@label={label} :{NODE} BATCH +"))
        .and_then(|rest| rest.strip_suffix(" labeled-response"));
    name.ok_or_else(|| format!("no batch for {label}: {opening}").into())
}

/// The lines of an answer to `label` that is one batch, without their batch tags.
pub(super) fn batched(reply: &[String], label: &str) -> TestResult<Vec<String>> {
    let [opening, inside @ .., closing] = reply else {
        return Err(format!("not a batch: {reply:?}").into());
    };
    let name = batch_opened_with(opening, label)?;
    assert_eq!(*closing, format!(":{NODE} BATCH -{name}"));
    let tag = format!("@batch={name} ");
    let lines = inside.iter().map(|line| line.strip_prefix(&tag));
    let lines: Option<Vec<String>> = lines.map(|line| line.map(str::to_owned)).collect();
    lines.ok_or_else(|| format!("a line outside the batch: {reply:?}").into())
}

/// The command or the number of a line of the server.
pub(super) fn command(line: &str) -> &str {
    let line = line.strip_prefix('@').map_or(line, |tagged| {
        tagged.split_once(' ').map_or("", |(_, line)| line)
    });
    line.split(' ').nth(1).unwrap_or_default()
}

pub(super) fn commands(lines: &[String]) -> Vec<&str> {
    lines.iter().map(|line| command(line)).collect()
}

impl Harness {
    pub(super) fn new(role: Role) -> TestResult<Self> {
        Self::with(Options::role(role))
    }

    pub(super) fn with(options: Options) -> TestResult<Self> {
        let mut fixture = StateCoreFixture::new(options.entropy)?;
        let accounts = match options.role {
            Role::Hosted | Role::Coordinator => Some(fixture.account_service_config()?),
            Role::Plain | Role::Edge => None,
        };
        let mut config = registration_config(&fixture.identity, NODE);
        config.policy.allow_guests = options.allow_guests;
        config.access_token = options.access_token.map(Zeroizing::new);
        config.has_history = options.has_history;
        let router = RegistrationRouter::new(config, accounts, command_executor()?)?;
        let router = match options.role {
            Role::Edge => edge_router(router, &fixture.identity, NODE, coordinator_identity()),
            Role::Coordinator => {
                router.with_federation(federation_coordinator(&fixture.identity, Vec::new())?)
            }
            Role::Plain | Role::Hosted => router,
        };
        Ok(Self { fixture, router })
    }

    /// Opens a connection whose queue takes every line or none.
    pub(super) fn open(&mut self, number: u64, admit: bool) -> TestResult<Arc<FrameSink>> {
        let generation = ConnectionGeneration::new(number);
        let sink = FrameSink::new(generation, admit);
        let context = self.fixture.context_mut()?;
        context.sessions_mut().open(
            generation,
            ListenerPurpose::ClientOnion,
            SourceAddressKey::onion_listener(),
            Arc::clone(&sink) as Arc<dyn ClientSink>,
        )?;
        self.router.connection_opened(context, generation);
        Ok(sink)
    }

    /// Runs a line of a client at once and without charging it.
    pub(super) fn line(&mut self, number: u64, line: &str) -> TestResult<RouteOutcome> {
        let message = received(line.as_bytes())?;
        let (generation, mut state) = self.take(number)?;
        let context = self.fixture.context_mut()?;
        let observation = CommandObservation::of(&message, None);
        let received = ReceivedLine {
            message,
            observation,
        };
        let router = &mut self.router;
        let outcome = router.run_line(context, generation, &mut state, received, true);
        router.put_back(context, generation, state, outcome);
        Ok(outcome)
    }

    /// Hands a line to the router as the state core does.
    pub(super) fn send(&mut self, number: u64, line: &str) -> TestResult<RouteOutcome> {
        let message = received(line.as_bytes())?;
        let context = self.fixture.context_mut()?;
        let observation = CommandObservation::of(&message, None);
        let generation = ConnectionGeneration::new(number);
        Ok(self.router.route(context, generation, message, observation))
    }

    /// A line of a client as an edge remembers it while the coordinator works on it.
    pub(super) fn forwarded(&mut self, number: u64, line: &str) -> TestResult<Box<ParsedMessage>> {
        let mut message = received(line.as_bytes())?;
        let generation = ConnectionGeneration::new(number);
        let state = self.router.connections.get_mut(&generation);
        state.ok_or("no connection")?.address_answer(&mut message);
        Ok(Box::new(message))
    }

    /// What the state machine of the connection wants done for a line, without doing it.
    pub(super) fn actions(
        &mut self,
        number: u64,
        line: &str,
    ) -> TestResult<Vec<RegistrationAction>> {
        let message = received(line.as_bytes())?;
        let now = self.fixture.context_mut()?.now().get();
        let (generation, mut state) = self.take(number)?;
        let actions = state.registration.message(message, now, &state.advertised);
        self.router.connections.insert(generation, state);
        actions.map_err(|error| format!("the line is refused: {error:?}").into())
    }

    /// Does what a state machine may want done.
    pub(super) fn drive(
        &mut self,
        number: u64,
        actions: Vec<RegistrationAction>,
    ) -> TestResult<RouteOutcome> {
        let (generation, mut state) = self.take(number)?;
        let context = self.fixture.context_mut()?;
        let line = ClientLine::none();
        let router = &mut self.router;
        let outcome = router.drive_actions(context, generation, &mut state, actions, line);
        router.connections.insert(generation, state);
        Ok(outcome)
    }

    fn take(&mut self, number: u64) -> TestResult<(ConnectionGeneration, ConnectionState)> {
        let generation = ConnectionGeneration::new(number);
        let state = self.router.connections.remove(&generation);
        Ok((
            generation,
            state.ok_or("the router has no such connection")?,
        ))
    }

    /// Whether the relay has given up a connection.
    pub(super) fn sink_gone(&mut self, number: u64) -> TestResult<bool> {
        let sessions = self.fixture.context_mut()?.sessions();
        let sink = sessions.sink_for_generation(ConnectionGeneration::new(number));
        Ok(sink.is_none())
    }

    /// Lets the transport of a connection end without a word to the router.
    pub(super) fn drop_transport(&mut self, number: u64) -> TestResult {
        let sessions = self.fixture.context_mut()?.sessions_mut();
        sessions.mark_sink_gone(ConnectionGeneration::new(number));
        Ok(())
    }

    /// Lets a client go. What it has sent before is still carried out.
    pub(super) fn leave(&mut self, number: u64) -> TestResult {
        let generation = ConnectionGeneration::new(number);
        let notice = close_notice(generation, CloseReason::TransportLoss, 0)?;
        let sessions = self.fixture.context_mut()?.sessions_mut();
        match sessions.begin_physical_close(notice) {
            Ok(Some(_)) => Ok(()),
            _ => Err("the client has left before".into()),
        }
    }

    /// Tells the router that a connection has ended.
    pub(super) fn close(&mut self, number: u64) -> TestResult {
        let context = self.fixture.context_mut()?;
        let generation = ConnectionGeneration::new(number);
        self.router
            .connection_closed(context, generation, CloseReason::TransportLoss);
        Ok(())
    }

    /// Has the staged batch stored and tells the router.
    pub(super) async fn settle(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        let context = self.fixture.context_mut()?;
        self.router.batch_applied(context);
        self.router.batch_settled(context);
        Ok(())
    }

    /// Registers a guest.
    pub(super) async fn register(&mut self, number: u64, nick: &str) -> TestResult<Arc<FrameSink>> {
        let sink = self.open(number, true)?;
        self.line(number, &format!("NICK {nick}"))?;
        self.line(number, &format!("USER {nick} 0 * :Real {nick}"))?;
        self.settle().await?;
        Ok(sink)
    }

    /// Sends the last line of a registration. The result is the number of the event with which the
    /// state machine wants to hear about the session.
    pub(super) fn commit(&mut self, number: u64, line: &str) -> TestResult<u64> {
        match self.actions(number, line)?.pop() {
            Some(RegistrationAction::CommitRegistration { generation, .. }) => Ok(generation),
            other => Err(format!("expected the registration commit, got {other:?}").into()),
        }
    }

    /// The session of a guest of this edge, as the coordinator describes it.
    pub(super) fn guest(&self, user: u8, nick: &str) -> TestResult<SessionRecord> {
        Ok(SessionRecord {
            session_id: SessionId::from_bytes([user; 16]),
            user_id: UserId::from_bytes([user; 16]),
            home_server_id: self.fixture.identity.server_id,
            session_revision: Revision::new(1),
            account: None,
            nickname: Nickname::parse(nick)?,
            display_name: DisplayName::prepare("Real")?,
            public_cloak: deterministic_cloak(user)?,
            account_label: None,
            away: None,
        })
    }

    /// The coordinator has opened a session for a client of this edge. The edge hears first what
    /// everybody hears who may see the session, and then the answer to its client.
    pub(super) fn session_opened(
        &mut self,
        number: u64,
        event_generation: u64,
        session: SessionRecord,
    ) -> TestResult {
        let registered = EdgeCompletion::SessionRegistered {
            generation: ConnectionGeneration::new(number),
            session_id: session.session_id,
            user_id: session.user_id,
            event_generation,
        };
        let visible = ProjectedEvent::SessionVisible(SessionEventView {
            source: session.source_view(),
            home_projection: Some(session),
            channels: Vec::new(),
        });
        let edge = self.router.edge.as_mut().ok_or("not an edge")?;
        edge.replica_mut().apply(&visible, number)?;
        self.complete(registered)
    }

    /// Tells the clients of this edge what the coordinator has answered.
    pub(super) fn complete(&mut self, completion: EdgeCompletion) -> TestResult {
        let context = self.fixture.context_mut()?;
        self.router.apply_edge_completion(context, completion);
        self.router.run_held_lines(context);
        Ok(())
    }

    /// Moves the clock and fires every timer that is due.
    pub(super) fn fire_timers_at(&mut self, ticks: u64) -> TestResult<usize> {
        let context = self.fixture.context_mut()?;
        context.set_monotonic_for_test(ticks);
        let mut fired = 0_usize;
        while let Some(entry) = {
            let now = context.now();
            context.timers_mut().pop_due(now)
        } {
            self.router.timer_fired(context, entry);
            fired = fired.saturating_add(1);
        }
        Ok(fired)
    }

    pub(super) fn state(&self, number: u64) -> TestResult<&ConnectionState> {
        let state = self
            .router
            .connections
            .get(&ConnectionGeneration::new(number));
        state.ok_or_else(|| "the router has no such connection".into())
    }
}

/// The state core of a node on its own, stepped by hand.
///
/// Its clock stands still. A batch therefore reaches storage only when the test settles it, and
/// a spent rate does not come back.
pub(super) struct Node {
    fixture: StateCoreFixture,
    clients: BTreeMap<u64, Client>,
}

struct Client {
    sink: Arc<FrameSink>,
    /// How many lines it has sent.
    sent: u64,
    /// How many requests for the encrypted chats it has made.
    requests: u32,
}

/// What the relay sends back for one message of a login.
pub(super) struct Reply {
    /// The message of the account service, if there is one.
    pub(super) message: Vec<u8>,
    /// The commands and numbers of the other lines.
    pub(super) codes: Vec<String>,
}

impl Node {
    pub(super) fn new() -> TestResult<Self> {
        let mut node = Self {
            fixture: StateCoreFixture::with_registration_router(varied_entropy())?,
            clients: BTreeMap::new(),
        };
        node.start()?;
        Ok(node)
    }

    fn start(&mut self) -> TestResult {
        let context = self.context()?;
        context.set_monotonic_for_test(10);
        context.use_default_limits_for_test();
        Ok(())
    }

    /// Stops the node and starts it again. Nobody is connected then, and the clocks start anew.
    pub(super) fn restart(&mut self) -> TestResult {
        self.clients.clear();
        self.fixture
            .restart_registration_storage(varied_entropy())?;
        self.start()
    }

    /// Goes on from a backup of itself.
    pub(super) async fn restore(&mut self) -> TestResult {
        self.fixture.lose_bulk_rows().await?;
        self.restart()
    }

    pub(super) fn context(&mut self) -> TestResult<&mut StateCoreContext> {
        Ok(self.fixture.context_mut()?)
    }

    /// Has the staged batch stored.
    pub(super) async fn settle(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await
    }

    /// Hands the staged batch to storage, and does not wait for the answer.
    pub(super) fn submit(&mut self) -> TestResult {
        self.fixture.state_mut()?.submit_fixture_batch()
    }

    /// From now on every batch is refused, because the database is full.
    pub(super) fn fill_database(&mut self) -> TestResult {
        self.fixture.state_mut()?.fill_fixture_database();
        Ok(())
    }

    /// Has the staged batch refused before storage gets it.
    pub(super) fn refuse_batch(&mut self, error: StorageError) -> TestResult {
        let state = self.fixture.state_mut()?;
        state.reject_fixture_batch_before_submission(error)
    }

    /// Waits for a worker and goes on with what it has done.
    pub(super) async fn finish_work(&mut self) -> TestResult {
        let work = self.fixture.next_finished_work().await?;
        self.go_on_with(work)
    }

    /// Waits for a worker of the crypto pool and says that it has failed.
    pub(super) async fn fail_work(&mut self) -> TestResult {
        let mut message = self.fixture.next_crypto_completion().await?;
        message.output = Err(agenc_relay_crypto::CryptoWorkerError::QueueFull);
        self.go_on_with(FinishedWork::Crypto(message))
    }

    fn go_on_with(&mut self, work: FinishedWork) -> TestResult {
        self.fixture.state_mut()?.step_finished_work(work);
        Ok(())
    }

    /// Moves the clock and fires every timer that is due.
    pub(super) fn advance(&mut self, millis: u64) -> TestResult {
        let context = self.context()?;
        let later = context.now().get() + millis;
        context.set_monotonic_for_test(later);
        self.fixture.state_mut()?.step_wake();
        Ok(())
    }

    /// Tells the node that another minute is over, as it hears it all the time.
    pub(super) fn minute(&mut self) -> TestResult {
        self.fixture.state_mut()?.step_fixture_minute();
        Ok(())
    }

    /// Moves the clock until the client has a line with this text. An answer in pages goes on
    /// with one page at a time.
    pub(super) fn deliver_until(&mut self, sink: &FrameSink, text: &str) -> TestResult {
        for _ in 0..32 {
            if saw(sink, text) {
                return Ok(());
            }
            self.advance(50)?;
        }
        Err(format!("no {text:?}: {:?}", sink.lines()).into())
    }

    /// The network of the node.
    pub(super) const fn network(&self) -> NetworkId {
        self.fixture.identity.network_id
    }

    pub(super) fn step(&mut self, message: StateCoreMessage) -> TestResult {
        if let StateCoreMessage::Line {
            generation,
            sequence,
            ..
        } = &message
            && let Some(client) = self.clients.get_mut(&generation.get())
        {
            client.sent = *sequence;
        }
        match self.fixture.state_mut()?.step_message(message) {
            None => Ok(()),
            Some(exit) => Err(format!("the state core stopped: {exit:?}").into()),
        }
    }

    pub(super) fn open(&mut self, number: u64) -> TestResult<Arc<FrameSink>> {
        let generation = ConnectionGeneration::new(number);
        let sink = FrameSink::new(generation, true);
        let (acknowledgement, _accepted) = tokio::sync::oneshot::channel();
        self.step(StateCoreMessage::Opened {
            generation,
            purpose: ListenerPurpose::ClientOnion,
            source: SourceAddressKey::onion_listener(),
            sink: Arc::clone(&sink) as Arc<dyn ClientSink>,
            acknowledgement,
        })?;
        let client = Client {
            sink: Arc::clone(&sink),
            sent: 0,
            requests: 0,
        };
        self.clients.insert(number, client);
        Ok(sink)
    }

    pub(super) fn line(&mut self, number: u64, line: &str) -> TestResult {
        self.bytes(number, line.as_bytes())
    }

    /// Has a reader take lines from the socket of a client. The test hands over what comes out.
    pub(super) fn read(
        &mut self,
        number: u64,
        lines: String,
        limits: ReaderLimits,
    ) -> TestResult<mpsc::Receiver<StateCoreMessage>> {
        let client = self.clients.get(&number).ok_or("no such client")?;
        let (sender, read) = mpsc::channel(MAX_REQUESTS_PER_CONNECTION);
        tokio::spawn(run_reader(
            Cursor::new(lines.into_bytes()),
            ConnectionGeneration::new(number),
            limits,
            None,
            sender,
            CancellationToken::root(),
            Arc::new(AtomicU64::new(client.sent)),
        ));
        Ok(read)
    }

    /// Lets the client leave without a word.
    pub(super) fn close(&mut self, number: u64) -> TestResult {
        let client = self.clients.remove(&number).ok_or("no such client")?;
        let state = self.fixture.state_mut()?;
        state.close_fixture_connection(ConnectionGeneration::new(number), client.sent)
    }

    /// Sends what may be no line of a client.
    pub(super) fn bytes(&mut self, number: u64, line: &[u8]) -> TestResult {
        let client = self.clients.get_mut(&number).ok_or("no such client")?;
        client.sent += 1;
        let sequence = client.sent;
        self.step(StateCoreMessage::Line {
            generation: ConnectionGeneration::new(number),
            sequence,
            message: Box::new(received(line)?),
            place: None,
        })
    }

    /// Whether the relay still wants to talk to this client.
    pub(super) fn is_open(&mut self, number: u64) -> TestResult<bool> {
        let sessions = self.context()?.sessions();
        let sink = sessions.sink_for_generation(ConnectionGeneration::new(number));
        Ok(sink.is_some())
    }

    /// Whether the names after a JOIN or an answer in pages still wait to be started.
    pub(super) fn holds_seed(&mut self, number: u64) -> TestResult<bool> {
        let generation = ConnectionGeneration::new(number);
        Ok(self.context()?.has_local_join_seed(generation))
    }

    /// Registers a guest that uses no capabilities.
    pub(super) async fn register(
        &mut self,
        number: u64,
        nickname: &str,
    ) -> TestResult<Arc<FrameSink>> {
        let sink = self.open(number)?;
        self.enter(number, nickname).await?;
        Ok(sink)
    }

    /// Opens a connection and asks for capabilities. The registration waits for `CAP END`.
    pub(super) fn negotiate(
        &mut self,
        number: u64,
        capabilities: &str,
    ) -> TestResult<Arc<FrameSink>> {
        let sink = self.open(number)?;
        self.line(number, "CAP LS 302")?;
        self.line(number, &format!("CAP REQ :{capabilities}"))?;
        assert!(
            saw(&sink, &format!(" ACK :{capabilities}")),
            "{:?}",
            sink.lines()
        );
        Ok(sink)
    }

    /// Ends the registration of a connection.
    pub(super) async fn enter(&mut self, number: u64, nickname: &str) -> TestResult {
        self.line(number, &format!("NICK {nickname}"))?;
        self.line(number, &format!("USER {nickname} 0 * :Real {nickname}"))?;
        if !self.context()?.is_storing() {
            self.line(number, "CAP END")?;
        }
        self.settle().await?;
        let client = self.clients.get(&number).ok_or("no such client")?;
        if saw(&client.sink, &format!(" 001 {nickname} ")) {
            return Ok(());
        }
        Err(format!("not registered: {:?}", client.sink.lines()).into())
    }

    /// The session of a connection.
    pub(super) fn session(&mut self, number: u64) -> TestResult<BoundSession> {
        let sessions = self.context()?.sessions();
        let connection = sessions.connection(ConnectionGeneration::new(number));
        let session = connection.and_then(crate::state_core::session::ConnectionEntry::session);
        session.ok_or_else(|| "no session".into())
    }

    /// Whose session a connection has.
    pub(super) fn account(&mut self, number: u64) -> TestResult<Option<AccountId>> {
        let user = self.session(number)?.user_id;
        let session = self.context()?.domain().session(user).ok_or("no session")?;
        Ok(session.account_id())
    }

    /// Sends a sealed message and opens the answer to it. The first message of a login follows the
    /// name of its mechanism. The result is the answer and the numbers after it.
    pub(super) async fn ask(
        &mut self,
        number: u64,
        mechanism: Option<LoginMechanism>,
        asked: Asked,
    ) -> TestResult<(AccountAnswer, Vec<String>)> {
        if let Some(mechanism) = mechanism {
            self.line(number, &format!("AUTHENTICATE {}", mechanism.name()))?;
        }
        let reply = self.send(number, &asked.message).await?;
        Ok((asked.open(&reply.message)?, reply.codes))
    }

    /// Sends a message of a login and does the work that it makes, until the client has an answer.
    pub(super) async fn send(&mut self, number: u64, message: &[u8]) -> TestResult<Reply> {
        let replies = self.send_together(vec![(number, message)]).await?;
        replies.into_iter().next().ok_or_else(|| "no reply".into())
    }

    /// Sends the messages of several clients before it does any work.
    pub(super) async fn send_together(
        &mut self,
        messages: Vec<(u64, &[u8])>,
    ) -> TestResult<Vec<Reply>> {
        let mut asked = Vec::new();
        for (number, message) in messages {
            let client = self.clients.get(&number).ok_or("no such client")?;
            let sink = Arc::clone(&client.sink);
            asked.push((sink.lines().len(), sink));
            for chunk in split_payload(message) {
                self.line(number, &format!("AUTHENTICATE {}", chunk.as_str()))?;
            }
        }
        while asked
            .iter()
            .any(|(before, sink)| sink.lines().len() == *before)
        {
            if self.context()?.is_storing() {
                self.settle().await?;
            } else {
                self.finish_work().await?;
            }
        }
        let replies = asked.into_iter();
        replies
            .map(|(before, sink)| read_reply(sink.lines().get(before..).unwrap_or_default()))
            .collect()
    }

    /// Has storage read as much as it can at a time, for nobody.
    pub(super) fn occupy_storage(&mut self) -> TestResult {
        self.fixture.occupy_storage()
    }

    /// Creates an account. The connection is logged in then.
    pub(super) async fn create_account(
        &mut self,
        number: u64,
        login: &str,
        root: [u8; 32],
    ) -> TestResult<AccountId> {
        let service = AccountClient::new(self.network())?;
        let (asked, registration) = service.start_creation(login, PASSWORD, None)?;
        let create = Some(LoginMechanism::Create);
        let (challenge, _) = self.ask(number, create, asked).await?;
        let asked = service.finish_creation(registration, challenge, root)?;
        let (answer, codes) = self.ask(number, None, asked).await?;
        assert_eq!(codes, ["903"]);
        match answer {
            AccountAnswer::Created(account) => Ok(account),
            _ => Err("no account".into()),
        }
    }

    /// Logs in with a password. The result is the last answer and the numbers after it.
    pub(super) async fn log_in(
        &mut self,
        number: u64,
        login: &str,
        action: LoginAction,
    ) -> TestResult<(AccountAnswer, Vec<String>)> {
        let service = AccountClient::new(self.network())?;
        let (asked, proof) = service.start_login(login, PASSWORD)?;
        let password = Some(LoginMechanism::Password);
        let (challenge, _) = self.ask(number, password, asked).await?;
        let asked = service.finish_login(proof, challenge, action)?;
        self.ask(number, None, asked).await
    }

    /// Logs a device in over a TLS connection that `binding` names. The device sends `roster`.
    pub(super) async fn log_in_device(
        &mut self,
        number: u64,
        device: &impl LoginDevice,
        roster: &agenc_relay_conversations::identity::Roster,
        binding: [u8; 32],
    ) -> TestResult<Vec<String>> {
        let client = self.clients.get(&number).ok_or("no such client")?;
        client.sink.bind_channel(binding);
        let start = device.start_login(roster);
        self.line(number, "AUTHENTICATE AGENC-DEVICE")?;
        let reply = self.send(number, &start.encode()?).await?;
        let challenge = DeviceLoginChallenge::decode(&reply.message)?;
        let proof = device.finish_login(&start, &challenge, &binding, roster)?;
        Ok(self.send(number, &proof).await?.codes)
    }

    /// Sends a request for the encrypted chats. The result is its number.
    pub(super) fn post(&mut self, number: u64, request: &[u8]) -> TestResult<u32> {
        let client = self.clients.get_mut(&number).ok_or("no such client")?;
        client.requests += 1;
        let context = self.fixture.context_mut()?;
        let memory = context.reserve_output_backing(request.len())?;
        let request = ServiceRequest {
            generation: ConnectionGeneration::new(number),
            number: client.requests,
            object: Some(ServiceObject::new(request, Some(memory))),
        };
        let number = request.number;
        self.fixture.state_mut()?.step_fixture_request(request);
        Ok(number)
    }

    /// Makes a request and does the work that it makes, until the client has the answer.
    pub(super) async fn request<O: Operation + Clone>(
        &mut self,
        number: u64,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        let request: Request = request.clone().into();
        let request = self.post(number, &request.encode()?)?;
        let client = self.clients.get(&number).ok_or("no such client")?;
        let sink = Arc::clone(&client.sink);
        loop {
            let answers = sink.objects().answers;
            let answer = answers.iter().find(|(answered, _)| *answered == request);
            if let Some((_, answer)) = answer {
                return Ok(O::decode_answer(answer)?);
            }
            if !self.go_on().await? {
                self.finish_work().await?;
            }
        }
    }

    /// Lets the node store what it can store, and do what it does by itself. `false`: there is
    /// nothing, except for what workers and storage are doing.
    pub(super) async fn go_on(&mut self) -> TestResult<bool> {
        if self.context()?.is_storing() {
            self.settle().await?;
            return Ok(true);
        }
        Ok(self.fixture.state_mut()?.step_fixture_work())
    }

    /// Lets an operator change something. The answer can come after several batches.
    pub(super) async fn operate(&mut self, command: &str) -> TestResult<AdminCoreResult> {
        let mut answer = self.begin_operation(command)?;
        while self.context()?.is_storing() {
            self.settle().await?;
        }
        Ok(answer.try_recv()?)
    }

    /// Hands a change by an operator to storage. The result is what the operator waits for.
    pub(super) fn begin_operation(
        &mut self,
        command: &str,
    ) -> TestResult<oneshot::Receiver<AdminCoreResult>> {
        let now = self.context()?.utc_now()?.get();
        let command = signed_command(command)?;
        let event = audit_event_of(AdminAuditPhase::CommittedMutation, &command, now)?;
        self.fixture.state_mut()?.step_fixture_mutation(event)
    }

    /// Has somebody count and log what the node does from now on.
    pub(super) fn observe(&mut self) -> TestResult<Observed> {
        let (observer, observed) = observer();
        self.fixture.state_mut()?.install_observer(observer);
        Ok(observed)
    }

    /// The state core, for what an operator wants to know.
    pub(super) fn state(&mut self) -> TestResult<&StateCore> {
        Ok(self.fixture.state_mut()?)
    }
}

/// Reads the lines that follow a message of a login.
fn read_reply(lines: &[String]) -> TestResult<Reply> {
    let mut joiner = PayloadJoiner::new(MAX_LOGIN_MESSAGE_BYTES);
    let mut message = Vec::new();
    let mut codes = Vec::new();
    for line in lines {
        if command(line) != "AUTHENTICATE" {
            codes.push(command(line).to_owned());
            continue;
        }
        let (_, chunk) = line.rsplit_once(' ').ok_or("no parameter")?;
        let joined = joiner.push(chunk).map_err(|_| "not a payload")?;
        if let Some(joined) = joined {
            message = joined.to_vec();
        }
    }
    Ok(Reply { message, codes })
}
