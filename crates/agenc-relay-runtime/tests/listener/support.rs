//! A running set of listeners in place of the relay, and clients that connect to it.

use std::error::Error;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_client_wire::WireMessage;
use agenc_relay_config::ListenerName;
use agenc_relay_runtime::budget::{MemoryBudget, allocation_charge};
use agenc_relay_runtime::cancel::CancellationToken;
use agenc_relay_runtime::connection::{
    AdmittedConnection, ClientQueueDemand, ClientSink, ConnectionExit, ConnectionGeneration,
    ConnectionLimits, SharedClientFrame,
};
use agenc_relay_runtime::federation::AcceptedFederationSocket;
use agenc_relay_runtime::listener::{
    AcceptAdmission, AdmissionVerdict, BoundAddress, ConnectionObserver, ListenerContext,
    ListenerError, ListenerSet, ListenerSource, ListenerSpec, PermissiveAdmission, RefusalReason,
    UNIX_SOCKET_DIRECTORY_MODE,
};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::{
    CloseReason, ConnectionCloseInbox, ConnectionOpenOutcome, SourceAddressKey, StateCoreMessage,
    connection_close_channel,
};
use agenc_relay_runtime::tls::HandshakeLimiter;
use agenc_relay_transport::{
    CLIENT_ALPN, ServerTrust, TlsHandshakeError, TlsIdentity, TlsStream, client_config,
    server_config,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;
pub(crate) type Client = TlsStream<TcpStream>;
pub(crate) type Sink = Arc<dyn ClientSink>;

/// The name in the public certificate; a client that knows the key does not look at it.
pub(crate) const RELAY_NAME: &str = "relay.example";
const PATIENCE: Duration = Duration::from_secs(10);

/// What the listeners told their observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    Admitted(ListenerPurpose),
    Refused(ListenerPurpose, RefusalReason),
    Closed(ConnectionGeneration, CloseReason),
}

/// Passes on what the listeners tell, in order.
pub(crate) struct Observer {
    events: mpsc::Sender<Event>,
    /// How many listeners are open.
    pub(crate) listeners: AtomicU64,
    handshakes_begun: AtomicU64,
    /// How many handshakes have ended.
    pub(crate) handshakes: AtomicU64,
    admitted: AtomicU64,
    refused: AtomicU64,
}

impl ConnectionObserver for Observer {
    fn listener_opened(&self, _: ListenerPurpose) {
        self.listeners.fetch_add(1, Ordering::SeqCst);
    }

    fn listener_closed(&self, _: ListenerPurpose) {
        self.listeners.fetch_sub(1, Ordering::SeqCst);
    }

    fn tls_started(&self) {
        self.handshakes_begun.fetch_add(1, Ordering::SeqCst);
    }

    fn tls_finished(&self) {
        self.handshakes.fetch_add(1, Ordering::SeqCst);
    }

    fn admitted(&self, connection: &AdmittedConnection) {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        let _ = self.events.try_send(Event::Admitted(connection.purpose));
    }

    fn admin_admitted(&self, purpose: ListenerPurpose) {
        let _ = self.events.try_send(Event::Admitted(purpose));
    }

    fn refused(&self, purpose: ListenerPurpose, reason: RefusalReason) {
        self.refused.fetch_add(1, Ordering::SeqCst);
        let _ = self.events.try_send(Event::Refused(purpose, reason));
    }

    fn closed(&self, exit: &ConnectionExit) {
        let _ = self
            .events
            .try_send(Event::Closed(exit.generation, exit.reason));
    }
}

/// What the listeners share with the rest of the relay.
pub(crate) struct Options {
    pub(crate) budget_bytes: u64,
    pub(crate) handshakes: usize,
    pub(crate) client_slots: usize,
    pub(crate) inbox_capacity: usize,
    pub(crate) admission: Arc<dyn AcceptAdmission>,
    /// Where connections of other relays go.
    pub(crate) links: Option<mpsc::Sender<AcceptedFederationSocket>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            budget_bytes: 64 * 1_048_576,
            handshakes: 16,
            client_slots: 16,
            inbox_capacity: 16,
            admission: Arc::new(PermissiveAdmission),
            links: None,
        }
    }
}

/// Admits every socket and counts.
#[derive(Default)]
pub(crate) struct CountingAdmission {
    admitted: AtomicU64,
    released: AtomicU64,
}

impl CountingAdmission {
    /// How many sockets were admitted and how many of these have been given back.
    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.admitted.load(Ordering::SeqCst),
            self.released.load(Ordering::SeqCst),
        )
    }
}

impl AcceptAdmission for CountingAdmission {
    fn admit(&self, _: ListenerPurpose, _: SourceAddressKey) -> AdmissionVerdict {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        AdmissionVerdict::Admit
    }

    fn released(&self, _: SourceAddressKey) {
        self.released.fetch_add(1, Ordering::SeqCst);
    }
}

/// A connection that waits for the relay to take it or not.
pub(crate) struct Opened {
    pub(crate) generation: ConnectionGeneration,
    pub(crate) purpose: ListenerPurpose,
    pub(crate) source: SourceAddressKey,
    pub(crate) sink: Sink,
    pub(crate) answer: oneshot::Sender<ConnectionOpenOutcome>,
}

/// Running listeners and the test's end of everything they share with the relay.
pub(crate) struct Harness {
    pub(crate) set: ListenerSet,
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) handshakes: HandshakeLimiter,
    pub(crate) observer: Arc<Observer>,
    pub(crate) root: CancellationToken,
    client_slots: Arc<Semaphore>,
    client_slot_count: usize,
    inbox: mpsc::Receiver<StateCoreMessage>,
    events: mpsc::Receiver<Event>,
    closes: ConnectionCloseInbox,
}

impl Harness {
    pub(crate) fn start(specs: Vec<ListenerSpec>, options: Options) -> Result<Self, ListenerError> {
        Self::start_below(CancellationToken::root(), specs, options)
    }

    pub(crate) fn start_below(
        root: CancellationToken,
        specs: Vec<ListenerSpec>,
        options: Options,
    ) -> Result<Self, ListenerError> {
        let budget = Arc::new(MemoryBudget::new(options.budget_bytes));
        let handshakes =
            HandshakeLimiter::new(options.handshakes).map_err(|_| ListenerError::Bind)?;
        let client_slots = Arc::new(Semaphore::new(options.client_slots));
        let (sender, events) = mpsc::channel(256);
        let observer = Arc::new(Observer {
            events: sender,
            admitted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            listeners: AtomicU64::new(0),
            handshakes_begun: AtomicU64::new(0),
            handshakes: AtomicU64::new(0),
        });
        let (sender, inbox) = mpsc::channel(options.inbox_capacity);
        let (connection_closes, closes) = connection_close_channel();
        let context = ListenerContext {
            budget: Arc::clone(&budget),
            handshakes: handshakes.clone(),
            client_slots: Arc::clone(&client_slots),
            admission: options.admission,
            observer: observer.clone(),
            inbox: sender,
            connection_closes,
            admin: None,
            limits: ConnectionLimits::DEFAULT,
            runtime_config: None,
            federation_accepts: options.links,
        };
        let set = ListenerSet::start(specs, context, &root)?;
        Ok(Self {
            set,
            budget,
            handshakes,
            observer,
            root,
            client_slots,
            client_slot_count: options.client_slots,
            inbox,
            events,
            closes,
        })
    }

    /// One listener for clients, which takes this many connections at a time.
    pub(crate) fn for_clients(max_connections: usize, options: Options) -> TestResult<Self> {
        let tls = relay_tls(CLIENT_ALPN)?;
        let spec = tcp_spec(ListenerPurpose::ClientTls, max_connections, Some(tls))?;
        Ok(Self::start(vec![spec], options)?)
    }

    pub(crate) fn address(&self) -> TestResult<SocketAddr> {
        match self.set.addresses() {
            [(_, BoundAddress::Tcp(address))] => Ok(*address),
            _ => Err("this is not one TCP listener".into()),
        }
    }

    pub(crate) async fn connect(&self) -> TestResult<Client> {
        Ok(connect(self.address()?, client_tls(CLIENT_ALPN)?).await??)
    }

    /// The next thing the listeners tell.
    pub(crate) async fn event(&mut self) -> TestResult<Event> {
        within(self.events.recv()).await
    }

    /// The next message for the relay's state.
    async fn message(&mut self) -> TestResult<StateCoreMessage> {
        within(self.inbox.recv()).await
    }

    /// Whether nothing has reached the relay's state.
    pub(crate) fn is_quiet(&mut self) -> bool {
        self.inbox.try_recv().is_err()
    }

    /// Waits until a line has filled the last place for messages to the relay's state.
    pub(crate) async fn until_busy(&self) -> TestResult {
        until(|| self.inbox.capacity() == 0).await
    }

    /// Waits for the next connection and leaves it to the test to take it.
    pub(crate) async fn opened(&mut self) -> TestResult<Opened> {
        let event = self.event().await?;
        let StateCoreMessage::Opened {
            generation,
            purpose,
            source,
            sink,
            acknowledgement,
        } = self.message().await?
        else {
            return Err("a line came before the connection".into());
        };
        assert_eq!(event, Event::Admitted(purpose));
        assert_eq!(sink.generation(), generation);
        Ok(Opened {
            generation,
            purpose,
            source,
            sink,
            answer: acknowledgement,
        })
    }

    /// Takes the next connection.
    pub(crate) async fn accept(&mut self) -> TestResult<(ConnectionGeneration, Sink)> {
        let opened = self.opened().await?;
        opened
            .answer
            .send(ConnectionOpenOutcome::Accepted)
            .map_err(|_| "the connection has gone")?;
        Ok((opened.generation, opened.sink))
    }

    /// The next line of this connection, without its prefix and tags.
    pub(crate) async fn line(&mut self, expected: ConnectionGeneration) -> TestResult<String> {
        let StateCoreMessage::Line {
            generation,
            message,
            ..
        } = self.message().await?
        else {
            return Err("this is not a line".into());
        };
        assert_eq!(generation, expected);
        Ok(message.to_line()?.to_string())
    }

    /// Checks that no connection holds anything, except the slots with which a listener waits for
    /// its next socket.
    pub(crate) fn assert_idle(&self) {
        assert_eq!(self.budget.charged(), 0, "memory");
        assert_eq!(
            self.client_slots.available_permits(),
            self.client_slot_count,
            "client slots"
        );
        let held = self.handshakes.capacity() - self.handshakes.available();
        assert!(held <= self.set.addresses().len(), "handshake slots");
    }

    /// Ends the listeners, checks that everything has come back, and returns how many clients were
    /// admitted and how many connections refused.
    pub(crate) async fn finish(self) -> TestResult<(u64, u64)> {
        self.set.control().stop_accepting();
        self.set.control().cancel_connections();
        tokio::time::timeout(PATIENCE, self.set.join()).await??;
        // The memory of a connection comes back when the relay has seen that it closed.
        drop(self.closes);
        assert_eq!(self.budget.charged(), 0, "memory");
        assert_eq!(self.handshakes.available(), self.handshakes.capacity());
        assert_eq!(
            self.client_slots.available_permits(),
            self.client_slot_count
        );
        let observer = &self.observer;
        assert_eq!(
            observer.handshakes_begun.load(Ordering::SeqCst),
            observer.handshakes.load(Ordering::SeqCst),
            "every handshake has an end"
        );
        let told = [&observer.admitted, &observer.refused];
        let [admitted, refused] = told.map(|count| count.load(Ordering::SeqCst));
        Ok((admitted, refused))
    }
}

/// Waits for something that nobody tells.
pub(crate) async fn until(is_so: impl Fn() -> bool) -> TestResult {
    let looking = async {
        while !is_so() {
            tokio::task::yield_now().await;
        }
    };
    Ok(tokio::time::timeout(PATIENCE, looking).await?)
}

pub(crate) async fn within<T>(awaited: impl Future<Output = Option<T>>) -> TestResult<T> {
    Ok(tokio::time::timeout(PATIENCE, awaited)
        .await?
        .ok_or("the listeners have ended")?)
}

pub(crate) fn relay_identity() -> TestResult<TlsIdentity> {
    Ok(TlsIdentity::self_signed(&[51; 32])?)
}

pub(crate) fn relay_tls(alpn: &[u8]) -> TestResult<Arc<ServerConfig>> {
    Ok(server_config(relay_identity()?, alpn, None)?)
}

/// The TLS of a client that knows the relay by its key.
pub(crate) fn client_tls(alpn: &[u8]) -> TestResult<Arc<ClientConfig>> {
    let trust = ServerTrust::Key(*relay_identity()?.key_sha256());
    Ok(client_config(trust, alpn, None)?)
}

pub(crate) fn tcp_spec(
    purpose: ListenerPurpose,
    max_connections: usize,
    tls: Option<Arc<ServerConfig>>,
) -> TestResult<ListenerSpec> {
    let source = ListenerSource::Tcp(SocketAddr::from(([127, 0, 0, 1], 0)));
    spec(purpose, source, max_connections, tls)
}

pub(crate) fn spec(
    purpose: ListenerPurpose,
    source: ListenerSource,
    max_connections: usize,
    tls: Option<Arc<ServerConfig>>,
) -> TestResult<ListenerSpec> {
    Ok(ListenerSpec {
        name: ListenerName::parse("test")?,
        purpose,
        source,
        max_connections,
        tls,
        local_admin: None,
    })
}

/// Connects to the address. The inner result is that of the TLS handshake.
pub(crate) async fn connect(
    address: SocketAddr,
    tls: Arc<ClientConfig>,
) -> TestResult<Result<Client, TlsHandshakeError>> {
    let socket = TcpStream::connect(address).await?;
    handshake(socket, tls, RELAY_NAME).await
}

pub(crate) async fn handshake<S>(
    socket: S,
    tls: Arc<ClientConfig>,
    name: &'static str,
) -> TestResult<Result<TlsStream<S>, TlsHandshakeError>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let alpn = tls.alpn_protocols.first().cloned().unwrap_or_default();
    let name = ServerName::try_from(name)?;
    let handshake = TlsStream::connect(socket, tls, name, &alpn);
    Ok(tokio::time::timeout(PATIENCE, handshake).await?)
}

/// Reads to the end of the stream, which the relay has to announce.
pub(crate) async fn rest<S>(client: &mut TlsStream<S>) -> TestResult<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut received = Vec::new();
    tokio::time::timeout(PATIENCE, client.read_to_end(&mut received)).await??;
    // Without an announcement the stream ends once more, with an error.
    assert_eq!(client.read(&mut [0]).await?, 0);
    Ok(String::from_utf8(received)?)
}

/// Renders a line of the relay and charges the budget for it.
pub(crate) fn frame(
    budget: &MemoryBudget,
    command: &str,
    text: &str,
) -> TestResult<SharedClientFrame> {
    let message = WireMessage::new("server.test", command, &[], Some(text))?;
    let measured = message.measure()?;
    let mut memory = budget.try_acquire(allocation_charge(measured.bytes()))?;
    Ok(Arc::new(measured.encode(&mut memory)?))
}

/// Queues the line for the client, unless its queue is full.
pub(crate) fn send(
    budget: &MemoryBudget,
    sink: &Sink,
    frame: &SharedClientFrame,
) -> TestResult<bool> {
    let demand = ClientQueueDemand::new([frame.as_bytes().len()]);
    let Ok(tentative) = sink.try_reserve(demand) else {
        return Ok(false);
    };
    let backing = match tentative.backing_charge() {
        0 => None,
        charge => Some(budget.try_acquire(charge)?),
    };
    let prepared = sink.prepare(tentative, backing)?;
    sink.commit(prepared, vec![Arc::clone(frame)]);
    Ok(true)
}

/// A new directory for sockets, which is removed when this is dropped.
pub(crate) struct SocketDirectory(PathBuf);

impl SocketDirectory {
    /// Its name is short, as the path of a socket has at most 107 bytes.
    pub(crate) fn create() -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("ls-{}-{number}", std::process::id()));
        std::fs::create_dir(&path)?;
        let mode = std::fs::Permissions::from_mode(UNIX_SOCKET_DIRECTORY_MODE);
        std::fs::set_permissions(&path, mode)?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
