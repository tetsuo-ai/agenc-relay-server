//! The whole way of a request: from the socket of a client to the router, and the way of the answer
//! back. A router that is made for these tests answers the requests.
#![forbid(unsafe_code)]

mod measure;

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use agenc_relay_client_wire::WireMessage;
use agenc_relay_config::ListenerName;
use agenc_relay_conversations::framing::{FramingError, Incoming, Kind, Line, Outgoing};
use agenc_relay_conversations::limits::MAX_OBJECT_BYTES;
use agenc_relay_transport::{
    CLIENT_ALPN, ClientTlsStream, ServerTrust, TlsIdentity, client_config, server_config,
};
use rustls::pki_types::ServerName;
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::support::{Controls, run_parts};
use super::*;
use crate::budget::{MEMORY_QUANTUM_BYTES, MemoryBudget};
use crate::connection::{ConnectionLimits, ServiceObject, ServiceRequest};
use crate::listener::{
    BoundAddress, ConnectionObserver, ListenerContext, ListenerSet, ListenerSource, ListenerSpec,
    PermissiveAdmission,
};
use crate::state_core::{
    CloseReason, CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCoreContext,
};
use crate::test_support::varied_entropy;
use crate::tls::HandshakeLimiter;

/// What a client returns, which runs in a task of its own.
type ClientResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// What a test may take. The machine may be busy with other things.
const PATIENCE: Duration = Duration::from_secs(120);
const MAX_CLIENTS: usize = 256;
/// What the relay's TLS identity is made of.
const IDENTITY: [u8; 32] = [51; 32];

/// The first byte of a request that wants [`Answering::download`].
const DOWNLOAD: u8 = b'd';
/// The first byte of a request that only wants to be received.
const UPLOAD: u8 = b'u';

/// Answers every `PING` and every request at once. The answer to a request is the request itself,
/// unless it asks for something else.
struct Answering {
    download: Arc<[u8]>,
}

impl CommandRouter for Answering {
    fn connection_opened(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        if let Some(sink) = context.sessions().sink_for_generation(generation) {
            sink.allow_requests(MAX_OBJECT_BYTES);
        }
    }

    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        if message.fault().is_some() {
            return RouteOutcome::Close(CloseReason::ProtocolError);
        }
        if message.command() == "PING" {
            let token = message.parameters().first().map(String::as_str);
            let pong = WireMessage::new(context.server_prefix(), "PONG", &[], token);
            if let Ok(pong) = pong {
                // Nobody is there any more to miss it if this fails.
                let _sent = context.send_to(generation, vec![pong]);
            }
            return RouteOutcome::Continue;
        }
        DefaultRouter.route(context, generation, message, observation)
    }

    fn requested(&mut self, context: &mut StateCoreContext, request: ServiceRequest) {
        let Some(sink) = context.sessions().sink_for_generation(request.generation) else {
            return;
        };
        let Some(object) = request.object else {
            return;
        };
        let memory = context.backing_reservations();
        let answer = match object.bytes().first() {
            Some(&DOWNLOAD) => {
                let bytes = Arc::clone(&self.download);
                let permit = memory.reserve(bytes.len()).ok();
                ServiceObject::new(bytes, permit)
            }
            Some(&UPLOAD) => ServiceObject::new([1], None),
            _ => object,
        };
        sink.answer(request.number, answer);
    }
}

struct Unobserved;

impl ConnectionObserver for Unobserved {}

/// What a test needs to know of the relay.
#[derive(Clone)]
struct Relay {
    address: SocketAddr,
    budget: Arc<MemoryBudget>,
    /// What the relay occupies once every connection has ended.
    idle_bytes: u64,
}

fn listen(controls: &Controls, budget: &Arc<MemoryBudget>) -> TestResult<ListenerSet> {
    let identity = TlsIdentity::self_signed(&IDENTITY)?;
    let listener = ListenerSpec {
        name: ListenerName::parse("test")?,
        purpose: ListenerPurpose::ClientTls,
        source: ListenerSource::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))),
        max_connections: MAX_CLIENTS,
        tls: Some(server_config(identity, CLIENT_ALPN, None)?),
        local_admin: None,
    };
    let context = ListenerContext {
        budget: Arc::clone(budget),
        handshakes: HandshakeLimiter::new(64)?,
        client_slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
        admission: Arc::new(PermissiveAdmission),
        observer: Arc::new(Unobserved),
        inbox: controls.inbox.clone(),
        connection_closes: controls.closes.clone(),
        admin: None,
        limits: ConnectionLimits::DEFAULT,
        runtime_config: None,
        federation_accepts: None,
    };
    Ok(ListenerSet::start(
        vec![listener],
        context,
        &controls.token,
    )?)
}

/// Runs a relay as long as `clients` needs it.
async fn with_relay<Clients>(clients: impl FnOnce(Relay) -> Clients) -> TestResult
where
    Clients: Future<Output = ClientResult> + Send + 'static,
{
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    state.router = Box::new(Answering {
        download: object(MAX_OBJECT_BYTES).into(),
    });
    let budget = fixture.context_mut()?.backing_budget_for_test();
    let running = run_parts(fixture.take_run_parts()?, |controls| async move {
        let listeners = listen(&controls, &budget)?;
        let [(_, BoundAddress::Tcp(address))] = listeners.addresses() else {
            return Err("this is not one TCP listener".into());
        };
        let relay = Relay {
            address: *address,
            // The first connection leaves the line that says why connections close, and the table
            // of the clients' addresses.
            idle_bytes: budget.charged() + 2 * MEMORY_QUANTUM_BYTES,
            budget,
        };
        let ended = tokio::time::timeout(PATIENCE, tokio::spawn(clients(relay))).await;
        listeners.stop_accepting();
        listeners.cancel_connections();
        listeners.join().await?;
        let stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        stopped.map_err(|_| "stop")?;
        Ok(ended??.map_err(|error| error.to_string())?)
    });
    let (exit, (), _state) = Box::pin(running).await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(())
}

impl Relay {
    async fn connect(&self) -> ClientResult<(ClientReader, ClientWriter)> {
        let socket = TcpStream::connect(self.address).await?;
        socket.set_nodelay(true)?;
        let key = *TlsIdentity::self_signed(&IDENTITY)?.key_sha256();
        let tls = client_config(ServerTrust::Key(key), CLIENT_ALPN, None)?;
        let name = ServerName::try_from("relay.example")?;
        let stream = ClientTlsStream::handshake(socket, tls, name, CLIENT_ALPN).await?;
        let (reading, writing) = tokio::io::split(stream);
        Ok((
            ClientReader(BufReader::with_capacity(65_536, reading)),
            ClientWriter(writing),
        ))
    }

    /// Waits until no connection occupies any memory.
    async fn is_idle(&self) {
        while self.budget.charged() != self.idle_bytes {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

struct ClientReader(BufReader<ReadHalf<ClientTlsStream<TcpStream>>>);
struct ClientWriter(WriteHalf<ClientTlsStream<TcpStream>>);

/// What a client reads.
#[derive(Debug, Eq, PartialEq)]
enum Heard {
    Object(u32, Vec<u8>),
    Chat(String),
}

impl ClientReader {
    /// Reads up to the end of the next object, or the next line of the chat if it comes before.
    async fn next(&mut self, incoming: &mut Incoming) -> ClientResult<Heard> {
        let mut line = String::new();
        loop {
            line.clear();
            if self.0.read_line(&mut line).await? == 0 {
                return Err("the relay has ended the connection".into());
            }
            let text = line.strip_suffix("\r\n").ok_or("a line without an end")?;
            let text = text.strip_prefix(":server.example ").ok_or(text)?;
            let Some(text) = text.strip_prefix("CONV ") else {
                return Ok(Heard::Chat(text.to_owned()));
            };
            let object = incoming.push(&Line::parse(text)?, MAX_OBJECT_BYTES, |_| true)?;
            if let Some(object) = object {
                let bytes = object.bytes.ok_or("a lost object")?;
                return Ok(Heard::Object(object.id, bytes));
            }
        }
    }
}

impl ClientWriter {
    async fn line(&mut self, line: &str) -> ClientResult {
        self.0.write_all(format!("{line}\r\n").as_bytes()).await?;
        Ok(self.0.flush().await?)
    }
}

/// Runs clients at the same time and returns what they return.
async fn all<T: Send + 'static>(
    clients: impl IntoIterator<Item = impl Future<Output = ClientResult<T>> + Send + 'static>,
) -> ClientResult<Vec<T>> {
    let mut tasks: JoinSet<ClientResult<T>> = clients.into_iter().collect();
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        results.push(result??);
    }
    Ok(results)
}

/// Bytes that differ from each other and ask for themselves.
fn object(length: usize) -> Vec<u8> {
    let numbers = (0_u32..).flat_map(u32::to_be_bytes);
    numbers.take(length).collect()
}

fn object_lines(number: u32, bytes: &[u8]) -> Result<Vec<String>, FramingError> {
    let lines = Outgoing::new(Kind::Client, number, bytes.into())?;
    Ok(lines.map(|line| format!("CONV {line}")).collect())
}

/// Sends requests of these lengths, and a `PING` before every eighth of their lines.
async fn send_requests(mut writing: ClientWriter, lengths: &[usize]) -> ClientResult {
    let mut pings = 0..;
    for (number, length) in (1..).zip(lengths) {
        for (index, line) in object_lines(number, &object(*length))?.iter().enumerate() {
            if index % 8 == 0
                && let Some(ping) = pings.next()
            {
                writing.line(&format!("PING :{ping}")).await?;
            }
            writing.line(line).await?;
        }
    }
    Ok(())
}

/// Reads the answers to [`send_requests`].
async fn read_answers(mut reading: ClientReader, lengths: &[usize]) -> ClientResult {
    let lines = lengths.iter().map(|length| length.div_ceil(6_144));
    let pings: usize = lines.map(|lines| lines.div_ceil(8)).sum();
    let mut pongs = 0;
    let mut answers = (1..).zip(lengths).peekable();
    let mut incoming = Incoming::new(&[Kind::Client]);
    while pongs < pings || answers.peek().is_some() {
        match reading.next(&mut incoming).await? {
            Heard::Chat(line) => {
                assert_eq!(line, format!("PONG :{pongs}"));
                pongs += 1;
            }
            Heard::Object(number, bytes) => {
                let (expected, length) = answers.next().ok_or("too many answers")?;
                assert_eq!(number, expected);
                assert!(bytes == object(*length), "answer {number} differs");
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_chat_and_send_requests_over_the_same_connections() -> TestResult {
    const LENGTHS: &[usize] = &[1, 6_144, 6_145, MAX_OBJECT_BYTES, 100_000, 2];
    with_relay(|relay| async move {
        let clients = std::iter::repeat_n(relay.clone(), 4).map(|relay| async move {
            let (reading, writing) = relay.connect().await?;
            tokio::try_join!(
                send_requests(writing, LENGTHS),
                read_answers(reading, LENGTHS)
            )
        });
        all(clients).await?;
        relay.is_idle().await;
        Ok(())
    })
    .await
}

/// Whatever is under way, a client that is gone leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_that_closes_gives_all_memory_back() -> TestResult {
    with_relay(|relay| async move {
        let request = object_lines(1, &object(MAX_OBJECT_BYTES))?;
        for lines in [0, 1, 60, request.len()] {
            let (reading, mut writing) = relay.connect().await?;
            for line in request.iter().take(lines) {
                writing.line(line).await?;
            }
            writing.line("PING :done").await?;
            drop((reading, writing));
            relay.is_idle().await;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_line_ends_its_connection_and_no_other() -> TestResult {
    with_relay(|relay| async move {
        let (mut wrong, mut writing) = relay.connect().await?;
        let (mut other, mut other_writing) = relay.connect().await?;
        writing.line("CONV 2 1 0 :AA").await?;
        let mut rest = Vec::new();
        wrong.0.read_to_end(&mut rest).await?;
        assert_eq!(rest, b"");
        other_writing.line("CONV 1 1 0 :AA").await?;
        let mut incoming = Incoming::new(&[Kind::Client]);
        let answer = other.next(&mut incoming).await?;
        assert_eq!(answer, Heard::Object(1, vec![0]));
        Ok(())
    })
    .await
}
