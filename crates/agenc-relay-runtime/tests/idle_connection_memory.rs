#![forbid(unsafe_code)]

//! What an idle client costs the relay.
//!
//! The clients live in another process, a copy of this test binary, so that their memory does not
//! count here. In place of the relay's state a stub takes every connection and keeps its sink. The
//! memory of this process is read from `/proc`, and so includes what the allocator adds.

use std::error::Error;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agenc_relay_config::{
    CRYPTO_WORKER_THREADS, LimitKey, LimitValues, ListenerName, MEMORY_BUDGET_BYTES, memory_pool,
};
use agenc_relay_runtime::budget::{CLIENT_CONNECTION_BASE_BYTES, MemoryBudget};
use agenc_relay_runtime::cancel::CancellationToken;
use agenc_relay_runtime::connection::ConnectionLimits;
use agenc_relay_runtime::listener::{
    BoundAddress, ConnectionObserver, ListenerContext, ListenerSet, ListenerSource, ListenerSpec,
    PermissiveAdmission,
};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::{
    ConnectionCloseInbox, ConnectionOpenOutcome, StateCoreMessage, connection_close_channel,
};
use agenc_relay_runtime::tls::HandshakeLimiter;
use agenc_relay_transport::{
    CLIENT_ALPN, ServerTrust, TlsIdentity, TlsStream, client_config, server_config,
};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, block_in_place};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Tells the other process where the listeners are.
const ADDRESSES: &str = "AGENC_IDLE_ADDRESSES";
/// Opens fewer clients than a relay admits by default in the test that opens all of them.
const POPULATION: &str = "AGENC_IDLE_POPULATION";
const READY: &str = "clients:";
/// Clients that come first, so that what the relay allocates only once does not count.
const FIRST_CLIENTS: usize = 32;

fn identity() -> TestResult<TlsIdentity> {
    Ok(TlsIdentity::self_signed(&[41; 32])?)
}

/// The other process: opens as many clients as each line of its input says, and keeps them.
#[tokio::test]
async fn the_clients_of_the_other_tests() -> TestResult {
    let Ok(text) = std::env::var(ADDRESSES) else {
        return Ok(());
    };
    let addresses = text
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<SocketAddr>, _>>()?;
    let trust = ServerTrust::Key(*identity()?.key_sha256());
    let tls = client_config(trust, CLIENT_ALPN, None)?;
    let name = ServerName::try_from("relay.example")?;
    let mut clients = Vec::new();
    for request in std::io::stdin().lines() {
        let count = request?.parse()?;
        for address in addresses.iter().cycle().take(count) {
            let socket = TcpStream::connect(address).await?;
            let tls = Arc::clone(&tls);
            clients.push(TlsStream::connect(socket, tls, name.clone(), CLIENT_ALPN).await?);
        }
        println!("{READY}{}", clients.len());
    }
    Ok(())
}

struct Clients {
    process: Child,
    requests: ChildStdin,
    answers: BufReader<ChildStdout>,
    count: usize,
}

impl Clients {
    fn start(addresses: &[SocketAddr]) -> TestResult<Self> {
        let addresses: Vec<String> = addresses.iter().map(SocketAddr::to_string).collect();
        let mut process = Command::new(std::env::current_exe()?)
            .args(["--exact", "the_clients_of_the_other_tests", "--nocapture"])
            .env(ADDRESSES, addresses.join(","))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let requests = process.stdin.take().ok_or("the process has no input")?;
        let answers = process.stdout.take().ok_or("the process has no output")?;
        Ok(Self {
            process,
            requests,
            answers: BufReader::new(answers),
            count: 0,
        })
    }

    fn open(&mut self, count: usize) -> TestResult {
        writeln!(self.requests, "{count}")?;
        self.count += count;
        let expected = format!("{READY}{}", self.count);
        let mut line = String::new();
        // The test harness of the process writes to the same output.
        while !line.trim_end().ends_with(&expected) {
            line.clear();
            if self.answers.read_line(&mut line)? == 0 {
                return Err("the clients have ended".into());
            }
        }
        Ok(())
    }

    fn finish(mut self) -> TestResult {
        drop(self.requests);
        std::io::copy(&mut self.answers, &mut std::io::sink())?;
        let status = self.process.wait()?;
        if !status.success() {
            return Err(format!("the clients failed: {status}").into());
        }
        Ok(())
    }
}

struct Observer;

impl ConnectionObserver for Observer {}

/// Listeners for clients that share the default memory budget.
struct Relay {
    set: ListenerSet,
    budget: Arc<MemoryBudget>,
    closes: ConnectionCloseInbox,
    state: JoinHandle<()>,
}

impl Relay {
    fn start(listeners: usize, clients: usize) -> TestResult<Self> {
        let pool = memory_pool(MEMORY_BUDGET_BYTES.default, CRYPTO_WORKER_THREADS.default)
            .ok_or("the default budget has no pool")?;
        let budget = Arc::new(MemoryBudget::new(pool));
        let (inbox, messages) = mpsc::channel(1_024);
        let (connection_closes, closes) = connection_close_channel();
        let context = ListenerContext {
            budget: Arc::clone(&budget),
            handshakes: HandshakeLimiter::new(64)?,
            client_slots: Arc::new(Semaphore::new(clients)),
            admission: Arc::new(PermissiveAdmission),
            observer: Arc::new(Observer),
            inbox,
            connection_closes,
            admin: None,
            limits: ConnectionLimits::DEFAULT,
            runtime_config: None,
            federation_accepts: None,
        };
        let specs = (0..listeners)
            .map(|_| listener(clients))
            .collect::<TestResult<Vec<_>>>()?;
        Ok(Self {
            set: ListenerSet::start(specs, context, &CancellationToken::root())?,
            budget,
            closes,
            state: tokio::spawn(take_every_connection(messages)),
        })
    }

    fn addresses(&self) -> Vec<SocketAddr> {
        let addresses = self.set.addresses().iter();
        addresses
            .filter_map(|(_, address)| match address {
                BoundAddress::Tcp(address) => Some(*address),
                BoundAddress::Unix(_) => None,
            })
            .collect()
    }

    /// Waits until these clients charge the budget for no more than their base, and returns the
    /// memory that this process then has.
    async fn settled(&self, clients: usize) -> TestResult<u64> {
        let expected = u64::try_from(clients)? * CLIENT_CONNECTION_BASE_BYTES;
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.budget.charged() != expected && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(self.budget.charged(), expected, "{clients} idle clients");
        resident_bytes()
    }

    async fn finish(self) -> TestResult {
        self.set.control().stop_accepting();
        self.set.control().cancel_connections();
        tokio::time::timeout(Duration::from_secs(120), self.set.join()).await??;
        drop(self.closes);
        assert_eq!(self.budget.charged(), 0);
        self.state.await?;
        Ok(())
    }
}

fn listener(max_connections: usize) -> TestResult<ListenerSpec> {
    Ok(ListenerSpec {
        name: ListenerName::parse("idle")?,
        purpose: ListenerPurpose::ClientTls,
        source: ListenerSource::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))),
        max_connections,
        tls: Some(server_config(identity()?, CLIENT_ALPN, None)?),
        local_admin: None,
    })
}

async fn take_every_connection(mut messages: mpsc::Receiver<StateCoreMessage>) {
    let mut sinks = Vec::new();
    while let Some(message) = messages.recv().await {
        if let StateCoreMessage::Opened {
            sink,
            acknowledgement,
            ..
        } = message
        {
            sinks.push(sink);
            let _ = acknowledgement.send(ConnectionOpenOutcome::Accepted);
        }
    }
}

fn resident_bytes() -> TestResult<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let kilobytes: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .and_then(|value| value.split_ascii_whitespace().next())
        .ok_or("the kernel does not say how much memory is resident")?
        .parse()?;
    Ok(kilobytes * 1_024)
}

/// Lets this many clients connect and do nothing, and checks what they cost.
async fn check_idle_clients(clients: usize, listeners: usize) -> TestResult {
    let relay = Relay::start(listeners, FIRST_CLIENTS + clients)?;
    let mut process = block_in_place(|| Clients::start(&relay.addresses()))?;
    block_in_place(|| process.open(FIRST_CLIENTS))?;
    let before = relay.settled(FIRST_CLIENTS).await?;
    let started = Instant::now();
    block_in_place(|| process.open(clients))?;
    let elapsed = started.elapsed();
    let after = relay.settled(FIRST_CLIENTS + clients).await?;
    let bytes = after.saturating_sub(before) / u64::try_from(clients)?;
    println!("{clients} idle clients connected in {elapsed:?}: {bytes} resident bytes for each");
    assert!(
        bytes <= CLIENT_CONNECTION_BASE_BYTES,
        "an idle client takes {bytes} bytes"
    );
    block_in_place(|| process.finish())?;
    relay.finish().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_client_costs_no_more_than_its_base_charge() -> TestResult {
    check_idle_clients(256, 1).await
}

/// Needs two descriptors for each client, several gigabytes of memory and a few minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "opens as many clients as a relay admits by default"]
async fn a_relay_with_the_default_budget_holds_all_the_clients_it_admits() -> TestResult {
    let clients = match std::env::var(POPULATION) {
        Ok(clients) => clients.parse()?,
        Err(_) => LimitValues::defaults().get(LimitKey::ClientConnections),
    };
    // One client address has too few ports for so many connections to one port of the relay.
    check_idle_clients(usize::try_from(clients)?, 8).await
}
