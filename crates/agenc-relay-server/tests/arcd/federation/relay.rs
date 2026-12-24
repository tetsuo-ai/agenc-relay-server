//! A TCP relay between edge A and the coordinator, which a test cuts, heals
//! and slows down.

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::{
    AdminClient, NETWORK_WAIT, Network, RunningNetwork, TestResult, failure, links_established,
    reserve_loopback_address, run_network_on, wait_for_account_authority,
};

/// A TCP relay edge A dials in place of the coordinator's federation
/// listener, which the test cuts and heals.
pub(super) struct Relay {
    address: SocketAddr,
    /// Bytes forwarded so far, both directions together.
    traffic: Arc<AtomicU64>,
    /// Milliseconds the relay holds what edge A sends before forwarding it.
    delay: Arc<AtomicU64>,
    /// Milliseconds the relay holds what the coordinator sends edge A.
    inbound_delay: Arc<AtomicU64>,
    open: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
    acceptor: Option<thread::JoinHandle<()>>,
}

impl Relay {
    fn start(target: SocketAddr) -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let open = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let traffic = Arc::new(AtomicU64::new(0));
        let delay = Arc::new(AtomicU64::new(0));
        let inbound_delay = Arc::new(AtomicU64::new(0));
        let streams = Arc::new(Mutex::new(Vec::new()));
        let acceptor = {
            let (open, stop, streams) = (open.clone(), stop.clone(), streams.clone());
            let (traffic, delay) = (traffic.clone(), delay.clone());
            let inbound_delay = inbound_delay.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok((inbound, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(20));
                        continue;
                    };
                    if !open.load(Ordering::SeqCst) {
                        drop(inbound);
                        continue;
                    }
                    let Ok(outbound) = TcpStream::connect(target) else {
                        continue;
                    };
                    let pipes = (|| -> io::Result<()> {
                        inbound.set_nonblocking(false)?;
                        let (from, to) = (inbound.try_clone()?, outbound.try_clone()?);
                        let (sent, held) = (traffic.clone(), delay.clone());
                        thread::spawn(move || forward_held(from, to, sent, held));
                        let (from, to) = (outbound.try_clone()?, inbound.try_clone()?);
                        let (sent, held) = (traffic.clone(), inbound_delay.clone());
                        thread::spawn(move || forward_held(from, to, sent, held));
                        if let Ok(mut live) = streams.lock() {
                            live.push(inbound.try_clone()?);
                            live.push(outbound.try_clone()?);
                        }
                        Ok(())
                    })();
                    drop(pipes);
                }
            })
        };
        Ok(Self {
            address,
            traffic,
            delay,
            inbound_delay,
            open,
            stop,
            streams,
            acceptor: Some(acceptor),
        })
    }

    /// Closes the relayed link and refuses new ones until healed.
    pub(super) fn cut(&self) {
        self.open.store(false, Ordering::SeqCst);
        if let Ok(mut live) = self.streams.lock() {
            for stream in live.drain(..) {
                let _closed = stream.shutdown(Shutdown::Both);
            }
        }
    }

    pub(super) fn heal(&self) {
        self.open.store(true, Ordering::SeqCst);
    }

    pub(super) fn traffic(&self) -> u64 {
        self.traffic.load(Ordering::SeqCst)
    }

    /// Holds what edge A sends for `delay` before forwarding it, so a cut
    /// drops what is still held.
    pub(super) fn hold_outbound(&self, delay: Duration) {
        self.delay.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// Holds what the coordinator sends edge A for `delay` before
    /// forwarding it, so a cut drops what is still held.
    pub(super) fn hold_inbound(&self, delay: Duration) {
        self.inbound_delay.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }
}

/// Chunks the relay's holding stage keeps at most; the reader waits beyond.
const HELD_CHUNKS: usize = 256;

/// Copies `from` to `to`, counting every forwarded byte, holding each chunk
/// for the relay's delay in that direction first; when `from` ends, what is
/// still held is written only while `to` stays open, so a cut drops it, and
/// `to` is closed.
fn forward_held(
    mut from: TcpStream,
    mut to: TcpStream,
    traffic: Arc<AtomicU64>,
    delay: Arc<AtomicU64>,
) {
    let (held, release) = sync_channel::<(Instant, Vec<u8>)>(HELD_CHUNKS);
    let writer = thread::spawn(move || {
        for (due, bytes) in release {
            thread::sleep(due.saturating_duration_since(Instant::now()));
            if to.write_all(&bytes).is_err() {
                break;
            }
            traffic.fetch_add(
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
        }
        let _closed = to.shutdown(Shutdown::Both);
    });
    let mut buffer = [0_u8; 16 * 1024];
    while let Ok(read) = from.read(&mut buffer) {
        let Some(bytes) = buffer.get(..read).filter(|bytes| !bytes.is_empty()) else {
            break;
        };
        let due = Instant::now() + Duration::from_millis(delay.load(Ordering::SeqCst));
        if held.send((due, bytes.to_vec())).is_err() {
            break;
        }
    }
    drop(held);
    let _joined = writer.join();
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.cut();
        if let Some(acceptor) = self.acceptor.take() {
            let _joined = acceptor.join();
        }
    }
}

/// Coordinator link closures and edge A link establishments so far.
pub(super) fn link_events(network: &Network) -> (usize, usize) {
    (
        network
            .coordinator
            .log_text()
            .matches("event=federation_link_closed")
            .count(),
        links_established(&network.edge_a),
    )
}

/// Runs `scenario` over a network whose edge A dials the coordinator
/// through the relay, and stops every daemon.
pub(super) fn run_relayed(
    scenario: impl FnOnce(&Network, &Relay, &mut RunningNetwork) -> TestResult,
) -> TestResult {
    let coordinator = reserve_loopback_address()?;
    let relay = Relay::start(coordinator)?;
    let network = Network::with_addresses(coordinator, relay.address)?;
    run_network_on(&network, |network, nodes| scenario(network, &relay, nodes))
}

/// Waits until the coordinator has logged `count` link closures.
pub(super) fn wait_for_closures(network: &Network, count: usize) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while link_events(network).0 < count {
        if Instant::now() >= deadline {
            return Err(failure("the coordinator never saw the cut link close"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// How long edge A's relayed link must carry nothing before it is cut.
const QUIET: Duration = Duration::from_millis(500);

/// The coordinator's unacknowledged deliveries, over every peer.
fn unacknowledged_deliveries(network: &Network) -> TestResult<u64> {
    AdminClient::connect(&network.coordinator)?
        .stats("FEDERATION")?
        .into_iter()
        .find(|(name, _)| name == "base_outbox_objects")
        .map(|(_, value)| value)
        .ok_or_else(|| failure("the federation outbox counter is missing"))
}

/// Waits, within the network wait, until the coordinator holds no
/// unacknowledged delivery and edge A's relayed link has carried
/// nothing for `QUIET`, so the refusal tests cut a link that carries nothing
/// the test does not control and replay only what they arranged. A resume
/// needs no such wait: the in-flight test cuts without it.
fn settled(network: &Network, relay: &Relay) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    let mut seen = relay.traffic();
    let mut quiet_since = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(50));
        let traffic = relay.traffic();
        if traffic != seen {
            seen = traffic;
            quiet_since = Instant::now();
        } else if quiet_since.elapsed() >= QUIET && unacknowledged_deliveries(network)? == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(failure("edge A's link never settled before the cut"));
        }
    }
}

/// Cuts edge A's link once it has settled and waits until the coordinator
/// saw it close.
pub(super) fn cut_settled(network: &Network, relay: &Relay) -> TestResult {
    settled(network, relay)?;
    cut(network, relay)
}

/// Heals edge A's link, waits until edge A links again, lets it replay its
/// origins, and requires that the link then stays up: one establishment and
/// no further closure.
pub(super) fn heal_and_hold(
    network: &Network,
    relay: &Relay,
    settle: impl FnOnce() -> TestResult,
) -> TestResult {
    let (closures, established) = link_events(network);
    relay.heal();
    wait_for_established(network, established + 1)?;
    thread::sleep(Duration::from_secs(3));
    settle()?;
    thread::sleep(Duration::from_secs(2));
    if link_events(network) != (closures, established + 1) {
        return Err(failure(format!(
            "edge A's link failed after it replayed its origins: {:?} -> {:?}",
            (closures, established + 1),
            link_events(network)
        )));
    }
    Ok(())
}

/// Cuts edge A's link and waits until the coordinator saw it close.
pub(super) fn cut(network: &Network, relay: &Relay) -> TestResult {
    let (closures, _) = link_events(network);
    relay.cut();
    wait_for_closures(network, closures + 1)
}

/// Waits until edge A has logged `count` established links and has its
/// account authority.
pub(super) fn wait_for_established(network: &Network, count: usize) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while link_events(network).1 < count {
        if Instant::now() >= deadline {
            return Err(failure("edge A never linked again"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    wait_for_account_authority(&network.edge_a)
}
