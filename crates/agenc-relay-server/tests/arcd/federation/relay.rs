//! The wire between edge A and the coordinator, which a test cuts, mends and slows down.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::{
    Member, Network, NodeFixture, RunningNetwork, TestResult, failure, links_established,
    reserve_loopback_address, run_network_on, user, wait_for_account_authority, wait_until,
};

/// How many pieces the wire holds in one direction. Its reader waits when there are more.
const HELD_PIECES: usize = 256;

/// The wire. Edge A dials it instead of the coordinator.
pub(super) struct Relay {
    address: SocketAddr,
    wire: Arc<Wire>,
}

/// What a test and the threads that carry the bytes share.
#[derive(Default)]
struct Wire {
    is_cut: AtomicBool,
    /// How many milliseconds the wire holds what edge A sends.
    outbound: Arc<AtomicU64>,
    /// How many milliseconds the wire holds what the coordinator sends.
    inbound: Arc<AtomicU64>,
    connections: Mutex<Vec<TcpStream>>,
}

impl Wire {
    fn connections(&self) -> MutexGuard<'_, Vec<TcpStream>> {
        self.connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Carries what edge A and the coordinator say on one connection.
    fn carry(&self, edge: TcpStream, coordinator: SocketAddr) -> std::io::Result<()> {
        let mut connections = self.connections();
        // A cut that comes now finds the connection among the others.
        if self.is_cut.load(Ordering::SeqCst) {
            return Ok(());
        }
        let coordinator = TcpStream::connect(coordinator)?;
        for (from, to, hold) in [
            (&edge, &coordinator, &self.outbound),
            (&coordinator, &edge, &self.inbound),
        ] {
            let (from, to, hold) = (from.try_clone()?, to.try_clone()?, hold.clone());
            thread::spawn(move || forward(from, to, &hold));
        }
        connections.extend([edge, coordinator]);
        Ok(())
    }
}

/// Copies `from` to `to`, and holds every piece for the time that the wire has then. What is held
/// when the wire is cut is lost.
fn forward(mut from: TcpStream, mut to: TcpStream, hold: &AtomicU64) {
    let (sender, held) = sync_channel::<(Instant, Vec<u8>)>(HELD_PIECES);
    let writer = thread::spawn(move || {
        for (due, piece) in held {
            thread::sleep(due.saturating_duration_since(Instant::now()));
            if to.write_all(&piece).is_err() {
                break;
            }
        }
        let _closed = to.shutdown(Shutdown::Both);
    });
    let mut buffer = [0_u8; 16 * 1024];
    while let Ok(read) = from.read(&mut buffer) {
        let due = Instant::now() + Duration::from_millis(hold.load(Ordering::SeqCst));
        let piece = buffer.get(..read).unwrap_or_default().to_vec();
        if piece.is_empty() || sender.send((due, piece)).is_err() {
            break;
        }
    }
    drop(sender);
    let _ended = writer.join();
}

impl Relay {
    /// Carries every connection to `coordinator`. The thread that accepts them ends with the
    /// process.
    fn start(coordinator: SocketAddr) -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let wire = Arc::new(Wire::default());
        let carrier = wire.clone();
        thread::spawn(move || {
            for edge in listener.incoming().map_while(Result::ok) {
                // The edge dials again when the coordinator is away.
                let _carried = carrier.carry(edge, coordinator);
            }
        });
        Ok(Self { address, wire })
    }

    /// Holds what edge A sends for a while before it goes on.
    pub(super) fn hold_outbound(&self, milliseconds: u64) {
        self.wire.outbound.store(milliseconds, Ordering::SeqCst);
    }

    /// Holds what the coordinator sends for a while before it goes on.
    pub(super) fn hold_inbound(&self, milliseconds: u64) {
        self.wire.inbound.store(milliseconds, Ordering::SeqCst);
    }

    /// Cuts the wire, whether it carries a link now or not.
    pub(super) fn sever(&self) {
        self.wire.is_cut.store(true, Ordering::SeqCst);
        for connection in self.wire.connections().drain(..) {
            let _closed = connection.shutdown(Shutdown::Both);
        }
    }

    /// Mends the wire. Edge A tries again when it wants to.
    pub(super) fn reconnect(&self) {
        self.wire.is_cut.store(false, Ordering::SeqCst);
    }

    /// Cuts the wire, and waits until the coordinator has seen it.
    pub(super) fn cut(&self, network: &Network) -> TestResult {
        let (closed, _) = link_events(network);
        self.sever();
        wait_until("the coordinator sees the cut", || {
            Ok(link_events(network).0 > closed)
        })
    }

    /// Mends the wire, waits until edge A is linked again, and lets `meanwhile` look at what
    /// arrives then. The new link has to last.
    pub(super) fn mend(
        &self,
        network: &Network,
        meanwhile: impl FnOnce() -> TestResult,
    ) -> TestResult {
        let (closed, established) = link_events(network);
        self.reconnect();
        wait_until("edge A is linked again", || {
            Ok(link_events(network).1 > established)
        })?;
        wait_for_account_authority(&network.edge_a)?;
        meanwhile()?;
        // The link carries everything in order, so this comes after all that it had to catch up.
        user(&network.edge_a, &format!("witness{established}"), "batch")?.quit("seen")?;
        let events = link_events(network);
        if events == (closed, established + 1) {
            Ok(())
        } else {
            Err(failure(format!("the new link did not last: {events:?}")))
        }
    }
}

/// How many links the coordinator has seen end, and how many edge A has made.
fn link_events(network: &Network) -> (usize, usize) {
    let log = network.coordinator.log_text();
    let closed = log.matches("event=federation_link_closed").count();
    (closed, links_established(&network.edge_a))
}

/// Runs `scenario` over a network whose edge A dials the coordinator through the relay.
pub(super) fn run_relayed(
    scenario: impl FnOnce(&Network, &Relay, &mut RunningNetwork) -> TestResult,
) -> TestResult {
    run_relayed_on(|_| Ok(()), scenario)
}

/// Runs `scenario` over such a network, after `configure` changed the configuration of every node.
pub(super) fn run_relayed_on(
    configure: fn(&NodeFixture) -> TestResult,
    scenario: impl FnOnce(&Network, &Relay, &mut RunningNetwork) -> TestResult,
) -> TestResult {
    let coordinator = reserve_loopback_address()?;
    let relay = Relay::start(coordinator)?;
    let network = Network::with_addresses(coordinator, relay.address)?;
    for member in Member::ALL {
        configure(network.node(member))?;
    }
    run_network_on(&network, |network, nodes| scenario(network, &relay, nodes))
}
