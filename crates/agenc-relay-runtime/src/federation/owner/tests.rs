//! Both owners of links over TCP connections on this machine, with real TLS.
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agenc_relay_client_support::endpoint::OnionAddress;
use agenc_relay_config::{PeerEndpoint, SocksEndpoint};
use agenc_relay_crypto::SigningKey;
use agenc_relay_transport::{
    Carrier, FEDERATION_ALPN, ServerTrust, TlsIdentity, client_config, server_config,
};
use agenc_relay_types::{FederationRole, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use super::{
    ControlRefusal, DialOwnerPlan, FederationControl, LinkOwnerShared, run_accept_owner,
    run_dial_owner,
};
use crate::RuntimeError;
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::federation::link::LinkHandle;
use crate::federation::{
    AcceptedFederationSocket, FederationInbound, LinkCloseReason, LinkEvent, LocalIdentity,
    PeerIdentity,
};
use crate::test_support::{Observed, TestDirectory, TestResult, observer};

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
const COORDINATOR: ServerId = ServerId::from_bytes([10; 16]);
const EDGE: ServerId = ServerId::from_bytes([20; 16]);
const EPOCH: RecoveryEpoch = RecoveryEpoch::from_bytes([5; 16]);
/// The longest wait of an edge before it connects again.
const WAIT: Duration = Duration::from_millis(300);
const PATIENCE: Duration = Duration::from_secs(20);

/// The keys and the names of a relay.
struct Identity {
    local: LocalIdentity,
    as_peer: PeerIdentity,
    tls: TlsIdentity,
}

impl Identity {
    fn new(seed: u8, server_id: ServerId, role: FederationRole) -> TestResult<Self> {
        let name = format!("relay{seed}.example");
        let signing = Arc::new(SigningKey::from_seed(&[seed; 64]));
        let tls = TlsIdentity::self_signed(&[seed; 32])?;
        let as_peer = PeerIdentity::new(
            server_id,
            &name,
            signing.public_key().fingerprint(),
            *tls.key_sha256(),
        );
        let incarnation = ServerIncarnation::from_bytes([seed; 16]);
        let local =
            LocalIdentity::new(NETWORK, server_id, &name, incarnation, EPOCH, role, signing)?;
        Ok(Self {
            local,
            as_peer,
            tls,
        })
    }

    fn coordinator() -> TestResult<Self> {
        Self::new(1, COORDINATOR, FederationRole::Coordinator)
    }

    fn edge() -> TestResult<Self> {
        Self::new(2, EDGE, FederationRole::Edge)
    }
}

/// A relay as far as its links go.
struct Relay {
    control: FederationControl,
    inbox: mpsc::Receiver<FederationInbound>,
    link: Option<LinkHandle>,
    observed: Observed,
    owner: JoinHandle<Result<(), RuntimeError>>,
}

impl Relay {
    async fn next(&mut self) -> TestResult<LinkEvent> {
        let message = timeout(PATIENCE, self.inbox.recv()).await?;
        Ok(message.ok_or("the owner of the links has gone")?.event)
    }

    /// The peer has proved who it is.
    async fn has_met_the_peer(&mut self) -> TestResult<&LinkHandle> {
        let LinkEvent::Established { handle, .. } = self.next().await? else {
            return Err("this is not a new link".into());
        };
        Ok(self.link.insert(handle))
    }

    /// The relay works together with the peer.
    async fn has_a_link(&mut self) -> TestResult {
        self.has_met_the_peer().await?.mark_up();
        Ok(())
    }

    async fn has_lost_the_link(&mut self) -> TestResult {
        if !matches!(self.next().await?, LinkEvent::Closed) {
            return Err("the link has not ended".into());
        }
        self.link = None;
        Ok(())
    }

    /// Ends the link like a state owner that does not want this peer.
    async fn refuse(&mut self) -> TestResult {
        let link = self.link.as_ref().ok_or("there is no link")?;
        link.close(LinkCloseReason::Refused);
        self.has_lost_the_link().await
    }

    /// Waits for the end of the owner. The result is what the log says about links.
    async fn log(self) -> TestResult<Vec<String>> {
        let Self {
            inbox,
            observed,
            owner,
            ..
        } = self;
        timeout(PATIENCE, owner).await???;
        drop(inbox);
        let mut events = Vec::new();
        for line in observed.log().await {
            let word = |name: &str| line.split(' ').find_map(|word| word.strip_prefix(name));
            let severity = word("severity=").ok_or("an event without a severity")?;
            let event = word("event=federation_link_").ok_or("an event of something else")?;
            events.push(match word("reason=") {
                Some(reason) => format!("{severity}: {event} {reason}"),
                None => format!("{severity}: {event}"),
            });
        }
        Ok(events)
    }
}

/// Where a coordinator listens. The connections get to it when the test wants it.
struct Entrance {
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    slots: Arc<Semaphore>,
    sockets: mpsc::Sender<AcceptedFederationSocket>,
}

impl Entrance {
    /// Another address of the same coordinator.
    async fn another(&self) -> TestResult<Self> {
        Ok(Self {
            listener: TcpListener::bind("127.0.0.1:0").await?,
            tls: Arc::clone(&self.tls),
            slots: Arc::clone(&self.slots),
            sockets: self.sockets.clone(),
        })
    }

    fn endpoint(&self) -> TestResult<PeerEndpoint> {
        Ok(PeerEndpoint::Tcp(self.listener.local_addr()?))
    }

    async fn accept(&self) -> TestResult<TcpStream> {
        Ok(timeout(PATIENCE, self.listener.accept()).await??.0)
    }

    async fn let_in(&self, stream: TcpStream) -> TestResult {
        let slot = Arc::clone(&self.slots).acquire_owned().await?;
        let socket = AcceptedFederationSocket::new(stream, Arc::clone(&self.tls), slot, None);
        let sent = self.sockets.send(socket).await;
        Ok(sent.map_err(|_| "the coordinator has stopped")?)
    }

    /// Lets everybody in from now on.
    fn open(self) {
        tokio::spawn(async move {
            while let Ok((stream, _)) = self.listener.accept().await {
                if self.let_in(stream).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Starts a coordinator that knows the edge. TLS lets the relays with these keys in.
async fn coordinator(
    root: &CancellationToken,
    keys: Vec<[u8; 32]>,
) -> TestResult<(Relay, Entrance)> {
    let Identity { local, tls, .. } = Identity::coordinator()?;
    let (inbound, inbox) = mpsc::channel(64);
    let (observer, observed) = observer();
    let peers = vec![Identity::edge()?.as_peer];
    let memory = Arc::new(MemoryBudget::new(1 << 24));
    let shared = LinkOwnerShared::new(local, peers, inbound, Some(observer), 1 << 20, memory);
    let control = FederationControl::new(FederationRole::Coordinator, [EDGE]);
    let (sockets, accepted) = mpsc::channel(4);
    let owner = run_accept_owner(accepted, Arc::new(shared), control.clone(), root.child()?);
    let relay = Relay {
        control,
        inbox,
        link: None,
        observed,
        owner: tokio::spawn(owner),
    };
    let entrance = Entrance {
        listener: TcpListener::bind("127.0.0.1:0").await?,
        tls: server_config(tls, FEDERATION_ALPN, Some(keys))?,
        slots: Arc::new(Semaphore::new(4)),
        sockets,
    };
    Ok((relay, entrance))
}

/// Starts an edge that connects to the coordinator.
fn edge(
    root: &CancellationToken,
    identity: Identity,
    endpoints: Vec<PeerEndpoint>,
) -> TestResult<Relay> {
    edge_with(root, identity, endpoints, None, WAIT)
}

/// Starts an edge that asks this proxy for the onion addresses of the coordinator, and does not
/// wait longer than this before it connects again.
fn edge_with(
    root: &CancellationToken,
    identity: Identity,
    endpoints: Vec<PeerEndpoint>,
    tor_proxy: Option<SocksEndpoint>,
    reconnect_max: Duration,
) -> TestResult<Relay> {
    let peer = Identity::coordinator()?.as_peer;
    let (inbound, inbox) = mpsc::channel(64);
    let (observer, observed) = observer();
    let shared = LinkOwnerShared::new(
        identity.local,
        vec![peer.clone()],
        inbound,
        Some(observer),
        1 << 20,
        Arc::new(MemoryBudget::new(1 << 24)),
    );
    let trust = ServerTrust::Key(*peer.tls_spki_sha256());
    let plan = DialOwnerPlan {
        peer,
        endpoints,
        tls: client_config(trust, FEDERATION_ALPN, Some(identity.tls))?,
        connect_timeout: Duration::from_secs(60),
        reconnect_max,
        tor_proxy,
    };
    let control = FederationControl::new(FederationRole::Edge, [COORDINATOR]);
    let owner = run_dial_owner(plan, Arc::new(shared), control.clone(), root.child()?);
    Ok(Relay {
        control,
        inbox,
        link: None,
        observed,
        owner: tokio::spawn(owner),
    })
}

fn key_of(identity: &Identity) -> [u8; 32] {
    *identity.as_peer.tls_spki_sha256()
}

/// Starts a program that speaks like Tor and knows one onion service: the coordinator behind
/// `entrance`. It listens at a port and at a socket with this path.
async fn tor(
    service: (String, u16),
    entrance: &Entrance,
    path: &Path,
) -> TestResult<[SocksEndpoint; 2]> {
    let coordinator = entrance.listener.local_addr()?;
    let port = TcpListener::bind("127.0.0.1:0").await?;
    let socket = UnixListener::bind(path)?;
    let places = [
        SocksEndpoint::Loopback(port.local_addr()?),
        SocksEndpoint::Unix(path.to_owned()),
    ];
    tokio::spawn(async move {
        loop {
            let mut edge: Box<dyn Carrier> = tokio::select! {
                accepted = port.accept() => Box::new(accepted?.0),
                accepted = socket.accept() => Box::new(accepted?.0),
            };
            let is_known = requested_service(&mut edge).await? == service;
            let answer = if is_known { 0 } else { 4 };
            edge.write_all(&[5, answer, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            if is_known {
                let mut coordinator = TcpStream::connect(coordinator).await?;
                tokio::spawn(async move { copy_bidirectional(&mut edge, &mut coordinator).await });
            }
        }
        #[expect(unreachable_code, reason = "this names the type of the errors")]
        std::io::Result::Ok(())
    });
    Ok(places)
}

/// Takes any login, and reads the name and the port that the edge wants.
async fn requested_service(edge: &mut Box<dyn Carrier>) -> std::io::Result<(String, u16)> {
    edge.read_exact(&mut [0; 3]).await?;
    edge.write_all(&[5, 2]).await?;
    edge.read_u8().await?;
    for _ in ["username", "password"] {
        counted_bytes(edge).await?;
    }
    edge.write_all(&[1, 0]).await?;
    edge.read_exact(&mut [0; 4]).await?;
    let name = counted_bytes(edge).await?;
    let port = edge.read_u16().await?;
    Ok((String::from_utf8_lossy(&name).into_owned(), port))
}

async fn counted_bytes(edge: &mut Box<dyn Carrier>) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::from(edge.read_u8().await?)];
    edge.read_exact(&mut bytes).await?;
    Ok(bytes)
}

#[tokio::test]
async fn an_edge_reaches_the_onion_address_of_its_coordinator_through_tor() -> TestResult {
    let root = CancellationToken::root();
    let (mut coordinator, entrance) = coordinator(&root, vec![key_of(&Identity::edge()?)]).await?;
    let name = format!("{}.onion", "a".repeat(56));
    let endpoint = PeerEndpoint::Onion {
        address: OnionAddress::parse(&name)?,
        port: 6697,
    };
    let directory = TestDirectory::create()?;
    let places = tor((name, 6697), &entrance, &directory.0.join("tor")).await?;
    entrance.open();
    for place in places {
        let stop = CancellationToken::root();
        let endpoints = vec![endpoint.clone()];
        let mut edge = edge_with(&stop, Identity::edge()?, endpoints, Some(place), WAIT)?;
        coordinator.has_a_link().await?;
        edge.has_a_link().await?;
        stop.cancel();
        coordinator.has_lost_the_link().await?;
        let log = ["info: established", "info: closed cancelled"];
        assert_eq!(edge.log().await?, log);
    }
    root.cancel();
    Ok(())
}

#[tokio::test]
async fn an_operator_ends_a_link_and_brings_it_back() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (mut coordinator, entrance) = coordinator(&root, vec![key_of(&identity)]).await?;
    let mut edge = edge(&root, identity, vec![entrance.endpoint()?])?;
    entrance.open();
    coordinator.has_a_link().await?;
    edge.has_a_link().await?;

    // The edge does not connect again on its own.
    edge.control.squit(COORDINATOR)?;
    edge.has_lost_the_link().await?;
    coordinator.has_lost_the_link().await?;
    tokio::time::sleep(2 * WAIT).await;
    assert!(edge.inbox.try_recv().is_err());
    edge.control.connect(COORDINATOR)?;
    edge.has_a_link().await?;
    coordinator.has_a_link().await?;

    // It does if the coordinator has ended the link.
    coordinator.control.squit(EDGE)?;
    coordinator.has_lost_the_link().await?;
    edge.has_lost_the_link().await?;
    edge.has_a_link().await?;
    coordinator.has_a_link().await?;

    root.cancel();
    let ends = [
        "info: closed cancelled",
        "info: closed peer_closed",
        "info: closed cancelled",
    ];
    let expected =
        |ends: [&str; 3]| ends.map(|end| ["info: established".to_owned(), end.to_owned()]);
    assert_eq!(edge.log().await?, expected(ends).concat());
    let ends = [
        "info: closed peer_closed",
        "info: closed cancelled",
        "info: closed cancelled",
    ];
    assert_eq!(coordinator.log().await?, expected(ends).concat());
    Ok(())
}

#[test]
fn an_operator_can_only_name_a_peer_and_what_its_relay_does() -> TestResult {
    let coordinator = FederationControl::new(FederationRole::Coordinator, [EDGE]);
    let edge = FederationControl::new(FederationRole::Edge, [COORDINATOR]);
    assert_eq!(coordinator.connect(EDGE), Err(ControlRefusal::WrongRole));
    assert_eq!(coordinator.squit(EDGE), Err(ControlRefusal::NoLink));
    let stranger = ControlRefusal::UnknownPeer;
    assert_eq!(coordinator.squit(COORDINATOR), Err(stranger));
    assert_eq!(edge.connect(EDGE), Err(stranger));
    assert_eq!(edge.squit(EDGE), Err(stranger));
    // An edge without a link shall not make one either.
    edge.squit(COORDINATOR)?;
    assert!(edge.is_suspended(COORDINATOR));
    edge.connect(COORDINATOR)?;
    assert!(!edge.is_suspended(COORDINATOR));
    Ok(())
}

/// A key that TLS does not let in, and one that it does although no edge has it.
#[tokio::test]
async fn a_relay_with_an_unknown_key_gets_no_link() -> TestResult {
    for is_known_to_tls in [false, true] {
        let stranger = Identity::new(3, ServerId::from_bytes([30; 16]), FederationRole::Edge)?;
        let known = if is_known_to_tls {
            key_of(&stranger)
        } else {
            key_of(&Identity::edge()?)
        };
        let root = CancellationToken::root();
        let (coordinator, entrance) = coordinator(&root, vec![known]).await?;
        let stranger = edge(&root, stranger, vec![entrance.endpoint()?])?;
        entrance.let_in(entrance.accept().await?).await?;
        // The next attempt says that the first has failed on both sides.
        let _next = entrance.accept().await?;
        root.cancel();
        assert_eq!(coordinator.log().await?, ["warning: failed tls"]);
        assert_eq!(stranger.log().await?, ["warning: failed hello_closed"]);
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_says_when_somebody_else_has_the_place_of_its_coordinator() -> TestResult {
    let root = CancellationToken::root();
    let known = vec![key_of(&Identity::edge()?)];
    let (coordinator, mut entrance) = coordinator(&root, known.clone()).await?;
    let other = Identity::new(3, COORDINATOR, FederationRole::Coordinator)?;
    entrance.tls = server_config(other.tls, FEDERATION_ALPN, Some(known))?;
    let edge = edge(&root, Identity::edge()?, vec![entrance.endpoint()?])?;
    entrance.let_in(entrance.accept().await?).await?;
    let _next = entrance.accept().await?;
    root.cancel();
    assert_eq!(edge.log().await?, ["warning: failed tls_key"]);
    assert_eq!(coordinator.log().await?, ["warning: failed tls"]);
    Ok(())
}

/// Somebody connects and says nothing.
#[tokio::test]
async fn the_tls_handshake_has_ten_seconds() -> TestResult {
    let root = CancellationToken::root();
    let (coordinator, entrance) = coordinator(&root, vec![key_of(&Identity::edge()?)]).await?;
    let _silent = TcpStream::connect(entrance.listener.local_addr()?).await?;
    let connection = entrance.accept().await?;
    tokio::time::pause();
    let started = Instant::now();
    entrance.let_in(connection).await?;
    let every_slot = entrance.slots.acquire_many(4).await?;
    assert_eq!(started.elapsed().as_secs(), 10);
    tokio::time::resume();
    drop(every_slot);
    root.cancel();
    assert_eq!(coordinator.log().await?, ["warning: failed tls"]);
    Ok(())
}

/// Two relays with the keys of the same edge.
#[tokio::test]
async fn an_edge_has_one_link() -> TestResult {
    let root = CancellationToken::root();
    let (mut coordinator, entrance) = coordinator(&root, vec![key_of(&Identity::edge()?)]).await?;
    let mut first = edge(&root, Identity::edge()?, vec![entrance.endpoint()?])?;
    entrance.let_in(entrance.accept().await?).await?;
    first.has_a_link().await?;
    coordinator.has_a_link().await?;
    let mut second = edge(&root, Identity::edge()?, vec![entrance.endpoint()?])?;
    entrance.let_in(entrance.accept().await?).await?;
    second.has_met_the_peer().await?;
    second.has_lost_the_link().await?;
    root.cancel();
    let log = [
        "info: established",
        "warning: failed duplicate",
        "info: closed cancelled",
    ];
    assert_eq!(coordinator.log().await?, log);
    let log = ["info: established", "info: closed cancelled"];
    assert_eq!(first.log().await?, log);
    assert_eq!(second.log().await?, ["warning: failed peer_closed"]);
    Ok(())
}

/// A relay that stops says goodbye, one that crashes does not.
#[tokio::test]
async fn the_log_tells_a_crash_of_the_peer_from_its_stop() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (mut coordinator, entrance) = coordinator(&root, vec![key_of(&identity)]).await?;
    let mut edge = edge(&root, identity, vec![entrance.endpoint()?])?;
    entrance.let_in(entrance.accept().await?).await?;
    edge.has_a_link().await?;
    coordinator.has_a_link().await?;
    edge.owner.abort();
    coordinator.has_lost_the_link().await?;
    root.cancel();
    let log = ["info: established", "warning: closed transport"];
    assert_eq!(coordinator.log().await?, log);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_shall_not_connect_any_more_gives_up_its_attempt() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (mut coordinator, entrance) = coordinator(&root, vec![key_of(&identity)]).await?;
    let mut edge = edge(&root, identity, vec![entrance.endpoint()?])?;
    let connection = entrance.accept().await?;
    edge.control.squit(COORDINATOR)?;
    entrance.let_in(connection).await?;
    coordinator.has_met_the_peer().await?;
    coordinator.has_lost_the_link().await?;
    assert!(edge.inbox.try_recv().is_err());
    edge.control.connect(COORDINATOR)?;
    entrance.let_in(entrance.accept().await?).await?;
    edge.has_a_link().await?;
    root.cancel();
    let log = [
        "warning: failed unwanted",
        "info: established",
        "info: closed cancelled",
    ];
    assert_eq!(edge.log().await?, log);
    Ok(())
}

/// One relay has connected to somebody who says nothing, the other has been called by somebody
/// who says nothing. Neither waits for the deadline of a minute.
#[tokio::test]
async fn a_relay_stops_in_the_middle_of_an_attempt() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (coordinator, entrance) = coordinator(&root, vec![key_of(&identity)]).await?;
    let edge = edge(&root, identity, vec![entrance.endpoint()?])?;
    let _connection = entrance.accept().await?;
    let _silent = TcpStream::connect(entrance.listener.local_addr()?).await?;
    entrance.let_in(entrance.accept().await?).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    root.cancel();
    assert!(coordinator.log().await?.is_empty());
    assert!(edge.log().await?.is_empty());
    assert!(started.elapsed() < Duration::from_secs(5));
    Ok(())
}

/// An address that keeps an edge waiting for long before it fails is not a good one either.
#[tokio::test]
async fn an_edge_goes_on_to_the_next_address_after_a_late_failure() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (_coordinator, first) = coordinator(&root, vec![key_of(&identity)]).await?;
    let second = first.another().await?;
    let endpoints = vec![first.endpoint()?, second.endpoint()?];
    let mut edge = edge(&root, identity, endpoints)?;
    let silent = first.accept().await?;
    tokio::time::sleep(2 * WAIT).await;
    drop(silent);
    second.let_in(second.accept().await?).await?;
    edge.has_a_link().await?;
    root.cancel();
    let log = [
        "warning: failed tls",
        "info: established",
        "info: closed cancelled",
    ];
    assert_eq!(edge.log().await?, log);
    Ok(())
}

/// A link that has lasted begins with the first address again. One that the coordinator refuses
/// at once counts like a failed attempt, so the wait grows and the next address has its turn.
#[tokio::test]
async fn a_link_that_ends_at_once_counts_as_a_failed_attempt() -> TestResult {
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (mut coordinator, first) = coordinator(&root, vec![key_of(&identity)]).await?;
    let second = first.another().await?;
    let endpoints = vec![first.endpoint()?, second.endpoint()?];
    let mut edge = edge(&root, identity, endpoints)?;
    for entrance in [&first, &second] {
        entrance.let_in(entrance.accept().await?).await?;
        coordinator.has_met_the_peer().await?;
        coordinator.refuse().await?;
        edge.has_met_the_peer().await?;
        edge.has_lost_the_link().await?;
    }
    first.let_in(first.accept().await?).await?;
    coordinator.has_a_link().await?;
    edge.has_a_link().await?;
    tokio::time::sleep(2 * WAIT).await;
    coordinator.refuse().await?;
    let _again = first.accept().await?;
    root.cancel();
    let log = [
        "warning: failed refused",
        "warning: failed refused",
        "info: established",
        "warning: closed refused",
    ];
    assert_eq!(coordinator.log().await?, log);
    let log = [
        "warning: failed peer_closed",
        "warning: failed peer_closed",
        "info: established",
        "info: closed peer_closed",
    ];
    assert_eq!(edge.log().await?, log);
    Ok(())
}

#[tokio::test]
async fn a_link_that_has_worked_for_a_moment_only_counts_as_a_failed_attempt_as_well() -> TestResult
{
    let root = CancellationToken::root();
    let identity = Identity::edge()?;
    let (mut coordinator, first) = coordinator(&root, vec![key_of(&identity)]).await?;
    let second = first.another().await?;
    let endpoints = vec![first.endpoint()?, second.endpoint()?];
    let mut edge = edge_with(&root, identity, endpoints, None, PATIENCE)?;
    first.let_in(first.accept().await?).await?;
    coordinator.has_a_link().await?;
    edge.has_a_link().await?;
    coordinator.refuse().await?;
    edge.has_lost_the_link().await?;
    let _next = second.accept().await?;
    root.cancel();
    Ok(())
}
