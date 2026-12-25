//! The federation link owners: the coordinator's accept owner turns every
//! socket the federation listener admitted into one authenticated link, and
//! the edge's dial owner keeps exactly one link to its coordinator alive
//! with full-jitter reconnects.
//!
//! Both owners run one link task per peer. A task completes the TLS
//! handshake, which only a configured key passes, finds the peer entry of
//! that key, runs the signed hello, hands `LinkEvent::Established` to the state owner,
//! and then drives the framed link loop until it closes. The state owner
//! sees exactly one `Closed` per `Established`. The log calls a link established
//! only when the state owner says that the two relays work together.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agenc_relay_config::{PeerEndpoint, SocksEndpoint};
use agenc_relay_crypto::OsEntropy;
use agenc_relay_federation_wire::{FEDERATION_EXPORTER_LABEL, exporter_context};
use agenc_relay_transport::{FEDERATION_ALPN, certificate_key_sha256};
use agenc_relay_types::{FederationRole, ServerId};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::dial::{DialError, DialPlan, DialedStream, dial, reconnect_delay};
use super::hello::{HELLO_DEADLINE, HelloFailure, HelloOutcome, exchange_hello};
use super::link::{FrameReader, LinkContext, ingress_budget, link_queue, objects_for, run_link};
use super::{
    AcceptedFederationSocket, FederationInbound, LinkCloseReason, LinkEvent, LinkId, LinkSession,
    LocalIdentity, MAX_FEDERATION_PEERS, PeerIdentity,
};
use crate::RuntimeError;
use crate::budget::{BackingReservationPort, MemoryBudget};
use crate::cancel::CancellationToken;
use crate::observe::adapter::RuntimeObserver;
use crate::tls::{TlsStream, close_with_notice};

/// What every link task shares: the local identity, the static peer table,
/// the state owner's inbound queue, and the link policy.
pub struct LinkOwnerShared {
    local: LocalIdentity,
    peers: BTreeMap<ServerId, PeerIdentity>,
    inbound: mpsc::Sender<FederationInbound>,
    observer: Option<Arc<RuntimeObserver>>,
    outbound_bytes: u64,
    /// For the objects of the encrypted chats.
    memory: BackingReservationPort,
    next_link: AtomicU64,
}

impl LinkOwnerShared {
    /// Builds the shared link policy.
    #[must_use]
    pub fn new(
        local: LocalIdentity,
        peers: Vec<PeerIdentity>,
        inbound: mpsc::Sender<FederationInbound>,
        observer: Option<Arc<RuntimeObserver>>,
        outbound_bytes: u64,
        memory: Arc<MemoryBudget>,
    ) -> Self {
        Self {
            local,
            peers: peers
                .into_iter()
                .map(|peer| (peer.server_id(), peer))
                .collect(),
            inbound,
            observer,
            outbound_bytes,
            memory: BackingReservationPort::new(memory),
            next_link: AtomicU64::new(1),
        }
    }

    fn setup_failed(&self, failure: LinkSetupFailure) {
        if let Some(observer) = &self.observer {
            observer.link_failed(failure);
        }
    }

    fn next_link(&self) -> LinkId {
        LinkId::new(self.next_link.fetch_add(1, Ordering::Relaxed))
    }
}

/// Why an operator link command was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlRefusal {
    /// The Server ID is not a configured peer.
    UnknownPeer,
    /// The command is not valid for this node's role.
    WrongRole,
    /// No link to that peer is live.
    NoLink,
}

impl std::fmt::Display for ControlRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnknownPeer => "unknown peer",
            Self::WrongRole => "command not valid for this role",
            Self::NoLink => "no live link",
        })
    }
}

impl std::error::Error for ControlRefusal {}

struct ControlState {
    role: FederationRole,
    peers: BTreeSet<ServerId>,
    live: Mutex<BTreeMap<ServerId, CancellationToken>>,
    suspended: Mutex<BTreeSet<ServerId>>,
    connect: Notify,
}

/// The operator's handle over the link owners: `CONNECT` and `SQUIT`.
/// Cloning shares the same state.
#[derive(Clone)]
pub struct FederationControl {
    state: Arc<ControlState>,
}

impl FederationControl {
    /// Creates the control surface for one role and its configured peers.
    #[must_use]
    pub fn new(role: FederationRole, peers: impl IntoIterator<Item = ServerId>) -> Self {
        Self {
            state: Arc::new(ControlState {
                role,
                peers: peers.into_iter().collect(),
                live: Mutex::new(BTreeMap::new()),
                suspended: Mutex::new(BTreeSet::new()),
                connect: Notify::new(),
            }),
        }
    }

    /// `CONNECT`: on an edge, lifts a `SQUIT` suspension and wakes the dial
    /// owner at once. Invalid on a coordinator, which never dials.
    pub fn connect(&self, peer: ServerId) -> Result<(), ControlRefusal> {
        if self.state.role != FederationRole::Edge {
            return Err(ControlRefusal::WrongRole);
        }
        if !self.state.peers.contains(&peer) {
            return Err(ControlRefusal::UnknownPeer);
        }
        lock(&self.state.suspended).remove(&peer);
        self.state.connect.notify_one();
        Ok(())
    }

    /// `SQUIT`: closes the live link to one peer without touching its
    /// identity. An edge also stops redialing until `CONNECT` or restart.
    pub fn squit(&self, peer: ServerId) -> Result<(), ControlRefusal> {
        if !self.state.peers.contains(&peer) {
            return Err(ControlRefusal::UnknownPeer);
        }
        if self.state.role == FederationRole::Edge {
            lock(&self.state.suspended).insert(peer);
        }
        let token = lock(&self.state.live).get(&peer).cloned();
        let Some(token) = token else {
            return if self.state.role == FederationRole::Edge {
                Ok(())
            } else {
                Err(ControlRefusal::NoLink)
            };
        };
        token.cancel();
        Ok(())
    }

    /// Reports whether a `SQUIT` keeps an edge from connecting to the peer.
    pub(crate) fn is_suspended(&self, peer: ServerId) -> bool {
        lock(&self.state.suspended).contains(&peer)
    }

    /// Waits out a `SQUIT` suspension; `false` means the owner was cancelled.
    async fn wait_until_wanted(&self, peer: ServerId, token: &CancellationToken) -> bool {
        while self.is_suspended(peer) {
            tokio::select! {
                () = token.cancelled() => return false,
                () = self.state.connect.notified() => {}
            }
        }
        true
    }

    /// Notes a new link. An operator may have given up on the peer while the relay was connecting.
    fn register(&self, peer: ServerId, token: CancellationToken) -> Result<(), LinkSetupFailure> {
        let mut live = lock(&self.state.live);
        if self.is_suspended(peer) {
            return Err(LinkSetupFailure::Unwanted);
        }
        if live.contains_key(&peer) {
            return Err(LinkSetupFailure::Duplicate);
        }
        live.insert(peer, token);
        Ok(())
    }

    fn unregister(&self, peer: ServerId) {
        lock(&self.state.live).remove(&peer);
    }

    /// Makes a link to a peer live. The result is cancelled when somebody closes the link.
    #[cfg(test)]
    pub(crate) fn link_for_test(&self, peer: ServerId) -> CancellationToken {
        let token = CancellationToken::root();
        assert_eq!(self.register(peer, token.clone()), Ok(()));
        token
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Why no link came about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkSetupFailure {
    /// The connection to the coordinator could not be made.
    Dial(DialError),
    /// The TLS handshake has failed, or the peer has not proved a key that is configured.
    Tls,
    /// The two relays do not agree about each other.
    Hello(HelloFailure),
    /// There is a link to this peer already.
    Duplicate,
    /// An operator does not want the link any more.
    Unwanted,
    /// The link has ended before the relays worked together.
    Ended(LinkCloseReason),
}

impl LinkSetupFailure {
    /// The word for it in the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dial(failure) => failure.label(),
            Self::Tls => "tls",
            Self::Hello(failure) => failure.label(),
            Self::Duplicate => "duplicate",
            Self::Unwanted => "unwanted",
            Self::Ended(reason) => reason.label(),
        }
    }
}

/// Runs the coordinator's accept owner until cancelled: every admitted
/// socket becomes at most one link task, bounded by the peer ceiling.
pub async fn run_accept_owner(
    mut sockets: mpsc::Receiver<AcceptedFederationSocket>,
    shared: Arc<LinkOwnerShared>,
    control: FederationControl,
    token: CancellationToken,
) -> Result<(), RuntimeError> {
    let mut links: JoinSet<()> = JoinSet::new();
    loop {
        let socket = tokio::select! {
            () = token.cancelled() => break,
            socket = sockets.recv() => socket,
        };
        let Some(socket) = socket else { break };
        admit(socket, &mut links, &shared, &control, &token).await;
    }
    while links.join_next().await.is_some() {}
    Ok(())
}

/// Spawns one link task for an admitted socket once a peer slot is free.
async fn admit(
    socket: AcceptedFederationSocket,
    links: &mut JoinSet<()>,
    shared: &Arc<LinkOwnerShared>,
    control: &FederationControl,
    token: &CancellationToken,
) {
    while links.len() >= MAX_FEDERATION_PEERS {
        let _finished = links.join_next().await;
    }
    let Ok(child) = token.child() else {
        return;
    };
    let shared = Arc::clone(shared);
    let control = control.clone();
    links.spawn(async move {
        if let Err(failure) = accept_link(socket, Arc::clone(&shared), control, child).await {
            shared.setup_failed(failure);
        }
    });
}

/// Finds out who is at the other end of an accepted socket and runs the link.
async fn accept_link(
    socket: AcceptedFederationSocket,
    shared: Arc<LinkOwnerShared>,
    control: FederationControl,
    token: CancellationToken,
) -> Result<(), LinkSetupFailure> {
    let (stream, tls, mut slots) = socket.into_parts();
    let setup = async {
        let stream = tokio::time::timeout(
            HELLO_DEADLINE,
            TlsStream::handshake(stream, tls, FEDERATION_ALPN, HELLO_DEADLINE),
        )
        .await
        .map_err(|_| LinkSetupFailure::Tls)?
        .map_err(|_| LinkSetupFailure::Tls)?;
        slots.handshake_finished();
        let key = stream
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(certificate_key_sha256)
            .ok_or(LinkSetupFailure::Tls)?;
        let mut peers = shared.peers.values();
        let peer = peers
            .find(|peer| *peer.tls_spki_sha256() == key)
            .ok_or(LinkSetupFailure::Tls)?;
        let mut exporter = [0_u8; 32];
        let context = exporter_context(
            &shared.local.network_id(),
            &shared.local.server_id(),
            &peer.server_id(),
        );
        stream
            .export_keying_material(&mut exporter, FEDERATION_EXPORTER_LABEL, &context)
            .map_err(|_| LinkSetupFailure::Tls)?;
        introduce(stream, exporter, peer, &shared).await
    };
    let connection = tokio::select! {
        biased;
        () = token.cancelled() => return Ok(()),
        connection = setup => connection?,
    };
    serve_link(connection, &shared, &control, token).await?;
    drop(slots);
    Ok(())
}

/// Everything the edge's dial owner needs for its coordinator.
pub struct DialOwnerPlan {
    /// The coordinator entry.
    pub peer: PeerIdentity,
    /// The configured endpoints, tried in order per attempt.
    pub endpoints: Vec<PeerEndpoint>,
    /// The mutual-TLS client configuration bound to the coordinator.
    pub tls: Arc<ClientConfig>,
    /// The configured connect timeout.
    pub connect_timeout: Duration,
    /// The reconnect ceiling from configuration.
    pub reconnect_max: Duration,
    /// The local Tor proxy for onion endpoints.
    pub tor_proxy: Option<SocksEndpoint>,
}

/// Runs the edge's dial owner until cancelled: one live attempt at a time,
/// full-jitter reconnects, and `CONNECT`/`SQUIT` control.
pub async fn run_dial_owner(
    plan: DialOwnerPlan,
    shared: Arc<LinkOwnerShared>,
    control: FederationControl,
    token: CancellationToken,
) -> Result<(), RuntimeError> {
    let peer_id = plan.peer.server_id();
    let mut attempt: u32 = 0;
    let mut entropy = OsEntropy;
    loop {
        if token.is_cancelled() || !control.wait_until_wanted(peer_id, &token).await {
            return Ok(());
        }
        let Ok(child) = token.child() else {
            return Ok(());
        };
        let started = Instant::now();
        let outcome = dial_once(&plan, attempt, &shared, &control, child).await;
        let has_lasted = outcome.is_ok() && started.elapsed() >= plan.reconnect_max;
        if let Err(failure) = outcome {
            shared.setup_failed(failure);
        }
        // A link that ends at once is no better than none: the peer may refuse it every time.
        attempt = if has_lasted {
            0
        } else {
            attempt.saturating_add(1)
        };
        let delay = reconnect_delay(attempt, &mut entropy).min(plan.reconnect_max);
        tokio::select! {
            () = token.cancelled() => return Ok(()),
            () = tokio::time::sleep(delay) => {}
            () = control.state.connect.notified() => {}
        }
    }
}

/// Connects to the coordinator once and runs the link.
async fn dial_once(
    plan: &DialOwnerPlan,
    attempt: u32,
    shared: &LinkOwnerShared,
    control: &FederationControl,
    token: CancellationToken,
) -> Result<(), LinkSetupFailure> {
    let connection = tokio::select! {
        biased;
        () = token.cancelled() => return Ok(()),
        connection = connect(plan, attempt, shared) => connection?,
    };
    serve_link(connection, shared, control, token).await
}

/// Connects to one of the endpoints. Every attempt takes the next one.
async fn connect<'a>(
    plan: &'a DialOwnerPlan,
    attempt: u32,
    shared: &LinkOwnerShared,
) -> Result<Introduced<'a, DialedStream>, LinkSetupFailure> {
    let index = usize::try_from(attempt).unwrap_or(usize::MAX) % plan.endpoints.len().max(1);
    let endpoint = plan.endpoints.get(index);
    let endpoint = endpoint.ok_or(LinkSetupFailure::Dial(DialError::Connect))?;
    let mut entropy = OsEntropy;
    let stream = dial(
        DialPlan {
            endpoint,
            peer: &plan.peer,
            tls: Arc::clone(&plan.tls),
            connect_timeout: plan.connect_timeout,
            tor_proxy: plan.tor_proxy.as_ref(),
        },
        &mut entropy,
    )
    .await
    .map_err(LinkSetupFailure::Dial)?;
    let context = exporter_context(
        &shared.local.network_id(),
        &shared.local.server_id(),
        &plan.peer.server_id(),
    );
    let exporter = stream
        .exporter(FEDERATION_EXPORTER_LABEL, &context)
        .map_err(|_| LinkSetupFailure::Tls)?;
    introduce(stream, exporter, &plan.peer, shared).await
}

/// A connection to a peer. Both have made sure who the other one is.
struct Introduced<'a, S> {
    peer: &'a PeerIdentity,
    reader: FrameReader<S>,
    hello: HelloOutcome,
}

/// Exchanges the hellos over a new connection.
async fn introduce<'a, S>(
    stream: S,
    exporter: [u8; 32],
    peer: &'a PeerIdentity,
    shared: &LinkOwnerShared,
) -> Result<Introduced<'a, S>, LinkSetupFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader =
        FrameReader::new(stream, peer.server_name()).map_err(|_| LinkSetupFailure::Tls)?;
    let hello = exchange_hello(&mut reader, &shared.local, peer, exporter, &mut OsEntropy)
        .await
        .map_err(LinkSetupFailure::Hello)?;
    Ok(Introduced {
        peer,
        reader,
        hello,
    })
}

/// Runs a link until it ends. The state owner hears of the start and of the end.
async fn serve_link<S>(
    connection: Introduced<'_, S>,
    shared: &LinkOwnerShared,
    control: &FederationControl,
    token: CancellationToken,
) -> Result<(), LinkSetupFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Introduced {
        peer,
        mut reader,
        hello,
    } = connection;
    let peer = peer.server_id();
    if let Err(failure) = control.register(peer, token.clone()) {
        close_with_notice(reader.stream_mut()).await;
        return Err(failure);
    }
    let link = shared.next_link();
    let session = LinkSession {
        link,
        peer,
        peer_incarnation: hello.peer_incarnation,
        peer_recovery_epoch: hello.peer_recovery_epoch,
    };
    let (handle, queue) = link_queue(shared.outbound_bytes);
    // Without a state owner the queue has ended already.
    let _is_heard = shared
        .inbound
        .send(FederationInbound {
            link,
            peer,
            event: LinkEvent::Established { session, handle },
            charge: None,
        })
        .await
        .is_ok();
    let up = queue.up();
    let (reader, writer) = reader.split();
    let context = LinkContext {
        link,
        peer,
        local: shared.local.server_id(),
        local_name: shared.local.server_name().to_owned(),
        inbound: shared.inbound.clone(),
        budget: ingress_budget(),
        objects: Some(objects_for(shared.local.role(), shared.memory.clone())),
        token,
    };
    let mut entropy = OsEntropy;
    let mut running = std::pin::pin!(run_link(reader, writer, queue, context, &mut entropy));
    let end = tokio::select! {
        biased;
        () = up => {
            if let Some(observer) = &shared.observer {
                observer.link_established();
            }
            Ok(running.await)
        }
        reason = &mut running => Err(LinkSetupFailure::Ended(reason)),
    };
    control.unregister(peer);
    let _closed = shared
        .inbound
        .send(FederationInbound {
            link,
            peer,
            event: LinkEvent::Closed,
            charge: None,
        })
        .await;
    let reason = end?;
    if let Some(observer) = &shared.observer {
        observer.link_closed(reason);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
