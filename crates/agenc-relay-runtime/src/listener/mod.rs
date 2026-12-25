//! Listener set for the TLS, onion, and administrative endpoints.
//!
//! Every listener runs one accept loop. Before it accepts, it holds one of
//! its own connection slots and one global handshake slot, so both ceilings
//! pause accepts instead of growing tasks. After it accepts, it needs the
//! global client-count slot, the admission hook's verdict, and the fixed
//! memory charges; any failure closes the just-accepted socket before TLS
//! begins and never spawns a task. The raw address is reduced to its
//! admission key inside this module and goes nowhere else.

mod accept_failures;
pub mod prefix;
pub mod socket;

use std::error::Error;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinError, JoinSet};

use agenc_relay_admin::{ADMIN_EXPORTER_LABEL, AdminPeer};
use agenc_relay_config::ListenerName;
use agenc_relay_conversations::login::{CHANNEL_BINDING_LABEL, ChannelBinding};
use agenc_relay_transport::certificate_key_sha256;
use agenc_relay_types::MonotonicTick;

pub use prefix::{PREFIX_ERASURE_DELAY, source_key};
pub use socket::{
    BoundAddress, ListenerError, ListenerSource, UNIX_SOCKET_DIRECTORY_MODE, UNIX_SOCKET_MODE,
};

use self::accept_failures::AcceptFailures;
use self::socket::{BoundListener, send_promptly};
use crate::RuntimeError;
use crate::admin::{AdminConnectionStart, AdminTransportPort, run_admin_connection};
use crate::budget::{
    ADMIN_CONNECTION_BASE_BYTES, BoundedMemoryCharges, CLIENT_CONNECTION_BASE_BYTES, MemoryBudget,
    MemoryBudgetPort as _, MemoryCharge, MemoryPermitBatch, TLS_SETUP_INCREMENT_BYTES,
    WEBSOCKET_SETUP_INCREMENT_BYTES,
};
use crate::cancel::CancellationToken;
use crate::connection::supervisor::AdmissionLease;
use crate::connection::{
    AdmittedConnection, ConnectionExit, ConnectionGeneration, ConnectionLimits, ConnectionPolicy,
    ConnectionResources, run_connection,
};
use crate::federation::{AcceptedFederationSocket, MAX_FEDERATION_PEERS};
use crate::purpose::{ListenerPurpose, alpn};
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::inbox::{ConnectionClosePort, SourceAddressKey, StateCoreMessage};
use crate::sync::Arc;
use crate::tls::{
    ACCEPT_TO_TLS_DEADLINE, HandshakeLimiter, TlsHandshakeError, TlsStream, close_with_notice,
};

/// Hard maximum client connections.
pub const MAX_CLIENT_CONNECTIONS: usize = 250_000;
/// Hard maximum connections on one administrative listener.
pub const MAX_ADMIN_CONNECTIONS: usize = 64;
/// Pause after a transient accept failure so a descriptor shortage cannot
/// spin the listener.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Listener-local operating-system credential admission for `admin_local`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalAdminAdmission {
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
}

impl LocalAdminAdmission {
    /// Validates the listener bounds and uniqueness rules.
    pub fn new(
        mut allowed_uids: Vec<u32>,
        mut allowed_gids: Vec<u32>,
    ) -> Result<Self, ListenerError> {
        if allowed_uids.is_empty()
            || allowed_uids.len() > MAX_ADMIN_CONNECTIONS
            || allowed_gids.len() > MAX_ADMIN_CONNECTIONS
        {
            return Err(ListenerError::AdminPolicy);
        }
        allowed_uids.sort_unstable();
        allowed_gids.sort_unstable();
        if allowed_uids
            .windows(2)
            .any(|pair| pair.first() == pair.get(1))
            || allowed_gids
                .windows(2)
                .any(|pair| pair.first() == pair.get(1))
        {
            return Err(ListenerError::AdminPolicy);
        }
        Ok(Self {
            allowed_uids,
            allowed_gids,
        })
    }

    fn admits(&self, uid: u32, gid: u32) -> bool {
        self.allowed_uids.binary_search(&uid).is_ok()
            || self.allowed_gids.binary_search(&gid).is_ok()
    }
}

/// Whether the admission hook lets an accepted socket proceed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionVerdict {
    /// Proceed to the memory charges and the connection supervisor.
    Admit,
    /// Close the socket before TLS begins.
    Refuse,
}

/// The rate and quota hook consulted for every accepted socket.
///
/// The admission module supplies the bucket-backed implementation; until it
/// is composed, [`PermissiveAdmission`] admits everything.
pub trait AcceptAdmission: Send + Sync {
    /// Decides whether a socket from `source` may proceed on `purpose`.
    fn admit(&self, purpose: ListenerPurpose, source: SourceAddressKey) -> AdmissionVerdict;

    /// Records that a connection from `source` closed and returns the
    /// admission owner's physical-close tick when it owns one.
    fn released(
        &self,
        purpose: ListenerPurpose,
        source: SourceAddressKey,
    ) -> Option<MonotonicTick> {
        let _ = (purpose, source);
        None
    }
}

/// Admits every socket; the default before admission buckets exist.
pub struct PermissiveAdmission;

impl AcceptAdmission for PermissiveAdmission {
    fn admit(&self, _: ListenerPurpose, _: SourceAddressKey) -> AdmissionVerdict {
        AdmissionVerdict::Admit
    }
}

/// Why an accepted socket was closed before a connection existed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// The global client-count ceiling was reached.
    GlobalCeiling,
    /// The admission hook refused the source.
    Admission,
    /// The memory budget refused the fixed charges.
    MemoryExhausted,
    /// The TLS handshake failed, timed out, or negotiated the wrong ALPN.
    TlsHandshake(TlsHandshakeError),
    /// The local peer's credentials could not be read, or the listener does not admit them.
    PeerCredentials,
    /// The mutual-TLS peer presented no usable certificate.
    ClientCertificate,
    /// No isolated administrative owner was available.
    AdminOwner,
    /// Nobody was there who owns the links to other relays.
    LinkOwner,
    /// The cancellation tree could not admit another child.
    TaskTree,
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GlobalCeiling => formatter.write_str("global connection ceiling reached"),
            Self::Admission => formatter.write_str("admission refused the source"),
            Self::MemoryExhausted => formatter.write_str("memory budget refused the connection"),
            Self::TlsHandshake(error) => write!(formatter, "TLS handshake refused: {error}"),
            Self::PeerCredentials => formatter.write_str("peer credentials refused"),
            Self::ClientCertificate => formatter.write_str("client certificate unusable"),
            Self::AdminOwner => formatter.write_str("administrative owner unavailable"),
            Self::LinkOwner => formatter.write_str("owner of the relay links unavailable"),
            Self::TaskTree => formatter.write_str("task tree is full"),
        }
    }
}

impl Error for RefusalReason {}

/// Observes admissions, refusals, and closes for the log and the figures.
pub trait ConnectionObserver: Send + Sync {
    /// A configured listener began accepting its closed purpose.
    fn listener_opened(&self, purpose: ListenerPurpose) {
        let _ = purpose;
    }

    /// A configured listener stopped accepting and joined its children.
    fn listener_closed(&self, purpose: ListenerPurpose) {
        let _ = purpose;
    }

    /// The operating system did not give a listener the next connection.
    fn accept_failed(&self) {}

    /// How often this has happened to a listener since it last reported it, and why the last
    /// time. A listener reports at most once a minute.
    fn report_accept_failures(&self, purpose: ListenerPurpose, failures: u64, last: &io::Error) {
        let _ = (purpose, failures, last);
    }

    /// A TLS handshake began after the global permit was acquired.
    fn tls_started(&self) {}

    /// A TLS handshake released its permit, successfully or otherwise.
    fn tls_finished(&self) {}

    /// A connection was admitted and its supervisor started.
    fn admitted(&self, connection: &AdmittedConnection) {
        let _ = connection;
    }

    /// An administrative connection was admitted after its raw source key
    /// had been discarded.
    fn admin_admitted(&self, purpose: ListenerPurpose) {
        let _ = purpose;
    }

    /// An accepted socket was closed before a connection existed.
    fn refused(&self, purpose: ListenerPurpose, reason: RefusalReason) {
        let _ = (purpose, reason);
    }

    /// A connection ended.
    fn closed(&self, exit: &ConnectionExit) {
        let _ = exit;
    }
}

/// One configured endpoint.
pub struct ListenerSpec {
    /// Stable configured name used to select live listener policy.
    pub name: ListenerName,
    /// The listener purpose.
    pub purpose: ListenerPurpose,
    /// Where its socket comes from.
    pub source: ListenerSource,
    /// The listener's own connection ceiling.
    pub max_connections: usize,
    /// The TLS configuration; required for TLS purposes, forbidden for
    /// local administration.
    pub tls: Option<Arc<ServerConfig>>,
    /// UID/GID admission for `admin_local`; absent for every other purpose.
    pub local_admin: Option<LocalAdminAdmission>,
}

/// Everything listeners share with the rest of the runtime.
pub struct ListenerContext {
    /// The process-wide memory budget.
    pub budget: Arc<MemoryBudget>,
    /// The global handshake semaphore.
    pub handshakes: HandshakeLimiter,
    /// The global client-count ceiling.
    pub client_slots: Arc<Semaphore>,
    /// The admission hook.
    pub admission: Arc<dyn AcceptAdmission>,
    /// The observer for admissions, refusals, and closes.
    pub observer: Arc<dyn ConnectionObserver>,
    /// The StateCore inbox.
    pub inbox: mpsc::Sender<StateCoreMessage>,
    /// Reserved physical-close delivery to StateCore.
    pub connection_closes: ConnectionClosePort,
    /// Isolated administrative owner, absent when no admin listener is enabled.
    pub admin: Option<AdminTransportPort>,
    /// Per-connection reader and queue ceilings.
    pub limits: ConnectionLimits,
    /// Published live policy; absent only at an embedding or test seam.
    pub runtime_config: Option<RuntimeConfigHandle>,
    /// The federation link owner's accept queue; absent when no federation
    /// listener is enabled, in which case a federation socket is refused.
    pub federation_accepts: Option<mpsc::Sender<AcceptedFederationSocket>>,
}

/// How one listener task ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerExit {
    /// The listener purpose.
    pub purpose: ListenerPurpose,
    /// Connections that reached their supervisor over the listener's
    /// lifetime; counted when the supervisor exits.
    pub admitted: u64,
    /// Sockets refused before a connection existed, handshake failures
    /// included.
    pub refused: u64,
    /// A connection task panicked or was aborted; diagnostic only. The
    /// listener continues serving other connections.
    pub task_failed: bool,
}

struct ListenerShared {
    budget: Arc<MemoryBudget>,
    handshakes: HandshakeLimiter,
    client_slots: Arc<Semaphore>,
    client_slot_capacity: usize,
    admission: Arc<dyn AcceptAdmission>,
    observer: Arc<dyn ConnectionObserver>,
    inbox: mpsc::Sender<StateCoreMessage>,
    connection_closes: ConnectionClosePort,
    admin: Option<AdminTransportPort>,
    limits: ConnectionLimits,
    runtime_config: Option<RuntimeConfigHandle>,
    federation_accepts: Option<mpsc::Sender<AcceptedFederationSocket>>,
    generations: AtomicU64,
    /// Cancelled when nobody is let in any more.
    accept_token: CancellationToken,
}

struct ValidatedSpec {
    name: ListenerName,
    purpose: ListenerPurpose,
    max_connections: usize,
    tls: Option<Arc<ServerConfig>>,
    local_admin: Option<LocalAdminAdmission>,
}

/// The set of open listeners and their connection supervisors.
pub struct ListenerSet {
    tasks: JoinSet<ListenerExit>,
    addresses: Vec<(ListenerPurpose, BoundAddress)>,
    accept_token: CancellationToken,
    connection_token: CancellationToken,
    accept_barrier: Arc<AcceptBarrier>,
}

/// Cloneable shutdown authority for a listener set owned by another task.
#[derive(Clone)]
pub struct ListenerControl {
    accept_token: CancellationToken,
    connection_token: CancellationToken,
    accept_barrier: Arc<AcceptBarrier>,
}

struct AcceptBarrier {
    remaining: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl AcceptBarrier {
    fn new(listeners: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(listeners),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn arrived(&self) {
        let previous =
            self.remaining
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    current.checked_sub(1)
                });
        if previous == Ok(1) {
            self.notify.notify_waiters();
        }
    }

    async fn wait(&self) {
        while self.remaining.load(Ordering::Acquire) != 0 {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.remaining.load(Ordering::Acquire) != 0 {
                notified.await;
            }
        }
    }
}

impl ListenerControl {
    /// Stops every accept loop while existing connections continue.
    pub fn stop_accepting(&self) {
        self.accept_token.cancel();
    }

    /// Waits until every accept loop has dropped its listening socket.
    pub async fn wait_accept_stopped(&self) {
        self.accept_barrier.wait().await;
    }

    /// Cuts off every connection, also if its last lines are not written.
    pub fn cancel_connections(&self) {
        self.connection_token.cancel();
    }
}

impl ListenerSet {
    /// Binds every source first, then starts one accept loop per listener.
    ///
    /// Binding all sockets before any accept means a configuration that
    /// cannot open fails without ever admitting a connection.
    pub fn start(
        specs: Vec<ListenerSpec>,
        context: ListenerContext,
        parent: &CancellationToken,
    ) -> Result<Self, ListenerError> {
        if parent.is_cancelled() {
            return Err(ListenerError::Cancelled);
        }
        let accept_token = parent.child().map_err(|_| ListenerError::Cancelled)?;
        let connection_token = parent.child().map_err(|_| ListenerError::Cancelled)?;
        let shared = Arc::new(ListenerShared {
            budget: context.budget,
            handshakes: context.handshakes,
            client_slot_capacity: context.client_slots.available_permits(),
            client_slots: context.client_slots,
            admission: context.admission,
            observer: context.observer,
            inbox: context.inbox,
            connection_closes: context.connection_closes,
            admin: context.admin,
            limits: context.limits,
            runtime_config: context.runtime_config,
            federation_accepts: context.federation_accepts,
            generations: AtomicU64::new(1),
            accept_token: accept_token.clone(),
        });
        let mut bound = Vec::with_capacity(specs.len());
        for spec in specs {
            let validated = validate_spec(&spec)?;
            let (listener, address) = socket::bind(spec.source)?;
            if listener.is_unix() == validated.purpose.uses_tcp() {
                return Err(ListenerError::SourceMismatch);
            }
            bound.push((validated, listener, address));
        }
        let accept_barrier = Arc::new(AcceptBarrier::new(bound.len()));
        let mut tasks = JoinSet::new();
        let mut addresses = Vec::with_capacity(bound.len());
        for (spec, listener, address) in bound {
            addresses.push((spec.purpose, address));
            tasks.spawn(run_listener(
                listener,
                spec,
                Arc::clone(&shared),
                accept_token.clone(),
                connection_token.clone(),
                Arc::clone(&accept_barrier),
            ));
        }
        Ok(Self {
            tasks,
            addresses,
            accept_token,
            connection_token,
            accept_barrier,
        })
    }

    /// Returns the bound address of every listener in configuration order.
    #[must_use]
    pub fn addresses(&self) -> &[(ListenerPurpose, BoundAddress)] {
        &self.addresses
    }

    /// Returns shutdown authority that may outlive this owner handle.
    #[must_use]
    pub fn control(&self) -> ListenerControl {
        ListenerControl {
            accept_token: self.accept_token.clone(),
            connection_token: self.connection_token.clone(),
            accept_barrier: Arc::clone(&self.accept_barrier),
        }
    }

    /// Stops every accept loop; connections keep running (quiesce).
    pub fn stop_accepting(&self) {
        self.accept_token.cancel();
    }

    /// Cancels every connection supervisor (stop).
    pub fn cancel_connections(&self) {
        self.connection_token.cancel();
    }

    /// Waits for every listener task, each of which joins its connections.
    pub async fn join(mut self) -> Result<Vec<ListenerExit>, RuntimeError> {
        let mut exits = Vec::with_capacity(self.addresses.len());
        while let Some(joined) = self.tasks.join_next().await {
            let exit = joined.map_err(|_| RuntimeError::InvalidValue)?;
            exits.push(exit);
        }
        Ok(exits)
    }
}

fn validate_spec(spec: &ListenerSpec) -> Result<ValidatedSpec, ListenerError> {
    let ceiling = purpose_ceiling(spec.purpose);
    if spec.max_connections == 0 || spec.max_connections > ceiling {
        return Err(ListenerError::ConnectionCeiling);
    }
    match (alpn(spec.purpose), &spec.tls) {
        (Some(_), None) => return Err(ListenerError::MissingTls),
        (None, Some(_)) => return Err(ListenerError::UnexpectedTls),
        _ => {}
    }
    match (spec.purpose, &spec.local_admin) {
        (ListenerPurpose::AdminLocal, Some(_)) => {}
        (ListenerPurpose::AdminLocal, None) | (_, Some(_)) => {
            return Err(ListenerError::AdminPolicy);
        }
        (_, None) => {}
    }
    Ok(ValidatedSpec {
        name: spec.name.clone(),
        purpose: spec.purpose,
        max_connections: spec.max_connections,
        tls: spec.tls.clone(),
        local_admin: spec.local_admin.clone(),
    })
}

fn purpose_ceiling(purpose: ListenerPurpose) -> usize {
    match purpose {
        ListenerPurpose::ClientTls | ListenerPurpose::ClientWss | ListenerPurpose::ClientOnion => {
            MAX_CLIENT_CONNECTIONS
        }
        ListenerPurpose::AdminLocal | ListenerPurpose::AdminTls => MAX_ADMIN_CONNECTIONS,
        ListenerPurpose::Federation => MAX_FEDERATION_PEERS,
    }
}

/// A socket accepted with the listener and handshake slots already held.
struct Accepted {
    transport: AcceptedTransport,
    listener_slot: OwnedSemaphorePermit,
    handshake_slot: Option<OwnedSemaphorePermit>,
}

enum AcceptedTransport {
    Tcp(TcpStream, SourceAddressKey),
    Unix(UnixStream),
}

enum ListenerStep {
    Stop,
    Joined(Result<ConnectionOutcome, JoinError>),
    Accepted(io::Result<Option<Accepted>>),
    ReportFailures,
}

async fn run_listener(
    listener: BoundListener,
    spec: ValidatedSpec,
    shared: Arc<ListenerShared>,
    accept_token: CancellationToken,
    connection_token: CancellationToken,
    accept_barrier: Arc<AcceptBarrier>,
) -> ListenerExit {
    shared.observer.listener_opened(spec.purpose);
    let slot_capacity = if shared.runtime_config.is_some() {
        purpose_ceiling(spec.purpose)
    } else {
        spec.max_connections
    };
    let slots = Arc::new(Semaphore::new(slot_capacity));
    let mut failures = AcceptFailures::new(spec.purpose, Arc::clone(&shared.observer));
    let mut connections: JoinSet<ConnectionOutcome> = JoinSet::new();
    let mut exit = ListenerExit {
        purpose: spec.purpose,
        admitted: 0,
        refused: 0,
        task_failed: false,
    };
    loop {
        let step = tokio::select! {
            () = accept_token.cancelled() => ListenerStep::Stop,
            Some(outcome) = connections.join_next() => ListenerStep::Joined(outcome),
            accepted = next_accept(&listener, &slots, slot_capacity, &shared, &spec) => {
                ListenerStep::Accepted(accepted)
            }
            () = failures.are_due() => ListenerStep::ReportFailures,
        };
        match step {
            ListenerStep::Stop => break,
            ListenerStep::Joined(outcome) => {
                record_outcome(&shared, spec.purpose, outcome, &mut exit);
            }
            ListenerStep::Accepted(Ok(Some(accepted))) => {
                admit(
                    accepted,
                    &spec,
                    &shared,
                    &connection_token,
                    &mut connections,
                    &mut exit,
                );
            }
            ListenerStep::Accepted(Ok(None)) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            ListenerStep::Accepted(Err(error)) => {
                failures.record(error);
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
            ListenerStep::ReportFailures => failures.report(),
        }
    }
    drop(listener);
    accept_barrier.arrived();
    while let Some(outcome) = connections.join_next().await {
        record_outcome(&shared, spec.purpose, outcome, &mut exit);
    }
    shared.observer.listener_closed(spec.purpose);
    exit
}

fn record_outcome(
    shared: &ListenerShared,
    purpose: ListenerPurpose,
    outcome: Result<ConnectionOutcome, JoinError>,
    exit: &mut ListenerExit,
) {
    match outcome {
        Ok(ConnectionOutcome::Served(connection)) => {
            exit.admitted = exit.admitted.saturating_add(1);
            shared.observer.closed(&connection);
        }
        Ok(ConnectionOutcome::Refused(reason)) => {
            exit.refused = exit.refused.saturating_add(1);
            shared.observer.refused(purpose, reason);
        }
        Err(_error) => {
            exit.refused = exit.refused.saturating_add(1);
            exit.task_failed = true;
            shared.observer.refused(purpose, RefusalReason::TaskTree);
        }
    }
}

/// Holds a listener slot and, for TLS listeners, a handshake slot, then
/// accepts one socket; `None` means that a reload has lowered a ceiling
/// below what is in use.
async fn next_accept(
    listener: &BoundListener,
    slots: &Arc<Semaphore>,
    slot_capacity: usize,
    shared: &ListenerShared,
    spec: &ValidatedSpec,
) -> io::Result<Option<Accepted>> {
    let Ok(listener_slot) = Arc::clone(slots).acquire_owned().await else {
        return Ok(None);
    };
    if !listener_slot_within_limit(slots, slot_capacity, shared, spec) {
        return Ok(None);
    }
    let handshake_slot = if spec.tls.is_some() {
        let Ok(permit) = shared.handshakes.acquire().await else {
            return Ok(None);
        };
        if !handshake_slot_within_limit(shared) {
            return Ok(None);
        }
        Some(permit)
    } else {
        None
    };
    let transport = match listener {
        BoundListener::Tcp(listener) => {
            let (stream, peer) = listener.accept().await?;
            send_promptly(&stream);
            AcceptedTransport::Tcp(stream, source_key(peer))
        }
        BoundListener::Unix(listener) => {
            let (stream, _) = listener.accept().await?;
            AcceptedTransport::Unix(stream)
        }
    };
    // Reload can lower either ceiling while the socket accept is pending.
    // Refuse before TLS or task admission without disturbing existing permits.
    if !listener_slot_within_limit(slots, slot_capacity, shared, spec)
        || (handshake_slot.is_some() && !handshake_slot_within_limit(shared))
    {
        return Ok(None);
    }
    Ok(Some(Accepted {
        transport,
        listener_slot,
        handshake_slot,
    }))
}

fn listener_slot_within_limit(
    slots: &Semaphore,
    slot_capacity: usize,
    shared: &ListenerShared,
    spec: &ValidatedSpec,
) -> bool {
    let Some(runtime) = &shared.runtime_config else {
        return true;
    };
    let active = slot_capacity.saturating_sub(slots.available_permits());
    runtime
        .load()
        .listener_ceiling(&spec.name)
        .is_some_and(|ceiling| active <= ceiling)
}

fn handshake_slot_within_limit(shared: &ListenerShared) -> bool {
    let Some(runtime) = &shared.runtime_config else {
        return true;
    };
    let active = shared
        .handshakes
        .capacity()
        .saturating_sub(shared.handshakes.available());
    runtime
        .load()
        .tls_handshake_ceiling()
        .is_some_and(|ceiling| active <= ceiling)
}

/// The accept-path checks; a refusal drops the
/// socket here, before TLS and before any task exists.
fn admit(
    accepted: Accepted,
    spec: &ValidatedSpec,
    shared: &Arc<ListenerShared>,
    connection_token: &CancellationToken,
    connections: &mut JoinSet<ConnectionOutcome>,
    exit: &mut ListenerExit,
) {
    if spec.purpose == ListenerPurpose::Federation {
        hand_off_federation(accepted, spec, shared, exit);
        return;
    }
    let source = match &accepted.transport {
        AcceptedTransport::Tcp(_, source) => *source,
        AcceptedTransport::Unix(_) => SourceAddressKey::onion_listener(),
    };
    let (tls, limits) = match connection_policy(shared, spec) {
        Ok(policy) => policy,
        Err(reason) => {
            exit.refused = exit.refused.saturating_add(1);
            shared.observer.refused(spec.purpose, reason);
            return;
        }
    };
    let admission = match prepare_admission(shared, spec, connection_token, source, tls.is_some()) {
        Ok(admission) => admission,
        Err(AdmissionFailure { reason, lease }) => {
            drop(accepted);
            drop(lease);
            exit.refused = exit.refused.saturating_add(1);
            shared.observer.refused(spec.purpose, reason);
            return;
        }
    };
    let accepted = accepted;
    let generation = ConnectionGeneration::new(shared.generations.fetch_add(1, Ordering::Relaxed));
    let mut admission = admission;
    if let Some(lease) = admission.lease.as_mut() {
        lease.assign_generation(generation);
    }
    let admitted = AdmittedConnection {
        generation,
        purpose: spec.purpose,
        source: source.prefix_key(),
    };
    let endpoint = Endpoint {
        name: spec.name.clone(),
        tls,
        shared: Arc::clone(shared),
        local_admin: spec.local_admin.clone(),
        limits,
    };
    connections.spawn(serve(accepted, admitted, admission, endpoint));
}

/// Hands an accepted federation socket to the link owner before TLS; the
/// owner completes the handshake, the hello, and every later frame.
fn hand_off_federation(
    accepted: Accepted,
    spec: &ValidatedSpec,
    shared: &Arc<ListenerShared>,
    exit: &mut ListenerExit,
) {
    let refuse = |exit: &mut ListenerExit, reason: RefusalReason| {
        exit.refused = exit.refused.saturating_add(1);
        shared.observer.refused(spec.purpose, reason);
    };
    let (Some(sink), Some(tls)) = (&shared.federation_accepts, spec.tls.clone()) else {
        refuse(exit, RefusalReason::LinkOwner);
        return;
    };
    let AcceptedTransport::Tcp(stream, _) = accepted.transport else {
        refuse(exit, RefusalReason::Admission);
        return;
    };
    let socket =
        AcceptedFederationSocket::new(stream, tls, accepted.listener_slot, accepted.handshake_slot);
    match sink.try_send(socket) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            refuse(exit, RefusalReason::GlobalCeiling);
            return;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            refuse(exit, RefusalReason::LinkOwner);
            return;
        }
    }
    exit.admitted = exit.admitted.saturating_add(1);
}

fn connection_policy(
    shared: &ListenerShared,
    spec: &ValidatedSpec,
) -> Result<(Option<Arc<ServerConfig>>, ConnectionLimits), RefusalReason> {
    let Some(runtime) = &shared.runtime_config else {
        return Ok((spec.tls.clone(), shared.limits));
    };
    let snapshot = runtime.load();
    let tls = match alpn(spec.purpose) {
        Some(_) => Some(
            snapshot
                .tls_endpoint(&spec.name)
                .ok_or(RefusalReason::TlsHandshake(TlsHandshakeError::Protocol))?,
        ),
        None => None,
    };
    Ok((tls, snapshot.connection_limits()))
}

/// What an admitted socket needs: the global slot, the memory charges, the child token and the
/// lease of its source, taken in that order. The source is asked last, so that it does not pay for
/// a connection that the relay cannot take.
struct Admission {
    global_slot: Option<OwnedSemaphorePermit>,
    permits: MemoryPermitBatch,
    token: CancellationToken,
    lease: Option<AdmissionLease>,
}

struct AdmissionFailure {
    reason: RefusalReason,
    lease: Option<AdmissionLease>,
}

fn prepare_admission(
    shared: &ListenerShared,
    spec: &ValidatedSpec,
    connection_token: &CancellationToken,
    source: SourceAddressKey,
    tls: bool,
) -> Result<Admission, AdmissionFailure> {
    let global_slot = global_slot(shared, spec.purpose).map_err(|reason| AdmissionFailure {
        reason,
        lease: None,
    })?;
    let address_accounted = !matches!(
        spec.purpose,
        ListenerPurpose::AdminLocal | ListenerPurpose::AdminTls
    );
    let purpose = spec.purpose;
    let close_permit = if address_accounted {
        Some(
            shared
                .connection_closes
                .try_reserve()
                .map_err(|_| AdmissionFailure {
                    reason: RefusalReason::TaskTree,
                    lease: None,
                })?,
        )
    } else {
        None
    };
    let Ok(permits) = acquire_charges(shared, spec.purpose, tls) else {
        return Err(AdmissionFailure {
            reason: RefusalReason::MemoryExhausted,
            lease: None,
        });
    };
    let Ok(token) = connection_token.child() else {
        return Err(AdmissionFailure {
            reason: RefusalReason::TaskTree,
            lease: None,
        });
    };
    let lease = if let Some(close_permit) = close_permit {
        if shared.admission.admit(spec.purpose, source) == AdmissionVerdict::Refuse {
            return Err(AdmissionFailure {
                reason: RefusalReason::Admission,
                lease: None,
            });
        }
        let admission = Arc::clone(&shared.admission);
        Some(AdmissionLease::new(
            Box::new(move || admission.released(purpose, source)),
            close_permit,
        ))
    } else {
        None
    };
    Ok(Admission {
        global_slot,
        permits,
        token,
        lease,
    })
}

fn global_slot(
    shared: &ListenerShared,
    purpose: ListenerPurpose,
) -> Result<Option<OwnedSemaphorePermit>, RefusalReason> {
    if !matches!(
        purpose,
        ListenerPurpose::ClientTls | ListenerPurpose::ClientOnion | ListenerPurpose::ClientWss
    ) {
        return Ok(None);
    }
    let permit = Arc::clone(&shared.client_slots)
        .try_acquire_owned()
        .map_err(|_| RefusalReason::GlobalCeiling)?;
    if let Some(runtime) = &shared.runtime_config {
        let active = shared
            .client_slot_capacity
            .saturating_sub(shared.client_slots.available_permits());
        let ceiling = runtime
            .load()
            .client_connection_ceiling()
            .ok_or(RefusalReason::GlobalCeiling)?;
        if active > ceiling {
            return Err(RefusalReason::GlobalCeiling);
        }
    }
    Ok(Some(permit))
}

fn acquire_charges(
    shared: &ListenerShared,
    purpose: ListenerPurpose,
    tls: bool,
) -> Result<MemoryPermitBatch, RuntimeError> {
    shared
        .budget
        .try_acquire_batch(connection_charges(purpose, tls)?)
        .map_err(Into::into)
}

/// The fixed charges one accepted socket acquires before any task spawns.
pub(crate) fn connection_charges(
    purpose: ListenerPurpose,
    tls: bool,
) -> Result<BoundedMemoryCharges, RuntimeError> {
    let base = match purpose {
        ListenerPurpose::AdminLocal | ListenerPurpose::AdminTls => ADMIN_CONNECTION_BASE_BYTES,
        _ => CLIENT_CONNECTION_BASE_BYTES,
    };
    // Queue and input backing are charged on demand; an idle connection holds
    // only its base charge once the setup increments are released.
    let base = MemoryCharge::fixed(base);
    let charges = if purpose == ListenerPurpose::ClientWss {
        BoundedMemoryCharges::new(&[
            base,
            MemoryCharge::fixed(TLS_SETUP_INCREMENT_BYTES),
            MemoryCharge::fixed(WEBSOCKET_SETUP_INCREMENT_BYTES),
        ])?
    } else if tls {
        BoundedMemoryCharges::new(&[base, MemoryCharge::fixed(TLS_SETUP_INCREMENT_BYTES)])?
    } else {
        BoundedMemoryCharges::new(&[base])?
    };
    Ok(charges)
}

enum ConnectionOutcome {
    Served(ConnectionExit),
    Refused(RefusalReason),
}

/// The listener facts one connection task carries.
struct Endpoint {
    name: ListenerName,
    tls: Option<Arc<ServerConfig>>,
    shared: Arc<ListenerShared>,
    local_admin: Option<LocalAdminAdmission>,
    limits: ConnectionLimits,
}

async fn serve(
    accepted: Accepted,
    admitted: AdmittedConnection,
    admission: Admission,
    endpoint: Endpoint,
) -> ConnectionOutcome {
    match serve_inner(accepted, admitted, admission, endpoint).await {
        Ok(exit) => ConnectionOutcome::Served(exit),
        Err(reason) => ConnectionOutcome::Refused(reason),
    }
}

async fn serve_inner(
    accepted: Accepted,
    admitted: AdmittedConnection,
    admission: Admission,
    endpoint: Endpoint,
) -> Result<ConnectionExit, RefusalReason> {
    let Admission {
        global_slot,
        mut permits,
        token,
        mut lease,
    } = admission;
    let Accepted {
        transport,
        listener_slot,
        handshake_slot,
    } = accepted;
    let resources = move |permits| ConnectionResources {
        permits,
        global_slot,
        listener_slot,
    };
    match (transport, endpoint.tls, alpn(admitted.purpose)) {
        (AcceptedTransport::Tcp(stream, _), Some(config), Some(alpn)) => {
            let stream = observe_handshake(&endpoint.shared, async {
                negotiate(stream, config, alpn, handshake_slot, &mut permits).await
            })
            .await?;
            let tls_completed = Instant::now();
            if admitted.purpose == ListenerPurpose::ClientWss {
                let binding = match channel_binding(&stream) {
                    Ok(binding) => binding,
                    Err(reason) => return Err(turn_away(stream, reason).await),
                };
                let origin_allowed = |origin: Option<&str>| {
                    let Some(runtime) = endpoint.shared.runtime_config.as_ref() else {
                        return false;
                    };
                    let snapshot = runtime.load();
                    let Some(policy) = snapshot
                        .config()
                        .listeners
                        .iter()
                        .find(|listener| listener.name == endpoint.name)
                        .and_then(|listener| listener.wss.as_ref())
                    else {
                        return false;
                    };
                    match origin {
                        Some(origin) => policy
                            .allowed_origins
                            .iter()
                            .any(|allowed| allowed.as_str() == origin),
                        None => policy.allow_missing_origin,
                    }
                };
                let stream = crate::wss::upgrade(
                    stream,
                    tls_completed,
                    &endpoint.shared.budget,
                    origin_allowed,
                    &endpoint.shared.accept_token,
                )
                .await?;
                // The upgrade future and its header buffer are gone now.
                drop(permits.split_exact(WEBSOCKET_SETUP_INCREMENT_BYTES));
                let lease = lease.take().ok_or(RefusalReason::Admission)?;
                endpoint.shared.observer.admitted(&admitted);
                let policy =
                    ConnectionPolicy::new(endpoint.limits, endpoint.shared.runtime_config.clone())
                        .with_registration_started(tls_completed)
                        .with_channel_binding(binding);
                return Ok(run_connection(
                    stream,
                    admitted,
                    resources(permits),
                    policy,
                    endpoint.shared.inbox.clone(),
                    token,
                    lease,
                )
                .await);
            }
            if admitted.purpose == ListenerPurpose::AdminTls {
                let (port, peer) = match tls_admin_access(&stream, &endpoint.shared) {
                    Ok(access) => access,
                    Err(reason) => return Err(turn_away(stream, reason).await),
                };
                return Ok(finish_admin_serving(
                    stream,
                    admitted,
                    resources(permits),
                    endpoint.shared,
                    token,
                    peer,
                    port,
                )
                .await);
            }
            let lease = lease.take().ok_or(RefusalReason::Admission)?;
            finish_serving(
                stream,
                admitted,
                resources(permits),
                endpoint.shared,
                endpoint.limits,
                token,
                lease,
            )
            .await
        }
        (AcceptedTransport::Unix(stream), Some(config), Some(alpn)) => {
            let stream = observe_handshake(&endpoint.shared, async {
                negotiate(stream, config, alpn, handshake_slot, &mut permits).await
            })
            .await?;
            let lease = lease.take().ok_or(RefusalReason::Admission)?;
            finish_serving(
                stream,
                admitted,
                resources(permits),
                endpoint.shared,
                endpoint.limits,
                token,
                lease,
            )
            .await
        }
        (AcceptedTransport::Unix(stream), None, None) => {
            let peer = local_admin_peer(&stream, endpoint.local_admin.as_ref())?;
            let port = endpoint
                .shared
                .admin
                .clone()
                .ok_or(RefusalReason::AdminOwner)?;
            Ok(finish_admin_serving(
                stream,
                admitted,
                resources(permits),
                endpoint.shared,
                token,
                peer,
                port,
            )
            .await)
        }
        _ => Err(RefusalReason::TlsHandshake(TlsHandshakeError::Protocol)),
    }
}

/// Counts a TLS handshake while it lasts. It is given up when the relay lets nobody in any more.
async fn observe_handshake<T>(
    shared: &ListenerShared,
    handshake: impl Future<Output = Result<T, RefusalReason>>,
) -> Result<T, RefusalReason> {
    shared.observer.tls_started();
    let negotiated = tokio::select! {
        negotiated = handshake => negotiated,
        () = shared.accept_token.cancelled() => Err(RefusalReason::Admission),
    };
    shared.observer.tls_finished();
    negotiated
}

/// Completes the handshake, then releases the handshake slot and the TLS
/// setup increment.
async fn negotiate<S>(
    stream: S,
    config: Arc<ServerConfig>,
    alpn: &[u8],
    handshake_slot: Option<OwnedSemaphorePermit>,
    permits: &mut MemoryPermitBatch,
) -> Result<TlsStream<S>, RefusalReason>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = TlsStream::handshake(stream, config, alpn, ACCEPT_TO_TLS_DEADLINE)
        .await
        .map_err(RefusalReason::TlsHandshake)?;
    drop(handshake_slot);
    drop(permits.split_exact(TLS_SETUP_INCREMENT_BYTES));
    Ok(stream)
}

/// Ends the TLS connection of somebody whom the relay does not let in, and passes on why.
async fn turn_away<S>(mut stream: TlsStream<S>, reason: RefusalReason) -> RefusalReason
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    close_with_notice(&mut stream).await;
    reason
}

/// Names a client's TLS connection in a way that both ends know and nobody else does.
fn channel_binding<S>(stream: &TlsStream<S>) -> Result<ChannelBinding, RefusalReason>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut binding = ChannelBinding::default();
    stream
        .export_keying_material(&mut binding, CHANNEL_BINDING_LABEL.as_bytes(), &[])
        .map_err(|_| RefusalReason::TlsHandshake(TlsHandshakeError::Protocol))?;
    Ok(binding)
}

/// Reads who is on the other end of an administrative TLS connection, and finds the task that
/// serves operators.
fn tls_admin_access<S>(
    stream: &TlsStream<S>,
    shared: &ListenerShared,
) -> Result<(AdminTransportPort, AdminPeer), RefusalReason>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let port = shared.admin.clone().ok_or(RefusalReason::AdminOwner)?;
    let spki_sha256 = stream
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(certificate_key_sha256)
        .ok_or(RefusalReason::ClientCertificate)?;
    let mut exporter = [0_u8; 32];
    stream
        .export_keying_material(
            &mut exporter,
            ADMIN_EXPORTER_LABEL,
            &port.relay().to_bytes(),
        )
        .map_err(|_| RefusalReason::TlsHandshake(TlsHandshakeError::Protocol))?;
    let peer = AdminPeer::Tls {
        spki_sha256,
        exporter,
    };
    Ok((port, peer))
}

/// Reads which process is on the other end of the local socket, and refuses it unless the
/// listener's policy admits its user or group.
fn local_admin_peer(
    stream: &UnixStream,
    policy: Option<&LocalAdminAdmission>,
) -> Result<AdminPeer, RefusalReason> {
    let credentials = stream
        .peer_cred()
        .map_err(|_| RefusalReason::PeerCredentials)?;
    let (uid, gid) = (credentials.uid(), credentials.gid());
    if !policy.is_some_and(|policy| policy.admits(uid, gid)) {
        return Err(RefusalReason::PeerCredentials);
    }
    Ok(AdminPeer::Local { uid, gid })
}

async fn finish_admin_serving<T>(
    transport: T,
    admitted: AdmittedConnection,
    resources: ConnectionResources,
    shared: Arc<ListenerShared>,
    token: CancellationToken,
    peer: AdminPeer,
    port: AdminTransportPort,
) -> ConnectionExit
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    shared.observer.admin_admitted(admitted.purpose);
    run_admin_connection(
        transport,
        AdminConnectionStart {
            generation: admitted.generation,
            purpose: admitted.purpose,
            resources,
            peer,
            port,
            token,
        },
    )
    .await
}

async fn finish_serving<S>(
    stream: TlsStream<S>,
    admitted: AdmittedConnection,
    resources: ConnectionResources,
    shared: Arc<ListenerShared>,
    limits: ConnectionLimits,
    token: CancellationToken,
    lease: AdmissionLease,
) -> Result<ConnectionExit, RefusalReason>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let binding = match channel_binding(&stream) {
        Ok(binding) => binding,
        Err(reason) => return Err(turn_away(stream, reason).await),
    };
    let policy =
        ConnectionPolicy::new(limits, shared.runtime_config.clone()).with_channel_binding(binding);
    shared.observer.admitted(&admitted);
    Ok(run_connection(
        stream,
        admitted,
        resources,
        policy,
        shared.inbox.clone(),
        token,
        lease,
    )
    .await)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct QuietObserver;

    impl ConnectionObserver for QuietObserver {}

    fn reload_accept_fixture(
        runtime: RuntimeConfigHandle,
    ) -> Result<(ListenerShared, ValidatedSpec), Box<dyn std::error::Error>> {
        let (inbox, _receiver) = mpsc::channel(1);
        let (connection_closes, _close_inbox) =
            crate::state_core::inbox::connection_close_channel();
        let shared = ListenerShared {
            budget: Arc::new(MemoryBudget::new(1 << 20)),
            handshakes: HandshakeLimiter::new(2)?,
            client_slots: Arc::new(Semaphore::new(2)),
            client_slot_capacity: 2,
            admission: Arc::new(PermissiveAdmission),
            observer: Arc::new(QuietObserver),
            inbox,
            connection_closes,
            admin: None,
            limits: ConnectionLimits::DEFAULT,
            runtime_config: Some(runtime),
            federation_accepts: None,
            generations: AtomicU64::new(1),
            accept_token: CancellationToken::root(),
        };
        let spec = ValidatedSpec {
            name: ListenerName::parse("public")?,
            purpose: ListenerPurpose::ClientOnion,
            max_connections: 2,
            tls: None,
            local_admin: None,
        };
        Ok((shared, spec))
    }

    fn publish_listener_ceiling(
        runtime: &RuntimeConfigHandle,
        ceiling: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::runtime_config::{ConfigRevision, RuntimeConfigSnapshot};

        let previous = runtime.load();
        let mut config = previous.config().clone();
        let listener = config
            .listeners
            .iter_mut()
            .find(|listener| listener.name.as_str() == "public")
            .ok_or(RuntimeError::InvalidValue)?;
        listener.max_connections = ceiling;
        let revision = previous
            .revision()
            .get()
            .checked_add(1)
            .ok_or(RuntimeError::InvalidValue)?;
        let candidate = Arc::new(RuntimeConfigSnapshot::from_parts(
            ConfigRevision::new(revision)?,
            config,
            crate::test_support::golden_parts("example", None)?,
        ));
        runtime.publish_after(previous.revision(), candidate, || Ok(()))?;
        Ok(())
    }

    #[tokio::test]
    async fn an_accept_slot_above_an_already_lowered_ceiling_is_released_before_accepting()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        publish_listener_ceiling(&runtime, 2)?;
        let (shared, spec) = reload_accept_fixture(runtime.clone())?;
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let listener = BoundListener::Tcp(tcp);
        let slots = Arc::new(Semaphore::new(2));
        let held = Arc::clone(&slots).acquire_owned().await?;
        // The ceiling drops to one before the next accept starts: the second
        // slot is taken and given back without touching the socket.
        publish_listener_ceiling(&runtime, 1)?;
        assert!(
            next_accept(&listener, &slots, 2, &shared, &spec)
                .await?
                .is_none()
        );
        assert_eq!(slots.available_permits(), 1);
        drop(held);
        assert_eq!(slots.available_permits(), 2);
        Ok(())
    }

    /// Counts the failures and those that are reported.
    #[derive(Default)]
    struct FailureCounter {
        failures: AtomicU64,
        reported: AtomicU64,
    }

    impl ConnectionObserver for FailureCounter {
        fn accept_failed(&self) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }

        fn report_accept_failures(&self, _: ListenerPurpose, failures: u64, _: &io::Error) {
            self.reported.fetch_add(failures, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn a_listener_that_cannot_accept_says_so_once_and_takes_no_place()
    -> Result<(), Box<dyn std::error::Error>> {
        use agenc_relay_transport::{CLIENT_ALPN, TlsIdentity, server_config};

        let broken = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        broken.set_nonblocking(true)?;
        // Every accept fails from now on.
        let socket = std::os::fd::OwnedFd::from(broken.try_clone()?);
        std::net::TcpStream::from(socket).shutdown(std::net::Shutdown::Both)?;
        let listener = BoundListener::Tcp(tokio::net::TcpListener::from_std(broken)?);

        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        let (mut shared, mut spec) = reload_accept_fixture(runtime.clone())?;
        publish_listener_ceiling(&runtime, 2)?;
        let identity = TlsIdentity::self_signed(&[51; 32])?;
        spec.tls = Some(server_config(identity, CLIENT_ALPN, None)?);
        let told = Arc::new(FailureCounter::default());
        shared.observer = told.clone();
        let shared = Arc::new(shared);
        let accept_token = CancellationToken::root();
        let barrier = Arc::new(AcceptBarrier::new(1));
        let running = tokio::spawn(run_listener(
            listener,
            spec,
            Arc::clone(&shared),
            accept_token.clone(),
            CancellationToken::root(),
            Arc::clone(&barrier),
        ));
        // There is room for two connections and two handshakes: if a failure
        // kept its place, there would be no third one.
        let third_failure = async {
            while told.failures.load(Ordering::Relaxed) < 3 {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), third_failure).await?;
        accept_token.cancel();
        barrier.wait().await;
        let exit = running.await?;
        assert_eq!((exit.admitted, exit.refused), (0, 0));
        assert_eq!(shared.handshakes.available(), 2);
        assert_eq!(told.reported.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn an_accepted_socket_sends_promptly() -> Result<(), Box<dyn std::error::Error>> {
        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        let (shared, spec) = reload_accept_fixture(runtime)?;
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let _client = TcpStream::connect(tcp.local_addr()?).await?;
        let slots = Arc::new(Semaphore::new(1));
        let accepted = next_accept(&BoundListener::Tcp(tcp), &slots, 1, &shared, &spec).await?;
        let transport = accepted.map(|accepted| accepted.transport);
        let Some(AcceptedTransport::Tcp(socket, _)) = transport else {
            return Err("no socket".into());
        };
        assert!(socket::sends_promptly(&socket)?);
        Ok(())
    }

    #[tokio::test]
    async fn a_pending_accept_rechecks_a_lowered_listener_ceiling()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::future::Future as _;
        use std::task::Poll;

        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        publish_listener_ceiling(&runtime, 2)?;
        let (shared, spec) = reload_accept_fixture(runtime.clone())?;
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = tcp.local_addr()?;
        let listener = BoundListener::Tcp(tcp);
        let slots = Arc::new(Semaphore::new(2));
        let held = Arc::clone(&slots).acquire_owned().await?;
        let mut pending = Box::pin(next_accept(&listener, &slots, 2, &shared, &spec));
        let first_poll =
            std::future::poll_fn(|context| Poll::Ready(pending.as_mut().poll(context))).await;
        assert!(first_poll.is_pending());
        assert_eq!(slots.available_permits(), 0);

        publish_listener_ceiling(&runtime, 1)?;
        let mut client = TcpStream::connect(address).await?;
        assert!(
            pending.await?.is_none(),
            "the old ceiling admitted a socket"
        );
        assert_eq!(slots.available_permits(), 1);
        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut client, &mut byte).await?,
            0
        );
        assert_eq!(held.num_permits(), 1);
        drop(held);
        assert_eq!(slots.available_permits(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_pending_accept_rechecks_a_lowered_handshake_ceiling()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::runtime_config::{ConfigRevision, RuntimeConfigSnapshot};
        use agenc_relay_config::LimitKey;
        use agenc_relay_transport::{CLIENT_ALPN, TlsIdentity, server_config};
        use std::future::Future as _;
        use std::task::Poll;

        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        let (shared, mut spec) = reload_accept_fixture(runtime.clone())?;
        spec.tls = Some(server_config(
            TlsIdentity::self_signed(&[51; 32])?,
            CLIENT_ALPN,
            None,
        )?);
        let held = shared.handshakes.acquire().await?;
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = tcp.local_addr()?;
        let listener = BoundListener::Tcp(tcp);
        let slots = Arc::new(Semaphore::new(2));
        let mut pending = Box::pin(next_accept(&listener, &slots, 2, &shared, &spec));
        let first_poll =
            std::future::poll_fn(|context| Poll::Ready(pending.as_mut().poll(context))).await;
        assert!(first_poll.is_pending());
        assert_eq!(shared.handshakes.available(), 0);

        let previous = runtime.load();
        let mut config = previous.config().clone();
        config.limits.values = config.limits.values.with(LimitKey::TlsHandshakes, 1);
        let candidate = Arc::new(RuntimeConfigSnapshot::from_parts(
            ConfigRevision::new(2)?,
            config,
            crate::test_support::golden_parts("example", None)?,
        ));
        runtime.publish_after(previous.revision(), candidate, || Ok(()))?;
        let _client = TcpStream::connect(address).await?;
        assert!(
            pending.await?.is_none(),
            "the old ceiling admitted a handshake"
        );
        assert_eq!(slots.available_permits(), 2);
        assert_eq!(shared.handshakes.available(), 1);
        drop(held);
        assert_eq!(shared.handshakes.available(), 2);
        Ok(())
    }

    #[test]
    fn websocket_setup_is_reserved_before_spawn_and_released_after_upgrade()
    -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(16 * 1_048_576);
        let charges = connection_charges(ListenerPurpose::ClientWss, true)?;
        assert_eq!(
            charges.total(),
            CLIENT_CONNECTION_BASE_BYTES
                + TLS_SETUP_INCREMENT_BYTES
                + WEBSOCKET_SETUP_INCREMENT_BYTES
        );
        let mut held = budget.try_acquire_batch(charges)?;
        let tls = held
            .split_exact(TLS_SETUP_INCREMENT_BYTES)
            .ok_or(RuntimeError::InvalidValue)?;
        drop(tls);
        let upgrade = held
            .split_exact(WEBSOCKET_SETUP_INCREMENT_BYTES)
            .ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(
            budget.charged(),
            CLIENT_CONNECTION_BASE_BYTES + WEBSOCKET_SETUP_INCREMENT_BYTES
        );
        drop(upgrade);
        assert_eq!(budget.charged(), CLIENT_CONNECTION_BASE_BYTES);
        drop(held);
        assert_eq!(budget.charged(), 0);
        let insufficient = MemoryBudget::new(charges.total() - 1);
        assert!(insufficient.try_acquire_batch(charges).is_err());
        assert_eq!(insufficient.charged(), 0);
        Ok(())
    }

    #[test]
    fn specs_pair_purposes_with_transports_and_ceilings() -> Result<(), Box<dyn std::error::Error>>
    {
        let tcp = || ListenerSource::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        let local_policy = || LocalAdminAdmission {
            allowed_uids: vec![1],
            allowed_gids: Vec::new(),
        };
        let plain = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::ClientTls,
            source: tcp(),
            max_connections: 1,
            tls: None,
            local_admin: None,
        };
        assert_eq!(validate_spec(&plain).err(), Some(ListenerError::MissingTls));
        let wss = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::ClientWss,
            source: tcp(),
            max_connections: 1,
            tls: None,
            local_admin: None,
        };
        assert_eq!(validate_spec(&wss).err(), Some(ListenerError::MissingTls));
        let federation = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::Federation,
            source: tcp(),
            max_connections: 1,
            tls: None,
            local_admin: None,
        };
        assert_eq!(
            validate_spec(&federation).err(),
            Some(ListenerError::MissingTls)
        );
        let oversized_federation = ListenerSpec {
            max_connections: MAX_FEDERATION_PEERS + 1,
            ..federation
        };
        assert_eq!(
            validate_spec(&oversized_federation).err(),
            Some(ListenerError::ConnectionCeiling)
        );
        let zero = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::AdminLocal,
            source: ListenerSource::Unix("/tmp/x".into()),
            max_connections: 0,
            tls: None,
            local_admin: Some(local_policy()),
        };
        assert_eq!(
            validate_spec(&zero).err(),
            Some(ListenerError::ConnectionCeiling)
        );
        let too_many = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::AdminLocal,
            source: ListenerSource::Unix("/tmp/x".into()),
            max_connections: MAX_ADMIN_CONNECTIONS + 1,
            tls: None,
            local_admin: Some(local_policy()),
        };
        assert_eq!(
            validate_spec(&too_many).err(),
            Some(ListenerError::ConnectionCeiling)
        );
        let admin = ListenerSpec {
            name: ListenerName::parse("test")?,
            purpose: ListenerPurpose::AdminLocal,
            source: ListenerSource::Unix("/tmp/x".into()),
            max_connections: MAX_ADMIN_CONNECTIONS,
            tls: None,
            local_admin: Some(local_policy()),
        };
        let validated = validate_spec(&admin).ok();
        assert!(validated.is_some_and(|spec| spec.tls.is_none()));
        assert_eq!(
            PermissiveAdmission.admit(
                ListenerPurpose::ClientTls,
                SourceAddressKey::onion_listener()
            ),
            AdmissionVerdict::Admit
        );
        let _closed_at = PermissiveAdmission.released(
            ListenerPurpose::ClientTls,
            SourceAddressKey::onion_listener(),
        );
        for reason in [
            RefusalReason::GlobalCeiling,
            RefusalReason::Admission,
            RefusalReason::MemoryExhausted,
            RefusalReason::TlsHandshake(TlsHandshakeError::Timeout),
            RefusalReason::PeerCredentials,
            RefusalReason::ClientCertificate,
            RefusalReason::LinkOwner,
            RefusalReason::TaskTree,
        ] {
            assert!(reason.to_string().is_ascii());
        }
        Ok(())
    }

    #[test]
    fn the_local_admin_allow_list_is_nonempty_bounded_and_unique() {
        assert!(LocalAdminAdmission::new(Vec::new(), vec![1]).is_err());
        assert!(
            LocalAdminAdmission::new((0..=MAX_ADMIN_CONNECTIONS as u32).collect(), Vec::new())
                .is_err()
        );
        assert!(
            LocalAdminAdmission::new(vec![1], (0..=MAX_ADMIN_CONNECTIONS as u32).collect())
                .is_err()
        );
        assert!(LocalAdminAdmission::new(vec![1, 1], Vec::new()).is_err());
        assert!(LocalAdminAdmission::new(vec![1], vec![2, 2]).is_err());
    }

    #[test]
    fn the_local_admin_allow_list_admits_by_user_or_group() -> Result<(), ListenerError> {
        let admission = LocalAdminAdmission::new(vec![3, 1], vec![9])?;
        assert!(admission.admits(1, 0));
        assert!(
            admission.admits(0, 9),
            "a listed group admits an unlisted user"
        );
        assert!(!admission.admits(0, 0));
        Ok(())
    }
}
