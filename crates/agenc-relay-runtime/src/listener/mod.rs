//! The listeners: they accept connections, decide whether to take them, and complete TLS.
//!
//! A listener accepts the next connection only when it has a place of its own for it and one among
//! the handshakes. So a connection too many waits in the kernel and costs the relay nothing. One
//! that was accepted also needs a place among all clients, memory, and the consent of the limits
//! for its address. Without them its socket is closed before TLS begins.
//!
//! The address of a client does not leave this module. The rest of the relay gets a
//! [`SourceAddressKey`].

mod accept_failures;
pub mod prefix;
pub mod socket;

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinError, JoinSet};
use tokio::time::timeout;

use agenc_relay_admin::{ADMIN_EXPORTER_LABEL, AdminPeer};
use agenc_relay_config::ListenerName;
use agenc_relay_conversations::login::{CHANNEL_BINDING_LABEL, ChannelBinding};
use agenc_relay_transport::{TlsHandshakeError, TlsStream, certificate_key_sha256};

pub use prefix::source_key;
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
use crate::tls::{ACCEPT_TO_TLS_DEADLINE, HandshakeLimiter, close_with_notice};

/// The most connections of clients.
pub const MAX_CLIENT_CONNECTIONS: usize = 250_000;
/// The most connections of one listener for administration.
pub const MAX_ADMIN_CONNECTIONS: usize = 64;
/// How long a listener waits after an accept that failed, for example because the process has too
/// many files open. The next one would fail as well.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Which users and groups of the operating system may connect to the listener `admin_local`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalAdminAdmission {
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
}

impl LocalAdminAdmission {
    /// Takes at least one user. Nobody is named twice.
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

/// Whether a connection may come from its address now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionVerdict {
    /// It may.
    Admit,
    /// There are too many from there, or too many in a short time.
    Refuse,
}

/// The limits for the addresses that connections come from.
pub trait AcceptAdmission: Send + Sync {
    /// Decides about a connection from `source`, and counts it if it may come.
    fn admit(&self, purpose: ListenerPurpose, source: SourceAddressKey) -> AdmissionVerdict;

    /// A connection from `source` that was admitted has ended.
    fn released(&self, purpose: ListenerPurpose, source: SourceAddressKey) {
        let _ = (purpose, source);
    }
}

/// Admits everybody. Only tests use it.
pub struct PermissiveAdmission;

impl AcceptAdmission for PermissiveAdmission {
    fn admit(&self, _: ListenerPurpose, _: SourceAddressKey) -> AdmissionVerdict {
        AdmissionVerdict::Admit
    }
}

/// Why the relay did not take a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// There are too many clients, or too many other relays.
    GlobalCeiling,
    /// The limits for its address did not admit it, or the relay stops.
    Admission,
    /// There is no memory for it.
    MemoryExhausted,
    /// The TLS handshake failed, or named another protocol.
    TlsHandshake(TlsHandshakeError),
    /// The TLS handshake took too long.
    TlsTimeout,
    /// The listener does not admit the user and the group of the local process.
    PeerCredentials,
    /// The administrator has no certificate that can be read.
    ClientCertificate,
    /// Nobody serves administrators.
    AdminOwner,
    /// Nobody makes links to other relays.
    LinkOwner,
    /// Too many tasks have to be told to end, or to report their end.
    TaskTree,
}

/// Hears what happens to connections, for the log and the figures.
pub trait ConnectionObserver: Send + Sync {
    /// A listener has opened.
    fn listener_opened(&self, purpose: ListenerPurpose) {
        let _ = purpose;
    }

    /// A listener has closed, and all its connections have ended.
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

    /// A TLS handshake has begun.
    fn tls_started(&self) {}

    /// A TLS handshake has ended, whatever became of it.
    fn tls_finished(&self) {}

    /// The relay has taken the connection of a client.
    fn admitted(&self, connection: &AdmittedConnection) {
        let _ = connection;
    }

    /// The relay has taken the connection of an administrator.
    fn admin_admitted(&self, purpose: ListenerPurpose) {
        let _ = purpose;
    }

    /// The relay has not taken a connection.
    fn refused(&self, purpose: ListenerPurpose, reason: RefusalReason) {
        let _ = (purpose, reason);
    }

    /// A connection ended.
    fn closed(&self, exit: &ConnectionExit) {
        let _ = exit;
    }
}

/// A listener that is to be opened.
pub struct ListenerSpec {
    /// Its name in the configuration, by which its limits are found after a reload.
    pub name: ListenerName,
    /// Whom it is for.
    pub purpose: ListenerPurpose,
    /// Where it listens.
    pub source: ListenerSource,
    /// The most connections that it takes.
    pub max_connections: usize,
    /// Its TLS. Only the one for local administration has none.
    pub tls: Option<Arc<ServerConfig>>,
    /// Who may connect to the one for local administration.
    pub local_admin: Option<LocalAdminAdmission>,
}

/// What the listeners share with each other and with the rest of the relay.
pub struct ListenerContext {
    /// The memory for all connections.
    pub budget: Arc<MemoryBudget>,
    /// The places for TLS handshakes.
    pub handshakes: HandshakeLimiter,
    /// The places for clients.
    pub client_slots: Arc<Semaphore>,
    /// The limits for addresses.
    pub admission: Arc<dyn AcceptAdmission>,
    /// Hears what happens.
    pub observer: Arc<dyn ConnectionObserver>,
    /// Where StateCore gets new connections from.
    pub inbox: mpsc::Sender<StateCoreMessage>,
    /// Where StateCore hears of their ends.
    pub connection_closes: ConnectionClosePort,
    /// Who serves administrators.
    pub admin: Option<AdminTransportPort>,
    /// The limits of one connection.
    pub limits: ConnectionLimits,
    /// The configuration in force, with the limits after a reload. Only tests do without it.
    pub runtime_config: Option<RuntimeConfigHandle>,
    /// Who makes links to other relays. There is nobody if no listener is for them.
    pub federation_accepts: Option<mpsc::Sender<AcceptedFederationSocket>>,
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

/// The open listeners with their connections.
pub struct ListenerSet {
    tasks: JoinSet<()>,
    addresses: Vec<(ListenerPurpose, BoundAddress)>,
    control: ListenerControl,
}

/// Ends the listeners and their connections.
#[derive(Clone)]
pub struct ListenerControl {
    accept_token: CancellationToken,
    connection_token: CancellationToken,
    accept_barrier: Arc<AcceptBarrier>,
}

/// Counts the listeners that still listen.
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
    /// Lets nobody in any more. The connections stay.
    pub fn stop_accepting(&self) {
        self.accept_token.cancel();
    }

    /// Waits until every listening socket is closed.
    pub async fn wait_accept_stopped(&self) {
        self.accept_barrier.wait().await;
    }

    /// Cuts off every connection, also if its last lines are not written.
    pub fn cancel_connections(&self) {
        self.connection_token.cancel();
    }
}

impl ListenerSet {
    /// Opens all sockets and then lets clients in. If one of them cannot be opened, nobody ever gets
    /// in.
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
            control: ListenerControl {
                accept_token,
                connection_token,
                accept_barrier,
            },
        })
    }

    /// The addresses of the listeners, in the order in which they were given.
    #[must_use]
    pub fn addresses(&self) -> &[(ListenerPurpose, BoundAddress)] {
        &self.addresses
    }

    /// What ends the listeners.
    #[must_use]
    pub fn control(&self) -> ListenerControl {
        self.control.clone()
    }

    /// Waits until the listeners and all their connections have ended.
    pub async fn join(mut self) -> Result<(), RuntimeError> {
        while let Some(joined) = self.tasks.join_next().await {
            joined.map_err(|_| RuntimeError::InvalidValue)?;
        }
        Ok(())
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

/// A connection that has a place at its listener and among the handshakes.
struct Accepted {
    transport: AcceptedTransport,
    listener_slot: OwnedSemaphorePermit,
    handshake_slot: Option<OwnedSemaphorePermit>,
}

enum AcceptedTransport {
    Tcp(TcpStream, SourceAddressKey),
    Unix(UnixStream),
}

/// How a connection has ended, or why the relay did not take it.
type Outcome = Result<ConnectionExit, RefusalReason>;

enum ListenerStep {
    Stop,
    Joined(Result<Outcome, JoinError>),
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
) {
    shared.observer.listener_opened(spec.purpose);
    let slot_capacity = if shared.runtime_config.is_some() {
        purpose_ceiling(spec.purpose)
    } else {
        spec.max_connections
    };
    let slots = Arc::new(Semaphore::new(slot_capacity));
    let mut failures = AcceptFailures::new(spec.purpose, Arc::clone(&shared.observer));
    let mut connections: JoinSet<Outcome> = JoinSet::new();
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
            ListenerStep::Joined(outcome) => report(&shared, spec.purpose, outcome),
            ListenerStep::Accepted(Ok(Some(accepted))) => {
                let taken = admit(
                    accepted,
                    &spec,
                    &shared,
                    &connection_token,
                    &mut connections,
                );
                if let Err(reason) = taken {
                    shared.observer.refused(spec.purpose, reason);
                }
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
        report(&shared, spec.purpose, outcome);
    }
    shared.observer.listener_closed(spec.purpose);
}

/// Tells what became of a connection. A task that has panicked says nothing, because the relay has
/// ended with it.
fn report(shared: &ListenerShared, purpose: ListenerPurpose, joined: Result<Outcome, JoinError>) {
    match joined {
        Ok(Ok(exit)) => shared.observer.closed(&exit),
        Ok(Err(reason)) => shared.observer.refused(purpose, reason),
        Err(_) => {}
    }
}

/// Waits for a place at the listener, for one among the handshakes and then for a connection. `None`
/// means that as many are in use as the configuration in force allows, and that the listener has to
/// look again a little later.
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
    // A reload may have lowered a limit while the listener waited for the connection.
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
    active <= runtime.load().tls_handshake_ceiling()
}

/// Gives an accepted connection a task of its own, unless it is refused.
fn admit(
    accepted: Accepted,
    spec: &ValidatedSpec,
    shared: &Arc<ListenerShared>,
    connection_token: &CancellationToken,
    connections: &mut JoinSet<Outcome>,
) -> Result<(), RefusalReason> {
    if spec.purpose == ListenerPurpose::Federation {
        return hand_off_federation(accepted, spec, shared);
    }
    let source = match &accepted.transport {
        AcceptedTransport::Tcp(_, source) => *source,
        AcceptedTransport::Unix(_) => SourceAddressKey::onion_listener(),
    };
    let (tls, limits) = connection_policy(shared, spec)?;
    let admission = prepare_admission(shared, spec, connection_token, source, tls.is_some())?;
    let admitted = AdmittedConnection {
        generation: ConnectionGeneration::new(shared.generations.fetch_add(1, Ordering::Relaxed)),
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
    Ok(())
}

/// Hands the connection of another relay to the owner of the links, who also completes TLS.
fn hand_off_federation(
    accepted: Accepted,
    spec: &ValidatedSpec,
    shared: &ListenerShared,
) -> Result<(), RefusalReason> {
    let (Some(owner), Some(tls)) = (&shared.federation_accepts, spec.tls.clone()) else {
        return Err(RefusalReason::LinkOwner);
    };
    let AcceptedTransport::Tcp(stream, _) = accepted.transport else {
        return Err(RefusalReason::Admission);
    };
    let socket =
        AcceptedFederationSocket::new(stream, tls, accepted.listener_slot, accepted.handshake_slot);
    owner.try_send(socket).map_err(|error| match error {
        mpsc::error::TrySendError::Full(_) => RefusalReason::GlobalCeiling,
        mpsc::error::TrySendError::Closed(_) => RefusalReason::LinkOwner,
    })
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

/// What a connection needs before it gets a task. It is taken in the order of the fields. The
/// address is asked last, so that it does not pay for a connection that the relay cannot take.
struct Admission {
    global_slot: Option<OwnedSemaphorePermit>,
    permits: MemoryPermitBatch,
    token: CancellationToken,
    /// Only clients have one. Administrators have no limits for their addresses, and StateCore does
    /// not hear of them.
    lease: Option<AdmissionLease>,
}

fn prepare_admission(
    shared: &ListenerShared,
    spec: &ValidatedSpec,
    connection_token: &CancellationToken,
    source: SourceAddressKey,
    tls: bool,
) -> Result<Admission, RefusalReason> {
    let purpose = spec.purpose;
    let global_slot = global_slot(shared, purpose)?;
    let permits =
        acquire_charges(shared, purpose, tls).map_err(|_| RefusalReason::MemoryExhausted)?;
    let token = connection_token
        .child()
        .map_err(|_| RefusalReason::TaskTree)?;
    let lease = if purpose.is_client() {
        let close_permit = shared.connection_closes.try_reserve();
        let close_permit = close_permit.map_err(|()| RefusalReason::TaskTree)?;
        if shared.admission.admit(purpose, source) == AdmissionVerdict::Refuse {
            return Err(RefusalReason::Admission);
        }
        let admission = Arc::clone(&shared.admission);
        let release = Box::new(move || admission.released(purpose, source));
        Some(AdmissionLease::new(release, close_permit))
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
    if !purpose.is_client() {
        return Ok(None);
    }
    let permit = Arc::clone(&shared.client_slots)
        .try_acquire_owned()
        .map_err(|_| RefusalReason::GlobalCeiling)?;
    if let Some(runtime) = &shared.runtime_config {
        let active = shared
            .client_slot_capacity
            .saturating_sub(shared.client_slots.available_permits());
        if active > runtime.load().client_connection_ceiling() {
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

/// The memory that a connection takes before it gets a task.
pub(crate) fn connection_charges(
    purpose: ListenerPurpose,
    tls: bool,
) -> Result<BoundedMemoryCharges, RuntimeError> {
    let base = match purpose {
        ListenerPurpose::AdminLocal | ListenerPurpose::AdminTls => ADMIN_CONNECTION_BASE_BYTES,
        _ => CLIENT_CONNECTION_BASE_BYTES,
    };
    // Only this stays after the handshake. Its queue takes more when it has something to send.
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

/// What a connection has from its listener.
struct Endpoint {
    name: ListenerName,
    tls: Option<Arc<ServerConfig>>,
    shared: Arc<ListenerShared>,
    local_admin: Option<LocalAdminAdmission>,
    limits: ConnectionLimits,
}

impl Endpoint {
    /// Whether a page of this origin may connect, or a program that names none.
    fn admits_page_of(&self, origin: Option<&str>) -> bool {
        let Some(runtime) = &self.shared.runtime_config else {
            return false;
        };
        let snapshot = runtime.load();
        let mut listeners = snapshot.config().listeners.iter();
        let listener = listeners.find(|listener| listener.name == self.name);
        let Some(policy) = listener.and_then(|listener| listener.wss.as_ref()) else {
            return false;
        };
        origin.map_or(policy.allow_missing_origin, |origin| {
            let mut allowed = policy.allowed_origins.iter();
            allowed.any(|allowed| allowed.as_str() == origin)
        })
    }
}

/// One connection from its handshake to its end.
async fn serve(
    accepted: Accepted,
    admitted: AdmittedConnection,
    admission: Admission,
    endpoint: Endpoint,
) -> Outcome {
    let slots = (accepted.listener_slot, accepted.handshake_slot);
    match accepted.transport {
        AcceptedTransport::Tcp(stream, _) => {
            serve_tls(stream, slots, admitted, admission, endpoint).await
        }
        AcceptedTransport::Unix(stream) if endpoint.tls.is_some() => {
            serve_tls(stream, slots, admitted, admission, endpoint).await
        }
        AcceptedTransport::Unix(stream) => {
            let peer = local_admin_peer(&stream, endpoint.local_admin.as_ref())?;
            let admin = endpoint.shared.admin.as_ref();
            let port = admin.cloned().ok_or(RefusalReason::AdminOwner)?;
            let access = (port, peer);
            Ok(serve_admin(stream, slots.0, admitted, admission, &endpoint, access).await)
        }
    }
}

async fn serve_tls<S>(
    stream: S,
    (listener_slot, handshake_slot): (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>),
    admitted: AdmittedConnection,
    mut admission: Admission,
    endpoint: Endpoint,
) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = negotiate(
        stream,
        handshake_slot,
        admitted.purpose,
        &mut admission.permits,
        &endpoint,
    )
    .await?;
    let started = Instant::now();
    if admitted.purpose == ListenerPurpose::AdminTls {
        let access = match tls_admin_access(&stream, &endpoint.shared) {
            Ok(access) => access,
            Err(reason) => return Err(turn_away(&mut stream, reason).await),
        };
        return Ok(serve_admin(
            stream,
            listener_slot,
            admitted,
            admission,
            &endpoint,
            access,
        )
        .await);
    }
    let binding = match channel_binding(&stream) {
        Ok(binding) => binding,
        Err(reason) => return Err(turn_away(&mut stream, reason).await),
    };
    let policy = ConnectionPolicy {
        started: Some(started),
        channel_binding: Some(binding),
        limits: endpoint.limits,
        runtime_config: endpoint.shared.runtime_config.clone(),
    };
    if admitted.purpose == ListenerPurpose::ClientWss {
        let stream = crate::wss::upgrade(
            stream,
            started,
            &endpoint.shared.budget,
            |origin| endpoint.admits_page_of(origin),
            &endpoint.shared.accept_token,
        )
        .await?;
        // The upgrade and its buffer are gone now.
        drop(
            admission
                .permits
                .split_exact(WEBSOCKET_SETUP_INCREMENT_BYTES),
        );
        return serve_client(
            stream,
            listener_slot,
            admitted,
            admission,
            &endpoint,
            policy,
        )
        .await;
    }
    serve_client(
        stream,
        listener_slot,
        admitted,
        admission,
        &endpoint,
        policy,
    )
    .await
}

async fn serve_client<T>(
    transport: T,
    listener_slot: OwnedSemaphorePermit,
    admitted: AdmittedConnection,
    admission: Admission,
    endpoint: &Endpoint,
    policy: ConnectionPolicy,
) -> Outcome
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let lease = admission.lease.ok_or(RefusalReason::Admission)?;
    let resources = ConnectionResources {
        permits: admission.permits,
        global_slot: admission.global_slot,
        listener_slot,
    };
    endpoint.shared.observer.admitted(&admitted);
    let inbox = endpoint.shared.inbox.clone();
    let token = admission.token;
    Ok(run_connection(transport, admitted, resources, policy, inbox, token, lease).await)
}

async fn serve_admin<T>(
    transport: T,
    listener_slot: OwnedSemaphorePermit,
    admitted: AdmittedConnection,
    admission: Admission,
    endpoint: &Endpoint,
    (port, peer): (AdminTransportPort, AdminPeer),
) -> ConnectionExit
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    endpoint.shared.observer.admin_admitted(admitted.purpose);
    let start = AdminConnectionStart {
        generation: admitted.generation,
        purpose: admitted.purpose,
        resources: ConnectionResources {
            permits: admission.permits,
            global_slot: admission.global_slot,
            listener_slot,
        },
        peer,
        port,
        token: admission.token,
    };
    run_admin_connection(transport, start).await
}

/// Completes TLS, and gives back what only the handshake needs. The handshake is given up when the
/// relay lets nobody in any more.
async fn negotiate<S>(
    stream: S,
    handshake_slot: Option<OwnedSemaphorePermit>,
    purpose: ListenerPurpose,
    permits: &mut MemoryPermitBatch,
    endpoint: &Endpoint,
) -> Result<TlsStream<S>, RefusalReason>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (Some(config), Some(alpn)) = (endpoint.tls.clone(), alpn(purpose)) else {
        return Err(RefusalReason::TlsHandshake(TlsHandshakeError::Protocol));
    };
    let shared = &endpoint.shared;
    shared.observer.tls_started();
    let handshake = TlsStream::accept(stream, config, alpn);
    let negotiated = tokio::select! {
        negotiated = timeout(ACCEPT_TO_TLS_DEADLINE, handshake) => match negotiated {
            Ok(negotiated) => negotiated.map_err(RefusalReason::TlsHandshake),
            Err(_) => Err(RefusalReason::TlsTimeout),
        },
        () = shared.accept_token.cancelled() => Err(RefusalReason::Admission),
    };
    drop(handshake_slot);
    drop(permits.split_exact(TLS_SETUP_INCREMENT_BYTES));
    shared.observer.tls_finished();
    negotiated
}

/// Ends the TLS connection of somebody whom the relay does not let in, and passes on why.
async fn turn_away<S>(stream: &mut TlsStream<S>, reason: RefusalReason) -> RefusalReason
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    close_with_notice(stream).await;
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
        use crate::runtime_config::RuntimeConfigSnapshot;

        let mut config = runtime.load().config().clone();
        let listener = config
            .listeners
            .iter_mut()
            .find(|listener| listener.name.as_str() == "public")
            .ok_or(RuntimeError::InvalidValue)?;
        listener.max_connections = ceiling;
        let parts = crate::test_support::golden_parts("example", None)?;
        runtime.publish(Arc::new(RuntimeConfigSnapshot::from_parts(config, parts)));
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
        running.await?;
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
        use crate::runtime_config::RuntimeConfigSnapshot;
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

        let mut config = runtime.load().config().clone();
        config.limits.values = config.limits.values.with(LimitKey::TlsHandshakes, 1);
        let parts = crate::test_support::golden_parts("example", None)?;
        runtime.publish(Arc::new(RuntimeConfigSnapshot::from_parts(config, parts)));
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

    /// One client sends nothing at all, and one sends a byte each second.
    #[tokio::test(start_paused = true)]
    async fn a_tls_handshake_has_ten_seconds() -> Result<(), Box<dyn std::error::Error>> {
        use agenc_relay_transport::{CLIENT_ALPN, TlsIdentity, server_config};
        use tokio::io::AsyncWriteExt as _;

        let runtime =
            RuntimeConfigHandle::new(crate::test_support::golden_snapshot("example", None)?);
        let (shared, spec) = reload_accept_fixture(runtime)?;
        let identity = TlsIdentity::self_signed(&[51; 32])?;
        let endpoint = Endpoint {
            name: spec.name,
            tls: Some(server_config(identity, CLIENT_ALPN, None)?),
            limits: shared.limits,
            shared: Arc::new(shared),
            local_admin: None,
        };
        let shared = &endpoint.shared;
        // The beginning of a TLS record that never becomes complete.
        let record = [[0x16, 0x03, 0x01, 0x20, 0x00].as_slice(), &[0; 256]].concat();
        for sent in [&[][..], &record] {
            let (local, mut remote) = tokio::io::duplex(4_096);
            let client = async {
                for byte in sent {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if remote.write_all(&[*byte]).await.is_err() {
                        break;
                    }
                }
                std::future::pending::<()>().await;
            };
            let purpose = ListenerPurpose::ClientTls;
            let slot = shared.handshakes.acquire().await?;
            let mut permits = acquire_charges(shared, purpose, true)?;
            let started = tokio::time::Instant::now();
            let outcome = tokio::select! {
                outcome = negotiate(local, Some(slot), purpose, &mut permits, &endpoint) => outcome,
                () = client => return Err("the client does not end".into()),
            };
            assert_eq!(outcome.err(), Some(RefusalReason::TlsTimeout));
            assert_eq!(started.elapsed().as_secs(), 10);
            assert_eq!(shared.handshakes.available(), 2);
            assert_eq!(shared.budget.charged(), CLIENT_CONNECTION_BASE_BYTES);
        }
        Ok(())
    }

    #[test]
    fn a_listener_has_the_tls_and_the_limits_of_its_purpose()
    -> Result<(), Box<dyn std::error::Error>> {
        let check = |purpose, max_connections| -> Result<_, Box<dyn std::error::Error>> {
            let is_local = purpose == ListenerPurpose::AdminLocal;
            let spec = ListenerSpec {
                name: ListenerName::parse("test")?,
                purpose,
                source: ListenerSource::Unix("/tmp/x".into()),
                max_connections,
                tls: None,
                local_admin: is_local.then_some(LocalAdminAdmission {
                    allowed_uids: vec![1],
                    allowed_gids: Vec::new(),
                }),
            };
            Ok(validate_spec(&spec).err())
        };
        for purpose in ListenerPurpose::ALL {
            let most = purpose_ceiling(purpose);
            for count in [0, most + 1] {
                let refused = check(purpose, count)?;
                assert_eq!(refused, Some(ListenerError::ConnectionCeiling));
            }
            let needs_tls = purpose != ListenerPurpose::AdminLocal;
            let refused = needs_tls.then_some(ListenerError::MissingTls);
            assert_eq!(check(purpose, most)?, refused);
        }
        Ok(())
    }

    #[test]
    fn local_administration_needs_a_user_and_no_number_twice() {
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
    fn a_user_or_a_group_is_enough_for_local_administration() -> Result<(), ListenerError> {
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
