//! The edge role of the federation profile.
//!
//! An edge owns client connections and a read-only replica of the
//! coordinator's projection for this server. Every global mutation or query
//! becomes a durable `FederationRequest`; the coordinator's events drive the
//! replica and the client-visible lines. The registration router hosts one
//! instance and forwards the seams that differ from a coordinator: session
//! open and close, registered commands, and connection origins.

mod directory;
mod events;
mod history;
mod join_echo;
mod journal;
mod journal_retry;
mod link_loss;
mod message_echo;
mod ordinary_batch;
mod outgoing;
mod render;
mod request;
mod revocations;
mod startup;
mod sync;
#[cfg(test)]
#[path = "tests/harness.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::committed_ordinary_acknowledgements;

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_federation_wire::{
    EventHeader, FederationFrame, FederationLineText, federation_object_id, split_fragments,
};
use agenc_relay_types::{
    AccountId, ConnectionId, EventId, NetworkId, OriginId, RecoveryEpoch, RequestId, ServerId,
    ServerIncarnation, SessionId, UserId,
};

use crate::RuntimeError;
use crate::connection::ConnectionGeneration;
use crate::federation::link::{LinkHandle, SendRefusal};
use crate::federation::{
    FederationInbound, IngressCharge, LinkEvent, LinkId, LinkSession, ObjectCarrier, PeerIdentity,
};
use crate::state_core::timers::TimerEntry;
use agenc_relay_client_wire::RegisteredCommandKind;

use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

pub(crate) use request::served_while_unavailable;
pub use request::{EdgeCompletion, RemoteCarrierOutcome};
pub use startup::{EdgeRestoreCause, EdgeRestoreRefusal, EdgeRestoreStep};

/// Events held while one durable batch is in flight.
const MAX_QUEUED_EVENTS: usize = 256;

/// The fixed edge identity and its coordinator.
pub struct EdgeConfig {
    /// The permanent network identity.
    pub network_id: NetworkId,
    /// This edge's Server ID.
    pub server_id: ServerId,
    /// The local server name used as the prefix of rendered lines.
    pub server_name: String,
    /// This process's incarnation, fresh per process start.
    pub incarnation: ServerIncarnation,
    /// The configured coordinator.
    pub coordinator: PeerIdentity,
}

/// One authenticated live link to the coordinator.
struct LiveLink {
    link: LinkId,
    handle: LinkHandle,
    coordinator_epoch: RecoveryEpoch,
    coordinator_incarnation: ServerIncarnation,
}

/// Where the link is in the synchronization protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// No authenticated link.
    Down,
    /// Origins are being replayed; coordinator READY and exact ACKs gate admission.
    Origins,
    /// FRESUME sent, answer pending.
    Resuming,
    /// A snapshot is being received or installed.
    Snapshot,
    /// Events flow and requests are accepted.
    Active,
}

/// The origin one client connection declares.
struct ConnectionOrigin {
    pending_updates: VecDeque<agenc_relay_federation_wire::OriginRecord>,
    /// Whether the first pending update went out on a link, ahead of any
    /// deletion this edge sends for the origin after it. It is set when that
    /// update is transmitted and cleared only when the update is
    /// acknowledged and retired, so it is retained across a link loss: a
    /// closed connection's origin replays only its deletion, which names the
    /// generation of the update a link carried for as long as that update is
    /// unacknowledged.
    update_sent: bool,
    /// The session and account of the declaration at `generation`, which
    /// every declaration and journal row of that generation names. The
    /// `session` and `account` fields move to a new principal before its
    /// update is queued, so while an update is pending, or about to be,
    /// they name that update's principal and this keeps the one the held
    /// generation names.
    held_principal: Principal,
    origin_id: OriginId,
    connection_id: ConnectionId,
    connection_nonce: [u8; 32],
    generation: u64,
    sequence: u64,
    object_id: [u8; 32],
    previous_object_id: [u8; 32],
    session: Option<(SessionId, UserId)>,
    /// The account and its session generation the coordinator registered.
    account: Option<(AccountId, u64)>,
    acked_generation: Option<u64>,
    /// Whether an exact declaration acknowledgement has been received.
    ever_acked: bool,
    /// A committed JOIN still owns its topic and NAMES response.
    join_names_pending: bool,
    /// A committed session removal requires closure after any final receipt.
    revoked: bool,
    deleted: bool,
    del_acked: bool,
}

/// An origin generation's session and account, when it names them.
type Principal = (Option<(SessionId, UserId)>, Option<(AccountId, u64)>);

impl ConnectionOrigin {
    /// The generation and next operation sequence a deletion of this origin
    /// names, which the coordinator holds when it arrives: the
    /// first pending update's generation at sequence zero once a link
    /// carried that update ahead of the deletion, and otherwise the held
    /// generation with its next operation sequence. The deleted origin's
    /// journal row records the same pair, so a restored edge replays the
    /// deletion its live link sent.
    fn deletion_point(&self) -> (u64, u64) {
        match self.pending_updates.front() {
            Some(update) if self.update_sent => (update.generation, 0),
            _ => (self.generation, self.sequence),
        }
    }

    /// Whether a deletion acknowledgement names this closed origin: at the
    /// generation its deletion named, which the coordinator's
    /// acknowledgement repeats.
    fn deletion_acknowledged_at(&self, generation: u64) -> bool {
        self.deleted && self.deletion_point().0 == generation
    }
}

/// The durable batch the edge is waiting on.
enum PendingCommit {
    Journal {
        staged_after: u64,
        versions: Vec<journal::Version>,
    },
    History(Box<history::Prepared>),
    HistoryCleanup(crate::federation::history_retention::Cleanup),
    /// An event was applied; ACK follows the commit.
    Event {
        header: Box<EventHeader>,
        completion: Option<RequestId>,
        coverage: Option<journal::Version>,
        join_echo: Option<Box<join_echo::JoinEcho>>,
        revoked: Option<ConnectionGeneration>,
    },
    /// A complete ordinary prefix shares one exclusive storage receipt.
    OrdinaryBatch(Box<ordinary_batch::Pending>),
    /// The pending snapshot generation is durable; READY follows.
    SnapshotInstalled,
    /// Matching ACTIVE is authorized only after the durable generation swap.
    SnapshotActivated {
        coverage: Vec<journal::Version>,
    },
}

/// Counters exposed through STATS FEDERATION on an edge.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EdgeCounters {
    /// Requests sent to the coordinator.
    pub requests_sent: u64,
    /// Results applied.
    pub results_applied: u64,
    /// Events applied to the replica.
    pub events_applied: u64,
    /// Snapshots installed.
    pub snapshots_installed: u64,
    /// Protocol violations that closed the link.
    pub violations: u64,
}

/// The edge's federation state machine.
pub struct EdgeFederation {
    journal: journal::Journal,
    config: EdgeConfig,
    live: Option<LiveLink>,
    phase: Phase,
    origin_ready: bool,
    replica: EdgeReplica,
    cursor: Option<(u64, EventId)>,
    installed_epoch: Option<RecoveryEpoch>,
    installed_incarnation: Option<ServerIncarnation>,
    accepted_epoch: Option<RecoveryEpoch>,
    origins: BTreeMap<ConnectionGeneration, ConnectionOrigin>,
    pending: BTreeMap<RequestId, request::PendingRequest>,
    outgoing: outgoing::Outgoing,
    history: history::HistoryRequests,
    by_completion: BTreeMap<EventId, RequestId>,
    applied_completions: std::collections::BTreeSet<EventId>,
    /// The replica before an event, kept until the event's storage batch commits.
    event_before: Option<EdgeReplica>,
    commit: Option<PendingCommit>,
    queued_events: VecDeque<events::QueuedEvent>,
    snapshot: Option<sync::SnapshotInstall>,
    snapshot_cut: Option<(u64, u64)>,
    /// Shutdown has begun: a snapshot install no longer holds the drain
    /// safe point unless one of its own commits is in flight.
    stopping: bool,
    next_origin: u64,
    counters: EdgeCounters,
    readiness: Option<Arc<ReadinessGate>>,
    /// Commands waiting for the connection's earlier request to complete,
    /// so the revisions they carry are read from a replica that already
    /// reflects that request.
    deferred: BTreeMap<ConnectionGeneration, crate::budget::RetainedQueue<DeferredCommand>>,
    /// The account carrier a connection sent while its origin update awaited the
    /// coordinator's acknowledgement; a carrier is one exchange at a time, so one per
    /// connection.
    deferred_carriers: BTreeMap<ConnectionGeneration, DeferredCarrier>,
}

/// One account carrier envelope held back behind the connection's origin update.
pub(super) struct DeferredCarrier {
    pub(super) opcode: agenc_relay_types::FederationOpcode,
    pub(super) envelope: Vec<u8>,
    pub(super) finish: bool,
    pub(super) carrier_generation: u64,
    /// Returned only after the retained envelope has been dropped.
    pub(super) _permit: crate::budget::MemoryPermit,
}

/// One client command held back behind an in-flight request.
pub(super) struct DeferredCommand {
    pub(super) kind: RegisteredCommandKind,
    pub(super) message: Box<agenc_relay_client_wire::ParsedMessage>,
    /// Returned only after the retained parsed command has been dropped.
    pub(super) _permit: crate::budget::MemoryPermit,
}

/// The most commands one connection may queue behind its in-flight
/// request before further commands answer `SERVER_BUSY`.
pub(super) const MAX_DEFERRED_COMMANDS: usize = 32;

/// Why an outbound write did not reach the link task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SendFailure {
    /// The frame or the queue violated a bound.
    Violation(Violation),
    /// The link task already ended; its `Closed` event follows.
    Closed,
}

impl From<SendRefusal> for SendFailure {
    fn from(refusal: SendRefusal) -> Self {
        match refusal {
            SendRefusal::QueueFull => Self::Violation(Violation::SlowConsumer),
            SendRefusal::Closed => Self::Closed,
        }
    }
}

impl EdgeFederation {
    /// Creates an edge with no link and an empty replica at the first
    /// projection generation, matching a coordinator that never snapshotted.
    #[must_use]
    pub fn new(config: EdgeConfig) -> Self {
        let mut replica = EdgeReplica::new(config.server_id);
        let _installed = replica.install(1, Vec::new());
        Self {
            journal: journal::Journal::default(),
            config,
            live: None,
            phase: Phase::Down,
            origin_ready: false,
            replica,
            cursor: None,
            installed_epoch: None,
            installed_incarnation: None,
            accepted_epoch: None,
            origins: BTreeMap::new(),
            pending: BTreeMap::new(),
            outgoing: outgoing::Outgoing::default(),
            history: history::HistoryRequests::default(),
            by_completion: BTreeMap::new(),
            applied_completions: std::collections::BTreeSet::new(),
            event_before: None,
            commit: None,
            queued_events: VecDeque::new(),
            snapshot: None,
            snapshot_cut: None,
            stopping: false,
            next_origin: 1,
            counters: EdgeCounters::default(),
            readiness: None,
            deferred: BTreeMap::new(),
            deferred_carriers: BTreeMap::new(),
        }
    }

    /// Handles a due timer; returns `false` when it was not the edge's.
    pub fn timer_fired(&mut self, context: &mut StateCoreContext, entry: TimerEntry) -> bool {
        journal_retry::timer_fired(self, context, entry)
    }

    /// Returns the STATS counters.
    #[must_use]
    pub const fn counters(&self) -> EdgeCounters {
        self.counters
    }

    /// Reports the coordinator link state through the process readiness
    /// gate: an edge is ready only while its link is ACTIVE.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Arc<ReadinessGate>) -> Self {
        self.readiness = Some(readiness);
        self
    }

    /// The six `STATS FEDERATION` values from the edge's view: its one
    /// coordinator, whether the link is ACTIVE, no quarantines, the pending
    /// request count, no outbox bytes, and results applied.
    #[must_use]
    pub fn federation_stats(&self) -> [u64; 6] {
        [
            1,
            u64::from(self.network_available()),
            0,
            u64::try_from(self.pending.len()).unwrap_or(u64::MAX),
            0,
            self.counters.results_applied,
        ]
    }

    /// Mirrors the phase into the readiness gate after every transition.
    pub(super) fn note_phase(&self) {
        let Some(readiness) = &self.readiness else {
            return;
        };
        if self.network_available() {
            readiness.mark(ReadinessStage::Federation);
        } else {
            readiness.clear(ReadinessStage::Federation);
        }
    }

    /// Reports whether the coordinator link accepts global work.
    #[must_use]
    pub fn network_available(&self) -> bool {
        self.phase == Phase::Active && self.live.is_some()
    }

    /// Reports whether no federated operation straddles a reload.
    ///
    /// Once shutdown has begun, a snapshot install holds this only while one
    /// of its own commits is in flight. Every other install stage waits on a
    /// frame that only the coordinator can send, and drain must never wait
    /// on a remote peer.
    #[must_use]
    pub fn reload_ready(&self) -> bool {
        self.commit.is_none() && !sync::holds_safe_point(self)
    }

    /// Borrows the replica.
    #[must_use]
    pub const fn replica(&self) -> &EdgeReplica {
        &self.replica
    }

    /// What a `900` names for one authenticated session this edge homes,
    /// read from the session projection its coordinator installed. A session
    /// the replica does not hold, or one without an account, has no
    /// logged-in state.
    pub(crate) fn logged_in(
        &self,
        user_id: UserId,
    ) -> Result<crate::client_render::LoggedIn, RuntimeError> {
        let record = self
            .replica
            .session(user_id)
            .ok_or(RuntimeError::InvalidValue)?;
        if record.account.is_none() {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(crate::client_render::LoggedIn {
            mask: render::prefix(&record.source_view())?,
            label: record
                .account_label
                .as_ref()
                .map_or("*", agenc_relay_domain::AccountLabelValue::as_str)
                .to_owned(),
        })
    }

    /// The account the session projection of one session this edge homes
    /// names, if any.
    pub(crate) fn home_session_account(&self, user_id: UserId) -> Option<AccountId> {
        self.replica
            .session(user_id)?
            .account
            .map(|(account_id, _)| account_id)
    }

    /// Lets a router test install the projections a coordinator would send.
    #[cfg(test)]
    pub(crate) fn replica_mut(&mut self) -> &mut EdgeReplica {
        &mut self.replica
    }

    /// The prefix an edge renders on every line of `source`, which a `900`
    /// repeats, for router tests that compare a line with the renderer
    /// itself.
    #[cfg(test)]
    pub(crate) fn rendered_prefix(
        source: &agenc_relay_domain::federation::SourceView,
    ) -> Result<String, RuntimeError> {
        render::prefix(source)
    }

    /// Dispatches one link message; completions are returned to the router.
    pub fn inbound(
        &mut self,
        context: &mut StateCoreContext,
        message: FederationInbound,
    ) -> Vec<EdgeCompletion> {
        let FederationInbound {
            link,
            peer,
            event,
            charge,
        } = message;
        if peer != self.config.coordinator.server_id() {
            return Vec::new();
        }
        match event {
            LinkEvent::Established { session, handle } => {
                self.link_established(context, session, handle);
                Vec::new()
            }
            LinkEvent::Closed(_) => {
                self.link_closed(context, link);
                link_loss::answer_waiting(self, context)
            }
            LinkEvent::Frame(frame) if self.link_is(link) => {
                let outcome = self.handle_frame(context, frame);
                self.settle(context, link, outcome)
            }
            LinkEvent::Object { carrier, object } if self.link_is(link) => {
                let outcome = self.handle_object(context, carrier, object, charge);
                self.settle(context, link, outcome)
            }
            LinkEvent::Frame(_) | LinkEvent::Object { .. } => Vec::new(),
        }
    }

    /// Applies a handler's outcome: sends what waited for room on the link, or
    /// fails the link on a violation. A handler may retire the link itself
    /// when a write finds the link task gone; a failure after that is moot.
    fn settle(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        outcome: Result<Vec<EdgeCompletion>, Violation>,
    ) -> Vec<EdgeCompletion> {
        match outcome {
            Ok(completions) => {
                outgoing::continue_sending(self, context);
                completions
            }
            Err(violation) => {
                if self.link_is(link) {
                    self.fail_link(context, violation);
                }
                Vec::new()
            }
        }
    }

    fn link_is(&self, link: LinkId) -> bool {
        self.live.as_ref().is_some_and(|live| live.link == link)
    }

    fn link_established(
        &mut self,
        context: &mut StateCoreContext,
        session: LinkSession,
        handle: LinkHandle,
    ) {
        if !journal_retry::observe_link(self, session.link) {
            return;
        }
        ordinary_batch::release_acknowledgements(self);
        self.live = Some(LiveLink {
            link: session.link,
            handle,
            coordinator_epoch: session.peer_recovery_epoch,
            coordinator_incarnation: session.peer_incarnation,
        });
        self.phase = Phase::Origins;
        self.note_phase();
        if !journal_retry::link_reestablished(self, context) {
            return;
        }
        self.begin_link_sync(context);
    }

    // A replacement transport must not synchronize against the tentative
    // projection or start another checkpoint ahead of its receipt.
    fn begin_link_sync(&mut self, context: &mut StateCoreContext) {
        if matches!(self.commit, Some(PendingCommit::OrdinaryBatch(_))) {
            return;
        }
        sync::begin(self, context);
    }

    fn link_closed(&mut self, context: &mut StateCoreContext, link: LinkId) {
        if !self.link_is(link) {
            return;
        }
        ordinary_batch::release_acknowledgements(self);
        self.live = None;
        self.phase = Phase::Down;
        self.origin_ready = false;
        self.note_phase();
        if sync::pending_generation(self).is_none() {
            self.snapshot = None;
        }
        self.queued_events.clear();
        self.outgoing = outgoing::Outgoing::default();
        self.abort_interrupted_joins(context);
        for pending in self.pending.values_mut() {
            pending.sent = false;
        }
    }

    fn abort_interrupted_joins(&self, context: &mut StateCoreContext) {
        let active = self
            .origins
            .iter()
            .filter(|(_, origin)| origin.join_names_pending)
            .map(|(generation, _)| *generation);
        let waiting = self
            .pending
            .values()
            .filter(|pending| !pending.sink_gone)
            .filter(|pending| matches!(&pending.kind, request::PendingKind::Join { .. }))
            .map(|pending| pending.generation);
        for generation in active.chain(waiting) {
            if let Some(sink) = context.sessions().sink_for_generation(generation) {
                let _closed =
                    sink.close_after_flush(crate::state_core::inbox::CloseReason::ProtocolError);
            }
            context.sessions_mut().mark_sink_gone(generation);
        }
    }

    /// Closes the link after a violation; the supervisor reconnects.
    fn fail_link(&mut self, context: &mut StateCoreContext, _violation: Violation) {
        ordinary_batch::release_acknowledgements(self);
        self.counters.violations = self.counters.violations.saturating_add(1);
        if let Some(live) = self.live.as_ref() {
            live.handle.close();
            let link = live.link;
            self.link_closed(context, link);
        }
    }

    fn handle_frame(
        &mut self,
        context: &mut StateCoreContext,
        frame: FederationFrame,
    ) -> Result<Vec<EdgeCompletion>, Violation> {
        match frame {
            FederationFrame::OriginReady {
                edge_server_id,
                server_incarnation,
            } => {
                self.require_self(edge_server_id)?;
                sync::origin_ready(self, context, server_incarnation)?;
                Ok(Vec::new())
            }
            FederationFrame::OriginAck {
                edge_server_id,
                server_incarnation,
                origin_id,
                generation,
                object_id,
            } => {
                self.require_self(edge_server_id)?;
                self.origin_acked(
                    context,
                    server_incarnation,
                    origin_id,
                    generation,
                    object_id,
                )
            }
            FederationFrame::ResumeOk {
                edge_server_id,
                projection_generation,
                next_delivery_sequence,
            } => {
                self.require_self(edge_server_id)?;
                sync::resume_ok(self, context, projection_generation, next_delivery_sequence)?;
                Ok(Vec::new())
            }
            FederationFrame::ResumeSnapshot { edge_server_id } => {
                self.require_self(edge_server_id)?;
                sync::resume_snapshot(self)?;
                Ok(Vec::new())
            }
            FederationFrame::SnapshotBegin {
                edge_server_id,
                identity,
                entry_count,
            } => {
                self.require_self(edge_server_id)?;
                sync::snapshot_begin(self, identity, entry_count)?;
                Ok(Vec::new())
            }
            FederationFrame::SnapshotEnd {
                edge_server_id,
                snapshot_token,
                cursor,
            } => {
                self.require_self(edge_server_id)?;
                sync::snapshot_end(self, context, snapshot_token, cursor)
            }
            FederationFrame::SnapshotActive {
                edge_server_id,
                identity,
            } => {
                self.require_self(edge_server_id)?;
                sync::snapshot_active(self, context, identity)?;
                Ok(Vec::new())
            }
            _ => Err(Violation::Phase),
        }
    }

    fn handle_object(
        &mut self,
        context: &mut StateCoreContext,
        carrier: ObjectCarrier,
        object: agenc_relay_federation_wire::AssembledObject,
        charge: Option<IngressCharge>,
    ) -> Result<Vec<EdgeCompletion>, Violation> {
        drop(charge);
        match carrier {
            ObjectCarrier::Result(descriptor) => {
                request::receive_result(self, context, descriptor, &object)
            }
            ObjectCarrier::Event(descriptor) => events::receive(self, context, descriptor, &object),
            ObjectCarrier::SnapshotEntry {
                edge_server_id,
                snapshot_token,
                entry_index,
                object_id,
            } => {
                self.require_self(edge_server_id)?;
                sync::snapshot_entry(self, snapshot_token, entry_index, object_id, &object)?;
                Ok(Vec::new())
            }
            ObjectCarrier::Request(_)
            | ObjectCarrier::OriginAdd(_)
            | ObjectCarrier::OriginUpdate(_) => Err(Violation::Phase),
        }
    }

    fn require_self(&self, server_id: ServerId) -> Result<(), Violation> {
        if server_id == self.config.server_id {
            Ok(())
        } else {
            Err(Violation::Misaddressed)
        }
    }

    /// Records the coordinator's acknowledgement of one origin declaration,
    /// or drops the retained origin once its deletion is acknowledged.
    fn origin_acked(
        &mut self,
        context: &mut StateCoreContext,
        incarnation: ServerIncarnation,
        origin_id: OriginId,
        generation: u64,
        object_id: Option<agenc_relay_federation_wire::FederationHash32>,
    ) -> Result<Vec<EdgeCompletion>, Violation> {
        if incarnation != self.config.incarnation {
            return Err(Violation::Consistency);
        }
        let Some(connection) = self
            .origins
            .iter()
            .find(|(_, origin)| origin.origin_id == origin_id)
            .map(|(connection, _)| *connection)
        else {
            return Ok(Vec::new());
        };
        let origin = self.origins.get_mut(&connection).ok_or(Violation::Phase)?;
        let Some(object_id) = object_id else {
            if !origin.deletion_acknowledged_at(generation) {
                return Err(Violation::Consistency);
            }
            origin.del_acked = true;
            journal::retain(self, context, journal::Identity::Origin(connection));
            return Ok(Vec::new());
        };
        if let Some(update) = origin.pending_updates.front().copied()
            && update.generation == generation
        {
            let encoded = agenc_relay_federation_wire::CanonicalEncode::encode_canonical(
                &update.to_object().map_err(|_| Violation::Codec)?,
            )
            .map_err(|_| Violation::Codec)?;
            if federation_object_id(encoded.as_slice()) != object_id {
                return Err(Violation::Consistency);
            }
            origin.pending_updates.pop_front();
            origin.update_sent = false;
            origin.held_principal = (
                update
                    .session
                    .map(|session| (session.session_id, session.user_id)),
                update
                    .account
                    .map(|account| (account.account_id, account.account_session_generation)),
            );
            origin.generation = generation;
            origin.sequence = 0;
            origin.previous_object_id = update.previous_origin_object_id;
            origin.object_id = *object_id.as_bytes();
        } else if origin.generation != generation || origin.object_id != *object_id.as_bytes() {
            return Err(Violation::Consistency);
        }
        origin.ever_acked = true;
        if !origin.pending_updates.is_empty() {
            request::declare_origin(self, context, connection, true);
            return Ok(Vec::new());
        }
        origin.acked_generation = Some(generation);
        sync::activate_origins(self, context);
        request::resend_pending(self, context, |pending| pending.generation == connection);
        Ok(request::dispatch_deferred(self, context, connection))
    }

    /// Whether there is a link with room for one more object.
    fn has_room(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.handle.has_room())
    }

    /// Queues one frame for the link; returns whether the link is still
    /// live afterwards, so a caller can stop a sequence the write ended.
    fn send_frame(&mut self, context: &mut StateCoreContext, frame: &FederationFrame) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let sent = frame
            .render(&self.config.server_name)
            .map_err(|_| SendFailure::Violation(Violation::Codec))
            .and_then(|line| live.handle.try_send(line).map_err(SendFailure::from));
        if let Err(failure) = sent {
            self.send_failed(context, failure);
        }
        self.live.is_some()
    }

    /// Handles a refused outbound write: a violation fails the link, while a
    /// queue whose task already ended retires the link without a violation.
    fn send_failed(&mut self, context: &mut StateCoreContext, failure: SendFailure) {
        match failure {
            SendFailure::Violation(violation) => self.fail_link(context, violation),
            SendFailure::Closed => {
                if let Some(link) = self.live.as_ref().map(|live| live.link) {
                    self.link_closed(context, link);
                }
            }
        }
    }

    /// Sends one object as fragments over the live link.
    fn send_object(
        &mut self,
        context: &mut StateCoreContext,
        encoded: &[u8],
        frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
    ) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let object_id = federation_object_id(encoded);
        let sent = split_fragments(object_id, encoded)
            .map_err(|_| SendFailure::Violation(Violation::Codec))
            .and_then(|fragments| {
                let mut lines: Vec<FederationLineText> = Vec::new();
                lines
                    .try_reserve_exact(fragments.len())
                    .map_err(|_| SendFailure::Violation(Violation::Ceiling))?;
                for fragment in fragments {
                    lines.push(
                        frame(fragment)
                            .render(&self.config.server_name)
                            .map_err(|_| SendFailure::Violation(Violation::Codec))?,
                    );
                }
                for line in lines {
                    live.handle.try_send(line)?;
                }
                Ok(())
            });
        match sent {
            Ok(()) => true,
            Err(failure) => {
                self.send_failed(context, failure);
                false
            }
        }
    }

    /// A client connection was admitted: its origin exists from now on and
    /// is declared as soon as the link is synchronizing or active.
    pub fn connection_opened(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        let mut random = [0_u8; 64];
        if context.entropy_mut().fill_exact(&mut random).is_err() {
            return;
        }
        let (origin, rest) = random.split_at(16);
        let (connection, nonce) = rest.split_at(16);
        let (Ok(origin_id), Ok(connection_id), Ok(nonce)) = (
            <[u8; 16]>::try_from(origin),
            <[u8; 16]>::try_from(connection),
            <[u8; 32]>::try_from(nonce),
        ) else {
            return;
        };
        self.origins.insert(
            generation,
            ConnectionOrigin {
                pending_updates: VecDeque::new(),
                update_sent: false,
                held_principal: (None, None),
                origin_id: OriginId::from_bytes(origin_id),
                connection_id: ConnectionId::from_bytes(connection_id),
                connection_nonce: nonce,
                generation: 0,
                sequence: 0,
                object_id: [0; 32],
                previous_object_id: [0; 32],
                session: None,
                account: None,
                acked_generation: None,
                ever_acked: false,
                revoked: false,
                join_names_pending: false,
                del_acked: false,
                deleted: false,
            },
        );
        self.next_origin = self.next_origin.saturating_add(1);
        if matches!(
            self.phase,
            Phase::Origins | Phase::Resuming | Phase::Snapshot | Phase::Active
        ) {
            request::declare_origin(self, context, generation, false);
        }
    }

    /// A client connection ended: its session closes through the coordinator
    /// and its origin is deleted.
    pub fn connection_closed(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        reason: &str,
    ) {
        history::connection_closed(self, generation);
        let session = self
            .origins
            .get(&generation)
            .and_then(|origin| origin.session);
        if let Some((session_id, _)) = session {
            request::send_session_close(self, context, generation, session_id, reason);
        }
        request::delete_origin(self, context, generation);
        self.deferred.remove(&generation);
        self.deferred_carriers.remove(&generation);
        let changed: Vec<_> = self
            .pending
            .iter_mut()
            .filter(|(_, pending)| pending.generation == generation)
            .map(|(id, pending)| {
                pending.sink_gone = true;
                *id
            })
            .collect();
        // Snapshot coverage compares the current request with its durable
        // body, including this sink flag. Persist every changed request.
        for id in changed {
            journal::mark_dirty(self, journal::Identity::Request(id));
        }
        journal::continue_write(self, context);
    }

    /// Requests a session for a connection that completed local
    /// registration; returns whether the request was accepted for sending.
    #[allow(clippy::too_many_arguments)]
    pub fn open_session(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        event_generation: u64,
        nickname: &str,
        realname: &str,
        capability_hash: [u8; 32],
        auth_grant_id: Option<[u8; 32]>,
    ) -> bool {
        self.network_available()
            && request::send_session_open(
                self,
                context,
                generation,
                event_generation,
                nickname,
                realname,
                capability_hash,
                auth_grant_id,
            )
            .is_ok()
    }

    /// Forwards one sealed account carrier envelope of a pre-registration
    /// client to the coordinator; `false` when the link is not
    /// active or the envelope does not decode.
    pub fn send_account_carrier(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        opcode: agenc_relay_types::FederationOpcode,
        envelope: &[u8],
        finish: bool,
        carrier_generation: u64,
    ) -> bool {
        self.network_available()
            && request::send_account_carrier(
                self,
                context,
                generation,
                opcode,
                envelope,
                finish,
                carrier_generation,
            )
            .is_ok()
    }

    /// Sends one registered command; on failure the line comes back with
    /// the error the router renders.
    pub fn send_command(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        kind: RegisteredCommandKind,
        message: agenc_relay_client_wire::ParsedMessage,
    ) -> Result<
        (),
        (
            Box<agenc_relay_client_wire::ParsedMessage>,
            agenc_relay_domain::DomainError,
        ),
    > {
        request::send_command(self, context, generation, kind, Box::new(message))
    }

    /// The router bound the coordinator-assigned session: the origin moves
    /// to its next generation carrying the session binding.
    pub fn session_bound(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        if let Err(violation) = journal::queue_update(self, generation) {
            self.fail_link(context, violation);
            return;
        }
        request::declare_origin(self, context, generation, true);
    }

    /// Continues a paged query with the cursor the coordinator issued.
    pub fn continue_query(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: Box<agenc_relay_client_wire::ParsedMessage>,
        cursor: [u8; 32],
    ) -> bool {
        request::continue_query(self, context, generation, message, cursor)
    }

    /// Requests the next NAMES page while its JOIN holds origin admission.
    pub(crate) fn continue_join_names(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        channels: &[agenc_relay_domain::ChannelNameValue],
        message: Box<agenc_relay_client_wire::ParsedMessage>,
        cursor: Option<[u8; 32]>,
    ) -> bool {
        request::continue_join_names(self, context, generation, channels, message, cursor)
    }

    /// Releases the completed JOIN burst and admits deferred commands in order.
    pub(crate) fn finish_join_names(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) -> Vec<EdgeCompletion> {
        if let Some(origin) = self.origins.get_mut(&generation) {
            origin.join_names_pending = false;
        }
        request::dispatch_deferred(self, context, generation)
    }

    /// Drains queued events only after complete authenticated index readback.
    pub(crate) fn index_refreshed(
        &mut self,
        context: &mut StateCoreContext,
    ) -> Vec<EdgeCompletion> {
        events::drain_queued(self, context)
    }

    /// Finishes the batch that just committed.
    pub fn batch_applied(&mut self, context: &mut StateCoreContext) -> Vec<EdgeCompletion> {
        if self.receipt_pending(context) {
            return Vec::new();
        }
        let mut completions = Vec::new();
        match self.commit.take() {
            Some(PendingCommit::Journal { versions, .. }) => {
                completions.extend(journal::committed(self, context, versions))
            }
            Some(PendingCommit::History(prepared)) => {
                completions.extend(history::committed(self, context, *prepared))
            }
            Some(PendingCommit::HistoryCleanup(cleanup)) => {
                history::cleanup_committed(self, cleanup)
            }
            Some(PendingCommit::OrdinaryBatch(pending)) => {
                completions.extend(ordinary_batch::committed(self, context, *pending));
            }
            Some(PendingCommit::Event {
                header,
                completion,
                coverage,
                join_echo,
                revoked,
            }) => {
                if let Some(echo) = join_echo
                    && let Err(violation) = join_echo::committed(self, *echo)
                {
                    self.fail_link(context, violation);
                    return Vec::new();
                }
                completions.extend(self.settle_event(context, *header, completion, coverage));
                completions.extend(revocations::committed(self, revoked));
            }
            Some(PendingCommit::SnapshotInstalled) => {
                completions.extend(sync::installed(self, context));
            }
            Some(PendingCommit::SnapshotActivated { coverage }) => {
                completions.extend(sync::activated(self, context, coverage));
            }
            None => {}
        }
        completions.extend(events::drain_queued(self, context));
        self.continue_storage_work(context);
        completions
    }

    /// Resumes the durable work that waits for a free batch slot: the
    /// journal's rows, then an install batch that waited for another
    /// router's batch.
    fn continue_storage_work(&mut self, context: &mut StateCoreContext) {
        journal::continue_write(self, context);
        sync::continue_install(self, context);
    }

    fn receipt_pending(&self, context: &StateCoreContext) -> bool {
        let staged_after = match self.commit.as_ref() {
            Some(PendingCommit::Journal { staged_after, .. }) => Some(*staged_after),
            Some(PendingCommit::OrdinaryBatch(pending)) => Some(pending.staged_after),
            _ => None,
        };
        staged_after.is_some_and(|sequence| context.head().storage_commit_sequence <= sequence)
    }

    fn settle_event(
        &mut self,
        context: &mut StateCoreContext,
        header: EventHeader,
        completion: Option<agenc_relay_types::RequestId>,
        coverage: Option<journal::Version>,
    ) -> Vec<EdgeCompletion> {
        if let Some(coverage) = coverage
            && let Err(violation) = journal::completion_committed(self, coverage)
        {
            self.fail_link(context, violation);
            return Vec::new();
        }
        self.event_before = None;
        self.counters.events_applied = self.counters.events_applied.saturating_add(1);
        self.cursor = Some((header.delivery_sequence, header.event_id));
        self.send_frame(
            context,
            &FederationFrame::Ack {
                coordinator_server_id: self.config.coordinator.server_id(),
                delivery_sequence: header.delivery_sequence,
                event_id: header.event_id,
            },
        );
        if let Some(request_id) = completion {
            return events::committed_completion(
                self,
                context,
                header.event_id,
                request_id,
                header.coordinator_state_generation,
            );
        }
        Vec::new()
    }

    /// Drops the work behind a rejected batch; the coordinator re-delivers.
    pub fn batch_rejected(&mut self, context: &mut StateCoreContext) -> Vec<EdgeCompletion> {
        self.batch_rejected_with_error(context, agenc_relay_storage::StorageError::Unavailable)
    }

    /// Drops the work behind a batch that storage refused.
    pub fn batch_rejected_with_error(
        &mut self,
        context: &mut StateCoreContext,
        error: agenc_relay_storage::StorageError,
    ) -> Vec<EdgeCompletion> {
        match self.commit.take() {
            Some(PendingCommit::History(prepared)) => history::rejected(self, context, *prepared),
            commit => {
                self.commit = commit;
                self.drop_rejected_batch(context, error);
                Vec::new()
            }
        }
    }

    /// Retains journal ownership only after a determinate storage refusal.
    fn drop_rejected_batch(
        &mut self,
        context: &mut StateCoreContext,
        error: agenc_relay_storage::StorageError,
    ) {
        if matches!(self.commit, Some(PendingCommit::OrdinaryBatch(_))) {
            // Rejection callbacks drain after the old StateCore batch was
            // removed. A live exclusive batch belongs to a newer receipt.
            if context.pending_len() != 0 {
                return;
            }
            let pending = self.commit.take();
            events::restore_projection(self);
            drop(pending);
            self.fail_link(context, Violation::Ceiling);
            return;
        }
        if matches!(self.commit, Some(PendingCommit::Journal { .. })) {
            self.commit = None;
            journal_retry::rejected(self, context, error);
            return;
        }
        if matches!(
            self.commit,
            Some(PendingCommit::SnapshotInstalled | PendingCommit::SnapshotActivated { .. })
        ) {
            self.commit = None;
            sync::rejected_install(self);
            // No failed install may resume from its in-memory cut. A new
            // authenticated link must negotiate another verified snapshot.
            self.installed_epoch = None;
            self.fail_link(context, Violation::Ceiling);
            return;
        }
        if let Some(PendingCommit::Event { .. }) = self.commit.take() {
            events::restore_projection(self);
            // Resume starts at the previous committed projection and cursor.
            self.fail_link(context, Violation::Ceiling);
            return;
        }
        // Another router's batch: an install that waited for it continues,
        // as at a receipt.
        sync::continue_install(self, context);
    }

    /// Cancels ordinary retry work when StateCore starts shutdown.
    pub(crate) fn cancel_journal_retry(&mut self, context: &mut StateCoreContext) {
        journal_retry::cancel(self, context);
    }

    /// Marks the edge as stopping and abandons the snapshot install stages
    /// that wait on the coordinator. StateCore calls this only with no
    /// storage work in flight, so nothing staged is cut short.
    pub(crate) fn begin_shutdown(&mut self) {
        self.stopping = true;
        sync::abandon_for_shutdown(self);
    }
}

/// Why the edge refused a frame or object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// The frame was addressed to another server.
    Misaddressed,
    /// The frame arrived in a phase that does not permit it.
    Phase,
    /// The object could not be decoded under its schema.
    Codec,
    /// An event or result broke a consistency rule.
    Consistency,
    /// The link's outbound queue is full.
    SlowConsumer,
    /// A bounded ceiling was crossed.
    Ceiling,
}

impl From<RuntimeError> for Violation {
    fn from(_: RuntimeError) -> Self {
        Self::Ceiling
    }
}
