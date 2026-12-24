//! The coordinator role of the federation profile.
//!
//! One instance lives inside the coordinator's command router. It owns the
//! authenticated edge links, the origin table, the retained request index,
//! and the per-edge outbox position. Every durable effect it produces rides
//! a StateCore batch: the request result, origin, outbox, projection, and
//! peer rows commit with the domain mutation that caused them, and the
//! coordinator only renders FRESULT and FEVENT lines after that commit.

mod accounts;
mod authority;
mod convert;
mod grace;
mod history;
mod intake;
mod origin;
mod query;
mod request;
mod resume_reconciliation;
mod snapshot;
mod startup;
#[cfg(test)]
#[path = "tests/harness.rs"]
mod tests;

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_domain::federation::{OperationKey, OriginKey, OriginTable, RetainedRequest};
use agenc_relay_federation_wire::{
    EventDescriptor, FederationFrame, FederationHash32, FederationLineText, OperationDescriptor,
    RequestHeader, federation_object_id, split_fragments,
};
use agenc_relay_storage::federation_records::{
    DeliveryCursorRecord, FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_storage::{PersistentRecordValue, TableId};
use agenc_relay_types::{
    EventId, MonotonicTick, NetworkId, RecoveryEpoch, RequestId, ServerId, ServerIncarnation,
};

use crate::RuntimeError;
use crate::bridge::StorageReadId;
use crate::bridge::crypto::{ChannelKeyVerifier, ChannelKeyVerifierRecord};
use crate::federation::link::{LinkHandle, SendRefusal};
use crate::federation::{
    FederationInbound, IngressCharge, LinkCloseReason, LinkEvent, LinkId, LinkSession,
    ObjectCarrier, PeerIdentity,
};
use crate::state_core::durable::AccountServiceDurableWrite;
use crate::state_core::projector::{EdgeDelivery, OutboundEvent};
use crate::state_core::timers::{TimedId, TimerKind};
use crate::state_core::{PeerQuarantineRefusal, StateCoreContext};
use crate::sync::Arc;

pub(crate) use accounts::{
    InFlightCarrier, RemoteAccountWork, RemoteSessionGrant, challenge_object,
};
use intake::{KeyDerivation, QueuedRequest};
pub(crate) use request::FreshRequest;

/// The fixed coordinator identity and per-edge outbox ceilings.
pub struct CoordinatorConfig {
    /// The permanent network identity.
    pub network_id: NetworkId,
    /// This coordinator's Server ID.
    pub server_id: ServerId,
    /// The local server name used as the prefix of every rendered line.
    pub server_name: String,
    /// The recovery epoch advertised in this coordinator's FHELLO.
    pub recovery_epoch: RecoveryEpoch,
    /// The per-process query cursor key drawn from the CSPRNG at startup.
    pub query_cursor_key: [u8; 32],
    /// The per-process nonce bound into every query cursor.
    pub process_nonce: [u8; 16],
    /// Unacknowledged outbox bytes per edge before a snapshot is required.
    pub outbox_bytes_per_edge: u64,
    /// Unacknowledged outbox objects per edge before a snapshot is required.
    pub outbox_objects_per_edge: u64,
}

/// One authenticated live link.
struct LiveLink {
    link: LinkId,
    handle: LinkHandle,
    incarnation: ServerIncarnation,
}

/// The per-edge outbox position and unacknowledged window.
#[derive(Default)]
struct OutboxState {
    unacked: VecDeque<(u64, EventId, u64)>,
    unacked_bytes: u64,
    cursor: Option<(u64, EventId)>,
    snapshot_required: bool,
    dirty: bool,
    reserved_next: u64,
}

/// Everything the coordinator knows about one configured edge.
struct PeerState {
    identity: PeerIdentity,
    live: Option<LiveLink>,
    incarnation: Option<ServerIncarnation>,
    recovery_epoch: Option<RecoveryEpoch>,
    accepted_epochs: Vec<RecoveryEpoch>,
    phase: PeerPhase,
    projection_generation: u64,
    outbox: OutboxState,
    grace_deadline: Option<MonotonicTick>,
    cleanup: VecDeque<agenc_relay_types::UserId>,
    cleanup_cursor: Option<[u8; 16]>,
    fence_pending: bool,
    quarantined: bool,
    /// The request of the live link that waits for a channel key.
    derivation: Option<KeyDerivation>,
    /// The requests of the live link that wait for their turn.
    queued: VecDeque<QueuedRequest>,
    /// Whether the link finished FRESUME or ACTIVE and receives live events.
    active: bool,
    snapshot: Option<snapshot::Snapshot>,
    resend: Option<snapshot::Resend>,
    reconciliation: Option<resume_reconciliation::Reconciliation>,
    ready_identity: Option<agenc_relay_federation_wire::SnapshotIdentity>,
}

/// Why the coordinator refused a frame or object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// The frame was addressed to another server or carried another network.
    Misaddressed,
    /// The frame arrived in a phase that does not permit it.
    Phase,
    /// The origin declaration or replay key conflicts with durable state.
    Origin,
    /// The object could not be decoded under its schema.
    Codec,
    /// The acknowledgement did not name the oldest unacknowledged event.
    Acknowledgement,
    /// The link's outbound queue is full; the peer is a slow consumer.
    SlowConsumer,
    /// A per-link ceiling was crossed.
    Ceiling,
}

/// What one staged batch must finish once it commits.
enum PendingCommit {
    History(Box<history::Prepared>),
    HistoryCleanup(crate::federation::history_retention::Cleanup),
    Request {
        /// A result staged after this durable head requires a later receipt.
        staged_after: u64,
        peer: ServerId,
        link: LinkId,
        key: OperationKey,
        request_id: RequestId,
        request_object_id: FederationHash32,
        result: Vec<u8>,
        descriptor: OperationDescriptor,
        /// The request header, kept so a refused batch can still answer.
        header: RequestHeader,
        _charge: Option<IngressCharge>,
        query: Option<query::QueryReceipt>,
    },
    OriginReady {
        peer: ServerId,
        link: LinkId,
    },
    OriginAck {
        peer: ServerId,
        link: LinkId,
        /// The acknowledgement, absent when a refused declaration closed
        /// the origin and nothing is acknowledged.
        frame: Option<FederationFrame>,
        closed_carrier: Option<crate::connection::ConnectionGeneration>,
        terminal: Option<origin::TerminalReceipt>,
        _charge: Option<IngressCharge>,
    },
    OriginExpired {
        peer: ServerId,
        link: LinkId,
        descriptor: OperationDescriptor,
        result: Vec<u8>,
        terminal: origin::TerminalReceipt,
        _charge: Option<IngressCharge>,
    },
    Cleanup {
        peer: ServerId,
    },
    AuthorityFence {
        peer: ServerId,
        generation: u64,
        cursor: Option<[u8; 16]>,
    },
    CleanupFinished {
        peer: ServerId,
    },
    SnapshotRows {
        peer: ServerId,
    },
    SnapshotReady {
        peer: ServerId,
    },
    DeliveryAcknowledged {
        peer: ServerId,
        delivery_sequence: u64,
        event_id: EventId,
    },
    ResumeAcknowledged(resume_reconciliation::ChunkReceipt),
    OutboxRequired {
        peer: ServerId,
    },
    Acknowledged,
}

impl PendingCommit {
    /// The durable head this batch was staged after, for the batches whose
    /// receipt must follow it.
    fn staged_after(&self) -> Option<u64> {
        match self {
            Self::Request { staged_after, .. } => Some(*staged_after),
            Self::OriginExpired { terminal, .. }
            | Self::OriginAck {
                terminal: Some(terminal),
                ..
            } => Some(terminal.staged_after),
            Self::ResumeAcknowledged(receipt) => Some(receipt.staged_after),
            _ => None,
        }
    }
}

/// The most backlogged link items held across one in-flight batch.
const MAX_BACKLOG: usize = 1_024;

/// Counters exposed through STATS FEDERATION.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoordinatorCounters {
    /// Fresh requests committed.
    pub requests_committed: u64,
    /// Exact duplicates answered from the durable result.
    pub requests_replayed: u64,
    /// Requests refused before a plan was staged.
    pub requests_failed: u64,
    /// Events delivered over live links.
    pub events_sent: u64,
    /// Protocol violations that closed a link.
    pub violations: u64,
    /// Sessions hidden by origin expiry cleanup.
    pub sessions_expired: u64,
    /// Live query cursors.
    pub live_cursors: u64,
}

/// The coordinator's federation state machine.
pub struct FederationCoordinator {
    config: CoordinatorConfig,
    verifier: Arc<dyn ChannelKeyVerifier>,
    dummy: ChannelKeyVerifierRecord,
    origins: OriginTable,
    origin_objects: BTreeMap<OriginKey, Vec<u8>>,
    /// Registration ownership before the edge acknowledges its principal UPDATE.
    registered_sessions: BTreeMap<OriginKey, std::collections::BTreeSet<agenc_relay_types::UserId>>,
    /// The generation of the last declaration of each origin that named a
    /// principal this coordinator had removed; the refusal closed the origin.
    refused_declarations: BTreeMap<OriginKey, u64>,
    retained: BTreeMap<OperationKey, RetainedRequest>,
    peers: BTreeMap<ServerId, PeerState>,
    links: BTreeMap<LinkId, ServerId>,
    pending: Option<PendingCommit>,
    /// The request received again whose stored result is being read back.
    replay: Option<request::Replay>,
    loader: startup::Loader,
    /// Frames and objects that arrived while a batch was open, the
    /// coordinator's own or another router's; they replay in order once it
    /// settles. Peers pipeline their synchronization frames, so refusing
    /// them would close every reconnecting link.
    backlog: VecDeque<FederationInbound>,
    /// The peer whose queue drained last; the next drain starts after it.
    drain_cursor: Option<ServerId>,
    queries: query::Queries,
    history: history::HistoryQueries,
    counters: CoordinatorCounters,
    remote_accounts: accounts::RemoteAccounts,
}

impl FederationCoordinator {
    /// Creates a coordinator that knows the configured edges and holds no
    /// live link.
    #[must_use]
    pub fn new(
        config: CoordinatorConfig,
        peers: Vec<PeerIdentity>,
        verifier: Arc<dyn ChannelKeyVerifier>,
        dummy: ChannelKeyVerifierRecord,
    ) -> Self {
        let peers = peers
            .into_iter()
            .map(|identity| {
                (
                    identity.server_id(),
                    PeerState {
                        identity,
                        live: None,
                        incarnation: None,
                        recovery_epoch: None,
                        accepted_epochs: Vec::new(),
                        phase: PeerPhase::Clean,
                        projection_generation: 1,
                        outbox: OutboxState::default(),
                        grace_deadline: None,
                        cleanup: VecDeque::new(),
                        cleanup_cursor: None,
                        fence_pending: false,
                        quarantined: false,
                        derivation: None,
                        queued: VecDeque::new(),
                        active: false,
                        snapshot: None,
                        resend: None,
                        reconciliation: None,
                        ready_identity: None,
                    },
                )
            })
            .collect();
        let queries = query::Queries::new(config.query_cursor_key, config.process_nonce);
        let history = history::HistoryQueries::new(config.query_cursor_key, config.process_nonce);
        Self {
            config,
            verifier,
            dummy,
            origins: OriginTable::new(),
            origin_objects: BTreeMap::new(),
            registered_sessions: BTreeMap::new(),
            refused_declarations: BTreeMap::new(),
            retained: BTreeMap::new(),
            peers,
            links: BTreeMap::new(),
            pending: None,
            replay: None,
            history,
            loader: startup::Loader::default(),
            backlog: VecDeque::new(),
            drain_cursor: None,
            queries,
            counters: CoordinatorCounters::default(),
            remote_accounts: accounts::RemoteAccounts::default(),
        }
    }

    /// Returns the STATS counters.
    #[must_use]
    pub fn counters(&self) -> CoordinatorCounters {
        CoordinatorCounters {
            live_cursors: u64::try_from(self.queries.live_cursors()).unwrap_or(u64::MAX),
            ..self.counters
        }
    }

    /// Returns the configured Server ID.
    #[must_use]
    pub const fn server_id(&self) -> ServerId {
        self.config.server_id
    }

    /// The six `STATS FEDERATION` values: configured, active, and
    /// quarantined peers, unacknowledged outbox objects and bytes, and
    /// replayed requests.
    #[must_use]
    pub fn federation_stats(&self) -> [u64; 6] {
        let count = |predicate: fn(&PeerState) -> bool| {
            u64::try_from(self.peers.values().filter(|state| predicate(state)).count())
                .unwrap_or(u64::MAX)
        };
        let outbox_objects = self
            .peers
            .values()
            .map(|state| u64::try_from(state.outbox.unacked.len()).unwrap_or(u64::MAX))
            .fold(0_u64, u64::saturating_add);
        let outbox_bytes = self
            .peers
            .values()
            .map(|state| state.outbox.unacked_bytes)
            .fold(0_u64, u64::saturating_add);
        [
            count(|_| true),
            count(|state| state.active),
            count(|state| state.quarantined),
            outbox_objects,
            outbox_bytes,
            self.counters.requests_replayed,
        ]
    }

    /// `PEER QUARANTINE`: marks the peer denied in memory, closes its live
    /// link, and stages the durable peer row so the fence survives restart.
    pub fn admin_quarantine_peer(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
    ) -> Result<(), PeerQuarantineRefusal> {
        let Some(state) = self.peers.get(&peer) else {
            return Err(PeerQuarantineRefusal::UnknownPeer);
        };
        if state.quarantined {
            return Err(PeerQuarantineRefusal::AlreadyQuarantined);
        }
        // An open batch, the coordinator's own or another router's, refuses
        // the command before it changes anything.
        if self.holds_traffic(context) {
            return Err(PeerQuarantineRefusal::Busy);
        }
        let live = state.live.as_ref().map(|live| live.link);
        self.set_quarantined(peer, true);
        if let Some(link) = live {
            self.fail_link(context, link, peer, Violation::Phase);
        }
        self.stage_rows(context, Vec::new(), PendingCommit::Acknowledged, Some(peer))
            .map_err(|_| {
                // The fence did not stage: memory keeps agreeing with storage.
                self.set_quarantined(peer, false);
                PeerQuarantineRefusal::Busy
            })
    }

    fn set_quarantined(&mut self, peer: ServerId, quarantined: bool) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.quarantined = quarantined;
        }
    }

    /// Returns the configured identity of one edge.
    #[must_use]
    pub fn peer_identity(&self, peer: ServerId) -> Option<&PeerIdentity> {
        self.peers.get(&peer).map(|state| &state.identity)
    }

    /// Reports whether a crypto job belongs to a federated request.
    #[must_use]
    pub fn owns_crypto_job(&self, job_id: crate::bridge::CryptoJobId) -> bool {
        self.peers
            .values()
            .filter_map(|state| state.derivation.as_ref())
            .any(|derivation| derivation.job == job_id)
    }

    /// Reports whether no federated operation straddles a reload.
    #[must_use]
    pub fn reload_ready(&self) -> bool {
        self.pending.is_none()
            && !intake::awaits_rows(self)
            && self
                .peers
                .values()
                .all(|state| state.reconciliation.is_none() && state.derivation.is_none())
    }

    /// Dispatches one link message at a safe point.
    pub fn inbound(&mut self, context: &mut StateCoreContext, message: FederationInbound) {
        if self.loader.blocks_admission() {
            startup::hold_before_loaded(self, message);
            return;
        }
        let FederationInbound {
            link,
            peer,
            event,
            charge,
        } = message;
        if !self.peers.contains_key(&peer) {
            return;
        }
        if self.holds_traffic(context)
            && matches!(event, LinkEvent::Frame(_) | LinkEvent::Object { .. })
        {
            if self.backlog.len() >= MAX_BACKLOG {
                self.fail_link(context, link, peer, Violation::SlowConsumer);
                return;
            }
            self.backlog.push_back(FederationInbound {
                link,
                peer,
                event,
                charge,
            });
            return;
        }
        match event {
            LinkEvent::Established { session, handle } => {
                self.link_established(context, session, handle);
            }
            LinkEvent::Closed(reason) => {
                self.backlog.retain(|message| message.link != link);
                self.link_closed(context, link, peer, reason);
            }
            LinkEvent::Frame(_) | LinkEvent::Object { .. } => {
                self.handle_traffic(context, link, peer, event, charge);
            }
        }
    }

    /// Runs one frame or object handler on a live link. A handler may
    /// retire the link itself when a write finds the link task gone; a
    /// failure after that is moot.
    fn handle_traffic(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        event: LinkEvent,
        charge: Option<IngressCharge>,
    ) {
        if !self.link_is_live(link, peer) {
            return;
        }
        let outcome = match event {
            LinkEvent::Frame(frame) => self.handle_frame(context, link, peer, frame),
            LinkEvent::Object { carrier, object } => {
                self.handle_object(context, link, peer, carrier, object, charge)
            }
            LinkEvent::Established { .. } | LinkEvent::Closed(_) => return,
        };
        if let Err(violation) = outcome
            && self.link_is_live(link, peer)
        {
            self.fail_link(context, link, peer, violation);
        }
    }

    fn link_is_live(&self, link: LinkId, peer: ServerId) -> bool {
        self.peers
            .get(&peer)
            .and_then(|state| state.live.as_ref())
            .is_some_and(|live| live.link == link)
    }

    fn link_established(
        &mut self,
        context: &mut StateCoreContext,
        session: LinkSession,
        handle: LinkHandle,
    ) {
        let Some(state) = self.peers.get_mut(&session.peer) else {
            return;
        };
        if state.quarantined
            || state.fence_pending
            || state.phase == PeerPhase::Expired
            || self
                .origins
                .fenced_incarnations_of(session.peer)
                .any(|incarnation| incarnation == session.peer_incarnation)
        {
            // A quarantined peer never regains a link until an operator
            // re-enables it through configuration and a restart.
            handle.close();
            return;
        }
        if let Some(previous) = state.live.take() {
            self.links.remove(&previous.link);
            state.forget_requests(context);
        }
        state.reconciliation = None;
        let _cancelled = context.timers_mut().cancel(
            TimerKind::FederationResumeRetry,
            TimedId::Peer(session.peer),
        );
        state.live = Some(LiveLink {
            link: session.link,
            handle,
            incarnation: session.peer_incarnation,
        });
        state.recovery_epoch = Some(session.peer_recovery_epoch);
        if !state.accepted_epochs.contains(&session.peer_recovery_epoch) {
            state.accepted_epochs.push(session.peer_recovery_epoch);
        }
        if self
            .origins
            .link_reestablished(session.peer, session.peer_incarnation)
        {
            // The edge is back before its grace passed, so its disconnect grace
            // is cancelled: a link that reconnects but resyncs slowly must not
            // be fenced as if it were gone. A later loss starts a fresh grace.
            state.grace_deadline = None;
            grace::cancel_grace(context, session.peer);
        }
        self.links.insert(session.link, session.peer);
        if context
            .federation()
            .and_then(|projector| projector.edge(session.peer))
            .is_none()
        {
            let generation = state.projection_generation;
            if let Some(projector) = context.federation_mut() {
                projector.set_edge(
                    session.peer,
                    EdgeDelivery {
                        projection_generation: generation,
                        next_delivery_sequence: 0,
                    },
                );
            }
        }
        self.sync_outbox_budget(context, session.peer);
    }

    fn link_closed(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        _reason: LinkCloseReason,
    ) {
        if !self.link_is_live(link, peer) {
            return;
        }
        resume_reconciliation::cancel(self, context, peer);
        self.links.remove(&link);
        self.remote_carriers_link_closed(link, peer);
        if let Some(state) = self.peers.get_mut(&peer) {
            state.live = None;
            state.forget_requests(context);
            state.active = false;
            state.resend = None;
            if state
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| !snapshot.ready)
            {
                state.snapshot = None;
            }
        }
        grace::link_lost(self, context, peer);
    }

    /// Closes a link after a protocol violation and treats it as lost.
    fn fail_link(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        _violation: Violation,
    ) {
        self.counters.violations = self.counters.violations.saturating_add(1);
        if let Some(live) = self
            .peers
            .get(&peer)
            .and_then(|state| state.live.as_ref())
            .filter(|live| live.link == link)
        {
            live.handle.close();
        }
        self.link_closed(context, link, peer, LinkCloseReason::Framing);
    }

    fn handle_frame(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        frame: FederationFrame,
    ) -> Result<(), Violation> {
        match frame {
            FederationFrame::Ack {
                coordinator_server_id,
                delivery_sequence,
                event_id,
            } => {
                self.require_self(coordinator_server_id)?;
                self.acknowledge(context, peer, delivery_sequence, event_id)
            }
            FederationFrame::OriginReset {
                coordinator_server_id,
                server_incarnation,
            } => {
                self.require_self(coordinator_server_id)?;
                origin::reset(self, context, peer, server_incarnation)
            }
            FederationFrame::OriginDel {
                coordinator_server_id,
                server_incarnation,
                origin_id,
                generation,
                next_operation_sequence,
            } => {
                self.require_self(coordinator_server_id)?;
                origin::delete(
                    self,
                    context,
                    link,
                    peer,
                    OriginKey {
                        home_server_id: peer,
                        server_incarnation,
                        origin_id,
                    },
                    generation,
                    next_operation_sequence,
                )
            }
            FederationFrame::Resume {
                coordinator_server_id,
                projection_generation,
                cursor,
            } => {
                self.require_self(coordinator_server_id)?;
                snapshot::resume(self, context, link, peer, projection_generation, cursor)
            }
            FederationFrame::SnapshotReady {
                coordinator_server_id,
                identity,
            } => {
                self.require_self(coordinator_server_id)?;
                snapshot::ready(self, context, link, peer, identity)
            }
            _ => Err(Violation::Phase),
        }
    }

    fn handle_object(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        carrier: ObjectCarrier,
        object: agenc_relay_federation_wire::AssembledObject,
        charge: Option<IngressCharge>,
    ) -> Result<(), Violation> {
        match carrier {
            ObjectCarrier::Request(descriptor) => {
                let request = QueuedRequest {
                    link,
                    descriptor,
                    object,
                    charge,
                };
                intake::receive(self, context, peer, request)
            }
            ObjectCarrier::OriginAdd(descriptor) => origin::declare(
                self, context, link, peer, descriptor, &object, charge, false,
            ),
            ObjectCarrier::OriginUpdate(descriptor) => {
                origin::declare(self, context, link, peer, descriptor, &object, charge, true)
            }
            ObjectCarrier::Result(_)
            | ObjectCarrier::Event(_)
            | ObjectCarrier::SnapshotEntry { .. } => Err(Violation::Phase),
        }
    }

    fn require_self(&self, server_id: ServerId) -> Result<(), Violation> {
        if server_id == self.config.server_id {
            Ok(())
        } else {
            Err(Violation::Misaddressed)
        }
    }

    /// Records one cumulative acknowledgement of exactly the oldest event.
    fn acknowledge(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
        delivery_sequence: u64,
        event_id: EventId,
    ) -> Result<(), Violation> {
        let state = self.peers.get(&peer).ok_or(Violation::Misaddressed)?;
        if state.reconciliation.is_some() {
            return Err(Violation::Phase);
        }
        let Some((front, expected, _)) = state.outbox.unacked.front().copied() else {
            return Err(Violation::Acknowledgement);
        };
        if front != delivery_sequence || expected != event_id {
            return Err(Violation::Acknowledgement);
        }
        let key = agenc_relay_storage::federation_records::outbox_key(
            peer,
            state.projection_generation,
            delivery_sequence,
        )
        .map_err(|_| Violation::Ceiling)?;
        let deletion = AccountServiceDurableWrite::delete(TableId::EdgeOutbox, key)
            .map_err(|_| Violation::Ceiling)?;
        let plan = context
            .domain()
            .plan_account_service_checkpoint()
            .map_err(|_| Violation::Ceiling)?;
        let peer_row = self
            .peer_row_at(
                peer,
                plan.resulting_revision().get(),
                Some((delivery_sequence, event_id)),
            )
            .map_err(|_| Violation::Ceiling)?;
        let fanout = crate::state_core::fanout::FanoutRequest::new(Vec::new(), Vec::new())
            .map_err(|_| Violation::Ceiling)?;
        context
            .stage_durable_with_account_service(plan, fanout, None, 0, vec![deletion, peer_row])
            .map_err(|_| Violation::Ceiling)?;
        self.pending = Some(PendingCommit::DeliveryAcknowledged {
            peer,
            delivery_sequence,
            event_id,
        });
        Ok(())
    }

    /// Publishes ACK coverage only after its deletion and peer row commit.
    fn acknowledgement_committed(
        &mut self,
        peer: ServerId,
        delivery_sequence: u64,
        event_id: EventId,
    ) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        while let Some((sequence, _, bytes)) = state.outbox.unacked.front().copied() {
            if sequence > delivery_sequence {
                break;
            }
            state.outbox.unacked.pop_front();
            state.outbox.unacked_bytes = state.outbox.unacked_bytes.saturating_sub(bytes);
        }
        state.outbox.cursor = Some((delivery_sequence, event_id));
    }

    /// Stages rows that carry no domain mutation behind a checkpoint plan,
    /// adding the current peer row of `peer_row` when requested.
    fn stage_rows(
        &mut self,
        context: &mut StateCoreContext,
        mut writes: Vec<AccountServiceDurableWrite>,
        pending: PendingCommit,
        peer_row: Option<ServerId>,
    ) -> Result<(), RuntimeError> {
        if self.pending.is_some() {
            return Err(RuntimeError::LimitExceeded);
        }
        let plan = context
            .domain()
            .plan_account_service_checkpoint()
            .map_err(|_| RuntimeError::InvalidValue)?;
        if let Some(peer) = peer_row {
            writes.push(self.peer_row(peer, plan.resulting_revision().get())?);
        }
        let fanout = crate::state_core::fanout::FanoutRequest::new(Vec::new(), Vec::new())?;
        context
            .stage_durable_with_account_service(plan, fanout, None, 0, writes)
            .map_err(|_| RuntimeError::LimitExceeded)?;
        self.pending = Some(pending);
        Ok(())
    }

    /// Encodes the durable peer row reflecting the current in-memory state.
    fn peer_row(
        &self,
        peer: ServerId,
        revision: u64,
    ) -> Result<AccountServiceDurableWrite, RuntimeError> {
        let cursor = self
            .peers
            .get(&peer)
            .ok_or(RuntimeError::InvalidValue)?
            .outbox
            .cursor;
        self.peer_row_at(peer, revision, cursor)
    }

    fn peer_record_at(
        &self,
        peer: ServerId,
        cursor: Option<(u64, EventId)>,
    ) -> Result<FederationPeerRecord, RuntimeError> {
        let state = self.peers.get(&peer).ok_or(RuntimeError::InvalidValue)?;
        let next_delivery_sequence = state.outbox.reserved_next.max(
            state.outbox.unacked.back().map_or(
                state
                    .outbox
                    .cursor
                    .map_or(0, |(sequence, _)| sequence.saturating_add(1)),
                |(sequence, _, _)| sequence.saturating_add(1),
            ),
        );
        Ok(FederationPeerRecord {
            fenced_incarnations: self
                .origins
                .fenced_incarnations_of(peer)
                .map(|incarnation| *incarnation.as_bytes())
                .collect(),
            server_incarnation: state
                .incarnation
                .map_or([0; 16], |incarnation| *incarnation.as_bytes()),
            recovery_epoch: state
                .recovery_epoch
                .map_or([0; 16], |epoch| *epoch.as_bytes()),
            accepted_epochs: state
                .accepted_epochs
                .iter()
                .map(|epoch| *epoch.as_bytes())
                .collect(),
            phase: state.phase,
            projection_generation: state.projection_generation,
            next_delivery_sequence,
            cursor: cursor.map(|(delivery_sequence, event_id)| DeliveryCursorRecord {
                delivery_sequence,
                event_id: *event_id.as_bytes(),
            }),
            active_entry_count: 0,
            pending_generation: None,
            snapshot_required: state.outbox.snapshot_required,
            cleanup_cursor: state.cleanup_cursor,
            quarantined: state.quarantined,
        })
    }

    fn peer_row_at(
        &self,
        peer: ServerId,
        revision: u64,
        cursor: Option<(u64, EventId)>,
    ) -> Result<AccountServiceDurableWrite, RuntimeError> {
        let record = self.peer_record_at(peer, cursor)?.encode()?;
        let plaintext = PersistentRecordValue::new(
            TableId::FederationPeer,
            PEER_RECORD_KIND,
            revision,
            0,
            None,
            Vec::new(),
            record,
        )?
        .encode()?;
        AccountServiceDurableWrite::put(TableId::FederationPeer, peer_key(peer)?, plaintext)
    }

    fn sync_outbox_budget(&self, context: &mut StateCoreContext, peer: ServerId) {
        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        let Ok(record) = self.peer_record_at(peer, state.outbox.cursor) else {
            return;
        };
        if let Some(projector) = context.federation_mut() {
            projector.set_outbox_budget(
                peer,
                crate::state_core::projector::OutboxBudget {
                    peer: record,
                    objects: u64::try_from(state.outbox.unacked.len()).unwrap_or(u64::MAX),
                    bytes: state.outbox.unacked_bytes,
                    max_objects: self.config.outbox_objects_per_edge,
                    max_bytes: self.config.outbox_bytes_per_edge,
                },
            );
        }
    }

    fn apply_outbox_fences(&mut self, context: &mut StateCoreContext) {
        let fences = context
            .federation_mut()
            .map_or_else(Vec::new, |projector| projector.take_outbox_fences());
        for peer in fences {
            let Some(state) = self.peers.get_mut(&peer) else {
                continue;
            };
            state.outbox.snapshot_required = true;
            state.outbox.dirty = false;
            if let Some(link) = state.live.as_ref().map(|live| live.link) {
                self.fail_link(context, link, peer, Violation::Ceiling);
            }
        }
    }

    /// Starts the durable reload before the first link is accepted.
    pub fn startup(&mut self, context: &mut StateCoreContext) {
        startup::begin(self, context);
    }

    /// Reports whether the durable reload finished.
    #[must_use]
    pub fn loaded(&self) -> bool {
        self.loader.is_complete()
    }

    /// Reports whether a storage read belongs to the coordinator.
    #[must_use]
    pub fn owns_storage_read(&self, read_id: StorageReadId) -> bool {
        self.loader.owns(read_id)
            || self
                .replay
                .as_ref()
                .is_some_and(|replay| replay.read == read_id)
            || snapshot::owns_read(self, read_id)
            || resume_reconciliation::owns_read(self, read_id)
            || self.history.owns(read_id)
    }

    /// Consumes a completed storage read that belongs to the coordinator.
    pub fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: crate::bridge::StorageReadCompletionMessage,
    ) {
        if self.loader.owns(message.read_id) {
            startup::table_io::completed(self, context, message);
            return;
        }
        if resume_reconciliation::owns_read(self, message.read_id) {
            resume_reconciliation::read_completed(self, context, message);
            return;
        }
        if snapshot::owns_read(self, message.read_id) {
            snapshot::resend_completed(self, context, message);
            return;
        }
        if self.history.owns(message.read_id) {
            history::read_completed(self, context, message);
        } else {
            request::replay_completed(self, context, message);
        }
        intake::drain_queued(self, context);
    }

    /// Resumes the federated request whose crypto job completed.
    pub fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: crate::bridge::CryptoCompletionMessage<crate::bridge::crypto::CryptoJobOutput>,
    ) {
        intake::key_derived(self, context, message);
    }

    /// Handles a due timer; returns `false` when it was not federation's.
    pub fn timer_fired(
        &mut self,
        context: &mut StateCoreContext,
        entry: crate::state_core::timers::TimerEntry,
    ) -> bool {
        grace::timer_fired(self, context, entry)
            || resume_reconciliation::timer_fired(self, context, entry)
            || snapshot::timer_fired(self, context, entry)
            || self.queries.timer_fired(context, entry)
    }

    fn settle_request(&mut self, context: &mut StateCoreContext, pending: PendingCommit) -> bool {
        let PendingCommit::Request {
            peer,
            link,
            key,
            request_id,
            request_object_id,
            result,
            descriptor,
            query,
            ..
        } = pending
        else {
            return false;
        };
        // Tuple fields drop in order on every return: destroy encoded result
        // backing before returning its final-page reservation.
        let publication = (result, query);
        if self.origins.commit_request(key, request_id).is_err() {
            self.fail_link(context, link, peer, Violation::Origin);
            return false;
        }
        self.retained.insert(
            key,
            RetainedRequest {
                request_id,
                request_object_id: *request_object_id.as_bytes(),
            },
        );
        self.counters.requests_committed = self.counters.requests_committed.saturating_add(1);
        if request::remember_registration(self, context, key.origin, &publication.0).is_err() {
            self.fail_link(context, link, peer, Violation::Codec);
            return false;
        }
        self.send_result(context, link, peer, descriptor, &publication.0);
        self.remote_grant_committed();
        true
    }

    fn publish_origin_ack(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
        link: LinkId,
        frame: Option<FederationFrame>,
        closed_carrier: Option<crate::connection::ConnectionGeneration>,
    ) {
        if let Some(generation) = closed_carrier {
            self.retire_remote_carrier(generation);
        }
        if let Some(frame) = frame {
            let _live = self.send_frame(context, link, peer, &frame);
        }
        origin::continue_ready(self, context, peer);
    }

    fn publish_origin_ready(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
        link: LinkId,
    ) {
        context.resume_federation_peer(peer);
        if let Some(incarnation) = self.peers.get(&peer).and_then(|state| state.incarnation) {
            self.send_frame(
                context,
                link,
                peer,
                &FederationFrame::OriginReady {
                    edge_server_id: peer,
                    server_incarnation: incarnation,
                },
            );
        }
    }

    fn settle_remote_results(&mut self, context: &mut StateCoreContext) {
        for (generation, result) in context.take_committed_remote_results() {
            let peer = result.header.replay_key.home_server_id;
            if self.settle_remote_result(generation, result).is_err()
                && let Some(link) = self
                    .peers
                    .get(&peer)
                    .and_then(|state| state.live.as_ref())
                    .map(|live| live.link)
            {
                self.fail_link(context, link, peer, Violation::Origin);
            }
        }
    }

    fn take_pending_for_receipt(&mut self, context: &StateCoreContext) -> Option<PendingCommit> {
        // Account completion runs earlier in the router's callback and can
        // stage a new outer result. That result does not belong to this receipt.
        if self
            .pending
            .as_ref()
            .and_then(PendingCommit::staged_after)
            .is_some_and(|commit| context.head().storage_commit_sequence <= commit)
        {
            None
        } else {
            self.pending.take()
        }
    }

    /// Finishes the batch that just committed and delivers its events.
    pub fn batch_applied(&mut self, context: &mut StateCoreContext) {
        let events = context.take_outbound_events();
        self.settle_remote_results(context);
        let pending = self.take_pending_for_receipt(context);
        if self.apply_pending_receipt(context, pending) {
            self.deliver_committed_then_continue(context, events);
        } else {
            // The receipt retired its link; the work that waited for this
            // batch still continues.
            self.continue_after_commit(context);
        }
    }

    fn apply_pending_receipt(
        &mut self,
        context: &mut StateCoreContext,
        pending: Option<PendingCommit>,
    ) -> bool {
        match pending {
            Some(PendingCommit::History(prepared)) => history::committed(self, context, *prepared),
            Some(PendingCommit::HistoryCleanup(cleanup)) => {
                history::cleanup_committed(self, context, cleanup)
            }
            Some(pending @ PendingCommit::Request { .. }) => {
                if !self.settle_request(context, pending) {
                    return false;
                }
            }
            Some(
                pending @ (PendingCommit::OriginAck { .. } | PendingCommit::OriginExpired { .. }),
            ) => {
                if !self.publish_committed_origin(context, pending) {
                    return false;
                }
            }
            Some(PendingCommit::OriginReady { peer, link }) => {
                self.publish_origin_ready(context, peer, link)
            }
            Some(PendingCommit::AuthorityFence {
                peer,
                generation,
                cursor,
            }) => {
                authority::committed(self, context, peer, generation, cursor);
            }
            Some(PendingCommit::CleanupFinished { peer }) => {
                if let Some(state) = self.peers.get_mut(&peer) {
                    state.phase = PeerPhase::Clean;
                    state.cleanup_cursor = None;
                }
            }
            Some(PendingCommit::Cleanup { peer }) => {
                authority::cleanup_committed(self, context, peer);
            }
            Some(PendingCommit::SnapshotRows { peer }) => {
                snapshot::continue_write(self, context, peer)
            }
            Some(PendingCommit::SnapshotReady { peer }) => {
                snapshot::ready_committed(self, context, peer)
            }
            Some(PendingCommit::DeliveryAcknowledged {
                peer,
                delivery_sequence,
                event_id,
            }) => self.acknowledgement_committed(peer, delivery_sequence, event_id),
            Some(PendingCommit::ResumeAcknowledged(receipt)) => {
                resume_reconciliation::committed(self, context, receipt);
            }
            Some(PendingCommit::OutboxRequired { peer }) => {
                if let Some(state) = self.peers.get_mut(&peer) {
                    state.outbox.dirty = false;
                }
            }
            Some(PendingCommit::Acknowledged) | None => {}
        }
        true
    }

    fn publish_committed_origin(
        &mut self,
        context: &mut StateCoreContext,
        pending: PendingCommit,
    ) -> bool {
        match pending {
            PendingCommit::OriginAck {
                peer,
                link,
                frame,
                closed_carrier,
                terminal,
                ..
            } => {
                if terminal.is_some_and(|receipt| !receipt.published(self, context)) {
                    return false;
                }
                self.publish_origin_ack(context, peer, link, frame, closed_carrier);
            }
            PendingCommit::OriginExpired {
                peer,
                link,
                descriptor,
                result,
                terminal,
                ..
            } => {
                if !terminal.published(self, context) {
                    return false;
                }
                self.send_result(context, link, peer, descriptor, &result);
            }
            _ => return false,
        }
        true
    }

    fn deliver_committed_then_continue(
        &mut self,
        context: &mut StateCoreContext,
        events: Vec<crate::state_core::projector::OutboundEvent>,
    ) {
        self.deliver(context, events);
        self.continue_after_commit(context);
    }

    fn continue_after_commit(&mut self, context: &mut StateCoreContext) {
        // A startup write that just committed resumes the reload here rather
        // than at the next maintenance tick.
        self.continue_restore(context);
        self.resume_traffic(context);
    }

    /// Goes on with the link traffic that waited for a batch or for the
    /// router.
    pub(crate) fn resume_traffic(&mut self, context: &mut StateCoreContext) {
        intake::drain_queued(self, context);
        self.drain_backlog(context);
    }

    /// Resumes bounded background work that waits for a free batch slot:
    /// pending snapshot rows and expiry cleanup.
    fn continue_background(&mut self, context: &mut StateCoreContext) {
        if context.in_flight() || context.pending_len() != 0 || self.loader.blocks_admission() {
            return;
        }
        let peers: Vec<ServerId> = self.peers.keys().copied().collect();
        for peer in peers {
            if self.pending.is_some() {
                return;
            }
            authority::continue_fence(self, context, peer);
            if self.pending.is_some() {
                return;
            }
            authority::continue_clean(self, context, peer);
            if self.pending.is_some() {
                return;
            }
            if self
                .peers
                .get(&peer)
                .is_some_and(|state| state.outbox.dirty)
            {
                let _staged = self.stage_rows(
                    context,
                    Vec::new(),
                    PendingCommit::OutboxRequired { peer },
                    Some(peer),
                );
                return;
            }
            self.continue_delivery_work(context, peer);
        }
    }

    /// Whether a batch is open, the coordinator's own or one another router
    /// staged.
    fn has_open_batch(&self, context: &StateCoreContext) -> bool {
        self.pending.is_some() || context.in_flight() || context.pending_len() != 0
    }

    /// Whether link traffic waits in the backlog: a batch is open, or the
    /// router has account work to do that was planned against the current
    /// state. A frame handled now could not stage its batch, and local write
    /// contention never fails a link.
    fn holds_traffic(&self, context: &StateCoreContext) -> bool {
        self.has_open_batch(context) || self.has_remote_account_work()
    }

    fn continue_delivery_work(&mut self, context: &mut StateCoreContext, peer: ServerId) {
        origin::continue_ready(self, context, peer);
        if self.pending.is_some() {
            return;
        }
        snapshot::continue_write(self, context, peer);
        if self.pending.is_some() {
            return;
        }
        grace::continue_cleanup(self, context, peer);
    }

    /// Drops the work behind a rejected batch. A request answers busy without
    /// a durable row, so its client retries and the origin sequence stays
    /// where the edge left it. An origin acknowledgement that did not
    /// persist and a snapshot whose marker row did not persist lose their
    /// link, so the edge declares or resumes again from its committed state
    /// instead of waiting for an answer the coordinator will never send.
    pub fn batch_rejected(&mut self, context: &mut StateCoreContext) {
        self.batch_rejected_with_error(context, agenc_relay_storage::StorageError::Unavailable);
    }

    /// Settles the exact storage refusal without advancing durable coverage.
    pub fn batch_rejected_with_error(
        &mut self,
        context: &mut StateCoreContext,
        error: agenc_relay_storage::StorageError,
    ) {
        context.reject_remote_account_results();
        self.remote_grant_rejected();
        self.reject_pending_batch(context, error);
        self.resume_traffic(context);
    }

    fn reject_pending_batch(
        &mut self,
        context: &mut StateCoreContext,
        error: agenc_relay_storage::StorageError,
    ) {
        match self.pending.take() {
            Some(PendingCommit::ResumeAcknowledged(receipt)) => {
                resume_reconciliation::rejected(self, context, receipt, error);
            }
            Some(PendingCommit::History(prepared)) => history::rejected(self, *prepared),
            Some(PendingCommit::Cleanup { peer }) => grace::continue_cleanup(self, context, peer),
            Some(pending @ PendingCommit::Request { .. }) => {
                self.reject_request_batch(context, pending);
            }
            Some(PendingCommit::OriginAck { peer, link, .. })
            | Some(PendingCommit::OriginReady { peer, link })
            | Some(PendingCommit::OriginExpired { peer, link, .. }) => {
                self.reject_origin_acknowledgement(context, link, peer)
            }
            Some(PendingCommit::SnapshotRows { peer } | PendingCommit::SnapshotReady { peer }) => {
                snapshot::rejected(self, context, peer);
            }
            Some(PendingCommit::DeliveryAcknowledged { peer, .. }) => {
                let link = self
                    .peers
                    .get(&peer)
                    .and_then(|state| state.live.as_ref())
                    .map(|live| live.link);
                if let Some(link) = link {
                    self.fail_link(context, link, peer, Violation::Ceiling);
                }
            }
            _ => {}
        }
    }

    /// The refusal path of one request batch: the serialized page
    /// dies before its last query permit, then the request itself refuses.
    fn reject_request_batch(&mut self, context: &mut StateCoreContext, pending: PendingCommit) {
        let PendingCommit::Request {
            peer,
            link,
            key,
            request_object_id,
            descriptor,
            header,
            result,
            query,
            ..
        } = pending
        else {
            return;
        };
        drop(result);
        if let Some(receipt) = query {
            self.queries.reject_page(receipt, context.now());
        }
        request::rejected(
            self,
            context,
            link,
            peer,
            FreshRequest {
                key,
                header,
                descriptor,
                request_object_id,
                bound: None,
                command: None,
                mutation: agenc_relay_domain::federation::MutationContext::default(),
                charge: None,
            },
        );
    }

    /// Replays backlogged link traffic in arrival order until a replayed
    /// item stages the next batch.
    fn drain_backlog(&mut self, context: &mut StateCoreContext) {
        while !self.holds_traffic(context) && !self.loader.blocks_admission() {
            let Some(message) = self.backlog.pop_front() else {
                break;
            };
            self.inbound(context, message);
        }
    }

    fn reject_origin_acknowledgement(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
    ) {
        if self.link_is_live(link, peer) {
            self.fail_link(context, link, peer, Violation::Ceiling);
        }
    }

    /// Sends committed events to their live links and tracks the
    /// unacknowledged window.
    fn deliver(&mut self, context: &mut StateCoreContext, events: Vec<OutboundEvent>) {
        self.apply_outbox_fences(context);
        for event in events {
            if !self.retain_outbound(context, &event) {
                continue;
            }
            let Some(state) = self.peers.get(&event.target) else {
                continue;
            };
            // Events for an inactive link remain in the durable outbox, but
            // still count against the retention budget.
            if !state.active {
                continue;
            }
            let Some(live) = state.live.as_ref() else {
                continue;
            };
            let frame = |fragment| FederationFrame::Event {
                descriptor: EventDescriptor {
                    target_server_id: event.target,
                    delivery_sequence: event.delivery_sequence,
                    event_id: event.event_id,
                    object_id: event.object_id,
                },
                fragment,
            };
            let (link, sent) = (
                live.link,
                send_object(
                    &live.handle,
                    &self.config.server_name,
                    &event.encoded,
                    frame,
                ),
            );
            match sent {
                Ok(()) => self.counters.events_sent = self.counters.events_sent.saturating_add(1),
                Err(failure) => self.send_failed(context, link, event.target, failure),
            }
        }
        for peer in self.peers.keys().copied() {
            self.sync_outbox_budget(context, peer);
        }
    }

    fn retain_outbound(&mut self, context: &mut StateCoreContext, event: &OutboundEvent) -> bool {
        let Some(state) = self.peers.get_mut(&event.target) else {
            return false;
        };
        if event.projection_generation != state.projection_generation {
            return false;
        }
        state.outbox.reserved_next = state
            .outbox
            .reserved_next
            .max(event.delivery_sequence.saturating_add(1));
        let bytes = u64::try_from(event.encoded.len()).unwrap_or(u64::MAX);
        if !state.outbox.snapshot_required {
            state
                .outbox
                .unacked
                .push_back((event.delivery_sequence, event.event_id, bytes));
            state.outbox.unacked_bytes = state.outbox.unacked_bytes.saturating_add(bytes);
        }
        let over_ceiling = u64::try_from(state.outbox.unacked.len()).unwrap_or(u64::MAX)
            > self.config.outbox_objects_per_edge
            || state.outbox.unacked_bytes > self.config.outbox_bytes_per_edge;
        if over_ceiling && !state.outbox.snapshot_required {
            state.outbox.snapshot_required = true;
            state.outbox.dirty = true;
        }
        if state.outbox.snapshot_required {
            if let Some(projector) = context.federation_mut() {
                projector.require_snapshot(event.target);
            }
            if let Some(link) = state.live.as_ref().map(|live| live.link) {
                self.fail_link(context, link, event.target, Violation::Ceiling);
            }
            return false;
        }
        true
    }

    fn send_result(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        descriptor: OperationDescriptor,
        encoded: &[u8],
    ) {
        let Some(live) = self.peers.get(&peer).and_then(|state| state.live.as_ref()) else {
            return;
        };
        if live.link != link {
            return;
        }
        let descriptor = OperationDescriptor {
            object_id: federation_object_id(encoded),
            ..descriptor
        };
        let frame = |fragment| FederationFrame::Result {
            descriptor,
            fragment,
        };
        if let Err(failure) = send_object(&live.handle, &self.config.server_name, encoded, frame) {
            self.send_failed(context, link, peer, failure);
        }
    }

    /// Queues one frame for the link; returns whether the link is still
    /// live afterwards, so a caller can stop a sequence the write ended.
    fn send_frame(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        frame: &FederationFrame,
    ) -> bool {
        let Some(live) = self.peers.get(&peer).and_then(|state| state.live.as_ref()) else {
            return false;
        };
        if live.link != link {
            return false;
        }
        let sent = frame
            .render(&self.config.server_name)
            .map_err(|_| SendFailure::Violation(Violation::Codec))
            .and_then(|line| live.handle.try_send(line).map_err(SendFailure::from));
        if let Err(failure) = sent {
            self.send_failed(context, link, peer, failure);
        }
        self.link_is_live(link, peer)
    }

    /// Handles a refused outbound write: a violation fails the link, while a
    /// queue whose task already ended retires the link without a violation.
    fn send_failed(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        failure: SendFailure,
    ) {
        match failure {
            SendFailure::Violation(violation) => self.fail_link(context, link, peer, violation),
            SendFailure::Closed => {
                self.link_closed(context, link, peer, LinkCloseReason::PeerClosed)
            }
        }
    }
}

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

/// Splits one encoded object into fragments and queues every rendered line.
fn send_object(
    handle: &LinkHandle,
    server_name: &str,
    encoded: &[u8],
    frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
) -> Result<(), SendFailure> {
    let object_id = federation_object_id(encoded);
    let fragments = split_fragments(object_id, encoded)
        .map_err(|_| SendFailure::Violation(Violation::Codec))?;
    let mut lines: Vec<FederationLineText> = Vec::new();
    lines
        .try_reserve_exact(fragments.len())
        .map_err(|_| SendFailure::Violation(Violation::Ceiling))?;
    for fragment in fragments {
        lines.push(
            frame(fragment)
                .render(server_name)
                .map_err(|_| SendFailure::Violation(Violation::Codec))?,
        );
    }
    for line in lines {
        handle.try_send(line)?;
    }
    Ok(())
}
