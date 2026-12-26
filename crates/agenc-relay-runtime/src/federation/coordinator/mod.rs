//! The coordinator's side of the links: which edges are linked, which connections they have
//! declared, which of their requests have been answered, and which events they still need.
//!
//! What a request changes is stored in one batch with its result and with the events about it. An
//! edge gets a line about a change only after the batch is stored.

mod calls;
mod command;
mod ending;
mod gathered;
mod grace;
mod history;
mod idle;
mod intake;
mod login;
mod origin;
mod outbox;
mod quarantine;
mod query;
mod request;
mod results;
mod retention;
mod snapshot;
mod startup;
#[cfg(test)]
#[path = "tests/harness.rs"]
mod tests;

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_domain::DomainError;
use agenc_relay_domain::federation::{
    MutationContext, OperationKey, OriginKey, OriginTable, RetainedRequest,
};
use agenc_relay_federation_wire::{
    FederationFrame, FederationHash32, FederationLineText, OperationDescriptor, RequestHeader,
    federation_object_id, split_fragments,
};
use agenc_relay_storage::federation_records::{
    DeliveryCursorRecord, FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_storage::{PersistentRecordValue, TableId};
use agenc_relay_types::{EventId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation, UserId};

use crate::RuntimeError;
use crate::bridge::StorageReadId;
use crate::bridge::crypto::{ChannelKeyVerifier, ChannelKeyVerifierRecord};
use crate::channels::ChannelKeys;
use crate::federation::link::{LinkHandle, SendRefusal};
use crate::federation::{
    FederationInbound, IngressCharge, LinkCloseReason, LinkEvent, LinkId, LinkSession,
    ObjectCarrier, PeerIdentity, Violation,
};
use crate::state_core::durable::RecordWrite;
use crate::state_core::projector::EdgeDelivery;
use crate::state_core::{PeerLink, PeerLinks, StateCoreContext};
use crate::sync::Arc;

pub(crate) use calls::ClientCall;
use intake::{QueuedRequest, Waiting};
use origin::HeldOrigin;
use outbox::{Delivery, OutboxState};
use request::FreshRequest;
use results::HeldResult;
pub use startup::CoordinatorRestoreRefusal;
pub(crate) use startup::RestoreContext;

/// Who the coordinator is, and how much it keeps for an edge.
pub struct CoordinatorConfig {
    /// The permanent network identity.
    pub network_id: NetworkId,
    /// This coordinator's Server ID.
    pub server_id: ServerId,
    /// The local server name used as the prefix of every rendered line.
    pub server_name: String,
    /// The recovery epoch advertised in this coordinator's FHELLO.
    pub recovery_epoch: RecoveryEpoch,
    /// The key that makes the cursors of long answers. Every run has another one.
    pub query_cursor_key: [u8; 32],
    /// The random number of this run. It goes into every cursor.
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

/// Everything the coordinator knows about one edge.
struct PeerState {
    /// The name of the edge, if the configuration names it. One that it has named once can have
    /// left rows.
    name: Option<Arc<str>>,
    live: Option<LiveLink>,
    incarnation: Option<ServerIncarnation>,
    phase: PeerPhase,
    projection_generation: u64,
    /// Whether rows of earlier projection generations may be left.
    has_old_rows: bool,
    outbox: OutboxState,
    /// The connections that have ended here and whose rows do not say so yet.
    ending_origins: VecDeque<OriginKey>,
    /// The sessions that have lost their connection and have not ended yet.
    ending_sessions: VecDeque<UserId>,
    /// How many of them the next batch may end.
    ended_at_once: usize,
    fence_pending: bool,
    quarantined: bool,
    /// The request of the live link that waits for a channel key or for the
    /// account service.
    waiting: Option<Waiting>,
    /// The requests of the live link that wait for their turn.
    queued: VecDeque<QueuedRequest>,
    delivery: Delivery,
    /// The result that waits until the events ahead of it have left.
    held_result: Option<HeldResult>,
    snapshot: Option<snapshot::Snapshot>,
    ready_identity: Option<agenc_relay_federation_wire::SnapshotIdentity>,
}

impl PeerState {
    /// An edge that has never been here.
    fn new(name: Option<Arc<str>>) -> Self {
        Self {
            name,
            live: None,
            incarnation: None,
            phase: PeerPhase::Clean,
            projection_generation: 1,
            has_old_rows: false,
            outbox: OutboxState::default(),
            ending_origins: VecDeque::new(),
            ending_sessions: VecDeque::new(),
            ended_at_once: crate::state_core::session::MAX_ENDED,
            fence_pending: false,
            quarantined: false,
            waiting: None,
            queued: VecDeque::new(),
            delivery: Delivery::Stopped,
            held_result: None,
            snapshot: None,
            ready_identity: None,
        }
    }

    const fn is_configured(&self) -> bool {
        self.name.is_some()
    }

    /// Whether the coordinator keeps the connections of the edge and their sessions.
    const fn is_open(&self) -> bool {
        matches!(self.phase, PeerPhase::Ready | PeerPhase::Suspended)
    }

    fn link(&self) -> PeerLink {
        if self.quarantined {
            PeerLink::Quarantined
        } else if self.phase == PeerPhase::Ready {
            PeerLink::Up
        } else {
            PeerLink::Down
        }
    }

    /// Whether the live link has room for something that can wait.
    fn link_has_room(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.handle.has_room())
    }

    /// Whether events or a snapshot wait until the live link has room.
    fn awaits_room(&self) -> bool {
        let snapshot = self.snapshot.as_ref();
        self.delivery.awaits_room() || snapshot.is_some_and(snapshot::Snapshot::awaits_room)
    }
}

/// What is left to do when a batch is stored.
enum PendingCommit {
    History(Box<history::Prepared>),
    Request {
        peer: ServerId,
        link: LinkId,
        key: OperationKey,
        request_object_id: FederationHash32,
        result: Vec<u8>,
        descriptor: OperationDescriptor,
        /// The results that go with the request, because the edge has them.
        received: Vec<OperationKey>,
        charge: Option<IngressCharge>,
        query: Option<query::QueryReceipt>,
        /// The session that the request has opened.
        opened: Option<UserId>,
        /// The header of a request that changes something. If the storage refuses the change, the
        /// request can still be answered.
        change: Option<Box<RequestHeader>>,
    },
    OriginReady {
        peer: ServerId,
        link: LinkId,
    },
    Gathered(gathered::Batch),
    OriginExpired {
        peer: ServerId,
        link: LinkId,
        descriptor: OperationDescriptor,
        result: Vec<u8>,
        fence: Box<origin::OriginChange>,
        _charge: Option<IngressCharge>,
    },
    EdgeFenced {
        peer: ServerId,
        generation: u64,
    },
    Ended(ending::Ended),
    EdgeEnded {
        peer: ServerId,
    },
    Swept(retention::Swept),
    OldRows {
        edge: ServerId,
    },
    SnapshotRows {
        peer: ServerId,
    },
    SnapshotReady {
        peer: ServerId,
    },
    OutboxRequired {
        peer: ServerId,
    },
    Quarantine(quarantine::Quarantine),
}

impl PendingCommit {
    /// Whether the batch is part of work that takes many batches and that nobody waits for.
    const fn is_background(&self) -> bool {
        match self {
            Self::EdgeFenced { .. }
            | Self::Ended(_)
            | Self::EdgeEnded { .. }
            | Self::SnapshotRows { .. }
            | Self::OldRows { .. }
            | Self::Swept(_) => true,
            Self::Gathered(batch) => batch.is_unanswered(),
            _ => false,
        }
    }
}

/// What the coordinator has done since its start.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoordinatorCounters {
    /// New requests whose results are stored.
    pub requests_committed: u64,
    /// Repeated requests, which get their stored results again.
    pub requests_replayed: u64,
    /// Requests that have failed.
    pub requests_failed: u64,
    /// Events sent to edges, the repeated ones as well.
    pub events_sent: u64,
    /// Links that a violation has ended.
    pub violations: u64,
    /// Sessions that have ended because their connection or their edge was gone.
    pub sessions_expired: u64,
    /// Answers that have a next page now.
    pub live_cursors: u64,
}

/// The state of the coordinator's side of all links.
pub struct FederationCoordinator {
    config: CoordinatorConfig,
    keys: ChannelKeys,
    origins: OriginTable,
    held_origins: BTreeMap<OriginKey, HeldOrigin>,
    retained: BTreeMap<OperationKey, RetainedRequest>,
    retention: retention::Retention,
    peers: BTreeMap<ServerId, PeerState>,
    links: BTreeMap<LinkId, ServerId>,
    pending: Option<PendingCommit>,
    /// The changes of the messages that are being taken in.
    gathered: gathered::Gathered,
    /// Whether something waits for the next turn of the links.
    awaits_turn: bool,
    /// Whether the requests of the edges come before long work now.
    prefers_traffic: bool,
    /// The request received again whose stored result is being read back.
    replay: Option<request::Replay>,
    /// What has arrived and waits for the end of a batch. The state owner takes nothing from the
    /// links while one is open, so this is one message at most, except in tests.
    backlog: VecDeque<FederationInbound>,
    /// The peer whose queue drained last; the next drain starts after it.
    drain_cursor: Option<ServerId>,
    queries: query::Queries,
    history: history::HistoryQueries,
    counters: CoordinatorCounters,
    logins: login::Logins,
}

impl FederationCoordinator {
    /// Creates a coordinator that knows the configured edges and holds no
    /// live link.
    #[must_use]
    pub fn new(
        config: CoordinatorConfig,
        peers: &[PeerIdentity],
        verifier: Arc<dyn ChannelKeyVerifier>,
        dummy: ChannelKeyVerifierRecord,
    ) -> Self {
        let peers = peers.iter().map(|peer| {
            let name = peer.server_name().into();
            (peer.server_id(), PeerState::new(Some(name)))
        });
        let peers = peers.collect();
        let scope = query::CursorScope {
            coordinator: config.server_id,
            network_id: config.network_id,
        };
        let queries = query::Queries::new(scope, config.query_cursor_key, config.process_nonce);
        let history = history::HistoryQueries::new(config.query_cursor_key, config.process_nonce);
        Self {
            config,
            keys: ChannelKeys { verifier, dummy },
            origins: OriginTable::new(),
            held_origins: BTreeMap::new(),
            retained: BTreeMap::new(),
            retention: retention::Retention::default(),
            peers,
            links: BTreeMap::new(),
            pending: None,
            gathered: gathered::Gathered::default(),
            awaits_turn: false,
            prefers_traffic: false,
            replay: None,
            history,
            backlog: VecDeque::new(),
            drain_cursor: None,
            queries,
            counters: CoordinatorCounters::default(),
            logins: login::Logins::default(),
        }
    }

    /// Returns what the coordinator has counted.
    #[must_use]
    pub fn counters(&self) -> CoordinatorCounters {
        CoordinatorCounters {
            live_cursors: u64::try_from(self.queries.live_cursors()).unwrap_or(u64::MAX),
            ..self.counters
        }
    }

    /// The six `STATS FEDERATION` values: configured, active, and
    /// quarantined peers, unacknowledged outbox objects and bytes, and
    /// replayed requests.
    #[must_use]
    pub fn federation_stats(&self) -> [u64; 6] {
        let count = |predicate: fn(&PeerState) -> bool| {
            let configured = self.peers.values().filter(|state| state.is_configured());
            let count = configured.filter(|state| predicate(state)).count();
            u64::try_from(count).unwrap_or(u64::MAX)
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
            count(|state| state.link() == PeerLink::Up),
            count(|state| state.quarantined),
            outbox_objects,
            outbox_bytes,
            self.counters.requests_replayed,
        ]
    }

    /// What the links to the edges do.
    pub(crate) fn links(&self) -> PeerLinks {
        let configured = self.peers.iter().filter(|(_, state)| state.is_configured());
        configured
            .map(|(peer, state)| (*peer, state.link()))
            .collect()
    }

    /// Reports whether a crypto job belongs to a federated request.
    #[must_use]
    pub fn owns_crypto_job(&self, job_id: crate::bridge::CryptoJobId) -> bool {
        self.peers
            .values()
            .any(|state| state.awaited_key() == Some(job_id))
    }

    /// Whether everything is done that an edge has begun. A stop waits for this.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.pending.is_none()
            && !intake::awaits_rows(self)
            && self
                .peers
                .values()
                .all(|state| state.awaited_key().is_none())
    }

    /// Takes in one of the link messages that have arrived together. What
    /// only changes rows is gathered for one batch, which [`Self::continue_work`]
    /// hands to the storage. The result is for the service of the encrypted chats.
    pub(crate) fn take_in(
        &mut self,
        context: &mut StateCoreContext,
        message: FederationInbound,
    ) -> Option<ClientCall> {
        let state = self.peers.get(&message.peer);
        if !state.is_some_and(PeerState::is_configured) {
            return None;
        }
        let is_traffic = match message.event {
            LinkEvent::Service(joined) => {
                return self.take_call(context, (message.link, message.peer), joined);
            }
            LinkEvent::Frame(_) | LinkEvent::Object { .. } => true,
            LinkEvent::Established { .. } | LinkEvent::Closed => false,
        };
        if !is_traffic || (self.backlog.is_empty() && self.has_room(context, &message)) {
            self.handle(context, message);
        } else {
            self.backlog.push_back(message);
        }
        None
    }

    /// Whether link traffic can be handled now. What has to see the gathered
    /// changes stored waits for the next batch.
    fn has_room(&mut self, context: &mut StateCoreContext, message: &FederationInbound) -> bool {
        if !self.gathered.takes(message.peer, &message.event) {
            gathered::store(self, context);
        }
        !self.holds_traffic(context)
    }

    fn handle(&mut self, context: &mut StateCoreContext, message: FederationInbound) {
        let FederationInbound {
            link,
            peer,
            event,
            charge,
        } = message;
        match event {
            LinkEvent::Established { session, handle } => {
                self.link_established(context, session, handle);
            }
            LinkEvent::Closed => {
                self.backlog.retain(|message| message.link != link);
                self.link_closed(context, link, peer);
            }
            LinkEvent::Frame(_) | LinkEvent::Object { .. } | LinkEvent::Service(_) => {
                self.handle_traffic(context, link, peer, event, charge);
            }
        }
    }

    /// The queues of all links.
    pub(crate) fn queues(&self) -> impl Iterator<Item = &LinkHandle> {
        let live = self.peers.values().filter_map(|state| state.live.as_ref());
        live.map(|live| &live.handle)
    }

    /// The links for which something waits until they have room. One that has it again by now is
    /// still among them, because nobody has gone on yet.
    pub(crate) fn links_without_room(&self) -> Vec<LinkHandle> {
        let is_serving = !intake::awaits_rows(self);
        let states = self.peers.values();
        let waiting = states.filter(|state| state.awaits_room() || is_serving && state.has_turn());
        let live = waiting.filter_map(|state| state.live.as_ref());
        live.map(|live| live.handle.clone()).collect()
    }

    /// Whether there is something to go on with when it is the turn of the links.
    pub(crate) const fn has_work(&self) -> bool {
        self.awaits_turn
    }

    /// Whether it is the turn of what the links bring next. Without it, they would wait until the
    /// longest work is done. What they have brought before comes first.
    pub(crate) fn takes_messages(&self) -> bool {
        let is_done = || self.backlog.is_empty() && !intake::has_request(self);
        !self.awaits_turn || self.prefers_traffic && is_done()
    }

    /// Goes on with all that had to wait. The first that needs a batch opens one, and the rest
    /// waits again. Long work that nobody asks for and the requests of the edges take turns.
    pub fn continue_work(&mut self, context: &mut StateCoreContext) {
        self.awaits_turn = false;
        self.send_waiting(context);
        if !self.prefers_traffic {
            self.continue_background(context);
        }
        self.resume_traffic(context);
        // The traffic can have ended the declarations of an edge, which is ready then.
        self.continue_background(context);
    }

    /// Goes on after a batch, unless others wait for their turn.
    fn continue_after_batch(&mut self, context: &mut StateCoreContext) {
        self.awaits_turn = context.others_wait();
        if !self.awaits_turn {
            self.continue_work(context);
        }
    }

    /// Sends the events and snapshots that have waited for room.
    fn send_waiting(&mut self, context: &mut StateCoreContext) {
        let peers: Vec<ServerId> = self.peers.keys().copied().collect();
        for peer in peers {
            outbox::continue_sending(self, context, peer);
            snapshot::continue_send(self, context, peer);
        }
    }

    /// Takes in a message that has arrived alone.
    #[cfg(test)]
    pub(crate) fn inbound(&mut self, context: &mut StateCoreContext, message: FederationInbound) {
        let call = self.take_in(context, message);
        assert!(call.is_none(), "nobody takes this call");
        self.continue_work(context);
    }

    /// Handles a frame or an object, unless the link has ended. A violation ends the link. It
    /// can also end meanwhile because nothing can be sent any more. A violation does not count
    /// then.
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
            LinkEvent::Established { .. } | LinkEvent::Service(_) | LinkEvent::Closed => return,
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
        let Some(state) = self.peers.get(&session.peer) else {
            return;
        };
        let is_replaced = state
            .incarnation
            .is_some_and(|last| last != session.peer_incarnation);
        // A new link can be reported before the end of the last one.
        if let Some(last) = state.live.as_ref().map(|live| live.link) {
            self.link_closed(context, last, session.peer);
        }
        if is_replaced {
            grace::end(self, session.peer);
        }
        let Some(state) = self.peers.get_mut(&session.peer) else {
            return;
        };
        // An edge that is being ended can come back afterwards.
        if state.quarantined || state.fence_pending || state.phase == PeerPhase::Expired {
            handle.close(LinkCloseReason::Refused);
            return;
        }
        state.live = Some(LiveLink {
            link: session.link,
            handle,
            incarnation: session.peer_incarnation,
        });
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
        outbox::sync_budget(self, context, session.peer);
    }

    fn link_closed(&mut self, context: &mut StateCoreContext, link: LinkId, peer: ServerId) {
        if !self.link_is_live(link, peer) {
            return;
        }
        self.links.remove(&link);
        if let Some(state) = self.peers.get_mut(&peer) {
            state.live = None;
            state.forget_requests(context);
            state.delivery = Delivery::Stopped;
            state.held_result = None;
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

    /// Ends a link for something that the relay does not put up with. A relay that stops can carry
    /// out nothing any more, and its peer has done nothing wrong.
    fn fail_link(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        violation: Violation,
    ) {
        if context.is_quiescing() {
            return self.end_link(context, link, peer, LinkCloseReason::Cancelled);
        }
        self.counters.violations = self.counters.violations.saturating_add(1);
        self.end_link(context, link, peer, LinkCloseReason::Violation(violation));
    }

    /// Ends a link and treats it as lost.
    fn end_link(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        reason: LinkCloseReason,
    ) {
        if let Some(live) = self
            .peers
            .get(&peer)
            .and_then(|state| state.live.as_ref())
            .filter(|live| live.link == link)
        {
            live.handle.close(reason);
        }
        self.link_closed(context, link, peer);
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
                outbox::acknowledged(self, peer, delivery_sequence, event_id)
            }
            FederationFrame::OriginReset {
                coordinator_server_id,
                server_incarnation,
            } => {
                self.require_self(coordinator_server_id)?;
                origin::reset(self, peer, server_incarnation)
            }
            FederationFrame::OriginEnd {
                coordinator_server_id,
                server_incarnation,
            } => {
                self.require_self(coordinator_server_id)?;
                origin::declarations_ended(self, peer, server_incarnation)
            }
            FederationFrame::OriginDel {
                coordinator_server_id,
                server_incarnation,
                origin_id,
                generation,
                next_operation_sequence,
            } => {
                self.require_self(coordinator_server_id)?;
                let key = OriginKey {
                    home_server_id: peer,
                    server_incarnation,
                    origin_id,
                };
                origin::delete(
                    self,
                    context,
                    link,
                    key,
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
                outbox::resume(self, context, link, peer, projection_generation, cursor)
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

    /// Hands the storage rows that belong to no change of the chat. The row of the edge
    /// `peer_row` goes with them as it is now.
    fn stage_rows(
        &mut self,
        context: &mut StateCoreContext,
        mut writes: Vec<RecordWrite>,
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
        let fanout = crate::state_core::fanout::FanoutRequest::empty();
        context
            .stage_durable_with_records(plan, fanout, None, writes)
            .map_err(|_| RuntimeError::LimitExceeded)?;
        self.pending = Some(pending);
        Ok(())
    }

    /// The row of an edge as it is now.
    fn peer_row(&self, peer: ServerId, revision: u64) -> Result<RecordWrite, RuntimeError> {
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
            server_incarnation: state
                .incarnation
                .map_or([0; 16], |incarnation| *incarnation.as_bytes()),
            recovery_epoch: [0; 16],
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
            quarantined: state.quarantined,
        })
    }

    fn peer_row_at(
        &self,
        peer: ServerId,
        revision: u64,
        cursor: Option<(u64, EventId)>,
    ) -> Result<RecordWrite, RuntimeError> {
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
        RecordWrite::put(TableId::FederationPeer, peer_key(peer)?, plaintext)
    }

    /// Goes on where the last run stopped. Its rows have been read back.
    pub fn startup(&mut self, context: &mut StateCoreContext) {
        startup::resume(self, context);
    }

    /// Reports whether a storage read belongs to the coordinator.
    #[must_use]
    pub fn owns_storage_read(&self, read_id: StorageReadId) -> bool {
        self.replay
            .as_ref()
            .is_some_and(|replay| replay.read == read_id)
            || outbox::owns_read(self, read_id)
            || self.history.owns(read_id)
    }

    /// Goes on with what the storage has read for the coordinator.
    pub fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: crate::bridge::StorageReadCompletionMessage,
    ) {
        if outbox::owns_read(self, message.read_id) {
            outbox::read_completed(self, context, message);
        } else if self.history.owns(message.read_id) {
            history::read_completed(self, context, message);
        } else {
            request::replay_completed(self, context, message);
        }
        intake::drain_queued(self, context);
    }

    /// Goes on with the request that has waited for this crypto job.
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
            || snapshot::timer_fired(self, context, entry)
            || self.queries.timer_fired(context, entry)
    }

    fn settle_request(&mut self, context: &mut StateCoreContext, pending: PendingCommit) {
        let PendingCommit::Request {
            peer,
            link,
            key,
            request_object_id,
            result,
            descriptor,
            received,
            query,
            opened,
            ..
        } = pending
        else {
            return;
        };
        let request_id = descriptor.request_id;
        retention::deleted(self, context, &received);
        if self.origins.commit_request(key, request_id).is_err() {
            self.fail_link(context, link, peer, Violation::Origin);
            return;
        }
        self.retained.insert(
            key,
            RetainedRequest {
                request_id,
                request_object_id: *request_object_id.as_bytes(),
            },
        );
        self.counters.requests_committed = self.counters.requests_committed.saturating_add(1);
        if let Some(user) = opened {
            origin::session_opened(self, key.origin, user);
        }
        results::send(self, context, (link, peer), descriptor, result);
        // The reservation of a page goes after the page.
        drop(query);
    }

    fn publish_origin_ready(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
        link: LinkId,
    ) {
        context.resume_federation_peer(peer);
        let Some(incarnation) = self.peers.get(&peer).and_then(|state| state.incarnation) else {
            return;
        };
        let ready = FederationFrame::OriginReady {
            edge_server_id: peer,
            server_incarnation: incarnation,
        };
        if self.send_frame(context, link, peer, &ready)
            && let Some(live) = self.peers.get(&peer).and_then(|state| state.live.as_ref())
        {
            live.handle.mark_up();
        }
    }

    /// Finishes a batch that is stored. Its events leave first, and then the answer to the request
    /// that it belongs to.
    pub fn batch_applied(&mut self, context: &mut StateCoreContext) {
        let pending = self.pending.take();
        let events = context.take_outbound_events();
        outbox::deliver(self, context, events);
        if let Some(pending) = pending {
            self.prefers_traffic = pending.is_background();
            self.settle(context, pending);
        }
        outbox::sync_budgets(self, context);
        self.continue_after_batch(context);
    }

    fn settle(&mut self, context: &mut StateCoreContext, pending: PendingCommit) {
        match pending {
            PendingCommit::History(prepared) => history::committed(self, context, *prepared),
            PendingCommit::Gathered(batch) => gathered::committed(self, context, batch),
            PendingCommit::Request { .. } => self.settle_request(context, pending),
            PendingCommit::OriginExpired {
                peer,
                link,
                descriptor,
                result,
                fence,
                ..
            } => {
                fence.commit(self, context);
                results::send(self, context, (link, peer), descriptor, result);
            }
            PendingCommit::OriginReady { peer, link } => {
                self.publish_origin_ready(context, peer, link)
            }
            PendingCommit::EdgeFenced { peer, generation } => {
                ending::fence_committed(self, context, peer, generation);
            }
            PendingCommit::Ended(ended) => ending::committed(self, context, ended),
            PendingCommit::EdgeEnded { peer } => ending::edge_ended(self, peer),
            PendingCommit::Swept(swept) => retention::committed(self, context, swept),
            PendingCommit::SnapshotReady { peer } => snapshot::ready_committed(self, context, peer),
            PendingCommit::OutboxRequired { peer } => {
                if let Some(state) = self.peers.get_mut(&peer) {
                    state.outbox.dirty = false;
                }
            }
            PendingCommit::Quarantine(change) => quarantine::committed(self, context, change),
            PendingCommit::SnapshotRows { peer } => snapshot::stored(self, context, peer),
            PendingCommit::OldRows { .. } => {}
        }
    }

    /// Goes on with the link traffic that waited for a batch or for storage.
    pub(crate) fn resume_traffic(&mut self, context: &mut StateCoreContext) {
        intake::drain_queued(self, context);
        self.drain_backlog(context);
    }

    /// Goes on with the work that nobody asks for again, one batch at a time.
    /// What an edge waits for goes first.
    fn continue_background(&mut self, context: &mut StateCoreContext) {
        gathered::store(self, context);
        let steps: [fn(&mut Self, &mut StateCoreContext, ServerId); 5] = [
            ending::continue_fence,
            origin::continue_ready,
            outbox::store_requirement,
            snapshot::continue_write,
            ending::continue_ending,
        ];
        let peers: Vec<ServerId> = self.peers.keys().copied().collect();
        for step in steps {
            for peer in &peers {
                if self.holds_traffic(context) {
                    return;
                }
                step(self, context, *peer);
            }
        }
        retention::continue_sweep(self, context);
    }

    /// Whether a batch is open, the coordinator's own or that of somebody else. What the links
    /// bring waits then, because it may need a batch as well.
    fn holds_traffic(&self, context: &StateCoreContext) -> bool {
        self.pending.is_some() || context.is_storing()
    }

    /// The storage has refused a batch. If an edge waits for it and cannot be told, its link
    /// ends, and the edge asks again over the next one.
    pub fn batch_rejected(&mut self, context: &mut StateCoreContext) {
        self.reject_pending_batch(context);
        self.resume_traffic(context);
    }

    fn reject_pending_batch(&mut self, context: &mut StateCoreContext) {
        match self.pending.take() {
            Some(PendingCommit::History(prepared)) => history::rejected(self, context, *prepared),
            Some(PendingCommit::Ended(ended)) => ending::rejected(self, &ended),
            Some(PendingCommit::OldRows { edge }) => idle::rejected(self, edge),
            Some(pending @ PendingCommit::Request { .. }) => {
                self.reject_request_batch(context, pending);
            }
            Some(PendingCommit::Gathered(batch)) => gathered::rejected(self, context, &batch),
            Some(
                PendingCommit::OriginReady { peer, link }
                | PendingCommit::OriginExpired { peer, link, .. },
            ) => self.retire_link(context, link, peer),
            Some(PendingCommit::SnapshotRows { peer } | PendingCommit::SnapshotReady { peer }) => {
                snapshot::rejected(self, context, peer);
            }
            Some(PendingCommit::Quarantine(change)) => quarantine::rejected(change),
            _ => {}
        }
    }

    /// Answers a request whose batch the storage has refused. It may have no room for the change.
    /// The edge is told so, because the link serves other clients as well.
    fn reject_request_batch(&mut self, context: &mut StateCoreContext, pending: PendingCommit) {
        let PendingCommit::Request {
            peer,
            link,
            key,
            request_object_id,
            result,
            descriptor,
            charge,
            query,
            change,
            ..
        } = pending
        else {
            return;
        };
        // The reservation of a page goes after the page.
        drop(result);
        if let Some(receipt) = query {
            self.queries.reject_page(receipt, context.now());
        }
        let Some(header) = change else {
            self.retire_link(context, link, peer);
            return;
        };
        let request = FreshRequest {
            key,
            header: *header,
            descriptor,
            request_object_id,
            mutation: MutationContext::default(),
            charge,
        };
        let error = DomainError::ServerBusy;
        if request::finish_failed(self, context, link, peer, request, error).is_err() {
            self.retire_link(context, link, peer);
        }
    }

    /// Takes in the link traffic that has waited, in the order of its
    /// arrival, until the next batch is full.
    fn drain_backlog(&mut self, context: &mut StateCoreContext) {
        if self.backlog.is_empty() {
            return;
        }
        while let Some(message) = self.backlog.pop_front() {
            if !self.has_room(context, &message) {
                self.backlog.push_front(message);
                break;
            }
            self.handle(context, message);
        }
        gathered::store(self, context);
    }

    /// Ends a link because the storage has not even taken an answer. The edge asks again over the
    /// next one. An answer that is not stored would not do: the edge would go on with the next
    /// number, for which this relay does not wait yet.
    fn retire_link(&mut self, context: &mut StateCoreContext, link: LinkId, peer: ServerId) {
        if self.link_is_live(link, peer) {
            self.fail_link(context, link, peer, Violation::Ceiling);
        }
    }

    /// Queues a frame for the link. Returns whether the link still runs.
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

    /// Ends a link over which something could not be sent, or notes that it has ended.
    fn send_failed(
        &mut self,
        context: &mut StateCoreContext,
        link: LinkId,
        peer: ServerId,
        failure: SendFailure,
    ) {
        match failure {
            SendFailure::Violation(violation) => self.fail_link(context, link, peer, violation),
            SendFailure::Closed => self.link_closed(context, link, peer),
        }
    }
}

/// Why something could not be sent over a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SendFailure {
    /// The link has to end for this.
    Violation(Violation),
    /// The link has ended already.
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
