//! The edge role of the federation profile.
//!
//! An edge owns client connections and a read-only replica of the
//! coordinator's projection for this server. Every global mutation or query
//! becomes a `FederationRequest`; the coordinator's events drive the
//! replica and the client-visible lines. The registration router hosts one
//! instance and forwards the seams that differ from a coordinator: session
//! open and close, registered commands, and connection origins.
//!
//! An edge stores its replica and nothing about its connections, because
//! none of them outlives the process. After a restart it declares none, and
//! the coordinator ends what they had.

mod answer;
mod arrivals;
mod calls;
mod command;
mod commit;
mod echo;
mod events;
mod history;
mod indexed;
mod link_loss;
mod ordinary_batch;
mod origin;
mod outgoing;
mod render;
mod request;
mod rows;
mod sending;
mod startup;
mod sync;
#[cfg(test)]
#[path = "tests/harness.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::{start_node, talk};

use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_federation_wire::FederationFrame;
use agenc_relay_types::{
    EventId, NetworkId, RecoveryEpoch, RequestId, ServerId, ServerIncarnation, UserId,
};

use crate::RuntimeError;
use crate::connection::ConnectionGeneration;
use crate::federation::link::LinkHandle;
use crate::federation::{
    FederationInbound, IngressCharge, LinkCloseReason, LinkEvent, LinkId, LinkSession,
    ObjectCarrier, PeerIdentity, Violation,
};
use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::state_core::{PeerLink, PeerLinks, StateCoreContext};
use crate::sync::Arc;

pub(crate) use command::{Question, Routed, is_answered_here};
use commit::PendingCommit;
pub use request::{EdgeAnswer, EdgeCompletion};
pub use startup::{EdgeRestoreCause, EdgeRestoreRefusal, EdgeRestoreStep};

/// The fixed edge identity and its coordinator.
pub struct EdgeConfig {
    /// The permanent network identity.
    pub network_id: NetworkId,
    /// This edge's Server ID.
    pub server_id: ServerId,
    /// The local server name used as the prefix of rendered lines.
    pub server_name: String,
    /// The incarnation of this edge's database. Only a restore from a backup changes it.
    pub incarnation: ServerIncarnation,
    /// The configured coordinator.
    pub coordinator: PeerIdentity,
}

/// The database of the coordinator. Another one takes its place when the coordinator is restored
/// from a backup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoordinatorDatabase {
    incarnation: ServerIncarnation,
    recovery_epoch: RecoveryEpoch,
}

/// One authenticated live link to the coordinator.
struct LiveLink {
    link: LinkId,
    handle: LinkHandle,
    coordinator: CoordinatorDatabase,
}

/// Where the link is in the synchronization protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// No authenticated link.
    Down,
    /// Every connection is being declared. The coordinator says when it is ready.
    Origins,
    /// FRESUME sent, answer pending.
    Resuming,
    /// A snapshot is being received or installed.
    Snapshot,
    /// Events flow and requests are accepted.
    Active,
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
    config: EdgeConfig,
    live: Option<LiveLink>,
    /// The newest link that was established.
    last_link: Option<LinkId>,
    phase: Phase,
    /// What the events of an open batch changed can be taken back.
    replica: EdgeReplica,
    /// The generation of the last snapshot. If that was never active, there may still be rows of it.
    last_generation: u64,
    /// Whether rows of earlier projection generations may be left.
    has_old_rows: bool,
    cursor: Option<(u64, EventId)>,
    /// What the replica is a copy of. Nothing before the first snapshot, and after one that could
    /// not be stored.
    installed: Option<CoordinatorDatabase>,
    origins: indexed::Indexed<ConnectionGeneration, origin::ConnectionOrigin>,
    /// What clients ask for their encrypted conversations.
    calls: calls::Calls,
    pending: indexed::Indexed<RequestId, request::PendingRequest>,
    outgoing: outgoing::Outgoing,
    history: history::HistoryRequests,
    commit: Option<PendingCommit>,
    arrivals: arrivals::Arrivals,
    snapshot: Option<sync::SnapshotInstall>,
    /// Shutdown has begun: a snapshot install no longer holds the drain
    /// safe point unless one of its own commits is in flight.
    stopping: bool,
    counters: EdgeCounters,
    readiness: Option<Arc<ReadinessGate>>,
}

impl EdgeFederation {
    /// Creates an edge with no link and an empty replica at the first
    /// projection generation, matching a coordinator that never snapshotted.
    #[must_use]
    pub fn new(config: EdgeConfig) -> Self {
        let mut replica = EdgeReplica::new(config.server_id);
        let _installed = replica.install(1, Vec::new());
        Self {
            config,
            live: None,
            last_link: None,
            phase: Phase::Down,
            last_generation: replica.projection_generation(),
            replica,
            has_old_rows: false,
            cursor: None,
            installed: None,
            origins: indexed::Indexed::default(),
            calls: calls::Calls::default(),
            pending: indexed::Indexed::default(),
            outgoing: outgoing::Outgoing::default(),
            history: history::HistoryRequests::default(),
            commit: None,
            arrivals: arrivals::Arrivals::default(),
            snapshot: None,
            stopping: false,
            counters: EdgeCounters::default(),
            readiness: None,
        }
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

    /// What the link to the coordinator does.
    pub(crate) fn links(&self) -> PeerLinks {
        let link = if self.network_available() {
            PeerLink::Up
        } else {
            PeerLink::Down
        };
        PeerLinks::from([(self.config.coordinator.server_id(), link)])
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

    /// Lets a router test install the projections a coordinator would send.
    #[cfg(test)]
    pub(crate) fn replica_mut(&mut self) -> &mut EdgeReplica {
        &mut self.replica
    }

    /// Gives the edge of a router test a link that works.
    #[cfg(test)]
    pub(crate) fn go_up_for_test(&mut self, session: LinkSession, handle: LinkHandle) {
        self.link_established(session, handle);
        self.phase = Phase::Active;
    }

    /// Takes one message of the link. What needs a batch waits for
    /// `continue_work`, so that messages that have arrived together
    /// share one. Completions are returned to the router.
    pub fn take_in(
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
                self.link_established(session, handle);
                Vec::new()
            }
            LinkEvent::Closed => {
                self.link_closed(link);
                link_loss::answer_waiting(self)
            }
            LinkEvent::Frame(frame) if self.link_is(link) => {
                let outcome = self.handle_frame(context, frame);
                self.settle(link, outcome)
            }
            LinkEvent::Object { carrier, object } if self.link_is(link) => {
                let outcome = self.handle_object(context, carrier, object, charge);
                self.settle(link, outcome)
            }
            LinkEvent::Service(joined) if self.link_is(link) => {
                let outcome = self.take_service_object(joined);
                self.settle(link, outcome)
            }
            LinkEvent::Frame(_) | LinkEvent::Object { .. } | LinkEvent::Service(_) => Vec::new(),
        }
    }

    /// Applies a handler's outcome: sends what waited for room on the link, or
    /// fails the link on a violation. A handler may retire the link itself
    /// when a write finds the link task gone; a failure after that is moot.
    fn settle(
        &mut self,
        link: LinkId,
        outcome: Result<Vec<EdgeCompletion>, Violation>,
    ) -> Vec<EdgeCompletion> {
        match outcome {
            Ok(completions) => {
                outgoing::continue_sending(self);
                completions
            }
            Err(violation) => {
                if self.link_is(link) {
                    self.fail_link(violation);
                }
                Vec::new()
            }
        }
    }

    /// The queue of the link.
    pub(crate) fn queue(&self) -> Option<&LinkHandle> {
        self.live.as_ref().map(|live| &live.handle)
    }

    /// The link, if something waits until it has room.
    pub(crate) fn link_without_room(&self) -> Option<LinkHandle> {
        let live = self.live.as_ref()?;
        (!self.outgoing.is_empty()).then(|| live.handle.clone())
    }

    /// The link in use.
    fn link(&self) -> Option<LinkId> {
        self.live.as_ref().map(|live| live.link)
    }

    fn link_is(&self, link: LinkId) -> bool {
        self.link() == Some(link)
    }

    fn link_established(&mut self, session: LinkSession, handle: LinkHandle) {
        if self.last_link.is_some_and(|last| session.link <= last) {
            return;
        }
        self.last_link = Some(session.link);
        self.live = Some(LiveLink {
            link: session.link,
            handle,
            coordinator: CoordinatorDatabase {
                incarnation: session.peer_incarnation,
                recovery_epoch: session.peer_recovery_epoch,
            },
        });
        self.phase = Phase::Origins;
        self.note_phase();
        self.begin_link_sync();
    }

    // A replacement transport must not synchronize against the tentative
    // projection or start another checkpoint ahead of its receipt.
    fn begin_link_sync(&mut self) {
        if matches!(self.commit, Some(PendingCommit::OrdinaryBatch(_))) {
            return;
        }
        sync::begin(self);
    }

    fn link_closed(&mut self, link: LinkId) {
        if !self.link_is(link) {
            return;
        }
        self.live = None;
        self.phase = Phase::Down;
        self.note_phase();
        if sync::pending_generation(self).is_none() {
            self.snapshot = None;
        }
        self.arrivals.clear();
        self.outgoing = outgoing::Outgoing::default();
        for pending in self.pending.values_mut() {
            pending.sent = false;
        }
    }

    /// Asks for a new copy over the next link if an event did not fit this one. The coordinator
    /// would send the event again over each link. The new copy has what the event changes.
    fn doubt_copy(&mut self, violation: Violation) -> Violation {
        if matches!(violation, Violation::Codec | Violation::Consistency) {
            self.installed = None;
        }
        violation
    }

    /// Ends the link for something that the relay does not put up with. The dial owner makes a new
    /// one.
    fn fail_link(&mut self, violation: Violation) {
        self.counters.violations = self.counters.violations.saturating_add(1);
        if let Some(live) = self.live.as_ref() {
            live.handle.close(LinkCloseReason::Violation(violation));
            let link = live.link;
            self.link_closed(link);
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
                sync::origin_ready(self, server_incarnation)?;
                // Notices may have been lost while there was no link.
                Ok(vec![calls::all_changed()])
            }
            FederationFrame::OriginAck {
                edge_server_id,
                server_incarnation,
                origin_id,
                generation,
                object_id,
            } => {
                self.require_self(edge_server_id)?;
                origin::acknowledged(self, server_incarnation, origin_id, generation, object_id)
            }
            FederationFrame::ResumeOk {
                edge_server_id,
                projection_generation,
                next_delivery_sequence,
            } => {
                self.require_self(edge_server_id)?;
                sync::resume_ok(self, projection_generation, next_delivery_sequence)?;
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
            } => {
                self.require_self(edge_server_id)?;
                sync::snapshot_end(self, snapshot_token)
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
        match carrier {
            ObjectCarrier::Result(descriptor) => {
                let result = arrivals::ReceivedResult::new(descriptor, object, charge);
                arrivals::receive_result(self, context, result)
            }
            ObjectCarrier::Event(descriptor) => {
                let received = events::receive(self, descriptor, &object, charge);
                received.map_err(|violation| self.doubt_copy(violation))?;
                Ok(Vec::new())
            }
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

    /// A client has connected.
    pub fn connection_opened(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        origin::opened(self, context, generation);
    }

    /// The connection of a client has ended, and `last_words` says why.
    pub fn connection_closed(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        last_words: &str,
    ) {
        self.calls.forget(generation);
        origin::closed(self, context, generation, last_words);
    }

    /// Asks the coordinator about one message of a client's login. Returns `false` if it cannot be
    /// asked now.
    pub(crate) fn send_login(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        attempt: u8,
        question: crate::accounts::Question,
    ) -> bool {
        self.network_available()
            && request::send_login(self, context, generation, attempt, question).is_ok()
    }

    /// Requests a session for a connection that completed local registration; `logged_in` says
    /// whether the coordinator has accepted its login. Returns whether the request was accepted
    /// for sending.
    pub fn open_session(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        event_generation: u64,
        nickname: &str,
        realname: &str,
        logged_in: bool,
    ) -> bool {
        self.network_available()
            && request::send_session_open(
                self,
                context,
                generation,
                event_generation,
                nickname,
                realname,
                logged_in,
            )
            .is_ok()
    }

    /// The router has bound the session that the coordinator assigned.
    pub fn session_bound(&mut self, generation: ConnectionGeneration) {
        origin::registered(self, generation);
    }

    /// Marks the edge as stopping and abandons the snapshot install stages
    /// that wait on the coordinator. StateCore calls this only with no
    /// storage work in flight, so nothing staged is cut short.
    pub(crate) fn begin_shutdown(&mut self) {
        self.stopping = true;
        sync::abandon_for_shutdown(self);
    }
}
