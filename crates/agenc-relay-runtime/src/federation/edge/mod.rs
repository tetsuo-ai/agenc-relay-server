//! The edge's side of the link to the coordinator.
//!
//! An edge has clients, and a copy of what they can see. Only the events of the coordinator change
//! this copy, and they bring the clients their lines. What a client asks for becomes a request to
//! the coordinator. The router that registers the clients has one [`EdgeFederation`] and calls it
//! wherever an edge does something else than a coordinator.
//!
//! An edge stores its copy and nothing about its connections, because none of them outlives the
//! process. After a restart it declares none, and the coordinator ends the sessions that they had.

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
pub(crate) use tests::{Client, start_node, talk};

use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_federation_wire::FederationFrame;
use agenc_relay_types::{
    AccountLabel, DisplayName, EventId, NetworkId, Nickname, RecoveryEpoch, RequestId, ServerId,
    ServerIncarnation, UserId,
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

/// Who the edge is, and who its coordinator.
pub struct EdgeConfig {
    /// The permanent network identity.
    pub network_id: NetworkId,
    /// The ID of this edge.
    pub server_id: ServerId,
    /// The name of this edge, with which its lines to the coordinator begin.
    pub server_name: String,
    /// The incarnation of this edge's database. Only a restore from a backup changes it.
    pub incarnation: ServerIncarnation,
    /// The coordinator from the configuration.
    pub coordinator: PeerIdentity,
}

/// The database of the coordinator. Another one takes its place when the coordinator is restored
/// from a backup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoordinatorDatabase {
    incarnation: ServerIncarnation,
    recovery_epoch: RecoveryEpoch,
}

/// The link in use.
struct LiveLink {
    link: LinkId,
    handle: LinkHandle,
    coordinator: CoordinatorDatabase,
}

/// How far the edge has come with its link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// There is no link.
    Down,
    /// The edge has said how far its copy goes, and waits for the answer.
    Resuming,
    /// A snapshot is being received or stored.
    Snapshot,
    /// The edge declares its connections. The coordinator says when it has them all.
    Origins,
    /// Requests and events go over the link.
    Active,
}

/// The state of the edge's side of the link.
pub struct EdgeFederation {
    config: EdgeConfig,
    live: Option<LiveLink>,
    phase: Phase,
    /// The copy. What the events of an open batch have changed in it can be taken back.
    replica: EdgeReplica,
    /// The generation of the last snapshot. If that was never active, there may still be rows of it.
    last_generation: u64,
    /// Whether there may be rows of earlier copies.
    has_old_rows: bool,
    /// The number and the ID of the last event in the copy.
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
    /// How many answers of the coordinator there were since the start.
    results_applied: u64,
    readiness: Option<Arc<ReadinessGate>>,
}

impl EdgeFederation {
    /// An edge without a link and without a copy.
    #[must_use]
    pub fn new(config: EdgeConfig) -> Self {
        Self {
            live: None,
            phase: Phase::Down,
            replica: EdgeReplica::new(config.server_id),
            last_generation: 0,
            config,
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
            results_applied: 0,
            readiness: None,
        }
    }

    /// Lets the edge say whether the relay is ready: only while its link works.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Arc<ReadinessGate>) -> Self {
        self.readiness = Some(readiness);
        self
    }

    /// The figures of `STATS FEDERATION`. An edge has one coordinator and never locks it out. It
    /// does not count the bytes of its waiting requests.
    #[must_use]
    pub fn federation_stats(&self) -> [u64; 6] {
        [
            1,
            u64::from(self.network_available()),
            0,
            u64::try_from(self.pending.len()).unwrap_or(u64::MAX),
            0,
            self.results_applied,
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

    fn enter(&mut self, phase: Phase) {
        self.phase = phase;
        let Some(readiness) = &self.readiness else {
            return;
        };
        if self.network_available() {
            readiness.mark(ReadinessStage::Federation);
        } else {
            readiness.clear(ReadinessStage::Federation);
        }
    }

    /// Whether the coordinator can be asked now.
    #[must_use]
    pub fn network_available(&self) -> bool {
        self.phase == Phase::Active && self.live.is_some()
    }

    /// Whether everything is applied that the edge has given to storage. A stop waits for this, and
    /// for nothing that the coordinator has yet to send.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.commit.is_none()
    }

    /// The copy of what the clients of this edge can see.
    #[must_use]
    pub const fn replica(&self) -> &EdgeReplica {
        &self.replica
    }

    /// What the line `900` says to a client that is logged in.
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
                .map_or("*", AccountLabel::as_str)
                .to_owned(),
        })
    }

    /// Lets a test of the router fill the copy.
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
            event,
            charge,
            ..
        } = message;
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

    /// Goes on after a message of the link: sends what has waited for room, or ends the link for a
    /// violation. The link can have ended by itself meanwhile.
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

    /// Where the lines and calls for the coordinator go.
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
        self.live = Some(LiveLink {
            link: session.link,
            handle,
            coordinator: CoordinatorDatabase {
                incarnation: session.peer_incarnation,
                recovery_epoch: session.peer_recovery_epoch,
            },
        });
        sync::begin(self);
    }

    fn link_closed(&mut self, link: LinkId) {
        if !self.link_is(link) {
            return;
        }
        self.live = None;
        self.enter(Phase::Down);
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
        let is_wrong = matches!(
            violation,
            Violation::Misaddressed | Violation::Codec | Violation::Consistency
        );
        if is_wrong {
            self.installed = None;
        }
        violation
    }

    /// Ends the link for something that the relay does not put up with. The dial owner makes a new
    /// one.
    fn fail_link(&mut self, violation: Violation) {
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
                self.require_incarnation(server_incarnation)?;
                sync::origin_ready(self)?;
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
                self.require_incarnation(server_incarnation)?;
                origin::acknowledged(self, origin_id, generation, object_id)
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

    fn require_incarnation(&self, incarnation: ServerIncarnation) -> Result<(), Violation> {
        if incarnation == self.config.incarnation {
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

    /// Asks the coordinator for the session of a client that has named itself. `logged_in` says
    /// whether the coordinator has accepted its login. Returns `false` if it cannot be asked now.
    pub fn open_session(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        event_generation: u64,
        nickname: Nickname,
        realname: DisplayName,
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
}
