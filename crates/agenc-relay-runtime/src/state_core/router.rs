//! What the state owner asks for everything that it does not decide itself. The relay's own router
//! is in `registration.rs`.

use agenc_relay_client_wire::{MessageParseError, ParsedMessage};
use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_storage::StorageError;
use agenc_relay_types::{ServerId, UserId};
use tokio::sync::oneshot;

use super::admin::{AdminCoreFailure, AdminCoreResult, PeerLinks};
use super::{StagedOrigin, StateCoreContext};
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{CryptoCompletionMessage, StorageReadCompletionMessage};
use crate::connection::reader::ClientLinePermit;
use crate::connection::{ConnectionGeneration, ServiceRequest};
use crate::conversations::CONVERSATION_FIGURES;
use crate::federation::FederationInbound;
use crate::federation::link::LinkHandle;
use crate::observe::metrics::ResultClass;
use crate::runtime_config::RuntimeConfigSnapshot;
use crate::state_core::inbox::{CloseReason, MaintenanceEvent};
use crate::state_core::timers::TimerEntry;

/// What a router asks the loop to do after handling one line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteOutcome {
    /// Keep serving the connection.
    Continue,
    /// Close the connection for the given reason.
    Close(CloseReason),
}

/// How a line of a client counts for the figures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LineKind {
    Command,
    /// A command that is a step of a login.
    Login,
    /// The end of a connection is no command.
    End,
}

/// What stays of a client's line until it is answered: how it counts for the figures, and its
/// place among the lines that the reader of its connection may have taken.
#[must_use = "a command observation must be completed or transferred to pending work"]
pub struct CommandObservation {
    kind: LineKind,
    _place: Option<ClientLinePermit>,
}

impl CommandObservation {
    pub(crate) fn of(message: &ParsedMessage, place: Option<ClientLinePermit>) -> Self {
        let kind = if message.fault() == Some(MessageParseError::EndOfStream) {
            LineKind::End
        } else if message.command() == "AUTHENTICATE" {
            LineKind::Login
        } else {
            LineKind::Command
        };
        Self {
            kind,
            _place: place,
        }
    }

    /// Some command.
    #[cfg(test)]
    pub(super) const fn command() -> Self {
        Self {
            kind: LineKind::Command,
            _place: None,
        }
    }
}

/// What the loop of the state owner asks for. It never looks into a command itself.
///
/// Most methods do nothing if they are left out, so a router has only those that it needs.
pub trait CommandRouter: Send {
    /// The relay starts. What the last run has left is taken up here.
    fn startup(&mut self, _context: &mut StateCoreContext) {}

    /// A client has sent a line.
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome;

    /// A connection has been let in.
    fn connection_opened(
        &mut self,
        _context: &mut StateCoreContext,
        _generation: ConnectionGeneration,
    ) {
    }

    /// Whether lines of a client are still being carried out. If it has left, its connection is
    /// removed after them.
    fn has_lines_of(&self, _context: &StateCoreContext, _generation: ConnectionGeneration) -> bool {
        false
    }

    /// A connection has ended and is removed.
    fn connection_closed(
        &mut self,
        _context: &mut StateCoreContext,
        _generation: ConnectionGeneration,
        _reason: CloseReason,
    ) {
    }

    /// A crypto thread has finished a job. The loop only calls this with no batch pending, so the
    /// router may stage a plan.
    fn crypto_completed(
        &mut self,
        _context: &mut StateCoreContext,
        _message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
    }

    /// Storage has read some rows. The loop only calls this with no batch pending, so the router may
    /// stage a plan.
    fn storage_read_completed(
        &mut self,
        _context: &mut StateCoreContext,
        _message: StorageReadCompletionMessage,
    ) {
    }

    /// A timer became due.
    fn timer_fired(&mut self, _context: &mut StateCoreContext, _entry: TimerEntry) {}

    /// Storage has refused the batch, and nothing has changed.
    fn batch_rejected(
        &mut self,
        _context: &mut StateCoreContext,
        _origin: Option<StagedOrigin>,
        _error: StorageError,
    ) {
    }

    /// The plan of a batch is stored and visible.
    fn batch_applied(&mut self, _context: &mut StateCoreContext) {}

    /// Storage is free for the next batch: the last one is applied or
    /// rejected, or an administrative change is done. Whoever was refused
    /// with [`Busy`](super::StageRefused::Busy) can try again.
    fn batch_settled(&mut self, _context: &mut StateCoreContext) {}

    /// A client sends a request for the encrypted chats. The answer goes to its
    /// sink and carries the number of the request. The next request of this
    /// client comes only once that answer is written. The loop only calls this
    /// with no batch pending, so the router may stage a plan.
    fn requested(&mut self, _context: &mut StateCoreContext, _request: ServiceRequest) {}

    /// Whether [`Self::work`] has something to do now.
    fn has_work(&self, _context: &StateCoreContext) -> bool {
        false
    }

    /// Does a piece of the work that is not a line of a client. The loop only
    /// calls this with no batch pending, so the router may stage a plan. This
    /// and the requests on one side and the lines of the clients on the other
    /// take turns.
    fn work(&mut self, _context: &mut StateCoreContext) {}

    /// Takes over what another configuration changes for the router.
    fn config_reloaded(
        &mut self,
        _context: &mut StateCoreContext,
        _snapshot: &RuntimeConfigSnapshot,
    ) {
    }

    /// Whether the router has finished all work that it has begun. A stop waits for this.
    fn is_settled(&self) -> bool {
        true
    }

    /// The relay stops and changes nothing any more, so nobody needs the work that a change waits
    /// for. The loop only calls this with no batch pending.
    fn give_up_changes(&mut self, _context: &mut StateCoreContext) {}

    /// Maintenance is due.
    fn maintenance(&mut self, _context: &mut StateCoreContext, _event: MaintenanceEvent) {}

    /// A link has begun, has brought something or has ended. The loop only calls this with no batch
    /// pending, so the router may stage a plan.
    fn federation_inbound(&mut self, _context: &mut StateCoreContext, _message: FederationInbound) {
    }

    /// What an edge knows of the network. No other relay has a copy.
    fn edge_replica(&self) -> Option<&EdgeReplica> {
        None
    }

    /// Whether something waits for the turn of the links: what they have
    /// brought, or other work for them. The loop then calls
    /// [`Self::continue_federation`].
    fn has_federation_work(&self) -> bool {
        false
    }

    /// Whether the loop may take the next messages of the links before that.
    fn takes_link_messages(&self) -> bool {
        !self.has_federation_work()
    }

    /// The links with something to send that waits until they have room. The
    /// loop calls [`Self::continue_federation`] when one of them has it.
    fn links_without_room(&self) -> Vec<LinkHandle> {
        Vec::new()
    }

    /// The link messages that had arrived together are handed over. The
    /// router can store what they have in common in one batch, unless the
    /// last of them opened one.
    fn continue_federation(&mut self, _context: &mut StateCoreContext) {}

    /// Whether there is something to do that nobody waits for. The loop calls
    /// [`Self::continue_idle_work`] when it has nothing else to do.
    fn has_idle_work(&self) -> bool {
        false
    }

    /// Does a part of the work that nobody waits for, at most one batch.
    fn continue_idle_work(&mut self, _context: &mut StateCoreContext) {}

    /// The figures of `STATS FEDERATION`. They are zero where the relay has no links.
    fn federation_stats(&self) -> Option<[u64; 6]> {
        None
    }

    /// How many bytes wait for the links, and how many may wait.
    fn link_queue_bytes(&self) -> [u64; 2] {
        [0; 2]
    }

    /// The figures of `STATS CONVERSATIONS`. They are zero where the relay does not keep the
    /// conversations.
    fn conversation_stats(&self, _context: &StateCoreContext) -> [u64; CONVERSATION_FIGURES] {
        [0; CONVERSATION_FIGURES]
    }

    /// Locks a relay out, or lets it in again. Only a coordinator can. The answer comes when this
    /// is stored.
    fn set_quarantine(
        &mut self,
        _context: &mut StateCoreContext,
        _server: ServerId,
        _is_locked_out: bool,
        reply: oneshot::Sender<AdminCoreResult>,
    ) {
        let _sent = reply.send(Err(AdminCoreFailure::InvalidTarget));
    }

    /// What the links to the other relays do.
    fn peer_links(&self) -> PeerLinks {
        PeerLinks::new()
    }

    /// An operator ends the session of a user who is connected to an edge.
    /// `false` if there is none.
    fn end_user_of_edge(&mut self, _context: &mut StateCoreContext, _user: UserId) -> bool {
        false
    }
}

impl StateCoreContext {
    pub(crate) fn complete_command_observation(
        &self,
        observation: CommandObservation,
        result: ResultClass,
    ) {
        let Some(observer) = &self.observer else {
            return;
        };
        if observation.kind != LineKind::End {
            observer.command_handled(result);
        }
        let is_refused = !matches!(result, ResultClass::Ok | ResultClass::Closed);
        if observation.kind == LineKind::Login && is_refused {
            observer.login_rejected();
        }
    }
}
