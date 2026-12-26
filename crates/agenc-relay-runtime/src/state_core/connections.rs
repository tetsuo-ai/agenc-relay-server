//! Connections: how they are let in, what their lines cost, and how they end.

use agenc_relay_client_wire::{ParsedMessage, WireMessage};
use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_domain::{ApplyReceipt, DomainEvent};
use agenc_relay_types::UserId;

use super::exit::{CorruptionCause, StateCoreExit};
use super::router::{CommandObservation, RouteOutcome};
use super::{StateCore, StateCoreContext};
use crate::RuntimeError;
use crate::admission::{OverloadClass, has_evicted_enough, sort_for_eviction};
use crate::connection::ConnectionGeneration;
use crate::connection::reader::ClientLinePermit;
use crate::mutation_render::session_end_notice;
use crate::state_core::inbox::{
    CloseReason, ConnectionOpenOutcome, PhysicalCloseNotice, SourceAddressKey, StateCoreMessage,
};
use crate::sync::Arc;

impl StateCoreContext {
    /// Closes a connection that this node fails to serve.
    pub(crate) fn abandon_connection(
        &mut self,
        generation: ConnectionGeneration,
        error: RuntimeError,
    ) {
        self.close_connection(generation, CloseReason::of_failure(error));
    }

    /// Closes a connection once its last lines are written. What still arrives on it is dropped.
    pub(crate) fn close_connection(
        &mut self,
        generation: ConnectionGeneration,
        reason: CloseReason,
    ) {
        self.end_secret_floor(generation);
        if let Some(sink) = self.sessions.sink_for_generation(generation) {
            sink.close_after_flush(reason);
        }
        self.sessions.mark_sink_gone(generation);
    }

    /// Closes a connection after its last line.
    pub(crate) fn part_with(
        &mut self,
        generation: ConnectionGeneration,
        farewell: Option<WireMessage>,
        reason: CloseReason,
    ) {
        if let Some(farewell) = farewell {
            let _sent = self.send_to(generation, vec![farewell]);
        }
        self.close_connection(generation, reason);
    }

    /// Closes the connection of a user because an operator wants it. `false` if the user has none
    /// at this node.
    pub(super) fn end_user(&mut self, user: UserId) -> bool {
        let generation = self.sessions.generation_for_user(user);
        let is_there = |generation: &ConnectionGeneration| {
            self.sessions.sink_for_generation(*generation).is_some()
        };
        let Some(generation) = generation.filter(is_there) else {
            return false;
        };
        let farewell = session_end_notice(self, user, SessionHideKind::OperatorRemoved);
        let farewell = farewell.ok().flatten();
        self.part_with(generation, farewell, CloseReason::EndedByOperator);
        true
    }

    /// Closes the connections of the sessions that a plan has ended.
    pub(super) fn close_ended_sessions(&mut self, receipt: &ApplyReceipt) {
        for event in receipt.events() {
            if let DomainEvent::SessionHidden(user) = event
                && let Some(generation) = self.sessions.generation_for_user(*user)
            {
                // The client already has its last line.
                self.discard_secret_floor(generation);
                self.close_connection(generation, CloseReason::SessionEnded);
            }
        }
    }

    fn admit_connection(
        &mut self,
        generation: ConnectionGeneration,
        purpose: crate::purpose::ListenerPurpose,
        source_prefix: SourceAddressKey,
        sink: Arc<dyn crate::connection::sink::ClientSink>,
    ) -> Result<(), RuntimeError> {
        self.close_notice
            .arm(sink.as_ref(), &self.server_prefix, self.budget.as_ref());
        self.sessions
            .open(generation, purpose, source_prefix, sink)?;
        let _class = self.refresh_overload();
        Ok(())
    }

    /// Reclassifies the memory-overload class from the live budget and
    /// reports any transition.
    ///
    /// Every owner of an overload class consults this rather than a cached
    /// value, so a class is always measured against the charge the budget
    /// holds at the moment the decision is taken. The eviction hysteresis of
    /// the class itself keeps a node in the 95-percent class until its usage
    /// falls below the 85-percent recovery mark.
    pub(crate) fn refresh_overload(&self) -> OverloadClass {
        self.budget.overload(|class| {
            if let Some(observer) = &self.observer {
                observer.overload_transition(class);
            }
        })
    }

    /// Applies the 95-percent overload class and returns how many
    /// connections it closed.
    ///
    /// The connections that hold the most memory go first, until the pool is
    /// below the 85-percent recovery mark. Closing a connection destroys its
    /// entire queue: no individual frame is ever evicted. How much memory that
    /// frees is known only afterwards, because a frame shared with another
    /// queue keeps its permit until that last queue releases it. So the pool
    /// is looked at again after each one, and nobody is closed in vain. A
    /// connection already marked closing is never offered again.
    pub(crate) fn shed_overloaded_connections(&mut self) -> usize {
        if !self.refresh_overload().evicts_connections() {
            return 0;
        }
        let mut candidates = self.sessions.eviction_candidates();
        sort_for_eviction(&mut candidates);
        let mut closed = 0;
        for candidate in candidates {
            if has_evicted_enough(self.budget.charged(), self.budget.capacity(), closed) {
                break;
            }
            if let Some(sink) = self.sessions.sink_for_generation(candidate.generation) {
                sink.close_at_once(CloseReason::Overload);
            }
            let _marked = self.sessions.mark_sink_gone(candidate.generation);
            closed += 1;
        }
        closed
    }
}

impl StateCore {
    pub(super) fn step_physical_close(
        &mut self,
        notice: PhysicalCloseNotice,
    ) -> Option<StateCoreExit> {
        match self.context.sessions.begin_physical_close(notice) {
            Ok(Some(ready)) => self.finish_physical_close(ready),
            Ok(None) => None,
            Err(rejected) => {
                drop(rejected.state_permit);
                Some(StateCoreExit::Corrupt(
                    CorruptionCause::ConnectionStateFailed,
                ))
            }
        }
    }

    /// Removes the connection of a client that has left, once all that it sent is carried out.
    pub(super) fn finish_physical_close(
        &mut self,
        notice: PhysicalCloseNotice,
    ) -> Option<StateCoreExit> {
        if self.router.has_lines_of(&self.context, notice.generation) {
            self.departing.push(notice);
            return None;
        }
        if self.context.sessions.close(notice.generation).is_none() {
            drop(notice.state_permit);
            return Some(StateCoreExit::Corrupt(
                CorruptionCause::ConnectionStateFailed,
            ));
        }
        self.router
            .connection_closed(&mut self.context, notice.generation, notice.reason);
        drop(notice.state_permit);
        None
    }

    /// Removes the connections whose last line has been carried out meanwhile.
    pub(super) fn finish_departures(&mut self) -> Option<StateCoreExit> {
        let mut departing = std::mem::take(&mut self.departing).into_iter();
        departing.find_map(|notice| self.finish_physical_close(notice))
    }

    /// Handles one inbox message; `Some` ends the loop.
    pub fn step_message(&mut self, message: StateCoreMessage) -> Option<StateCoreExit> {
        let exit = match message {
            StateCoreMessage::Opened {
                generation,
                purpose,
                source,
                sink,
                acknowledgement,
            } => self.open_connection(generation, purpose, source, sink, acknowledgement),
            StateCoreMessage::Line {
                generation,
                sequence,
                message,
                place,
            } => self.route_line(generation, sequence, *message, place),
        };
        if exit.is_none() {
            // Every accepted input can have grown an outbound queue, so the
            // 95-percent class is applied once the work that
            // could have crossed it is complete.
            let _evicted = self.context.shed_overloaded_connections();
        }
        exit
    }

    fn open_connection(
        &mut self,
        generation: ConnectionGeneration,
        purpose: crate::purpose::ListenerPurpose,
        source: SourceAddressKey,
        sink: Arc<dyn crate::connection::sink::ClientSink>,
        acknowledgement: tokio::sync::oneshot::Sender<ConnectionOpenOutcome>,
    ) -> Option<StateCoreExit> {
        let Ok(input) = self
            .client_inputs
            .as_ref()
            .map(|inputs| inputs.open(generation))
            .transpose()
        else {
            let _sent = acknowledgement.send(ConnectionOpenOutcome::Refused);
            return None;
        };
        let is_admitted = self
            .context
            .admit_connection(generation, purpose, source, sink)
            .is_ok();
        let outcome = if is_admitted {
            self.router.connection_opened(&mut self.context, generation);
            input.map_or(
                ConnectionOpenOutcome::Accepted,
                ConnectionOpenOutcome::AcceptedInput,
            )
        } else {
            ConnectionOpenOutcome::Refused
        };
        if acknowledgement.send(outcome).is_err() && is_admitted {
            // The connection has given up waiting, and nobody will tell of its end.
            self.context.sessions.close(generation);
            self.router
                .connection_closed(&mut self.context, generation, CloseReason::Deadline);
        }
        None
    }

    pub(super) fn route_line(
        &mut self,
        generation: ConnectionGeneration,
        sequence: u64,
        message: ParsedMessage,
        place: Option<ClientLinePermit>,
    ) -> Option<StateCoreExit> {
        let acceptance = match self.context.sessions.accept_line(generation, sequence) {
            Ok(Some(acceptance)) => acceptance,
            Ok(None) => return None,
            Err(_) => {
                return Some(StateCoreExit::Corrupt(
                    CorruptionCause::ConnectionStateFailed,
                ));
            }
        };
        if !acceptance.route || self.context.quiescing {
            return acceptance
                .completed_close
                .and_then(|notice| self.finish_physical_close(notice));
        }
        let observation = CommandObservation::of(&message, place);
        let outcome = self
            .router
            .route(&mut self.context, generation, message, observation);
        if let RouteOutcome::Close(reason) = outcome {
            self.context.close_connection(generation, reason);
        }
        acceptance
            .completed_close
            .and_then(|notice| self.finish_physical_close(notice))
    }
}
