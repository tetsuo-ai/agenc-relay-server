//! The lines of clients that wait for their turn.
//!
//! A client gets its answers in the order of its lines, so a line waits while an earlier one is
//! still being answered, and those behind it wait as well. The end of a connection has its turn
//! too: what a client sent before it left is carried out before its session ends.
//!
//! No line is refused because others wait. The reader of a connection takes only so many lines
//! before they are answered, and leaves the rest in the socket.

use std::collections::VecDeque;

use agenc_relay_client_wire::{ParsedMessage, is_last_line};
use agenc_relay_config::RateKey;

use super::{ConnectionState, RegistrationRouter};
use crate::admission::BucketKey;
use crate::budget::MemoryPermit;
use crate::connection::ConnectionGeneration;
use crate::observe::metrics::ResultClass;
use crate::state_core::{CommandObservation, RouteOutcome, StateCoreContext};

/// A line that has come in.
pub(super) struct ReceivedLine {
    pub(super) message: ParsedMessage,
    pub(super) observation: CommandObservation,
}

struct HeldLine {
    received: ReceivedLine,
    // Returned after the line is dropped.
    _memory: MemoryPermit,
}

/// The lines of one client that wait.
#[derive(Default)]
pub(super) struct HeldLines(VecDeque<Box<HeldLine>>);

impl HeldLines {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Keeps a line. It comes back if the relay has no memory for it.
    fn hold(&mut self, context: &StateCoreContext, received: ReceivedLine) -> Option<ReceivedLine> {
        let bytes = size_of::<HeldLine>() + received.message.requested_backing_bytes();
        let Ok(memory) = context.reserve_output_backing(bytes) else {
            return Some(received);
        };
        self.0.push_back(Box::new(HeldLine {
            received,
            _memory: memory,
        }));
        None
    }

    fn next(&mut self) -> Option<ReceivedLine> {
        Some(self.0.pop_front()?.received)
    }

    /// Gives up lines whose connection has ended.
    pub(super) fn abandon(&mut self, context: &StateCoreContext) {
        while let Some(received) = self.next() {
            context.complete_command_observation(received.observation, ResultClass::Closed);
        }
    }
}

impl RegistrationRouter {
    /// Whether the rates allow a line. The last one of a client is always heard, and so is its
    /// answer to a `PING` of the relay.
    fn admits_line(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
        message: &ParsedMessage,
    ) -> bool {
        if is_last_line(message) || state.registration.answers_ping(message) {
            return true;
        }
        let Some(bound) = state.bound else {
            return context.charge(RateKey::PreauthCommand, BucketKey::Connection(generation));
        };
        context.charge(
            RateKey::RegisteredCommand,
            BucketKey::Session(bound.user_id),
        )
    }

    /// Runs a line, or keeps it until its turn has come.
    pub(super) fn take_line(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        received: ReceivedLine,
    ) -> RouteOutcome {
        if !self.must_wait(context, generation, state, &received.message) {
            let is_admitted = self.admits_line(context, generation, state, &received.message);
            return self.run_line(context, generation, state, received, is_admitted);
        }
        if let Some(received) = state.held.hold(context, received) {
            let is_last = is_last_line(&received.message);
            return self.run_line(context, generation, state, received, is_last);
        }
        if !self.is_answering(context, generation, state) {
            self.ready.push_back(generation);
        }
        RouteOutcome::Continue
    }

    fn must_wait(
        &self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
        message: &ParsedMessage,
    ) -> bool {
        !state.registration.answers_ping(message)
            && (!state.held.is_empty()
                || (state.bound.is_some() && context.is_storing())
                || self.is_answering(context, generation, state))
    }

    /// Whether an earlier line of the client is still being answered. Before a client is
    /// registered, only its registration keeps the others waiting.
    fn is_answering(
        &self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
    ) -> bool {
        if state.bound.is_none() {
            return state.registration.is_committing();
        }
        let edge = self.edge.as_ref();
        state.long_answer.is_some()
            || context.has_local_join_seed(generation)
            || context.secret_floor_pending(generation)
            || self.commands.is_working(generation)
            || edge.is_some_and(|edge| edge.is_working(generation))
    }

    /// Whether lines of a client are being carried out, or will be. When the relay has ended the
    /// connection, none of them counts any more.
    pub(super) fn works_for(
        &self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
    ) -> bool {
        let state = self.connections.get(&generation);
        !context.is_quiescing()
            && context.sessions().hears(generation)
            && state.is_some_and(|state| {
                !state.held.is_empty() || self.is_answering(context, generation, state)
            })
    }

    /// Runs the lines whose turn has come, one of each client after the other. A line that has
    /// something stored lets the rest wait until that is done.
    pub(super) fn run_held_lines(&mut self, context: &mut StateCoreContext) {
        while !context.is_quiescing()
            && !context.is_storing()
            && let Some(generation) = self.next_ready()
        {
            self.run_held_line(context, generation);
        }
    }

    fn next_ready(&mut self) -> Option<ConnectionGeneration> {
        self.ready.extend(self.commands.take_released());
        self.ready.pop_front()
    }

    fn run_held_line(&mut self, context: &mut StateCoreContext, generation: ConnectionGeneration) {
        let Some(mut state) = self.connections.remove(&generation) else {
            return;
        };
        if !context.sessions().hears(generation) {
            state.held.abandon(context);
        }
        let is_answering = self.is_answering(context, generation, &state);
        let received = if is_answering {
            None
        } else {
            state.held.next()
        };
        let Some(received) = received else {
            self.connections.insert(generation, state);
            return;
        };
        // The client waited for the relay, so its silence says nothing.
        state.registration.heard_from(context.now().get());
        let is_admitted = self.admits_line(context, generation, &state, &received.message);
        let outcome = self.run_line(context, generation, &mut state, received, is_admitted);
        self.put_back(context, generation, state, outcome);
        if let RouteOutcome::Close(reason) = outcome {
            context.close_connection(generation, reason);
        }
        self.ready.push_back(generation);
        self.drain_local_join_seeds(context);
    }
}
