//! Answers that a client gets in parts: the names after a JOIN, and what is too long to be sent at
//! once.
//!
//! The next part follows when the client has taken up at least half of what waits for it. A relay
//! has the rest of the answer itself or asks its coordinator for it.

use agenc_relay_client_wire::{ParsedMessage, WireMessage};
use agenc_relay_domain::DomainError;
use agenc_relay_types::{MonotonicTick, QUERY_CURSOR_SECONDS, QUERY_SNAPSHOT_ABSOLUTE_SECONDS};
use zeroize::Zeroizing;

use super::RegistrationRouter;
use crate::RuntimeError;
use crate::client_render::{Unanswered, page_frames};
use crate::connection::sink::QuerySnapshotPermit;
use crate::connection::{ClientQueueSnapshot, ConnectionGeneration};
use crate::federation::edge::Question;
use crate::state_core::StateCoreContext;
use crate::state_core::inbox::CloseReason;
use crate::state_core::local_join::{LocalJoinNames, LocalJoinNamesSeed};
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};

const QUEUE_CHECK_MILLIS: u64 = 50;
/// How long a client can take to read enough for the next part.
pub(crate) const IDLE_MILLIS: u64 = QUERY_CURSOR_SECONDS * 1_000;
/// How long a client can take to read the whole answer.
pub(crate) const ABSOLUTE_MILLIS: u64 = QUERY_SNAPSHOT_ABSOLUTE_SECONDS * 1_000;

/// An answer that goes on.
pub(super) struct LongAnswer {
    /// The client's line. It is gone while the coordinator is asked for the next part.
    request: Option<Box<ParsedMessage>>,
    rest: Rest,
    /// The next part has to follow until then.
    idle_deadline: u64,
    /// The last part has to follow until then.
    absolute_deadline: u64,
}

/// Where the next part comes from.
pub(super) enum Rest {
    /// The coordinator has it.
    AtCoordinator {
        /// The line that asks for it.
        line: Zeroizing<String>,
        /// Where it starts. Without it the line asks a new question.
        cursor: Option<[u8; 32]>,
    },
    /// This relay has it.
    Here {
        lines: Box<LocalJoinNames>,
        permit: Option<QuerySnapshotPermit>,
    },
}

impl LongAnswer {
    fn new(now: MonotonicTick, rest: Rest) -> Self {
        Self {
            request: None,
            rest,
            idle_deadline: now.get().saturating_add(IDLE_MILLIS),
            absolute_deadline: now.get().saturating_add(ABSOLUTE_MILLIS),
        }
    }

    /// The client can have the next part, once it has read enough of this one.
    fn goes_on(&mut self, now: MonotonicTick, request: Box<ParsedMessage>) {
        self.request = Some(request);
        self.idle_deadline = now.get().saturating_add(IDLE_MILLIS);
    }

    fn is_expired(&self, now: MonotonicTick) -> bool {
        now.get() >= self.idle_deadline || now.get() >= self.absolute_deadline
    }
}

impl RegistrationRouter {
    /// Sends the part of an answer that is there, and keeps in mind where the rest comes from.
    pub(super) fn begin_long_answer(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        (mut request, lines): (Box<ParsedMessage>, Vec<WireMessage>),
        rest: Rest,
    ) -> Result<(), RuntimeError> {
        let frames = page_frames(&self.config.server_prefix, &mut request, lines, true)?;
        let now = context.now();
        let state = self.connections.get_mut(&generation);
        let state = state.ok_or(RuntimeError::InvalidValue)?;
        let answer = state.long_answer.insert(LongAnswer::new(now, rest));
        answer.goes_on(now, request);
        send_page(context, generation, frames)?;
        self.continue_long_answer(context, generation)
    }

    /// Whether a client has had the first part of an answer and waits for the rest.
    pub(super) fn has_long_answer(&self, generation: ConnectionGeneration) -> bool {
        let state = self.connections.get(&generation);
        state.is_some_and(|state| state.long_answer.is_some())
    }

    /// Sends the next part of an answer from the coordinator. `next` says where the one after it
    /// starts.
    pub(super) fn send_next_part(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        (mut request, lines): (Box<ParsedMessage>, Vec<WireMessage>),
        next: Option<[u8; 32]>,
    ) -> Result<(), RuntimeError> {
        let has_next = next.is_some();
        let frames = page_frames(&self.config.server_prefix, &mut request, lines, has_next)?;
        send_page(context, generation, frames)?;
        if !has_next {
            self.finish_long_answer(context, generation);
            return Ok(());
        }
        let answer = self.long_answer_of(generation)?;
        if let Rest::AtCoordinator { cursor, .. } = &mut answer.rest {
            *cursor = next;
        }
        answer.goes_on(context.now(), request);
        self.continue_long_answer(context, generation)
    }

    fn long_answer_of(
        &mut self,
        generation: ConnectionGeneration,
    ) -> Result<&mut LongAnswer, RuntimeError> {
        let state = self.connections.get_mut(&generation);
        state
            .and_then(|state| state.long_answer.as_mut())
            .ok_or(RuntimeError::InvalidValue)
    }

    /// Goes on with an answer if its client has read enough and the next part is not under way.
    fn continue_long_answer(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) -> Result<(), RuntimeError> {
        let Some(sink) = context.sessions().sink_for_generation(generation) else {
            // The client has left, so nobody reads the rest.
            self.finish_long_answer(context, generation);
            return Ok(());
        };
        let now = context.now();
        let answer = self.long_answer_of(generation)?;
        let has_room = below_half(sink.queue_snapshot());
        let is_expired = answer.is_expired(now);
        let Some(request) = answer.request.take_if(|_| has_room || is_expired) else {
            return check_queue_later(context, generation);
        };
        if is_expired {
            return self.end_early(context, generation, request, Unanswered::QueryExpired);
        }
        match &mut answer.rest {
            Rest::AtCoordinator { line, cursor } => {
                let question = (line.clone(), *cursor);
                self.ask_for_next_part(context, generation, request, question)
            }
            Rest::Here { lines, permit } => {
                let (part, has_next) = lines.next_page()?;
                let permit = if has_next { None } else { permit.take() };
                self.send_own_part(context, generation, (request, part), permit)
            }
        }
    }

    fn ask_for_next_part(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        request: Box<ParsedMessage>,
        (line, cursor): (Zeroizing<String>, Option<[u8; 32]>),
    ) -> Result<(), RuntimeError> {
        let state = self.connections.get(&generation);
        let (Some(state), Some(edge)) = (state, self.edge.as_mut()) else {
            return Err(RuntimeError::InvalidValue);
        };
        if !edge.network_available() {
            return self.end_early(context, generation, request, Unanswered::LinkLost);
        }
        let question = Question {
            line,
            capabilities: state.registration.capability_state(),
            is_charged: false,
            channel_keys: 0,
            cursor,
        };
        match edge.ask(context, generation, request, question) {
            Ok(()) => check_queue_later(context, generation),
            Err((request, DomainError::ServerBusy)) => {
                self.end_early(context, generation, request, Unanswered::QueryExpired)
            }
            // The edge has failed at it, so its state may be wrong.
            Err(_) => Err(RuntimeError::InvalidValue),
        }
    }

    /// Sends the next part of an answer that this relay has itself. `permit` is there with the last
    /// one.
    fn send_own_part(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        (mut request, lines): (Box<ParsedMessage>, Vec<WireMessage>),
        permit: Option<QuerySnapshotPermit>,
    ) -> Result<(), RuntimeError> {
        let has_next = permit.is_none();
        let frames = page_frames(&self.config.server_prefix, &mut request, lines, has_next)?;
        let Some(permit) = permit else {
            send_page(context, generation, frames)?;
            let now = context.now();
            self.long_answer_of(generation)?.goes_on(now, request);
            return check_queue_later(context, generation);
        };
        context.sessions_mut().end_active_query(generation);
        context
            .send_query_to(generation, frames, permit)
            .map_err(|_| RuntimeError::LimitExceeded)?;
        self.finish_long_answer(context, generation);
        Ok(())
    }

    /// Ends an answer whose rest the client does not get, with the reason.
    fn end_early(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        request: Box<ParsedMessage>,
        reason: Unanswered,
    ) -> Result<(), RuntimeError> {
        let state = self.connections.get(&generation);
        let state = state.ok_or(RuntimeError::InvalidValue)?;
        let lines = self.unanswered(state, request.command(), reason)?;
        self.send_next_part(context, generation, (request, lines), None)
    }

    /// Begins to deliver the names after the JOINs that were carried out here, and the answers to
    /// queries that were too long.
    pub(super) fn drain_local_join_seeds(&mut self, context: &mut StateCoreContext) {
        while let Some((generation, seed)) = context.take_local_join_seed() {
            let begun = seed.and_then(|seed| self.begin_own_answer(context, generation, seed));
            if let Err(error) = begun {
                self.abort_long_answer(context, generation, error);
            }
        }
    }

    fn begin_own_answer(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        seed: LocalJoinNamesSeed,
    ) -> Result<(), RuntimeError> {
        let mut lines = Box::new(seed.source);
        let permit = Some(lines.take_permit()?);
        let rest = Rest::Here { lines, permit };
        self.begin_long_answer(context, generation, (seed.request, seed.frames), rest)
    }

    pub(super) fn long_answer_timer(
        &mut self,
        context: &mut StateCoreContext,
        entry: TimerEntry,
    ) -> bool {
        let TimedId::Connection(generation) = entry.id else {
            return false;
        };
        if entry.kind != TimerKind::Batch {
            return false;
        }
        let continued = if self.has_long_answer(generation) {
            self.continue_long_answer(context, generation)
        } else {
            self.commands.continue_history(context, generation)
        };
        if let Err(error) = continued {
            self.abort_long_answer(context, generation, error);
        }
        true
    }

    /// The client has its whole answer, and its next line can run.
    fn finish_long_answer(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        context.sessions_mut().end_active_query(generation);
        if let Some(state) = self.connections.get_mut(&generation) {
            state.long_answer = None;
        }
        let id = TimedId::Connection(generation);
        context.timers_mut().cancel(TimerKind::Batch, id);
        self.ready.push_back(generation);
    }

    /// Ends the connection of a client that cannot be answered.
    pub(super) fn abort_long_answer(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        error: RuntimeError,
    ) {
        self.finish_long_answer(context, generation);
        context.close_connection(generation, CloseReason::of_failure(error));
    }
}

/// Whether a client has read enough of what waits for it to get the next part of an answer.
pub(crate) fn below_half(queue: ClientQueueSnapshot) -> bool {
    queue.queued_bytes() < queue.capacity_bytes().div_ceil(2)
}

/// Looks again a little later whether the client has read enough.
pub(crate) fn check_queue_later(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
) -> Result<(), RuntimeError> {
    let deadline = context.now().get().checked_add(QUEUE_CHECK_MILLIS);
    let deadline = deadline.ok_or(RuntimeError::Overflow)?;
    context.timers_mut().schedule(
        MonotonicTick::from_ticks(deadline),
        TimerKind::Batch,
        TimedId::Connection(generation),
    )?;
    Ok(())
}

/// Sends lines that can be more than one response batch.
pub(super) fn send_page(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    frames: Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    context
        .send_page_to(generation, frames)
        .map_err(|_| RuntimeError::LimitExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_part_waits_until_the_client_has_read_half_of_its_queue() {
        assert!(below_half(ClientQueueSnapshot::new(499, 1_000)));
        assert!(!below_half(ClientQueueSnapshot::new(500, 1_000)));
        assert!(!below_half(ClientQueueSnapshot::new(501, 1_000)));
        assert!(!below_half(ClientQueueSnapshot::new(0, 0)));
        assert!(below_half(ClientQueueSnapshot::new(2, 5)));
        assert!(!below_half(ClientQueueSnapshot::new(3, 5)));
    }

    #[test]
    fn a_long_answer_ends_at_its_idle_or_its_absolute_deadline() {
        let rest = Rest::AtCoordinator {
            line: Zeroizing::new(String::new()),
            cursor: None,
        };
        let mut answer = LongAnswer::new(MonotonicTick::from_ticks(1_000), rest);
        let at = MonotonicTick::from_ticks;
        assert!(!answer.is_expired(at(1_000 + IDLE_MILLIS - 1)));
        assert!(answer.is_expired(at(1_000 + IDLE_MILLIS)));
        answer.idle_deadline = u64::MAX;
        assert!(!answer.is_expired(at(1_000 + ABSOLUTE_MILLIS - 1)));
        assert!(answer.is_expired(at(1_000 + ABSOLUTE_MILLIS)));
    }
}
