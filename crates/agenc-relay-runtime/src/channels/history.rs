//! What the clients of a node read of the history of their channels.
//!
//! A client gets one page after the other, the next one when it has read enough of the last. Storage
//! reads for some at a time, so the others wait for their turn.

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_client_wire::{CapabilityState, ParsedMessage};
use agenc_relay_domain::{CanonicalCommand, CanonicalCommandView, DomainError, HistoryPosition};
use agenc_relay_types::{MonotonicTick, UserId};

use crate::RuntimeError;
use crate::bridge::{MAX_STORAGE_READS, StorageReadCompletionMessage, StorageReadId};
use crate::client_render::{Unanswered, requester_nickname};
use crate::connection::sink::{ConnectionGeneration, QuerySnapshotPermit};
use crate::observe::metrics::ResultClass;
use crate::registration::long_answers::{
    ABSOLUTE_MILLIS, IDLE_MILLIS, below_half, check_queue_later,
};
use crate::state_core::history::{HISTORY_PAGE_MESSAGES, HistorySnapshot};
use crate::state_core::session::BoundSession;
use crate::state_core::timers::{TimedId, TimerKind};
use crate::state_core::{CommandObservation, RouteOutcome, StateCoreContext};

use super::plan::{
    SessionCommandError, TypedCommand, authorize_command, expensive_query_is_stopped,
};
use super::rates::charge_command;
use super::{ClientReply, DeferredOrigin, RegisteredCommandExecutor, complete_observation};

const CONTINUATION_BYTES: usize = 131_072;
/// Pages that storage reads at a time. The other half of its places is for logins and everybody
/// else, who then do not wait behind all these pages.
const READS_AT_A_TIME: usize = MAX_STORAGE_READS / 2;

/// The clients that read history.
#[derive(Default)]
pub(super) struct HistoryReaders {
    clients: BTreeMap<ConnectionGeneration, PendingHistory>,
    /// Whose next page storage reads now. Nobody waits for it any more if the answer has ended.
    reading: BTreeMap<StorageReadId, Option<ConnectionGeneration>>,
    /// Whose next page has to wait, in the order of their turns.
    waiting: VecDeque<ConnectionGeneration>,
}

impl HistoryReaders {
    /// Whether storage reads no page.
    pub(super) fn is_idle(&self) -> bool {
        self.reading.is_empty()
    }

    fn add(&mut self, pending: PendingHistory) {
        self.waiting.push_back(pending.generation);
        self.clients.insert(pending.generation, pending);
    }

    fn remove(&mut self, client: ConnectionGeneration) -> Option<PendingHistory> {
        let pending = self.clients.remove(&client)?;
        for reader in self.reading.values_mut() {
            reader.take_if(|reader| *reader == client);
        }
        self.waiting.retain(|reader| *reader != client);
        Some(pending)
    }
}

struct PendingHistory {
    generation: ConnectionGeneration,
    snapshot: HistorySnapshot,
    positions: Vec<HistoryPosition>,
    offset: usize,
    capabilities: CapabilityState,
    request: ParsedMessage,
    sequence: u64,
    /// The last page has to follow until then.
    deadline: MonotonicTick,
    /// While the client has to read before the next page: until when it can take its time.
    idle_deadline: Option<MonotonicTick>,
    observation: Option<CommandObservation>,
    _permit: QuerySnapshotPermit,
}

impl RegisteredCommandExecutor {
    pub(super) fn start_history(
        &mut self,
        context: &mut StateCoreContext,
        origin: DeferredOrigin<'_>,
        message: ParsedMessage,
        command: CanonicalCommand,
        observation: &mut Option<CommandObservation>,
    ) -> Result<RouteOutcome, RuntimeError> {
        if context.sessions().has_left(origin.generation) {
            complete_observation(context, observation, ResultClass::Closed);
            return Ok(RouteOutcome::Continue);
        }
        let bound = origin.bound;
        let reply = ClientReply {
            generation: origin.generation,
            capabilities: origin.capabilities,
            request: TypedCommand {
                kind: origin.kind,
                message: &message,
            },
        };
        let requested = match command.view() {
            CanonicalCommandView::Chathistory(channel, query) => (channel, query),
            _ => return Err(RuntimeError::InvalidValue),
        };
        match admit_history(context, bound, origin.capabilities, command) {
            Err(SessionCommandError::Public { error, .. }) => {
                return reject(context, bound, reply, observation, error);
            }
            Err(SessionCommandError::Internal(error)) => return Err(error),
            Ok(()) => {}
        }
        let Ok(snapshot) = context.history_select(bound, requested.0, requested.1) else {
            return reject(context, bound, reply, observation, DomainError::ServerBusy);
        };
        let Ok(permit) = room_for_answer(context, origin.generation, &snapshot) else {
            return reject(context, bound, reply, observation, DomainError::ServerBusy);
        };
        let mut pending = self.prepare_history(context, origin, message, snapshot, permit)?;
        pending.observation = observation.take();
        if pending.positions.is_empty() {
            let sent = send_page(context, &mut pending, &[], true);
            end_answer(context, pending, sent)?;
        } else {
            context.timers_mut().schedule(
                pending.deadline,
                TimerKind::CommandDeadline,
                TimedId::Sequence(pending.sequence),
            )?;
            self.history.add(pending);
            self.read_history(context);
        }
        Ok(RouteOutcome::Continue)
    }

    fn prepare_history(
        &mut self,
        context: &mut StateCoreContext,
        origin: DeferredOrigin<'_>,
        message: ParsedMessage,
        snapshot: HistorySnapshot,
        permit: QuerySnapshotPermit,
    ) -> Result<PendingHistory, RuntimeError> {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(RuntimeError::Overflow)?;
        let positions = snapshot
            .selection
            .positions()
            .iter()
            .take(HISTORY_PAGE_MESSAGES)
            .copied()
            .collect();
        let deadline = context
            .now()
            .checked_add(ABSOLUTE_MILLIS)
            .map_err(|_| RuntimeError::Overflow)?;
        Ok(PendingHistory {
            generation: origin.generation,
            snapshot,
            positions,
            offset: 0,
            capabilities: origin
                .capabilities
                .try_clone()
                .map_err(|_| RuntimeError::MemoryExhausted)?,
            request: message,
            sequence,
            deadline,
            idle_deadline: None,
            observation: None,
            _permit: permit,
        })
    }

    /// Whether a client still waits for the history that it asked for last.
    pub(super) fn reads_history(&self, generation: ConnectionGeneration) -> bool {
        self.history.clients.contains_key(&generation)
    }

    pub(crate) fn owns_history_read(&self, id: StorageReadId) -> bool {
        self.history.reading.contains_key(&id)
    }

    /// Has storage read the next pages that clients wait for.
    pub(crate) fn read_history(&mut self, context: &mut StateCoreContext) {
        while self.history.reading.len() < READS_AT_A_TIME
            && let Some(client) = self.history.waiting.pop_front()
        {
            let Some(pending) = self.history.clients.get(&client) else {
                continue;
            };
            match context.history_read(&pending.snapshot, &pending.positions) {
                Ok(read) => {
                    self.history.reading.insert(read, Some(client));
                }
                Err(error) => {
                    if let Err(error) = self.end_history(context, client, Err(error)) {
                        context.abandon_connection(client, error);
                    }
                }
            }
        }
    }

    /// Shows a page that storage has read. The next one follows when the client has read enough.
    pub(crate) fn history_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: StorageReadCompletionMessage,
    ) -> Result<(), (ConnectionGeneration, RuntimeError)> {
        let Some(Some(client)) = self.history.reading.remove(&message.read_id) else {
            return Ok(());
        };
        let Some(pending) = self.history.clients.get_mut(&client) else {
            return Ok(());
        };
        let gone_on = match show_page(context, pending, message) {
            Ok(false) => {
                let idle_deadline = context.now().get().saturating_add(IDLE_MILLIS);
                pending.idle_deadline = Some(MonotonicTick::from_ticks(idle_deadline));
                self.continue_history(context, client)
            }
            Ok(true) => self.end_history(context, client, Ok(())),
            Err(error) => self.end_history(context, client, Err(error)),
        };
        gone_on.map_err(|error| (client, error))
    }

    /// Goes on with an answer whose client has to read first, once it has read enough: the next
    /// page waits for its turn.
    pub(crate) fn continue_history(
        &mut self,
        context: &mut StateCoreContext,
        client: ConnectionGeneration,
    ) -> Result<(), RuntimeError> {
        let Some(pending) = self.history.clients.get_mut(&client) else {
            return Ok(());
        };
        let Some(idle_deadline) = pending.idle_deadline else {
            return Ok(());
        };
        let Some(sink) = context.sessions().sink_for_generation(client) else {
            // The client has left, so nobody reads the rest.
            self.close_history(context, client);
            return Ok(());
        };
        if context.now() >= idle_deadline {
            return self.end_history(context, client, Err(RuntimeError::InvalidValue));
        }
        if !below_half(sink.queue_snapshot()) {
            return check_queue_later(context, client);
        }
        pending.idle_deadline = None;
        self.history.waiting.push_back(client);
        self.read_history(context);
        Ok(())
    }

    /// Ends an answer after its last page, or because it cannot go on.
    fn end_history(
        &mut self,
        context: &mut StateCoreContext,
        client: ConnectionGeneration,
        sent: Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let Some(pending) = self.history.remove(client) else {
            return Ok(());
        };
        self.released.push(client);
        super::cancel_command_timer(context, pending.sequence);
        end_answer(context, pending, sent)
    }

    pub(super) fn close_history(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        if let Some(mut pending) = self.history.remove(generation) {
            super::cancel_command_timer(context, pending.sequence);
            complete_observation(context, &mut pending.observation, ResultClass::Closed);
        }
    }

    pub(super) fn expire_history_timer(
        &mut self,
        context: &mut StateCoreContext,
        sequence: u64,
    ) -> Result<bool, (ConnectionGeneration, RuntimeError)> {
        let mut clients = self.history.clients.iter();
        let client = clients.find(|(_, pending)| pending.sequence == sequence);
        let Some(client) = client.map(|(client, _)| *client) else {
            return Ok(false);
        };
        let late = Err(RuntimeError::InvalidValue);
        match self.end_history(context, client, late) {
            Ok(()) => Ok(true),
            Err(error) => Err((client, error)),
        }
    }
}

/// Reserves the memory that an answer takes until its end.
fn room_for_answer(
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    snapshot: &HistorySnapshot,
) -> Result<QuerySnapshotPermit, RuntimeError> {
    let rows = snapshot.selection.positions().len();
    let prepared = context.prepare_query_snapshot(generation, rows, CONTINUATION_BYTES)?;
    prepared.finish(rows, CONTINUATION_BYTES)
}

/// Ends an answer. If a page could not be sent, the client hears that the rest does not come,
/// inside the batch when a page was sent before.
fn end_answer(
    context: &mut StateCoreContext,
    mut pending: PendingHistory,
    sent: Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    if sent.is_ok() {
        complete_observation(context, &mut pending.observation, ResultClass::Ok);
        return Ok(());
    }
    complete_observation(context, &mut pending.observation, ResultClass::Rejected);
    let request = &pending.request;
    let reader = UserId::from_bytes(pending.snapshot.authorization.user_id);
    let nickname = requester_nickname(context, reader);
    let lines = Unanswered::QueryExpired.lines(
        &pending.capabilities,
        context.server_prefix(),
        &nickname,
        request.command(),
    )?;
    crate::client_render::send_logical(context, pending.generation, request, lines)
}

/// Counts a CHATHISTORY and tells whether this client may read now. The relay may have no history,
/// and an overloaded one reads nothing.
pub(super) fn admit_history(
    context: &mut StateCoreContext,
    bound: BoundSession,
    capabilities: &CapabilityState,
    command: CanonicalCommand,
) -> Result<(), SessionCommandError> {
    let kind = command.kind();
    charge_command(context, bound, &command)?;
    authorize_command(context, bound, command)?;
    if expensive_query_is_stopped(context, kind) {
        return Err(SessionCommandError::busy());
    }
    if !capabilities.enabled("draft/chathistory") || !context.history_enabled() {
        return Err(SessionCommandError::Public {
            error: DomainError::BadState,
            silent: false,
        });
    }
    Ok(())
}

/// Sends a page and tells whether it was the last one.
fn show_page(
    context: &mut StateCoreContext,
    pending: &mut PendingHistory,
    message: StorageReadCompletionMessage,
) -> Result<bool, RuntimeError> {
    if context.now() >= pending.deadline {
        return Err(RuntimeError::InvalidValue);
    }
    let result = message.result?;
    let materialized =
        context.history_materialize(&pending.snapshot, &pending.positions, &result)?;
    let next = pending
        .offset
        .checked_add(pending.positions.len())
        .ok_or(RuntimeError::Overflow)?;
    let last = next == pending.snapshot.selection.positions().len();
    send_page(context, pending, materialized.messages(), last)?;
    pending.offset = next;
    pending.positions = pending
        .snapshot
        .selection
        .positions()
        .iter()
        .skip(next)
        .take(HISTORY_PAGE_MESSAGES)
        .copied()
        .collect();
    Ok(last)
}

fn send_page(
    context: &mut StateCoreContext,
    pending: &mut PendingHistory,
    messages: &[agenc_relay_storage::history_records::HistoryMessageRecord],
    last: bool,
) -> Result<(), RuntimeError> {
    context.history_recheck(&pending.snapshot)?;
    let channel = &pending.snapshot.channel_name;
    let lines = crate::history_render::lines(&pending.capabilities, channel, messages)?;
    let mut answer = pending.request.answer().clone();
    answer.show_history(channel.presentation());
    let prefix = context.server_prefix();
    let marked = if last {
        answer.finish(prefix, lines)
    } else {
        answer.part(prefix, lines)
    };
    let frames = marked.map_err(|_| RuntimeError::InvalidValue)?;
    context
        .send_page_to(pending.generation, frames)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    *pending.request.answer_mut() = answer;
    Ok(())
}

fn reject(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: ClientReply<'_>,
    observation: &mut Option<CommandObservation>,
    error: DomainError,
) -> Result<RouteOutcome, RuntimeError> {
    crate::client_render::render_domain_failure(
        context,
        reply.render_input(bound.user_id),
        error,
        false,
        None,
    )?;
    complete_observation(context, observation, super::result_for_domain_error(error));
    Ok(RouteOutcome::Continue)
}
