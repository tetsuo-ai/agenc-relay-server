//! The lines that wait for a client.
//!
//! Lines that a client gets together are a group. The queue has a limit for all lines and one for
//! their bytes. A client for which more would wait is disconnected: the queue never leaves out a
//! line to make room for another, because the client could not notice that. A reload changes the
//! limits at once. What waits already stays.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_conversations::login::ChannelBinding;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::objects::{Objects, ServiceObject};
use super::sink::{
    ClientQueueDemand, ClientQueueReservation, ClientQueueSnapshot, ClientSink,
    ConnectionGeneration, QuerySnapshotPermit, QueueAllocationError, QueueReservationLedger,
    SharedClientFrame, SinkReserveError, TentativeClientQueueReservation, list_charge,
};
use super::supervisor::ConnectionPolicy;
use crate::budget::{MEMORY_QUANTUM_BYTES, MemoryPermit};
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::inbox::CloseReason;
use crate::sync::{Arc, Mutex, lock};

/// So many groups can wait without memory for their places. The memory of the connection covers it.
const FREE_PLACES: usize = 16;
/// What the place of every further group costs. The list of the groups can have four times as many
/// places as there are groups, and twice as many more for the moment in which it gets shorter.
pub(crate) const PLACE_CHARGE: u64 = 512;

/// How much can wait for a client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueLimits {
    /// All lines.
    pub lines: usize,
    /// Their bytes.
    pub bytes: usize,
}

impl QueueLimits {
    /// The limits of a configuration that does not change them.
    pub const DEFAULT: Self = Self {
        lines: 4_096,
        bytes: 1_048_576,
    };
}

/// What the writer found on the queue.
pub(crate) enum QueuePop {
    /// The next line.
    Frame(SharedClientFrame),
    /// The queue is closed and holds nothing more to write.
    Closed(CloseReason),
    /// Nothing is queued yet.
    Empty,
}

/// Lines that came together, and what stays until the last of them is on its way. Rust drops the
/// fields in their order, so the memory is free before its permit is.
struct Group {
    frames: std::vec::IntoIter<SharedClientFrame>,
    _memory: Option<MemoryPermit>,
    query: Option<QuerySnapshotPermit>,
}

/// Why the connection ends, and since when.
#[derive(Clone, Copy)]
struct Closed {
    reason: CloseReason,
    since: Instant,
}

#[derive(Default)]
struct QueueState {
    groups: VecDeque<Group>,
    /// All lines and all groups that have room, whether they are here yet or not.
    taken: ClientQueueDemand,
    places: usize,
    /// The long answers whose last lines wait, with their rows and bytes.
    query_snapshots: u64,
    query_rows: u64,
    query_bytes: u64,
    /// What the client is told if too much waits for it.
    close_notice: Option<SharedClientFrame>,
    closed: Option<Closed>,
}

impl QueueState {
    fn push(&mut self, group: Group) {
        if let Some(query) = &group.query {
            self.query_snapshots += 1;
            self.query_rows += query.rows();
            self.query_bytes += query.bytes();
        }
        self.groups.push_back(group);
    }

    fn pop(&mut self) -> Option<SharedClientFrame> {
        let group = self.groups.front_mut()?;
        let frame = group.frames.next()?;
        if group.frames.len() == 0 {
            self.end_group();
        }
        let line = ClientQueueDemand::new([frame.as_bytes().len()]);
        self.taken = self.taken.minus(line);
        Some(frame)
    }

    /// The last line of the first group is on its way. What the group had is free again.
    fn end_group(&mut self) {
        let query = self.groups.pop_front().and_then(|group| group.query);
        if let Some(query) = query {
            self.query_snapshots -= 1;
            self.query_rows -= query.rows();
            self.query_bytes -= query.bytes();
        }
        self.places = self.places.saturating_sub(1);
        // A queue that was long gives its memory back.
        let enough = 2 * self.places.max(FREE_PLACES);
        if self.groups.capacity() > 2 * enough {
            self.groups.shrink_to(enough);
        }
    }

    /// The first reason counts. The result says whether this is it.
    fn close(&mut self, reason: CloseReason) -> bool {
        if self.closed.is_some() {
            return false;
        }
        let since = Instant::now();
        self.closed = Some(Closed { reason, since });
        true
    }
}

#[derive(Default)]
struct QueueShared {
    state: Mutex<QueueState>,
    notify: Notify,
}

impl QueueReservationLedger for QueueShared {
    fn rollback(&self, demand: ClientQueueDemand) {
        let mut state = lock(&self.state);
        state.taken = state.taken.minus(demand);
        state.places = state.places.saturating_sub(1);
    }
}

/// What waits for the client of one connection.
pub(crate) struct WriterQueue {
    generation: ConnectionGeneration,
    /// When the TLS handshake was over.
    started: Option<std::time::Instant>,
    channel_binding: Option<ChannelBinding>,
    limits: QueueLimits,
    runtime_config: Option<RuntimeConfigHandle>,
    shared: Arc<QueueShared>,
    /// What goes to the client beside the lines.
    objects: Arc<Objects>,
    /// The number of the last line that the reader has passed on.
    accepted_lines: Arc<AtomicU64>,
}

impl WriterQueue {
    /// The queue of a connection that begins.
    pub(crate) fn of(generation: ConnectionGeneration, policy: &ConnectionPolicy) -> Arc<Self> {
        Arc::new(Self {
            generation,
            started: policy.started,
            channel_binding: policy.channel_binding,
            limits: policy.limits.queue,
            runtime_config: policy.runtime_config.clone(),
            shared: Arc::default(),
            objects: Arc::new(Objects::new()),
            accepted_lines: Arc::default(),
        })
    }

    pub(super) const fn objects(&self) -> &Arc<Objects> {
        &self.objects
    }

    /// Counts the lines that the reader passes on.
    pub(super) const fn line_counter(&self) -> &Arc<AtomicU64> {
        &self.accepted_lines
    }

    /// The limits that apply now.
    fn limits(&self) -> QueueLimits {
        let current = self.runtime_config.as_ref();
        current.map_or(self.limits, |config| {
            config.load().connection_limits().queue
        })
    }

    /// Why the connection ends, once it does.
    pub(crate) fn closed_reason(&self) -> Option<CloseReason> {
        lock(&self.shared.state).closed.map(|closed| closed.reason)
    }

    /// Since when the connection ends.
    pub(super) fn close_started(&self) -> Option<Instant> {
        lock(&self.shared.state).closed.map(|closed| closed.since)
    }

    /// Takes the next line.
    #[must_use]
    pub(crate) fn pop(&self) -> QueuePop {
        let mut state = lock(&self.shared.state);
        if let Some(frame) = state.pop() {
            return QueuePop::Frame(frame);
        }
        match state.closed {
            Some(closed) => QueuePop::Closed(closed.reason),
            None => QueuePop::Empty,
        }
    }

    /// Waits until `look` finds something. It is asked again whenever a line or an object has been
    /// queued or the queue has been closed. Only one task can wait.
    pub(super) async fn wait_for<T>(&self, mut look: impl FnMut() -> Option<T>) -> T {
        loop {
            if let Some(found) = look() {
                return found;
            }
            self.shared.notify.notified().await;
        }
    }
}

impl ClientSink for WriterQueue {
    fn registration_elapsed_millis(&self) -> u64 {
        let elapsed = self.started.map(|started| started.elapsed().as_millis());
        u64::try_from(elapsed.unwrap_or_default()).unwrap_or(u64::MAX)
    }

    fn channel_binding(&self) -> Option<ChannelBinding> {
        self.channel_binding
    }

    fn generation(&self) -> ConnectionGeneration {
        self.generation
    }

    fn try_reserve(
        &self,
        demand: ClientQueueDemand,
    ) -> Result<TentativeClientQueueReservation, SinkReserveError> {
        let limits = self.limits();
        let mut state = lock(&self.shared.state);
        if state.closed.is_some() {
            return Err(SinkReserveError::Closed);
        }
        let taken = state.taken.plus(demand);
        if taken.lines() > limits.lines || taken.bytes() > limits.bytes {
            return Err(SinkReserveError::Full);
        }
        state.taken = taken;
        state.places += 1;
        let place = if state.places > FREE_PLACES {
            PLACE_CHARGE
        } else {
            0
        };
        drop(state);
        let ledger: Arc<dyn QueueReservationLedger> = self.shared.clone();
        let charge = list_charge(demand.lines()).saturating_add(place);
        Ok(TentativeClientQueueReservation::new(demand, charge, ledger))
    }

    fn prepare(
        &self,
        tentative: TentativeClientQueueReservation,
        backing: Option<MemoryPermit>,
    ) -> Result<ClientQueueReservation, QueueAllocationError> {
        let reservation = ClientQueueReservation::new(tentative, backing);
        // If this fails, the lock is free before the reservation gives its room back.
        let mut state = lock(&self.shared.state);
        if state.closed.is_some() {
            return Err(QueueAllocationError::Closed);
        }
        let missing = state.places.saturating_sub(state.groups.len());
        state
            .groups
            .try_reserve(missing)
            .map_err(|_| QueueAllocationError::AllocationFailed)?;
        drop(state);
        Ok(reservation)
    }

    fn commit(&self, reservation: ClientQueueReservation, frames: Vec<SharedClientFrame>) {
        let mut state = lock(&self.shared.state);
        if state.closed.is_some() || frames.is_empty() {
            return;
        }
        let (memory, query) = reservation.into_parts();
        state.push(Group {
            frames: frames.into_iter(),
            _memory: memory,
            query,
        });
        drop(state);
        self.shared.notify.notify_one();
    }

    fn is_below_half(&self) -> bool {
        let limits = self.limits();
        let taken = lock(&self.shared.state).taken;
        taken.lines() < limits.lines.div_ceil(2) && taken.bytes() < limits.bytes.div_ceil(2)
    }

    fn arm_slow_consumer_notice(&self, notice: SharedClientFrame) {
        lock(&self.shared.state).close_notice = Some(notice);
    }

    /// If too much waits, the client is told so with a last line.
    fn close_at_once(&self, reason: CloseReason) {
        let mut state = lock(&self.shared.state);
        let is_first = state.close(reason);
        let is_told =
            is_first && matches!(reason, CloseReason::SlowConsumer | CloseReason::Overload);
        let notice = state.close_notice.take().filter(|_| is_told);
        *state = QueueState {
            closed: state.closed,
            ..QueueState::default()
        };
        if let Some(notice) = notice {
            state.taken = ClientQueueDemand::new([notice.as_bytes().len()]);
            state.places = 1;
            state.push(Group {
                frames: vec![notice].into_iter(),
                _memory: None,
                query: None,
            });
        }
        drop(state);
        self.objects.end();
        self.shared.notify.notify_one();
    }

    fn close_after_flush(&self, reason: CloseReason) {
        lock(&self.shared.state).close(reason);
        self.objects.end();
        self.shared.notify.notify_one();
    }

    fn queue_snapshot(&self) -> ClientQueueSnapshot {
        let limits = self.limits();
        let state = lock(&self.shared.state);
        ClientQueueSnapshot::new(state.taken.bytes() as u64, limits.bytes as u64).with_queries(
            state.query_snapshots,
            state.query_rows,
            state.query_bytes,
        )
    }

    fn allow_requests(&self, limit: usize) {
        self.objects.allow(limit);
    }

    fn answer(&self, number: u32, answer: ServiceObject) {
        if self.objects.answer(number, answer) {
            self.shared.notify.notify_one();
        } else {
            // The client would wait for ever for the answer to its request.
            self.close_at_once(CloseReason::Internal);
        }
    }

    fn notice(&self, bytes: Arc<[u8]>) {
        self.objects.notice(bytes);
        self.shared.notify.notify_one();
    }

    fn line_bytes(&self) -> u64 {
        let state = lock(&self.shared.state);
        // However short a line is, it takes a quantum of the pool.
        (state.taken.lines() as u64)
            .saturating_mul(MEMORY_QUANTUM_BYTES)
            .saturating_add(state.query_bytes)
    }

    fn object_bytes(&self) -> u64 {
        self.objects.memory_bytes()
    }

    fn accepted_lines(&self) -> u64 {
        self.accepted_lines.load(Ordering::Acquire)
    }

    fn request_silence(&self) -> Option<Duration> {
        self.objects.silence()
    }
}

#[cfg(test)]
mod tests;
