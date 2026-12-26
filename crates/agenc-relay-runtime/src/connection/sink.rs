//! How StateCore sends lines to clients.
//!
//! One command often has lines for many clients, and either all of them get theirs or nobody does.
//! So StateCore first takes room in every queue, then the memory for all of them together, and only
//! then hands over the lines. That last step cannot fail.

use std::error::Error;
use std::fmt;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_client_wire::{MAX_SEMANTIC_REPLIES, RenderedMessage};
use agenc_relay_conversations::login::ChannelBinding;

use super::objects::ServiceObject;
use crate::budget::{MemoryPermit, allocation_charge};
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// The most lines that a client gets at once: those of an answer, and as many again for batches.
pub(crate) const MAX_DEMAND_FRAMES: usize = MAX_SEMANTIC_REPLIES * 2;
/// The most bytes that a client gets at once.
pub(crate) const MAX_DEMAND_BYTES: usize = 4_194_304;

/// A line as it is sent. The clients that get the same line share it.
pub type SharedClientFrame = Arc<RenderedMessage<MemoryPermit>>;

/// What the memory for a list of so many lines costs. That for a single line is so small that it
/// belongs to its place in the queue.
pub(super) const fn list_charge(lines: usize) -> u64 {
    if lines <= 1 {
        return 0;
    }
    allocation_charge(lines.saturating_mul(size_of::<SharedClientFrame>()))
}

/// How full the queue of a client is, or those of all clients together.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientQueueSnapshot {
    queued_bytes: u64,
    capacity_bytes: u64,
    query_snapshots: u64,
    query_rows: u64,
    query_bytes: u64,
}

impl ClientQueueSnapshot {
    /// A queue without long answers.
    #[must_use]
    pub const fn new(queued_bytes: u64, capacity_bytes: u64) -> Self {
        Self {
            queued_bytes,
            capacity_bytes,
            query_snapshots: 0,
            query_rows: 0,
            query_bytes: 0,
        }
    }

    /// Adds so many long answers with so many rows and bytes in all.
    pub(crate) const fn with_queries(self, snapshots: u64, rows: u64, bytes: u64) -> Self {
        Self {
            query_snapshots: self.query_snapshots.saturating_add(snapshots),
            query_rows: self.query_rows.saturating_add(rows),
            query_bytes: self.query_bytes.saturating_add(bytes),
            ..self
        }
    }

    /// Adds what another queue holds.
    pub(crate) const fn plus(self, other: Self) -> Self {
        Self {
            queued_bytes: self.queued_bytes.saturating_add(other.queued_bytes),
            capacity_bytes: self.capacity_bytes.saturating_add(other.capacity_bytes),
            ..self.with_queries(other.query_snapshots, other.query_rows, other.query_bytes)
        }
    }

    /// The bytes that wait, with those for which room is taken.
    #[must_use]
    pub const fn queued_bytes(self) -> u64 {
        self.queued_bytes
    }

    /// How many bytes can wait.
    #[must_use]
    pub const fn capacity_bytes(self) -> u64 {
        self.capacity_bytes
    }

    /// The long answers of which something waits.
    #[must_use]
    pub const fn query_snapshots(self) -> u64 {
        self.query_snapshots
    }

    /// The rows of the long answers.
    #[must_use]
    pub const fn query_rows(self) -> u64 {
        self.query_rows
    }

    /// The memory of the long answers.
    #[must_use]
    pub const fn query_bytes(self) -> u64 {
        self.query_bytes
    }
}

/// The rows and bytes of all query snapshots that have a permit.
#[derive(Default)]
pub(crate) struct QueryTotals {
    rows: AtomicU64,
    bytes: AtomicU64,
}

impl QueryTotals {
    pub(crate) fn rows(&self) -> u64 {
        self.rows.load(Ordering::Relaxed)
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// The memory of a long answer. Its rows and bytes count for the limits until this is dropped,
/// which is when the last line of the answer is on its way.
#[must_use = "the answer counts for the limits only while this is there"]
pub(crate) struct QuerySnapshotPermit {
    rows: u64,
    backing: MemoryPermit,
    totals: Arc<QueryTotals>,
}

impl Drop for QuerySnapshotPermit {
    fn drop(&mut self) {
        self.totals.rows.fetch_sub(self.rows, Ordering::Relaxed);
        self.totals.bytes.fetch_sub(self.bytes(), Ordering::Relaxed);
    }
}

impl QuerySnapshotPermit {
    pub(crate) fn new(rows: u64, backing: MemoryPermit, totals: Arc<QueryTotals>) -> Self {
        totals.rows.fetch_add(rows, Ordering::Relaxed);
        totals.bytes.fetch_add(backing.bytes(), Ordering::Relaxed);
        Self {
            rows,
            backing,
            totals,
        }
    }

    pub(crate) const fn rows(&self) -> u64 {
        self.rows
    }

    pub(crate) const fn bytes(&self) -> u64 {
        self.backing.bytes()
    }
}

/// The number of a connection. No other connection of this run of the relay has the same.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConnectionGeneration(u64);

impl ConnectionGeneration {
    /// The connection with this number.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// How many lines there are, and how many bytes they have in all.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientQueueDemand {
    lines: usize,
    bytes: usize,
}

impl ClientQueueDemand {
    /// Lines of these lengths, at least one.
    pub fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        let line = |bytes| Self { lines: 1, bytes };
        let lines = lengths.into_iter().map(line);
        lines.fold(Self::default(), Self::plus)
    }

    pub(super) const fn plus(self, other: Self) -> Self {
        Self {
            lines: self.lines.saturating_add(other.lines),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }

    pub(super) const fn minus(self, other: Self) -> Self {
        Self {
            lines: self.lines.saturating_sub(other.lines),
            bytes: self.bytes.saturating_sub(other.bytes),
        }
    }

    /// How many lines there are.
    #[must_use]
    pub const fn lines(self) -> usize {
        self.lines
    }

    /// How many bytes they have in all.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.bytes
    }
}

/// A queue that takes back room which was not used.
pub trait QueueReservationLedger: Send + Sync {
    /// Takes back the room for these lines.
    fn rollback(&self, demand: ClientQueueDemand);
}

/// Why a queue takes no more lines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkReserveError {
    /// The connection ends.
    Closed,
    /// Too much waits. The client reads too slowly, and its connection has to end.
    Full,
}

impl fmt::Display for SinkReserveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("client sink is closed"),
            Self::Full => formatter.write_str("client sink is full"),
        }
    }
}

impl Error for SinkReserveError {}

/// Why a queue has no place for lines, although there was room for them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueAllocationError {
    /// The operating system gives no memory.
    AllocationFailed,
    /// The connection has ended in the meantime.
    Closed,
}

impl fmt::Display for QueueAllocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => formatter.write_str("queue backing allocation failed"),
            Self::Closed => formatter.write_str("client sink closed before preparation"),
        }
    }
}

impl Error for QueueAllocationError {}

/// Room for lines in a queue, for whose places StateCore still has to bring the memory. The queue
/// has it back when this is dropped.
#[must_use = "the room is given back when this is dropped"]
pub struct TentativeClientQueueReservation {
    demand: ClientQueueDemand,
    backing_charge: u64,
    ledger: Option<Arc<dyn QueueReservationLedger>>,
}

impl TentativeClientQueueReservation {
    /// Room that the queue has counted already.
    pub fn new(
        demand: ClientQueueDemand,
        backing_charge: u64,
        ledger: Arc<dyn QueueReservationLedger>,
    ) -> Self {
        Self {
            demand,
            backing_charge,
            ledger: Some(ledger),
        }
    }

    /// The memory that the places of the lines need. The lines have theirs already.
    #[must_use]
    pub const fn backing_charge(&self) -> u64 {
        self.backing_charge
    }
}

impl Drop for TentativeClientQueueReservation {
    fn drop(&mut self) {
        if let Some(ledger) = self.ledger.take() {
            ledger.rollback(self.demand);
        }
    }
}

/// Places for lines in a queue, with everything that they need.
#[must_use = "the places are given back when this is dropped"]
pub struct ClientQueueReservation {
    room: TentativeClientQueueReservation,
    memory: Option<MemoryPermit>,
    query: Option<QuerySnapshotPermit>,
}

impl ClientQueueReservation {
    /// `memory` is what [`TentativeClientQueueReservation::backing_charge`] asks for.
    pub fn new(room: TentativeClientQueueReservation, memory: Option<MemoryPermit>) -> Self {
        Self {
            room,
            memory,
            query: None,
        }
    }

    /// The lines are the last ones of this long answer.
    pub(crate) fn with_query_snapshot(mut self, query: QuerySnapshotPermit) -> Self {
        self.query = Some(query);
        self
    }

    /// The lines are in the queue now, which keeps the room and what else belongs to them.
    pub(super) fn into_parts(mut self) -> (Option<MemoryPermit>, Option<QuerySnapshotPermit>) {
        self.room.ledger = None;
        (self.memory, self.query)
    }
}

/// The way to one client.
pub trait ClientSink: Send + Sync {
    /// How long ago the TLS handshake was over. From then on the time to register runs.
    fn registration_elapsed_millis(&self) -> u64 {
        0
    }

    /// Names the TLS connection. A device that logs in signs it. Without TLS there is none.
    fn channel_binding(&self) -> Option<ChannelBinding> {
        None
    }

    /// The number of the connection.
    fn generation(&self) -> ConnectionGeneration;

    /// Takes room for lines, for all of them or for none.
    fn try_reserve(
        &self,
        demand: ClientQueueDemand,
    ) -> Result<TentativeClientQueueReservation, SinkReserveError>;

    /// Makes the places for the lines with the memory that they need.
    fn prepare(
        &self,
        tentative: TentativeClientQueueReservation,
        backing: Option<MemoryPermit>,
    ) -> Result<ClientQueueReservation, QueueAllocationError>;

    /// Puts the lines into their places. If the connection has ended, they are dropped.
    fn commit(&self, reservation: ClientQueueReservation, frames: Vec<SharedClientFrame>);

    /// Whether less than half of the queue is taken, so that the next part of a long answer can
    /// follow.
    fn is_below_half(&self) -> bool {
        true
    }

    /// Says which line the client is to get if its connection ends because too much waits for it.
    fn arm_slow_consumer_notice(&self, _notice: SharedClientFrame) {}

    /// Drops the queue and closes the connection.
    fn close_at_once(&self, reason: CloseReason);

    /// Closes the connection when all lines of the queue are written.
    fn close_after_flush(&self, reason: CloseReason);

    /// How full the queue is.
    fn queue_snapshot(&self) -> ClientQueueSnapshot;

    /// Lets the client send requests of at most `limit` bytes. With 0, as at
    /// first, their lines are those of an unknown command. A request that has
    /// begun may still be finished. The client must not be told that it may
    /// send requests before this is called.
    fn allow_requests(&self, _limit: usize) {}

    /// Sends the answer to the request that was handed over last. Only once it
    /// is written does the next request come. An answer without memory of its
    /// own has to be small.
    fn answer(&self, _number: u32, _answer: ServiceObject) {}

    /// Sends a notice. If too many wait, one that says that something has
    /// changed replaces them all.
    fn notice(&self, _bytes: Arc<[u8]>) {}

    /// Returns how much memory the lines that wait for the client, and the
    /// questions that they answer, take at least, in bytes. A line that waits
    /// for several clients counts for each of them.
    fn line_bytes(&self) -> u64 {
        0
    }

    /// Returns the memory that requests, answers and notices on this connection
    /// occupy, in bytes. The request that was handed over does not count.
    fn object_bytes(&self) -> u64 {
        0
    }

    /// How many lines of the client have been passed on to the state owner, which may not have
    /// taken all of them yet.
    fn accepted_lines(&self) -> u64 {
        0
    }

    /// Returns how long the client has been silent since the last line of a
    /// request, or `None` if it never sent one. Nobody else gets to know of
    /// these lines, though they show as well as others that it is there.
    fn request_silence(&self) -> Option<Duration> {
        None
    }
}
