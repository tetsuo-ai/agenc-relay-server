//! The client sink contract and its reservation types.
//!
//! StateCore reserves a whole ordered frame group on a sink before any
//! object is accepted, acquires one global permit batch for the encoded
//! frames and new queue backing, prepares each reservation with exactly its
//! backing permit, and commits without allocation. Every type here has
//! private fields so a mismatched or duplicated reservation cannot be built.

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_client_wire::{MAX_PHYSICAL_LINE_BYTES, MAX_SEMANTIC_REPLIES, RenderedMessage};
use agenc_relay_conversations::login::ChannelBinding;
use tokio::sync::Notify;

use super::objects::ServiceObject;
use super::queue::{OVERFLOW_CELL_CHARGE, OverflowCell};
use crate::RuntimeError;
use crate::budget::{MemoryCharge, MemoryPermit};
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// Maximum frames in one sink demand: the 512 semantic replies of one
/// logical response plus one batch wrapper each (client-wire
/// `MAX_SEMANTIC_REPLIES`).
pub const MAX_DEMAND_FRAMES: usize = MAX_SEMANTIC_REPLIES * 2;
/// Maximum bytes in one sink demand: the normal outbound queue hard maximum
/// of 4 MiB.
pub const MAX_DEMAND_BYTES: usize = 4_194_304;
/// Frames of one demand a queue holds in its existing per-connection state.
/// A larger demand brings exactly one charged storage allocation.
pub const INLINE_DEMAND_FRAMES: usize = 1;

/// One encoded frame shared between every queue that received it.
pub type SharedClientFrame = Arc<RenderedMessage<MemoryPermit>>;

/// The exact additional backing charge of a demand of `frame_count` frames:
/// zero within [`INLINE_DEMAND_FRAMES`], otherwise that of one allocation with
/// room for exactly these frame references. Demands hold
/// at most [`MAX_DEMAND_FRAMES`] frames, so the arithmetic cannot overflow;
/// it saturates rather than wrap for any larger count.
#[must_use]
pub const fn frame_storage_charge(frame_count: usize) -> u64 {
    if frame_count <= INLINE_DEMAND_FRAMES {
        return 0;
    }
    let bytes = (frame_count as u64).saturating_mul(size_of::<SharedClientFrame>() as u64);
    MemoryCharge::allocation_bytes(bytes)
}

struct FlushState {
    acknowledged: AtomicBool,
    notify: Notify,
}

/// Awaitable acknowledgement that a connection writer attempted its final
/// transport flush and shutdown.
#[derive(Clone)]
pub struct FlushAcknowledgement {
    state: Arc<FlushState>,
}

/// One input-free point-in-time view of a client writer queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientQueueSnapshot {
    queued_bytes: u64,
    capacity_bytes: u64,
    query_snapshots: u64,
    query_rows: u64,
    query_bytes: u64,
    largest_query_rows: u64,
    max_query_snapshots_per_session: u64,
}

impl ClientQueueSnapshot {
    /// Builds one snapshot from already bounded queue values.
    #[must_use]
    pub const fn new(queued_bytes: u64, capacity_bytes: u64) -> Self {
        Self {
            queued_bytes,
            capacity_bytes,
            query_snapshots: 0,
            query_rows: 0,
            query_bytes: 0,
            largest_query_rows: 0,
            max_query_snapshots_per_session: 0,
        }
    }

    pub(crate) const fn with_query_usage(
        queued_bytes: u64,
        capacity_bytes: u64,
        query_snapshots: u64,
        query_rows: u64,
        query_bytes: u64,
        largest_query_rows: u64,
        max_query_snapshots_per_session: u64,
    ) -> Self {
        Self {
            queued_bytes,
            capacity_bytes,
            query_snapshots,
            query_rows,
            query_bytes,
            largest_query_rows,
            max_query_snapshots_per_session,
        }
    }

    /// Returns normal and control bytes currently reserved or queued.
    #[must_use]
    pub const fn queued_bytes(self) -> u64 {
        self.queued_bytes
    }

    /// Returns the queue's fixed total byte ceiling.
    #[must_use]
    pub const fn capacity_bytes(self) -> u64 {
        self.capacity_bytes
    }

    /// Returns the number of immutable query snapshots still being delivered.
    #[must_use]
    pub const fn query_snapshots(self) -> u64 {
        self.query_snapshots
    }

    /// Returns the rows retained across live query snapshots.
    #[must_use]
    pub const fn query_rows(self) -> u64 {
        self.query_rows
    }

    /// Returns the charged backing bytes retained by live query snapshots.
    #[must_use]
    pub const fn query_bytes(self) -> u64 {
        self.query_bytes
    }

    /// Returns the largest row count of one live query snapshot.
    #[must_use]
    pub const fn largest_query_rows(self) -> u64 {
        self.largest_query_rows
    }

    /// Returns the largest live snapshot count held by one session.
    #[must_use]
    pub const fn max_query_snapshots_per_session(self) -> u64 {
        self.max_query_snapshots_per_session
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

/// One non-cloneable immutable-query lease retained until its final queued
/// response frame drains. The permit accounts the snapshot backing in the
/// process-wide memory budget for the complete lease lifetime.
#[must_use = "dropping a query snapshot permit releases its row and byte lease"]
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

impl FlushAcknowledgement {
    pub(crate) fn pending() -> Self {
        Self {
            state: Arc::new(FlushState {
                acknowledged: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    /// Creates an already-acknowledged value for closed test and embedding sinks.
    #[must_use]
    pub fn complete() -> Self {
        let acknowledgement = Self::pending();
        acknowledgement.acknowledge();
        acknowledgement
    }

    pub(crate) fn acknowledge(&self) {
        if !self.state.acknowledged.swap(true, Ordering::AcqRel) {
            self.state.notify.notify_waiters();
        }
    }

    /// Returns whether the writer has acknowledged the final flush attempt.
    #[must_use]
    pub fn is_acknowledged(&self) -> bool {
        self.state.acknowledged.load(Ordering::Acquire)
    }

    /// Waits until the writer acknowledges the final flush attempt.
    pub async fn wait(&self) {
        while !self.is_acknowledged() {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_acknowledged() {
                notified.await;
            }
        }
    }
}

/// Monotonic identity of one accepted connection's queue.
///
/// A reservation names the generation it was taken against, so a queue
/// closed and reused for a later connection can never receive a frame
/// reserved for the earlier one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConnectionGeneration(u64);

impl ConnectionGeneration {
    /// Wraps a generation issued by the connection supervisor.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the primitive generation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Process-unique token binding prepared frames to their reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservationToken(u64);

static NEXT_RESERVATION_TOKEN: AtomicU64 = AtomicU64::new(1);

impl ReservationToken {
    fn next() -> Self {
        // Wrapping after 2^64 reservations is unreachable in any process
        // lifetime; the counter only needs to be unique among live values.
        Self(NEXT_RESERVATION_TOKEN.fetch_add(1, Ordering::Relaxed))
    }
}

/// One complete ordered frame group destined for one sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientQueueDemand {
    frame_bytes: Vec<usize>,
    total_bytes: usize,
}

impl ClientQueueDemand {
    /// Validates a nonempty, count- and byte-bounded list of exact encoded
    /// frame lengths in final output order.
    pub fn new(frame_bytes: Vec<usize>) -> Result<Self, RuntimeError> {
        if frame_bytes.is_empty() {
            return Err(RuntimeError::InvalidValue);
        }
        if frame_bytes.len() > MAX_DEMAND_FRAMES {
            return Err(RuntimeError::LimitExceeded);
        }
        let mut total_bytes: usize = 0;
        for bytes in &frame_bytes {
            if *bytes == 0 || *bytes > MAX_PHYSICAL_LINE_BYTES {
                return Err(RuntimeError::InvalidValue);
            }
            total_bytes = total_bytes
                .checked_add(*bytes)
                .ok_or(RuntimeError::Overflow)?;
        }
        if total_bytes > MAX_DEMAND_BYTES {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(Self {
            frame_bytes,
            total_bytes,
        })
    }

    /// Borrows the exact frame lengths in output order.
    #[must_use]
    pub fn frame_bytes(&self) -> &[usize] {
        &self.frame_bytes
    }

    /// Returns the number of frames.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frame_bytes.len()
    }

    /// Returns the checked sum of every frame length.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

/// Logical count rollback for a reservation that was never committed.
///
/// Sink implementations register their queue ledger here; dropping a
/// tentative or prepared reservation returns its item and byte counts
/// exactly once.
pub trait QueueReservationLedger: Send + Sync {
    /// Releases `frames` item slots and `bytes` logical queue bytes.
    fn rollback(&self, frames: usize, bytes: usize);
}

/// The sink refused a whole demand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkReserveError {
    /// The connection is closing; it is no longer a transport recipient.
    Closed,
    /// The logical byte or item ceiling would be exceeded; the sink joins the
    /// slow-consumer close list.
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

/// Preparing a reservation failed before any visible effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueAllocationError {
    /// The supplied permit did not match the exact backing charge.
    PermitMismatch,
    /// The backing allocation could not be created.
    AllocationFailed,
    /// The connection closed between reservation and preparation.
    Closed,
}

impl fmt::Display for QueueAllocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermitMismatch => formatter.write_str("queue backing permit mismatch"),
            Self::AllocationFailed => formatter.write_str("queue backing allocation failed"),
            Self::Closed => formatter.write_str("client sink closed before preparation"),
        }
    }
}

impl Error for QueueAllocationError {}

/// Whole-demand logical reservation on one sink, rolled back on drop.
#[must_use = "dropping a tentative reservation rolls back its logical counts"]
pub struct TentativeClientQueueReservation {
    generation: ConnectionGeneration,
    token: ReservationToken,
    demand: ClientQueueDemand,
    backing_charge: u64,
    overflow: bool,
    ledger: Option<Arc<dyn QueueReservationLedger>>,
}

impl TentativeClientQueueReservation {
    /// Records a reservation the sink has already admitted against its
    /// ledger; `backing_charge` is the exact additional allocation charge,
    /// zero when existing backing suffices.
    pub fn new(
        generation: ConnectionGeneration,
        demand: ClientQueueDemand,
        backing_charge: u64,
        ledger: Arc<dyn QueueReservationLedger>,
    ) -> Self {
        Self {
            generation,
            token: ReservationToken::next(),
            demand,
            backing_charge,
            overflow: false,
            ledger: Some(ledger),
        }
    }

    /// Marks a demand reserved beyond the sink's fixed entries: it brings one
    /// more charged cell, which `prepare` allocates beside any frame storage.
    pub(crate) const fn beyond_fixed_entries(mut self) -> Self {
        self.backing_charge = self.backing_charge.saturating_add(OVERFLOW_CELL_CHARGE);
        self.overflow = true;
        self
    }

    /// Returns the queue generation this reservation is bound to.
    #[must_use]
    pub const fn generation(&self) -> ConnectionGeneration {
        self.generation
    }

    /// Returns the exact additional backing charge, possibly zero.
    #[must_use]
    pub const fn backing_charge(&self) -> u64 {
        self.backing_charge
    }

    /// Borrows the reserved demand.
    #[must_use]
    pub const fn demand(&self) -> &ClientQueueDemand {
        &self.demand
    }

    fn disarm(&mut self) -> Option<Arc<dyn QueueReservationLedger>> {
        self.ledger.take()
    }
}

impl Drop for TentativeClientQueueReservation {
    fn drop(&mut self) {
        if let Some(ledger) = self.ledger.take() {
            ledger.rollback(self.demand.frame_count(), self.demand.total_bytes());
        }
    }
}

/// Exact-capacity storage for one demand's frame references, created by
/// `prepare` after its permit exists so `commit` fills it without allocating.
pub struct PreparedFrameStorage {
    frames: VecDeque<SharedClientFrame>,
}

impl PreparedFrameStorage {
    fn allocate(frame_count: usize) -> Result<Self, QueueAllocationError> {
        let mut frames = VecDeque::new();
        frames
            .try_reserve_exact(frame_count)
            .map_err(|_| QueueAllocationError::AllocationFailed)?;
        Ok(Self { frames })
    }

    /// Returns the frame references the storage holds without growing.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.frames.capacity()
    }

    /// Moves `frames` in order into the prepared capacity, or returns `None`
    /// without allocating when they exceed it.
    #[must_use]
    pub fn fill(mut self, frames: Vec<SharedClientFrame>) -> Option<VecDeque<SharedClientFrame>> {
        if frames.len() > self.frames.capacity() {
            return None;
        }
        self.frames.extend(frames);
        Some(self.frames)
    }
}

/// A tentative reservation paired with exactly its backing permit and the
/// one backing allocation that permit pays for.
#[must_use = "dropping a prepared reservation rolls back its logical counts and permit"]
pub struct ClientQueueReservation {
    tentative: TentativeClientQueueReservation,
    // Fields drop in declaration order: free the storage before its permit.
    storage: Option<PreparedFrameStorage>,
    cell: Option<OverflowCell>,
    backing: Option<MemoryPermit>,
    query_snapshot: Option<QuerySnapshotPermit>,
}

impl ClientQueueReservation {
    /// Pairs a reservation with its permit: none when the backing charge is
    /// zero, exactly one matching permit otherwise. A matching permit pays
    /// for the one exact-capacity frame storage created here. A mismatch or
    /// allocation failure drops the tentative reservation, rolling the whole
    /// demand back before any visible effect.
    pub fn prepare(
        tentative: TentativeClientQueueReservation,
        backing: Option<MemoryPermit>,
    ) -> Result<Self, QueueAllocationError> {
        let matches = match &backing {
            None => tentative.backing_charge() == 0,
            Some(permit) => {
                tentative.backing_charge() != 0 && permit.bytes() == tentative.backing_charge()
            }
        };
        if !matches {
            return Err(QueueAllocationError::PermitMismatch);
        }
        let frame_count = tentative.demand().frame_count();
        let storage = (frame_count > INLINE_DEMAND_FRAMES)
            .then(|| PreparedFrameStorage::allocate(frame_count))
            .transpose()?;
        let cell = tentative
            .overflow
            .then(OverflowCell::allocate)
            .transpose()?;
        Ok(Self {
            tentative,
            storage,
            cell,
            backing,
            query_snapshot: None,
        })
    }

    /// Whether the demand waits in a fixed entry rather than a charged cell.
    #[cfg(test)]
    pub(crate) const fn cell_is_absent(&self) -> bool {
        self.cell.is_none()
    }

    pub(crate) fn with_query_snapshot(mut self, snapshot: QuerySnapshotPermit) -> Self {
        self.query_snapshot = Some(snapshot);
        self
    }

    /// Returns the queue generation this reservation is bound to.
    #[must_use]
    pub const fn generation(&self) -> ConnectionGeneration {
        self.tentative.generation()
    }

    /// Borrows the reserved demand.
    #[must_use]
    pub const fn demand(&self) -> &ClientQueueDemand {
        self.tentative.demand()
    }

    /// Returns the token that prepared frames must carry.
    #[must_use]
    pub const fn token(&self) -> ReservationToken {
        self.tentative.token
    }

    /// Transfers the counts and permit to the queue, disarming rollback.
    ///
    /// Only a sink implementation calls this from `commit`; the returned
    /// transfer owns the backing permit for the queue's lifetime.
    pub fn into_transfer(mut self) -> QueueTransfer {
        let ledger = self.tentative.disarm();
        QueueTransfer {
            generation: self.tentative.generation(),
            frame_count: self.tentative.demand().frame_count(),
            total_bytes: self.tentative.demand().total_bytes(),
            storage: self.storage.take(),
            cell: self.cell.take(),
            backing: self.backing.take(),
            query_snapshot: self.query_snapshot.take(),
            ledger,
        }
    }
}

/// The counts, storage, and permit moved into a queue by a committed
/// reservation.
#[must_use]
pub struct QueueTransfer {
    generation: ConnectionGeneration,
    frame_count: usize,
    total_bytes: usize,
    // Fields drop in declaration order: free the storage before its permit.
    storage: Option<PreparedFrameStorage>,
    cell: Option<OverflowCell>,
    backing: Option<MemoryPermit>,
    query_snapshot: Option<QuerySnapshotPermit>,
    ledger: Option<Arc<dyn QueueReservationLedger>>,
}

impl QueueTransfer {
    /// Returns the generation the frames belong to.
    #[must_use]
    pub const fn generation(&self) -> ConnectionGeneration {
        self.generation
    }

    /// Returns the transferred item count.
    #[must_use]
    pub const fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Returns the transferred logical bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Takes the backing permit so the queue can hold it beside its storage.
    pub fn take_backing(&mut self) -> Option<MemoryPermit> {
        self.backing.take()
    }

    /// Takes the storage `prepare` created for this demand, if it was charged.
    pub fn take_storage(&mut self) -> Option<PreparedFrameStorage> {
        self.storage.take()
    }

    /// Takes the cell `prepare` created for a demand beyond the fixed entries.
    pub(crate) fn take_cell(&mut self) -> Option<OverflowCell> {
        self.cell.take()
    }

    pub(crate) fn query_snapshot_usage(&self) -> Option<(u64, u64)> {
        self.query_snapshot
            .as_ref()
            .map(|snapshot| (snapshot.rows(), snapshot.bytes()))
    }

    pub(crate) fn take_query_snapshot(&mut self) -> Option<QuerySnapshotPermit> {
        self.query_snapshot.take()
    }

    /// Releases the logical counts and any remaining permit as one operation,
    /// for a commit that arrives after transport cancellation began.
    pub fn discard(mut self) {
        if let Some(ledger) = self.ledger.take() {
            ledger.rollback(self.frame_count, self.total_bytes);
        }
        self.storage = None;
        self.cell = None;
        self.backing = None;
        self.query_snapshot = None;
    }
}

/// Encoded frames bound to one prepared reservation.
///
/// The only constructor checks every frame length against the reservation's
/// demand, so `ClientSink::commit` never inspects the frames again.
pub struct BoundedSharedClientFrames {
    token: ReservationToken,
    frames: Vec<SharedClientFrame>,
}

impl BoundedSharedClientFrames {
    /// Binds encoded frames to the reservation they were measured for.
    pub fn for_reservation(
        reservation: &ClientQueueReservation,
        frames: Vec<SharedClientFrame>,
    ) -> Result<Self, RuntimeError> {
        let expected = reservation.demand().frame_bytes();
        if frames.len() != expected.len() {
            return Err(RuntimeError::InvalidValue);
        }
        for (frame, bytes) in frames.iter().zip(expected) {
            if frame.as_bytes().len() != *bytes {
                return Err(RuntimeError::InvalidValue);
            }
        }
        Ok(Self {
            token: reservation.token(),
            frames,
        })
    }

    /// Returns the token of the reservation these frames belong to.
    #[must_use]
    pub const fn token(&self) -> ReservationToken {
        self.token
    }

    /// Consumes the frames in output order.
    #[must_use]
    pub fn into_frames(self) -> Vec<SharedClientFrame> {
        self.frames
    }

    /// Returns the number of frames.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns whether the group is empty, which construction forbids.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

/// The output owner one connection exposes to StateCore.
pub trait ClientSink: Send + Sync {
    /// Time already spent upgrading and admitting this connection after TLS.
    /// Ordinary stream and embedding sinks retain the existing zero offset.
    fn registration_elapsed_millis(&self) -> u64 {
        0
    }

    /// Names the TLS connection. A device that logs in signs it. Without TLS there is none.
    fn channel_binding(&self) -> Option<ChannelBinding> {
        None
    }

    /// Returns the live queue generation.
    fn generation(&self) -> ConnectionGeneration;

    /// Reserves the whole demand or reports the sink closed or full.
    fn try_reserve(
        &self,
        demand: ClientQueueDemand,
    ) -> Result<TentativeClientQueueReservation, SinkReserveError>;

    /// Creates the backing allocation the reservation charged, consuming
    /// exactly the matching permit.
    fn prepare(
        &self,
        tentative: TentativeClientQueueReservation,
        backing: Option<MemoryPermit>,
    ) -> Result<ClientQueueReservation, QueueAllocationError>;

    /// Enqueues the frames into the prepared slots without allocating.
    fn commit(&self, reservation: ClientQueueReservation, frames: BoundedSharedClientFrames);

    /// Arms the one shared `ERROR` line that a close because of waiting
    /// output delivers from the reserved control slot. Embedding sinks
    /// without a transport ignore it.
    fn arm_slow_consumer_notice(&self, _notice: SharedClientFrame) {}

    /// Destroys the queue and closes the connection.
    fn close_at_once(&self, reason: CloseReason);

    /// Queues an orderly close after all already accepted frames and returns
    /// an acknowledgement completed by the transport writer.
    fn close_after_flush(&self, reason: CloseReason) -> FlushAcknowledgement;

    /// Queues an orderly daemon shutdown after all accepted frames.
    fn shutdown_after_flush(&self) -> FlushAcknowledgement {
        self.close_after_flush(CloseReason::Shutdown)
    }

    /// Copies input-free writer queue occupancy without exposing queued
    /// frames or connection identity.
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

    /// Returns how long the client has been silent since the last line of a
    /// request, or `None` if it never sent one. Nobody else gets to know of
    /// these lines, though they show as well as others that it is there.
    fn request_silence(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge};

    #[derive(Default)]
    struct CountingLedger {
        frames: AtomicUsize,
        bytes: AtomicUsize,
    }

    impl QueueReservationLedger for CountingLedger {
        fn rollback(&self, frames: usize, bytes: usize) {
            self.frames.fetch_add(frames, Ordering::SeqCst);
            self.bytes.fetch_add(bytes, Ordering::SeqCst);
        }
    }

    fn demand(frames: &[usize]) -> Result<ClientQueueDemand, RuntimeError> {
        ClientQueueDemand::new(frames.to_vec())
    }

    #[test]
    fn demands_reject_empty_oversized_and_over_ceiling_groups() -> Result<(), RuntimeError> {
        assert_eq!(demand(&[]).err(), Some(RuntimeError::InvalidValue));
        assert_eq!(demand(&[0]).err(), Some(RuntimeError::InvalidValue));
        assert_eq!(
            demand(&[MAX_PHYSICAL_LINE_BYTES + 1]).err(),
            Some(RuntimeError::InvalidValue)
        );
        assert_eq!(
            ClientQueueDemand::new(vec![1; MAX_DEMAND_FRAMES + 1]).err(),
            Some(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            ClientQueueDemand::new(vec![MAX_PHYSICAL_LINE_BYTES; MAX_DEMAND_FRAMES]).err(),
            Some(RuntimeError::LimitExceeded)
        );
        let accepted = demand(&[MAX_PHYSICAL_LINE_BYTES, 1])?;
        assert_eq!(accepted.frame_count(), 2);
        assert_eq!(accepted.total_bytes(), MAX_PHYSICAL_LINE_BYTES + 1);
        assert_eq!(accepted.frame_bytes(), &[MAX_PHYSICAL_LINE_BYTES, 1]);
        Ok(())
    }

    #[test]
    fn dropping_a_tentative_reservation_rolls_back_exactly_once() -> Result<(), RuntimeError> {
        let ledger = Arc::new(CountingLedger::default());
        let tentative = TentativeClientQueueReservation::new(
            ConnectionGeneration::new(7),
            demand(&[10, 20])?,
            0,
            ledger.clone(),
        );
        assert_eq!(tentative.generation(), ConnectionGeneration::new(7));
        assert_eq!(tentative.backing_charge(), 0);
        assert_eq!(tentative.demand().frame_count(), 2);
        drop(tentative);
        assert_eq!(ledger.frames.load(Ordering::SeqCst), 2);
        assert_eq!(ledger.bytes.load(Ordering::SeqCst), 30);
        Ok(())
    }

    #[test]
    fn prepare_requires_exactly_the_matching_permit() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(100_000);
        let mut batch =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(8_192)])?)?;
        let ledger = Arc::new(CountingLedger::default());
        let base = demand(&[100])?;
        let charged = || {
            TentativeClientQueueReservation::new(
                ConnectionGeneration::new(1),
                base.clone(),
                4_096,
                ledger.clone(),
            )
        };

        let wrong_size = batch.split_exact(8_192).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(
            ClientQueueReservation::prepare(charged(), Some(wrong_size)).err(),
            Some(QueueAllocationError::PermitMismatch)
        );
        assert_eq!(
            ClientQueueReservation::prepare(charged(), None).err(),
            Some(QueueAllocationError::PermitMismatch)
        );
        assert_eq!(
            ledger.frames.load(Ordering::SeqCst),
            2,
            "each mismatch rolled back"
        );

        let zero_charge = TentativeClientQueueReservation::new(
            ConnectionGeneration::new(1),
            demand(&[100])?,
            0,
            ledger.clone(),
        );
        let stray = batch.split_exact(0).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(
            ClientQueueReservation::prepare(zero_charge, Some(stray)).err(),
            Some(QueueAllocationError::PermitMismatch)
        );
        assert_eq!(
            budget.available(),
            100_000,
            "every mismatched permit returned its bytes and the batch is fully split"
        );
        assert_eq!(batch.total(), 0);
        Ok(())
    }

    #[test]
    fn prepared_storage_takes_exactly_its_capacity() -> Result<(), RuntimeError> {
        use crate::budget::PermitCursor;
        use agenc_relay_client_wire::WireMessage;
        let budget = MemoryBudget::new(100_000);
        let message = WireMessage::new("server.test", "NOTICE", &["*"], Some("fill"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let measured = message.measure().map_err(|_| RuntimeError::InvalidValue)?;
        let bytes = u64::try_from(measured.bytes()).map_err(|_| RuntimeError::Overflow)?;
        let mut batch =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::allocation(
                bytes,
            )?])?)?;
        let frame: SharedClientFrame = Arc::new(
            measured
                .encode(&mut PermitCursor::new(&mut batch))
                .map_err(|_| RuntimeError::InvalidValue)?,
        );
        let storage = PreparedFrameStorage::allocate(2).map_err(|_| RuntimeError::InvalidValue)?;
        assert!(storage.capacity() >= 2);
        assert!(
            storage.fill(vec![frame.clone(); 3]).is_none(),
            "more frames than the prepared capacity are refused"
        );
        let storage = PreparedFrameStorage::allocate(2).map_err(|_| RuntimeError::InvalidValue)?;
        let filled = storage
            .fill(vec![frame.clone(), frame])
            .ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(filled.len(), 2);
        Ok(())
    }

    #[test]
    fn bound_frames_must_match_the_reservation_count_and_sizes() -> Result<(), RuntimeError> {
        use crate::budget::PermitCursor;
        use agenc_relay_client_wire::WireMessage;
        let budget = MemoryBudget::new(100_000);
        let message = WireMessage::new("server.test", "NOTICE", &["*"], Some("fill"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let measured = message.measure().map_err(|_| RuntimeError::InvalidValue)?;
        let bytes = measured.bytes();
        let mut batch = budget.try_acquire_batch(BoundedMemoryCharges::new(&[
            MemoryCharge::allocation(u64::try_from(bytes).map_err(|_| RuntimeError::Overflow)?)?,
            MemoryCharge::fixed(4_096),
        ])?)?;
        let frame: SharedClientFrame = Arc::new(
            measured
                .encode(&mut PermitCursor::new(&mut batch))
                .map_err(|_| RuntimeError::InvalidValue)?,
        );
        let ledger = Arc::new(CountingLedger::default());
        let reservation = |frames: &[usize]| -> Result<ClientQueueReservation, RuntimeError> {
            let tentative = TentativeClientQueueReservation::new(
                ConnectionGeneration::new(3),
                demand(frames)?,
                0,
                ledger.clone(),
            );
            ClientQueueReservation::prepare(tentative, None).map_err(|_| RuntimeError::InvalidValue)
        };
        assert_eq!(
            BoundedSharedClientFrames::for_reservation(
                &reservation(&[bytes, bytes])?,
                vec![frame.clone()]
            )
            .err(),
            Some(RuntimeError::InvalidValue),
            "fewer frames than reserved"
        );
        assert_eq!(
            BoundedSharedClientFrames::for_reservation(
                &reservation(&[bytes + 1])?,
                vec![frame.clone()]
            )
            .err(),
            Some(RuntimeError::InvalidValue),
            "a frame of another size"
        );
        assert!(
            BoundedSharedClientFrames::for_reservation(&reservation(&[bytes])?, vec![frame])
                .is_ok()
        );
        drop(batch);
        Ok(())
    }

    #[test]
    fn a_committed_transfer_disarms_rollback_and_discard_releases_once() -> Result<(), RuntimeError>
    {
        let budget = MemoryBudget::new(100_000);
        let mut batch =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(4_096)])?)?;
        let ledger = Arc::new(CountingLedger::default());
        let tentative = TentativeClientQueueReservation::new(
            ConnectionGeneration::new(3),
            demand(&[50, 60])?,
            4_096,
            ledger.clone(),
        );
        let permit = batch.split_exact(4_096).ok_or(RuntimeError::InvalidValue)?;
        let prepared = ClientQueueReservation::prepare(tentative, Some(permit))
            .map_err(|_| RuntimeError::InvalidValue)?;
        assert_eq!(prepared.generation(), ConnectionGeneration::new(3));
        assert_eq!(prepared.demand().total_bytes(), 110);
        let token = prepared.token();

        let mut transfer = prepared.into_transfer();
        assert_eq!(transfer.generation(), ConnectionGeneration::new(3));
        assert_eq!(transfer.frame_count(), 2);
        assert_eq!(transfer.total_bytes(), 110);
        assert_eq!(
            ledger.frames.load(Ordering::SeqCst),
            0,
            "commit disarmed rollback"
        );
        let backing = transfer.take_backing().ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(backing.bytes(), 4_096);
        assert!(transfer.take_backing().is_none());
        transfer.discard();
        assert_eq!(ledger.frames.load(Ordering::SeqCst), 2);
        assert_eq!(ledger.bytes.load(Ordering::SeqCst), 110);
        drop(backing);
        drop(batch);
        assert_eq!(budget.available(), 100_000);
        assert_ne!(token, ReservationToken(0));
        Ok(())
    }
}
