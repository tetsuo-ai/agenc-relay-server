//! Lines for many clients at once.
//!
//! Before a change happens, the room for all lines about it is reserved: a place in the queue of
//! each client, and the memory. Then the lines are written, each of them once for all who read the
//! same. If anything fails until here, everything is given back and nobody notices. What follows
//! cannot fail: the lines are put into the queues.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use agenc_relay_client_wire::{RenderError, RenderedMessage, WireMessage};

use crate::RuntimeError;
use crate::budget::{MemoryBudget, MemoryPermit, allocation_charge};
use crate::connection::sink::{
    ClientQueueDemand, ClientQueueReservation, ClientSink, ConnectionGeneration, MAX_DEMAND_BYTES,
    MAX_DEMAND_FRAMES, QuerySnapshotPermit, QueueAllocationError, SharedClientFrame,
    SinkReserveError, TentativeClientQueueReservation,
};
use crate::listener::MAX_CLIENT_CONNECTIONS;
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// All clients of a relay. The members of all channels of a user hear of its new nickname and of its
/// end.
pub const MAX_FANOUT_TARGETS: usize = MAX_CLIENT_CONNECTIONS;
/// As many different lines as a single client can get at once.
pub const MAX_FANOUT_FRAMES: usize = MAX_DEMAND_FRAMES;

/// A client that can get lines.
pub struct FanoutTarget {
    /// The connection.
    pub generation: ConnectionGeneration,
    /// Its queue.
    pub sink: Arc<dyn ClientSink>,
}

/// A line and the places of those who get it in the list of targets.
pub struct FanoutFrame {
    message: WireMessage,
    recipients: Vec<usize>,
}

impl FanoutFrame {
    /// Refuses a line for nobody, and one that somebody would get twice.
    pub fn new(message: WireMessage, recipients: Vec<usize>) -> Result<Self, RuntimeError> {
        if recipients.is_empty() {
            return Err(RuntimeError::InvalidValue);
        }
        let mut seen = BTreeSet::new();
        if !recipients.iter().all(|index| seen.insert(*index)) {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self {
            message,
            recipients,
        })
    }
}

/// Who gets which lines. Each client gets its lines in the order in which they stand here.
pub struct FanoutRequest {
    targets: Vec<FanoutTarget>,
    frames: Vec<FanoutFrame>,
}

impl FanoutRequest {
    /// Nobody is told anything.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            targets: Vec::new(),
            frames: Vec::new(),
        }
    }

    /// Refuses too much, a client that is there twice, and a line for somebody who is not there.
    pub fn new(targets: Vec<FanoutTarget>, frames: Vec<FanoutFrame>) -> Result<Self, RuntimeError> {
        if targets.len() > MAX_FANOUT_TARGETS || frames.len() > MAX_FANOUT_FRAMES {
            return Err(RuntimeError::LimitExceeded);
        }
        let mut generations = BTreeSet::new();
        let targets_are_distinct = targets.iter().all(|target| {
            target.generation == target.sink.generation() && generations.insert(target.generation)
        });
        if !targets_are_distinct {
            return Err(RuntimeError::InvalidValue);
        }
        let in_range = frames
            .iter()
            .flat_map(|frame| frame.recipients.iter())
            .all(|index| *index < targets.len());
        if !in_range {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self { targets, frames })
    }

    /// Adds lines for further groups of clients behind all others. A client may be there already.
    pub(crate) fn extended(
        self,
        additions: Vec<(Vec<FanoutTarget>, Vec<WireMessage>)>,
    ) -> Result<Self, RuntimeError> {
        let Self {
            mut targets,
            mut frames,
        } = self;
        let mut positions: BTreeMap<_, _> = targets
            .iter()
            .enumerate()
            .map(|(position, target)| (target.generation, position))
            .collect();
        for (group, messages) in additions {
            let mut recipients = Vec::with_capacity(group.len());
            for target in group {
                let next = targets.len();
                let position = *positions.entry(target.generation).or_insert(next);
                if position == next {
                    targets.push(target);
                }
                recipients.push(position);
            }
            for message in messages {
                frames.push(FanoutFrame::new(message, recipients.clone())?);
            }
        }
        Self::new(targets, frames)
    }

    /// How many clients get something.
    #[must_use]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    /// How many different lines there are.
    #[cfg(test)]
    pub(crate) fn frame_count(&self) -> usize {
        self.frames.len()
    }
}

/// Why lines cannot be sent. Nothing has changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FanoutRefused {
    /// Something cannot be written as a line.
    Render(RenderError),
    /// The memory budget has no room left.
    MemoryExhausted,
    /// A queue could not grow.
    Prepare(QueueAllocationError),
    /// It is too much, or was put together wrongly.
    Invalid(RuntimeError),
}

impl fmt::Display for FanoutRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Render(error) => write!(formatter, "fanout render failed: {error}"),
            Self::MemoryExhausted => formatter.write_str("fanout memory budget exhausted"),
            Self::Prepare(error) => write!(formatter, "fanout preparation failed: {error}"),
            Self::Invalid(error) => write!(formatter, "fanout request invalid: {error}"),
        }
    }
}

impl std::error::Error for FanoutRefused {}

impl From<RuntimeError> for FanoutRefused {
    fn from(error: RuntimeError) -> Self {
        Self::Invalid(error)
    }
}

impl From<RenderError> for FanoutRefused {
    fn from(error: RenderError) -> Self {
        Self::Render(error)
    }
}

struct FanoutEntry {
    sink: Arc<dyn ClientSink>,
    reservation: ClientQueueReservation,
    frames: Vec<SharedClientFrame>,
}

/// The lines with their places in the queues. A client that has left gets nothing, and is not in
/// here.
#[must_use = "dropping a reservation gives back all places and the memory"]
pub struct FanoutReservation {
    entries: Vec<FanoutEntry>,
    /// The clients whose queue is full.
    slow_consumers: Vec<FanoutTarget>,
}

impl FanoutReservation {
    /// How many clients get their lines.
    #[cfg(test)]
    pub(crate) fn reserved_sinks(&self) -> usize {
        self.entries.len()
    }

    /// How many clients will be closed, because their queue is full.
    #[must_use]
    pub fn slow_consumer_count(&self) -> usize {
        self.slow_consumers.len()
    }

    /// Sends the lines and closes the clients whose queue is full. Returns those.
    pub fn commit(self) -> Vec<ConnectionGeneration> {
        for consumer in &self.slow_consumers {
            consumer.sink.close_at_once(CloseReason::SlowConsumer);
        }
        for entry in self.entries {
            entry.sink.commit(entry.reservation, entry.frames);
        }
        let closed = self.slow_consumers.into_iter();
        closed.map(|consumer| consumer.generation).collect()
    }
}

struct Tentative {
    target: usize,
    reservation: TentativeClientQueueReservation,
    frame_indices: Vec<usize>,
}

struct QueuePass {
    tentatives: Vec<Tentative>,
    slow_consumers: Vec<FanoutTarget>,
}

/// Reserves the room for all lines or for none.
#[cfg(test)]
pub(crate) fn reserve(
    request: &FanoutRequest,
    budget: &MemoryBudget,
) -> Result<FanoutReservation, FanoutRefused> {
    reserve_bounded(request, budget, MAX_DEMAND_BYTES)
}

/// Reserves the room for all lines or for none. No client gets more than so many bytes at once.
pub(crate) fn reserve_bounded(
    request: &FanoutRequest,
    budget: &MemoryBudget,
    max_response_batch_bytes: usize,
) -> Result<FanoutReservation, FanoutRefused> {
    reserve_inner(request, budget, max_response_batch_bytes, None)
}

/// The same for the last part of a long answer. What the client has asked for counts as its question
/// until it has read this part.
pub(crate) fn reserve_query(
    request: &FanoutRequest,
    budget: &MemoryBudget,
    max_response_batch_bytes: usize,
    query_snapshot: QuerySnapshotPermit,
) -> Result<FanoutReservation, FanoutRefused> {
    if request.target_count() != 1 {
        return Err(RuntimeError::InvalidValue.into());
    }
    reserve_inner(
        request,
        budget,
        max_response_batch_bytes,
        Some(query_snapshot),
    )
}

fn reserve_inner(
    request: &FanoutRequest,
    budget: &MemoryBudget,
    max_response_batch_bytes: usize,
    mut query_snapshot: Option<QuerySnapshotPermit>,
) -> Result<FanoutReservation, FanoutRefused> {
    if max_response_batch_bytes == 0 || max_response_batch_bytes > MAX_DEMAND_BYTES {
        return Err(RuntimeError::InvalidValue.into());
    }
    let sizes = measure_all(&request.frames)?;
    let pass = reserve_queues(request, &sizes, max_response_batch_bytes)?;
    if pass.tentatives.is_empty() {
        return Ok(FanoutReservation {
            entries: Vec::new(),
            slow_consumers: pass.slow_consumers,
        });
    }
    let needed = needed_frames(&pass.tentatives);
    let charge = charge_of(&sizes, &needed, &pass.tentatives)?;
    let mut memory = budget
        .try_acquire(charge)
        .map_err(|_| FanoutRefused::MemoryExhausted)?;
    let encoded = encode_frames(&request.frames, &needed, &mut memory)?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(pass.tentatives.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for tentative in pass.tentatives {
        let snapshot = (tentative.target == 0)
            .then(|| query_snapshot.take())
            .flatten();
        match prepare_entry(request, tentative, &encoded, &mut memory, snapshot) {
            Ok(entry) => entries.push(entry),
            // Its connection has ended since the queues were reserved.
            Err(FanoutRefused::Prepare(QueueAllocationError::Closed)) => {}
            Err(refused) => return Err(refused),
        }
    }
    Ok(FanoutReservation {
        entries,
        slow_consumers: pass.slow_consumers,
    })
}

/// How long each line will be.
fn measure_all(frames: &[FanoutFrame]) -> Result<Vec<usize>, FanoutRefused> {
    let mut sizes = Vec::new();
    sizes
        .try_reserve_exact(frames.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for frame in frames {
        sizes.push(frame.message.measure()?.bytes());
    }
    Ok(sizes)
}

/// Asks the queue of each client for room for all its lines together.
fn reserve_queues(
    request: &FanoutRequest,
    sizes: &[usize],
    max_response_batch_bytes: usize,
) -> Result<QueuePass, FanoutRefused> {
    let mut per_target: Vec<Vec<usize>> = request.targets.iter().map(|_| Vec::new()).collect();
    for (index, frame) in request.frames.iter().enumerate() {
        for recipient in &frame.recipients {
            let list = per_target
                .get_mut(*recipient)
                .ok_or(RuntimeError::InvalidValue)?;
            list.push(index);
        }
    }
    let mut pass = QueuePass {
        tentatives: Vec::new(),
        slow_consumers: Vec::new(),
    };
    for (target, frame_indices) in per_target.into_iter().enumerate() {
        if frame_indices.is_empty() {
            continue;
        }
        let entry = request
            .targets
            .get(target)
            .ok_or(RuntimeError::InvalidValue)?;
        let sizes = frame_indices.iter().filter_map(|index| sizes.get(*index));
        let demand = ClientQueueDemand::new(sizes.copied());
        if demand.bytes() > max_response_batch_bytes {
            return Err(RuntimeError::LimitExceeded.into());
        }
        match entry.sink.try_reserve(demand) {
            Ok(reservation) => pass.tentatives.push(Tentative {
                target,
                reservation,
                frame_indices,
            }),
            Err(SinkReserveError::Closed) => {}
            Err(SinkReserveError::Full) => pass.slow_consumers.push(FanoutTarget {
                generation: entry.generation,
                sink: Arc::clone(&entry.sink),
            }),
        }
    }
    Ok(pass)
}

/// The lines that at least one client gets.
fn needed_frames(tentatives: &[Tentative]) -> BTreeSet<usize> {
    tentatives
        .iter()
        .flat_map(|tentative| tentative.frame_indices.iter().copied())
        .collect()
}

/// The memory for each line and for the queues that have to grow.
fn charge_of(
    sizes: &[usize],
    needed: &BTreeSet<usize>,
    tentatives: &[Tentative],
) -> Result<u64, FanoutRefused> {
    let mut charge = 0;
    for index in needed {
        charge += allocation_charge(*sizes.get(*index).ok_or(RuntimeError::InvalidValue)?);
    }
    let queues = tentatives.iter();
    let queues = queues.map(|tentative| tentative.reservation.backing_charge());
    Ok(charge + queues.sum::<u64>())
}

/// Writes each line once, into the memory that was taken for it.
fn encode_frames(
    frames: &[FanoutFrame],
    needed: &BTreeSet<usize>,
    memory: &mut MemoryPermit,
) -> Result<Vec<Option<Arc<RenderedMessage<MemoryPermit>>>>, FanoutRefused> {
    let mut encoded: Vec<Option<Arc<RenderedMessage<MemoryPermit>>>> = Vec::new();
    encoded
        .try_reserve_exact(frames.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for (index, frame) in frames.iter().enumerate() {
        if !needed.contains(&index) {
            encoded.push(None);
            continue;
        }
        let rendered = frame.message.measure()?.encode(memory)?;
        encoded.push(Some(Arc::new(rendered)));
    }
    Ok(encoded)
}

/// Lets the queue of a client grow, if it has to, and puts the lines of this client together.
fn prepare_entry(
    request: &FanoutRequest,
    tentative: Tentative,
    encoded: &[Option<Arc<RenderedMessage<MemoryPermit>>>],
    memory: &mut MemoryPermit,
    query_snapshot: Option<QuerySnapshotPermit>,
) -> Result<FanoutEntry, FanoutRefused> {
    let sink = Arc::clone(
        &request
            .targets
            .get(tentative.target)
            .ok_or(RuntimeError::InvalidValue)?
            .sink,
    );
    let backing = match tentative.reservation.backing_charge() {
        0 => None,
        charge => Some(memory.split(charge).ok_or(RuntimeError::InvalidValue)?),
    };
    let mut reservation = sink
        .prepare(tentative.reservation, backing)
        .map_err(FanoutRefused::Prepare)?;
    if let Some(snapshot) = query_snapshot {
        reservation = reservation.with_query_snapshot(snapshot);
    }
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(tentative.frame_indices.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for index in &tentative.frame_indices {
        let frame = encoded
            .get(*index)
            .and_then(Option::as_ref)
            .ok_or(RuntimeError::InvalidValue)?;
        frames.push(Arc::clone(frame));
    }
    Ok(FanoutEntry {
        sink,
        reservation,
        frames,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::connection::sink::{
        ClientQueueReservation, QueryTotals, QueueReservationLedger,
        TentativeClientQueueReservation,
    };

    #[derive(Clone, Copy)]
    enum ReserveMode {
        Admit,
        /// The queue needs memory for the lines.
        Grow,
        Full,
        Closed,
        /// Admits, and then cannot be prepared.
        AdmitOnly(QueueAllocationError),
    }

    #[derive(Default)]
    struct CountingLedger {
        frames: AtomicUsize,
        bytes: AtomicUsize,
    }

    impl QueueReservationLedger for CountingLedger {
        fn rollback(&self, demand: ClientQueueDemand) {
            self.frames.fetch_add(demand.lines(), Ordering::SeqCst);
            self.bytes.fetch_add(demand.bytes(), Ordering::SeqCst);
        }
    }

    struct RecordingSink {
        generation: ConnectionGeneration,
        mode: ReserveMode,
        ledger: Arc<CountingLedger>,
        commits: AtomicUsize,
        closes: AtomicUsize,
        first_frame: AtomicUsize,
    }

    impl RecordingSink {
        fn new(generation: u64, mode: ReserveMode) -> Arc<Self> {
            Arc::new(Self {
                generation: ConnectionGeneration::new(generation),
                mode,
                ledger: Arc::new(CountingLedger::default()),
                commits: AtomicUsize::new(0),
                closes: AtomicUsize::new(0),
                first_frame: AtomicUsize::new(0),
            })
        }

        fn target(self: &Arc<Self>) -> FanoutTarget {
            let sink: Arc<dyn ClientSink> = Arc::clone(self) as Arc<dyn ClientSink>;
            FanoutTarget {
                generation: self.generation,
                sink,
            }
        }
    }

    impl ClientSink for RecordingSink {
        fn generation(&self) -> ConnectionGeneration {
            self.generation
        }

        fn try_reserve(
            &self,
            demand: ClientQueueDemand,
        ) -> Result<TentativeClientQueueReservation, SinkReserveError> {
            let backing_charge = match self.mode {
                ReserveMode::Admit | ReserveMode::AdmitOnly(_) => 0,
                ReserveMode::Grow => 1,
                ReserveMode::Full => return Err(SinkReserveError::Full),
                ReserveMode::Closed => return Err(SinkReserveError::Closed),
            };
            Ok(TentativeClientQueueReservation::new(
                demand,
                backing_charge,
                Arc::clone(&self.ledger) as Arc<dyn QueueReservationLedger>,
            ))
        }

        fn prepare(
            &self,
            tentative: TentativeClientQueueReservation,
            backing: Option<MemoryPermit>,
        ) -> Result<ClientQueueReservation, QueueAllocationError> {
            if let ReserveMode::AdmitOnly(refused) = self.mode {
                return Err(refused);
            }
            Ok(ClientQueueReservation::new(tentative, backing))
        }

        fn commit(&self, _reservation: ClientQueueReservation, frames: Vec<SharedClientFrame>) {
            self.commits.fetch_add(1, Ordering::SeqCst);
            if let Some(frame) = frames.first() {
                self.first_frame
                    .store(Arc::as_ptr(frame) as usize, Ordering::SeqCst);
            }
        }

        fn close_at_once(&self, _reason: CloseReason) {
            self.closes.fetch_add(1, Ordering::SeqCst);
        }

        fn close_after_flush(&self, _reason: CloseReason) {}

        fn queue_snapshot(&self) -> crate::connection::ClientQueueSnapshot {
            crate::connection::ClientQueueSnapshot::default()
        }
    }

    fn message(text: &str) -> Result<WireMessage, RenderError> {
        WireMessage::new("server.example", "NOTICE", &["nick"], Some(text))
    }

    #[test]
    fn a_client_with_a_full_queue_is_closed_and_one_that_has_left_gets_nothing()
    -> Result<(), FanoutRefused> {
        let live = RecordingSink::new(1, ReserveMode::Admit);
        let full = RecordingSink::new(2, ReserveMode::Full);
        let closed = RecordingSink::new(3, ReserveMode::Closed);
        let request = FanoutRequest::new(
            vec![live.target(), full.target(), closed.target()],
            vec![FanoutFrame::new(message("hello")?, vec![0, 1, 2])?],
        )?;
        let budget = MemoryBudget::new(4_096);
        let reservation = reserve(&request, &budget)?;
        assert_eq!(reservation.reserved_sinks(), 1);
        assert_eq!(reservation.slow_consumer_count(), 1);
        assert_eq!(budget.charged(), 4_096);
        assert_eq!(reservation.commit(), [ConnectionGeneration::new(2)]);
        assert_eq!(live.commits.load(Ordering::SeqCst), 1);
        assert_eq!(full.closes.load(Ordering::SeqCst), 1);
        assert_eq!(closed.closes.load(Ordering::SeqCst), 0);
        assert_eq!(budget.available(), budget.capacity());
        Ok(())
    }

    /// Somebody may share a channel with every other client.
    #[test]
    fn a_change_is_told_to_all_clients_of_the_largest_relay() -> Result<(), FanoutRefused> {
        let everybody = MAX_CLIENT_CONNECTIONS;
        let sinks: Vec<_> = (1..)
            .take(everybody)
            .map(|number| RecordingSink::new(number, ReserveMode::Grow))
            .collect();
        let request = FanoutRequest::new(
            sinks.iter().map(RecordingSink::target).collect(),
            vec![FanoutFrame::new(message("bye")?, (0..everybody).collect())?],
        )?;
        let closed = reserve(&request, &MemoryBudget::new(u64::MAX))?.commit();
        assert_eq!(closed, []);
        let has_heard = |sink: &Arc<RecordingSink>| sink.commits.load(Ordering::SeqCst) == 1;
        assert!(sinks.iter().all(has_heard));
        Ok(())
    }

    #[test]
    fn a_client_that_leaves_during_the_reservation_takes_nothing_from_the_others()
    -> Result<(), FanoutRefused> {
        let closed = ReserveMode::AdmitOnly(QueueAllocationError::Closed);
        let leaving = RecordingSink::new(1, closed);
        let staying = RecordingSink::new(2, ReserveMode::Admit);
        let request = FanoutRequest::new(
            vec![leaving.target(), staying.target()],
            vec![FanoutFrame::new(message("hello")?, vec![0, 1])?],
        )?;
        let budget = MemoryBudget::new(4_096);
        let reservation = reserve(&request, &budget)?;
        assert_eq!(reservation.reserved_sinks(), 1);
        assert_eq!(
            leaving.ledger.frames.load(Ordering::SeqCst),
            1,
            "given back"
        );
        reservation.commit();
        assert_eq!(leaving.commits.load(Ordering::SeqCst), 0);
        assert_eq!(staying.commits.load(Ordering::SeqCst), 1);
        assert_eq!(budget.available(), budget.capacity());
        Ok(())
    }

    #[test]
    fn a_queue_without_memory_refuses_the_whole_fanout() -> Result<(), FanoutRefused> {
        let full = QueueAllocationError::AllocationFailed;
        let first = RecordingSink::new(1, ReserveMode::Admit);
        let second = RecordingSink::new(2, ReserveMode::AdmitOnly(full));
        let request = FanoutRequest::new(
            vec![first.target(), second.target()],
            vec![FanoutFrame::new(message("hello")?, vec![0, 1])?],
        )?;
        let budget = MemoryBudget::new(4_096);
        assert_eq!(
            reserve(&request, &budget).err(),
            Some(FanoutRefused::Prepare(full))
        );
        for sink in [first, second] {
            assert_eq!(sink.ledger.frames.load(Ordering::SeqCst), 1, "given back");
            assert_eq!(sink.commits.load(Ordering::SeqCst), 0);
        }
        assert_eq!(budget.available(), budget.capacity());
        Ok(())
    }

    #[test]
    fn a_line_that_nobody_gets_takes_no_memory() -> Result<(), FanoutRefused> {
        let live = RecordingSink::new(1, ReserveMode::Admit);
        let closed = RecordingSink::new(2, ReserveMode::Closed);
        let request = FanoutRequest::new(
            vec![live.target(), closed.target()],
            vec![
                FanoutFrame::new(message("hello")?, vec![0])?,
                FanoutFrame::new(message("bye")?, vec![1])?,
            ],
        )?;
        let budget = MemoryBudget::new(4_096);
        assert_eq!(reserve(&request, &budget)?.reserved_sinks(), 1);
        Ok(())
    }

    #[test]
    fn a_question_counts_as_long_as_the_last_lines_of_its_answer_wait() -> Result<(), FanoutRefused>
    {
        let sink = RecordingSink::new(1, ReserveMode::Admit);
        let request = FanoutRequest::new(
            vec![sink.target()],
            vec![FanoutFrame::new(message("the end")?, vec![0])?],
        )?;
        let budget = MemoryBudget::new(8_192);
        let memory = budget.try_acquire(4_096)?;
        let totals = Arc::new(QueryTotals::default());
        let question = QuerySnapshotPermit::new(3, memory, Arc::clone(&totals));
        let reservation = reserve_query(&request, &budget, MAX_DEMAND_BYTES, question)?;
        assert_eq!((totals.rows(), totals.bytes()), (3, 4_096));
        drop(reservation);
        assert_eq!((totals.rows(), totals.bytes()), (0, 0));
        Ok(())
    }

    #[test]
    fn a_line_for_two_clients_is_written_once() -> Result<(), FanoutRefused> {
        let first = RecordingSink::new(1, ReserveMode::Admit);
        let second = RecordingSink::new(2, ReserveMode::Admit);
        let request = FanoutRequest::new(
            vec![first.target(), second.target()],
            vec![FanoutFrame::new(message("shared")?, vec![0, 1])?],
        )?;
        let budget = MemoryBudget::new(4_096);
        let reservation = reserve(&request, &budget)?;
        assert_eq!(budget.charged(), 4_096);
        reservation.commit();
        let first_frame = first.first_frame.load(Ordering::SeqCst);
        assert_ne!(first_frame, 0);
        assert_eq!(first_frame, second.first_frame.load(Ordering::SeqCst));
        assert_eq!(budget.available(), budget.capacity());
        Ok(())
    }

    #[test]
    fn without_memory_nobody_gets_anything_and_nobody_is_closed() -> Result<(), FanoutRefused> {
        let live = RecordingSink::new(1, ReserveMode::Admit);
        let full = RecordingSink::new(2, ReserveMode::Full);
        let request = FanoutRequest::new(
            vec![live.target(), full.target()],
            vec![FanoutFrame::new(message("busy")?, vec![0, 1])?],
        )?;
        assert_eq!(
            reserve(&request, &MemoryBudget::new(0)).err(),
            Some(FanoutRefused::MemoryExhausted)
        );
        assert_eq!(live.ledger.frames.load(Ordering::SeqCst), 1);
        assert_ne!(live.ledger.bytes.load(Ordering::SeqCst), 0);
        assert_eq!(live.commits.load(Ordering::SeqCst), 0);
        assert_eq!(full.closes.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn an_answer_that_is_too_long_takes_no_room_from_anybody() -> Result<(), FanoutRefused> {
        let sink = RecordingSink::new(1, ReserveMode::Admit);
        let request = FanoutRequest::new(
            vec![sink.target()],
            vec![FanoutFrame::new(message("larger than one byte")?, vec![0])?],
        )?;
        let budget = MemoryBudget::new(4_096);
        assert_eq!(
            reserve_bounded(&request, &budget, 1).err(),
            Some(FanoutRefused::Invalid(RuntimeError::LimitExceeded))
        );
        assert_eq!(sink.ledger.frames.load(Ordering::SeqCst), 0);
        assert_eq!(sink.ledger.bytes.load(Ordering::SeqCst), 0);
        assert_eq!(budget.charged(), 0);
        Ok(())
    }

    #[test]
    fn added_lines_come_behind_all_others() -> Result<(), FanoutRefused> {
        let first = RecordingSink::new(1, ReserveMode::Admit);
        let second = RecordingSink::new(2, ReserveMode::Admit);
        let request = FanoutRequest::new(
            vec![first.target()],
            vec![FanoutFrame::new(message("own")?, vec![0])?],
        )?
        .extended(vec![
            (
                vec![second.target(), first.target()],
                vec![message("both")?],
            ),
            (
                vec![second.target()],
                vec![message("second")?, message("again")?],
            ),
        ])?;
        assert_eq!(request.target_count(), 2);
        let frames: Vec<_> = request
            .frames
            .iter()
            .map(|frame| (frame.message.trailing(), &*frame.recipients))
            .collect();
        assert_eq!(
            frames,
            [
                (Some("own"), &[0][..]),
                (Some("both"), &[1, 0]),
                (Some("second"), &[1]),
                (Some("again"), &[1]),
            ]
        );
        Ok(())
    }

    #[test]
    fn nobody_is_there_twice_or_with_the_queue_of_somebody_else() {
        let sink = RecordingSink::new(1, ReserveMode::Admit);
        let mismatched: Arc<dyn ClientSink> = Arc::clone(&sink) as Arc<dyn ClientSink>;
        assert_eq!(
            FanoutRequest::new(
                vec![FanoutTarget {
                    generation: ConnectionGeneration::new(2),
                    sink: mismatched,
                }],
                Vec::new(),
            )
            .err(),
            Some(RuntimeError::InvalidValue)
        );
        assert_eq!(
            FanoutRequest::new(vec![sink.target(), sink.target()], Vec::new()).err(),
            Some(RuntimeError::InvalidValue)
        );
    }

    #[test]
    fn a_line_has_somebody_who_gets_it_once_and_an_answer_has_a_limit() -> Result<(), FanoutRefused>
    {
        let first = RecordingSink::new(1, ReserveMode::Admit);
        let second = RecordingSink::new(2, ReserveMode::Admit);
        assert!(matches!(
            FanoutFrame::new(message("none")?, Vec::new()),
            Err(RuntimeError::InvalidValue)
        ));
        assert!(matches!(
            FanoutFrame::new(message("twice")?, vec![0, 0]),
            Err(RuntimeError::InvalidValue)
        ));
        assert!(matches!(
            FanoutRequest::new(
                vec![first.target()],
                vec![FanoutFrame::new(message("beyond")?, vec![1])?],
            ),
            Err(RuntimeError::InvalidValue)
        ));
        let line = |_| Ok(FanoutFrame::new(message("many")?, vec![0])?);
        let too_many: Result<_, FanoutRefused> = (0..=MAX_FANOUT_FRAMES).map(line).collect();
        assert!(matches!(
            FanoutRequest::new(vec![first.target()], too_many?),
            Err(RuntimeError::LimitExceeded)
        ));
        let budget = MemoryBudget::new(4_096);
        let single = FanoutRequest::new(
            vec![first.target(), second.target()],
            vec![FanoutFrame::new(message("single")?, vec![0, 1])?],
        )?;
        assert!(matches!(
            reserve_bounded(&single, &budget, 0),
            Err(FanoutRefused::Invalid(RuntimeError::InvalidValue))
        ));
        assert!(matches!(
            reserve_bounded(&single, &budget, MAX_DEMAND_BYTES + 1),
            Err(FanoutRefused::Invalid(RuntimeError::InvalidValue))
        ));
        Ok(())
    }
}
