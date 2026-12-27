//! What waits for a client: how much of it, for how long, and what memory it takes.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::WireMessage;

use super::*;
use crate::RuntimeError;
use crate::budget::{MemoryBudget, allocation_charge};
use crate::connection::MAX_DEMAND_FRAMES;

type TestResult<T = ()> = Result<T, RuntimeError>;

impl WriterQueue {
    /// The queue of a connection without TLS, whose limits never change.
    pub(crate) fn new(generation: ConnectionGeneration, limits: QueueLimits) -> Arc<Self> {
        Self::of(
            generation,
            &ConnectionPolicy {
                started: None,
                channel_binding: None,
                limits: crate::connection::ConnectionLimits {
                    queue: limits,
                    ..crate::connection::ConnectionLimits::DEFAULT
                },
                runtime_config: None,
            },
        )
    }
}

/// A queue and the memory that everything takes.
struct Bench {
    budget: MemoryBudget,
    queue: Arc<WriterQueue>,
}

impl Bench {
    fn new() -> Self {
        Self::with(QueueLimits::DEFAULT)
    }

    fn with(limits: QueueLimits) -> Self {
        Self {
            budget: MemoryBudget::new(64 * 1_048_576),
            queue: WriterQueue::new(ConnectionGeneration::new(1), limits),
        }
    }

    fn line(&self, text: &str) -> TestResult<SharedClientFrame> {
        line(&self.budget, text)
    }

    /// Takes room for the lines and makes their places.
    fn prepare(&self, frames: &[SharedClientFrame]) -> TestResult<ClientQueueReservation> {
        let lengths = frames.iter().map(|frame| frame.as_bytes().len());
        let room = self.queue.try_reserve(ClientQueueDemand::new(lengths));
        let room = room.map_err(|_| RuntimeError::LimitExceeded)?;
        let memory = memory(&self.budget, room.backing_charge())?;
        let places = self.queue.prepare(room, memory);
        places.map_err(|_| RuntimeError::InvalidValue)
    }

    fn commit(&self, frames: &[SharedClientFrame]) -> TestResult {
        self.queue.commit(self.prepare(frames)?, frames.to_vec());
        Ok(())
    }

    /// Commits the last lines of a long answer.
    fn commit_query(&self, frames: &[SharedClientFrame], rows: u64, bytes: u64) -> TestResult {
        let memory = memory(&self.budget, bytes)?.ok_or(RuntimeError::InvalidValue)?;
        let query = QuerySnapshotPermit::new(rows, memory, Arc::default());
        let places = self.prepare(frames)?.with_query_snapshot(query);
        self.queue.commit(places, frames.to_vec());
        Ok(())
    }

    /// The lines and the bytes that have room.
    fn taken(&self) -> (usize, usize) {
        let taken = lock(&self.queue.shared.state).taken;
        (taken.lines(), taken.bytes())
    }

    /// Takes all lines that wait.
    fn read(&self) -> Vec<SharedClientFrame> {
        let mut frames = Vec::new();
        while let QueuePop::Frame(frame) = self.queue.pop() {
            frames.push(frame);
        }
        frames
    }

    fn assert_closed(&self, reason: CloseReason) {
        assert!(matches!(self.queue.pop(), QueuePop::Closed(why) if why == reason));
    }
}

fn line(budget: &MemoryBudget, text: &str) -> TestResult<SharedClientFrame> {
    let message = WireMessage::new("server.test", "NOTICE", &["*"], Some(text));
    let message = message.map_err(|_| RuntimeError::InvalidValue)?;
    let measured = message.measure().map_err(|_| RuntimeError::InvalidValue)?;
    let mut memory = budget.try_acquire(allocation_charge(measured.bytes()))?;
    let rendered = measured.encode(&mut memory);
    Ok(Arc::new(rendered.map_err(|_| RuntimeError::InvalidValue)?))
}

fn memory(budget: &MemoryBudget, bytes: u64) -> TestResult<Option<MemoryPermit>> {
    if bytes == 0 {
        return Ok(None);
    }
    Ok(Some(budget.try_acquire(bytes)?))
}

fn assert_same(read: &[SharedClientFrame], expected: &[SharedClientFrame]) {
    assert_eq!(read.len(), expected.len());
    let same = read.iter().zip(expected).all(|(a, b)| Arc::ptr_eq(a, b));
    assert!(same, "the lines are not in the order in which they came");
}

/// Alone and in groups, while the client reads and while it does not.
#[test]
fn a_client_gets_all_lines_in_the_order_in_which_they_came() -> TestResult {
    let bench = Bench::new();
    let lines: Vec<_> = (0..200)
        .map(|number| bench.line(&format!("line {number}")))
        .collect::<TestResult<_>>()?;
    let (mut rest, mut read) = (lines.as_slice(), Vec::new());
    for size in (1..8).cycle() {
        if rest.is_empty() {
            break;
        }
        let (group, others) = rest.split_at(size.min(rest.len()));
        bench.commit(group)?;
        rest = others;
        if size == 5
            && let QueuePop::Frame(frame) = bench.queue.pop()
        {
            read.push(frame);
        }
    }
    read.extend(bench.read());
    assert_same(&read, &lines);
    assert_eq!(bench.taken(), (0, 0));
    assert!(matches!(bench.queue.pop(), QueuePop::Empty));
    Ok(())
}

#[test]
fn a_queue_is_full_when_it_holds_as_many_lines_or_bytes_as_it_may() -> TestResult {
    let bench = Bench::with(QueueLimits {
        lines: 100,
        bytes: 1_000,
    });
    let refusal = |lengths: Vec<usize>| bench.queue.try_reserve(ClientQueueDemand::new(lengths));
    let mut lines = Vec::new();
    for _ in 0..99 {
        lines.push(refusal(vec![1]).map_err(|_| RuntimeError::LimitExceeded)?);
    }
    assert_eq!(refusal(vec![1, 1]).err(), Some(SinkReserveError::Full));
    assert!(refusal(vec![1]).is_ok(), "what was refused takes no room");
    drop(lines);
    let bytes = refusal(vec![500, 499]);
    assert_eq!(refusal(vec![2]).err(), Some(SinkReserveError::Full));
    assert!(refusal(vec![1]).is_ok());
    drop(bytes);
    assert_eq!(refusal(vec![1_001]).err(), Some(SinkReserveError::Full));
    Ok(())
}

/// Room without places, places without lines, and lines that have been read.
#[test]
fn room_that_is_not_needed_any_more_is_free_again() -> TestResult {
    let bench = Bench::new();
    let lines = [bench.line("one")?, bench.line("two")?, bench.line("three")?];
    let bytes = lines.iter().map(|line| line.as_bytes().len()).sum();
    let idle = bench.budget.charged();

    let lengths = lines.iter().map(|line| line.as_bytes().len());
    let room = bench.queue.try_reserve(ClientQueueDemand::new(lengths));
    assert_eq!((bench.taken(), bench.budget.charged()), ((3, bytes), idle));
    drop(room);
    assert_eq!(bench.taken(), (0, 0));

    let places = bench.prepare(&lines)?;
    assert_eq!(bench.taken(), (3, bytes));
    assert_eq!(bench.budget.charged(), idle + 4_096);
    drop(places);
    assert_eq!((bench.taken(), bench.budget.charged()), ((0, 0), idle));

    bench.commit(&lines)?;
    assert_eq!(bench.taken(), (3, bytes));
    assert_same(&bench.read(), &lines);
    assert_eq!((bench.taken(), bench.budget.charged()), ((0, 0), idle));
    Ok(())
}

/// The place of the first sixteen groups costs nothing, and neither does the list of one line.
#[test]
fn a_group_costs_the_memory_of_its_list_and_of_its_place() -> TestResult {
    let bench = Bench::new();
    let charge = |lines: usize| {
        let room = bench
            .queue
            .try_reserve(ClientQueueDemand::new(vec![1; lines]));
        room.map(|room| room.backing_charge()).unwrap_or(u64::MAX)
    };
    let lists = [(1, 0), (2, 4_096), (480, 4_096), (481, 8_192), (992, 8_192)];
    for (lines, expected) in lists {
        assert_eq!(charge(lines), expected, "{lines}");
    }
    assert_eq!(charge(MAX_DEMAND_FRAMES), 12_288);
    let line = bench.line("x")?;
    for _ in 0..16 {
        assert_eq!(charge(1), 0);
        bench.commit(std::slice::from_ref(&line))?;
    }
    assert_eq!(charge(1), PLACE_CHARGE);
    assert!((6 * size_of::<Group>()) as u64 <= PLACE_CHARGE);
    assert_eq!(charge(2), 4_096 + PLACE_CHARGE);
    let _read = bench.queue.pop();
    assert_eq!(charge(1), 0, "a place is free again");
    Ok(())
}

#[test]
fn the_memory_of_a_group_is_free_when_its_last_line_is_on_its_way() -> TestResult {
    let bench = Bench::new();
    let line = bench.line("x")?;
    let idle = bench.budget.charged();
    bench.commit(&vec![line.clone(); 481])?;
    bench.commit(&vec![line; 2])?;
    for _ in 1..481 {
        assert!(matches!(bench.queue.pop(), QueuePop::Frame(_)));
        assert_eq!(bench.budget.charged(), idle + 8_192 + 4_096);
    }
    assert!(matches!(bench.queue.pop(), QueuePop::Frame(_)));
    assert_eq!(bench.budget.charged(), idle + 4_096);
    assert_eq!(bench.read().len(), 2);
    assert_eq!(bench.budget.charged(), 0, "nobody has the line any more");
    Ok(())
}

#[test]
fn a_queue_that_was_long_gives_its_memory_back() -> TestResult {
    let bench = Bench::new();
    let line = bench.line("x")?;
    let capacity = || lock(&bench.queue.shared.state).groups.capacity();
    for _ in 0..4_096 {
        bench.commit(std::slice::from_ref(&line))?;
    }
    assert!(capacity() >= 4_096);
    for left in (0..4_096).rev() {
        assert!(matches!(bench.queue.pop(), QueuePop::Frame(_)));
        assert!(capacity() <= 4 * left.max(FREE_PLACES), "{left}");
    }
    Ok(())
}

/// Two of them are answered one after the other.
#[test]
fn a_long_answer_counts_until_its_last_line_is_on_its_way() -> TestResult {
    let bench = Bench::new();
    let row = bench.line("row")?;
    let idle = bench.budget.charged();
    bench.commit_query(&vec![row.clone(); 2], 9, 4_096)?;
    bench.commit_query(&vec![row; 2], 20, 8_192)?;
    let held = || {
        let queue = bench.queue.queue_snapshot();
        let (answers, rows) = (queue.query_snapshots(), queue.query_rows());
        (answers, rows, queue.query_bytes())
    };
    let mut seen = vec![held()];
    while let QueuePop::Frame(_) = bench.queue.pop() {
        seen.push(held());
    }
    let (both, second) = ((2, 29, 12_288), (1, 20, 8_192));
    assert_eq!(seen, [both, both, second, second, (0, 0, 0)]);
    assert_eq!(bench.budget.charged(), idle - 4_096);
    Ok(())
}

#[test]
fn a_short_line_counts_for_the_memory_that_it_takes() -> TestResult {
    let bench = Bench::new();
    for _ in 0..10 {
        bench.commit(&[bench.line("x")?])?;
    }
    bench.commit_query(&[bench.line("x")?, bench.line("y")?], 9, 8_192)?;
    assert_eq!(bench.queue.line_bytes(), 12 * 4_096 + 8_192);
    assert!(bench.queue.line_bytes() <= bench.budget.charged());
    bench.queue.close_at_once(CloseReason::Overload);
    let left = (bench.queue.line_bytes(), bench.budget.charged());
    assert_eq!(left, (0, 0));
    Ok(())
}

#[test]
fn the_next_part_of_an_answer_waits_until_half_of_the_lines_and_of_the_bytes_are_free() -> TestResult
{
    for (lines, bytes) in [(4, 1_000_000), (1_000, 100)] {
        let bench = Bench::with(QueueLimits { lines, bytes });
        assert!(bench.queue.is_below_half());
        // Fifty bytes in two lines, which is half of the one or the other.
        let first = bench.queue.try_reserve(ClientQueueDemand::new([25]));
        assert!(first.is_ok() && bench.queue.is_below_half());
        let second = bench.queue.try_reserve(ClientQueueDemand::new([25]));
        assert!(second.is_ok() && !bench.queue.is_below_half());
        drop(first);
        assert!(bench.queue.is_below_half());
    }
    Ok(())
}

/// Whoever has room or places already does not know of the end yet.
#[test]
fn a_connection_that_ends_takes_no_lines_any_more() -> TestResult {
    let bench = Bench::new();
    let line = bench.line("x")?;
    let idle = bench.budget.charged();
    let demand = ClientQueueDemand::new([line.as_bytes().len()]);
    let room = bench.queue.try_reserve(demand);
    let room = room.map_err(|_| RuntimeError::LimitExceeded)?;
    let places = bench.prepare(&[line.clone(), line.clone()])?;
    bench.queue.close_after_flush(CloseReason::SessionEnded);
    let refused = bench.queue.try_reserve(demand).err();
    assert_eq!(refused, Some(SinkReserveError::Closed));
    let refused = bench.queue.prepare(room, None).err();
    assert_eq!(refused, Some(QueueAllocationError::Closed));
    bench.queue.commit(places, vec![line.clone(), line]);
    assert_eq!(
        (bench.taken(), bench.budget.charged()),
        ((0, 0), idle - 4_096)
    );
    bench.assert_closed(CloseReason::SessionEnded);
    Ok(())
}

/// A client hears nothing of the others.
#[test]
fn the_first_reason_for_the_end_counts() -> TestResult {
    let bench = Bench::new();
    bench
        .queue
        .arm_slow_consumer_notice(bench.line("too much waits")?);
    assert_eq!(bench.queue.closed_reason(), None);
    bench.queue.close_after_flush(CloseReason::SessionEnded);
    bench.queue.close_after_flush(CloseReason::Shutdown);
    bench.queue.close_at_once(CloseReason::SlowConsumer);
    assert_eq!(bench.queue.closed_reason(), Some(CloseReason::SessionEnded));
    assert_same(&bench.read(), &[]);
    Ok(())
}

#[test]
fn a_client_gets_what_was_said_before_an_orderly_end() -> TestResult {
    let bench = Bench::new();
    let lines = [bench.line("one")?, bench.line("two")?, bench.line("three")?];
    bench.commit(&lines)?;
    bench.queue.close_after_flush(CloseReason::Shutdown);
    assert_same(&bench.read(), &lines);
    bench.assert_closed(CloseReason::Shutdown);
    Ok(())
}

/// The others are told before, with a line of their own, or have gone.
#[test]
fn a_client_for_which_too_much_waits_hears_only_that() -> TestResult {
    for (reason, is_told) in [
        (CloseReason::SlowConsumer, true),
        (CloseReason::Overload, true),
        (CloseReason::EndedByOperator, false),
        (CloseReason::Shutdown, false),
    ] {
        let bench = Bench::new();
        let notice = bench.line("too much waits")?;
        let idle = bench.budget.charged();
        bench.queue.arm_slow_consumer_notice(notice.clone());
        bench.commit(&[bench.line("one")?, bench.line("two")?])?;
        bench.queue.close_at_once(reason);
        assert_eq!(bench.budget.charged(), idle, "nothing else waits");
        assert_eq!(bench.taken().0, usize::from(is_told));
        let expected = if is_told { vec![notice] } else { Vec::new() };
        assert_same(&bench.read(), &expected);
        assert_eq!(bench.taken(), (0, 0));
        bench.assert_closed(reason);
    }
    Ok(())
}

#[tokio::test]
async fn the_writer_wakes_up_for_lines_and_for_the_end() -> TestResult {
    let bench = Bench::new();
    let wait = || {
        let queue = Arc::clone(&bench.queue);
        tokio::spawn(async move {
            let ready = || Some(queue.pop()).filter(|popped| !matches!(popped, QueuePop::Empty));
            queue.wait_for(ready).await
        })
    };
    let waiting = wait();
    tokio::task::yield_now().await;
    bench.commit(&[bench.line("wake up")?])?;
    let woken = waiting.await.map_err(|_| RuntimeError::Cancelled)?;
    assert!(matches!(woken, QueuePop::Frame(_)));
    for close in [WriterQueue::close_after_flush, WriterQueue::close_at_once] {
        let bench = Bench::new();
        let queue = Arc::clone(&bench.queue);
        let waiting = tokio::spawn(async move {
            let is_closed = || matches!(queue.pop(), QueuePop::Closed(_)).then_some(());
            queue.wait_for(is_closed).await;
        });
        tokio::task::yield_now().await;
        close(&bench.queue, CloseReason::Shutdown);
        waiting.await.map_err(|_| RuntimeError::Cancelled)?;
    }
    Ok(())
}
