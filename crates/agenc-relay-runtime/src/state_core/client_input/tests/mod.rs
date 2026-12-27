//! Each connection has a queue of its own for its lines. It holds up nobody else, and costs memory
//! only while more than one line waits.

#![forbid(unsafe_code)]

use super::*;
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::connection::ReaderLimits;
use crate::connection::reader::run_reader;
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::{CloseReason, SourceAddressKey};
use crate::test_support::{FrameSink, PATIENCE, TestResult, begun, received};
use agenc_relay_client_wire::MAX_PHYSICAL_LINE_BYTES;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

fn inputs(capacity: usize) -> TestResult<(ClientInputs, Arc<MemoryBudget>)> {
    let budget = Arc::new(MemoryBudget::new(16 * 1_048_576));
    Ok((
        ClientInputs::new(capacity, BackingReservationPort::new(Arc::clone(&budget)))?,
        budget,
    ))
}

fn limits(requests: usize) -> ReaderLimits {
    ReaderLimits {
        requests,
        ..ReaderLimits::DEFAULT
    }
}

fn line(generation: u64, sequence: u64) -> TestResult<StateCoreMessage> {
    Ok(StateCoreMessage::Line {
        generation: ConnectionGeneration::new(generation),
        sequence,
        message: Box::new(received(b"PING :queued")?),
        place: None,
    })
}

fn assert_line(message: StateCoreMessage, generation: u64, sequence: u64) -> TestResult {
    match message {
        StateCoreMessage::Line {
            generation: actual,
            sequence: number,
            ..
        } => {
            assert_eq!(actual, ConnectionGeneration::new(generation));
            assert_eq!(number, sequence);
            Ok(())
        }
        _ => Err("unexpected queue message".into()),
    }
}

#[tokio::test]
async fn connections_whose_lines_wait_take_turns() -> TestResult {
    let (inputs, budget) = inputs(2)?;
    let a = inputs.open(ConnectionGeneration::new(1))?;
    let b = inputs.open(ConnectionGeneration::new(2))?;
    for sequence in 1..=128 {
        a.send(line(1, sequence)?)?;
    }
    assert!(matches!(a.send(line(1, 129)?), Err(InputRefusal::Closed)));
    for sequence in 1..=40 {
        b.send(line(2, sequence)?)?;
    }
    assert_eq!(inputs.len(), 168);
    for sequence in 1..=40 {
        assert_line(inputs.recv().await, 1, sequence)?;
        assert_line(inputs.recv().await, 2, sequence)?;
    }
    for sequence in 41..=128 {
        assert_line(inputs.recv().await, 1, sequence)?;
    }
    assert_eq!(inputs.len(), 0);
    assert!(inputs.take().is_none());
    b.send(line(2, 41)?)?;
    assert_line(inputs.recv().await, 2, 41)?;
    drop((a, b, inputs));
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[tokio::test]
async fn a_connection_that_has_ended_keeps_its_place_until_its_last_line_is_taken() -> TestResult {
    let (inputs, budget) = inputs(1)?;
    let baseline = budget.charged();
    let a = inputs.open(ConnectionGeneration::new(1))?;
    assert_eq!(budget.charged(), baseline, "nothing waits");
    a.send(line(1, 1)?)?;
    drop(a);
    assert!(matches!(
        inputs.open(ConnectionGeneration::new(2)),
        Err(RuntimeError::LimitExceeded)
    ));
    assert_line(inputs.recv().await, 1, 1)?;
    assert_eq!(budget.charged(), baseline);
    drop(inputs.open(ConnectionGeneration::new(2))?);
    assert_eq!(budget.charged(), baseline);
    drop(inputs);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[tokio::test]
async fn a_port_takes_only_the_lines_of_its_connection() -> TestResult {
    let (inputs, _budget) = inputs(1)?;
    let a = inputs.open(ConnectionGeneration::new(1))?;
    assert!(matches!(a.send(line(2, 1)?), Err(InputRefusal::Closed)));
    let (acknowledgement, _accepted) = tokio::sync::oneshot::channel();
    let no_line = StateCoreMessage::Opened {
        generation: ConnectionGeneration::new(1),
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink: FrameSink::new(ConnectionGeneration::new(1), true),
        acknowledgement,
    };
    assert!(matches!(a.send(no_line), Err(InputRefusal::Closed)));
    assert_eq!(inputs.len(), 0);
    Ok(())
}

#[tokio::test]
async fn a_port_hears_of_the_end_of_the_state_owner() -> TestResult {
    let (inputs, budget) = inputs(1)?;
    let port = inputs.open(ConnectionGeneration::new(1))?;
    port.send(line(1, 1)?)?;
    let closed = begun(port.closed()).await;
    drop(inputs);
    tokio::time::timeout(PATIENCE, closed).await?;
    assert!(lock(&port.queue.state).is_empty());
    tokio::time::timeout(PATIENCE, port.closed()).await?;
    assert!(matches!(port.send(line(1, 2)?), Err(InputRefusal::Closed)));
    drop(port);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[test]
fn there_is_place_for_at_least_one_and_at_most_all_connections() -> TestResult {
    let empty = Arc::new(MemoryBudget::new(0));
    let backing = BackingReservationPort::new(Arc::clone(&empty));
    for capacity in [0, MAX_CLIENT_CONNECTIONS + 1] {
        assert!(matches!(
            ClientInputs::new(capacity, backing.clone()),
            Err(RuntimeError::InvalidValue)
        ));
    }
    assert!(matches!(
        ClientInputs::new(1, backing),
        Err(RuntimeError::MemoryExhausted)
    ));
    assert_eq!(empty.charged(), 0);
    Ok(())
}

#[test]
fn a_line_that_has_no_memory_to_wait_comes_back() -> TestResult {
    // Another one shows how much memory there has to be without a line.
    let (_other, needed) = inputs(1)?;
    let exact = Arc::new(MemoryBudget::new(needed.charged()));
    let inputs = ClientInputs::new(1, BackingReservationPort::new(Arc::clone(&exact)))?;
    let port = inputs.open(ConnectionGeneration::new(1))?;
    port.send(line(1, 1)?)?;
    for _ in 0..2 {
        let Err(InputRefusal::MemoryExhausted(returned)) = port.send(line(1, 2)?) else {
            return Err("there is no memory for a second line".into());
        };
        assert_line(returned, 1, 2)?;
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs.slots.available_permits(), 0);
    }
    assert_line(inputs.take().ok_or("queued line")?, 1, 1)?;
    drop((port, inputs));
    assert_eq!(exact.charged(), 0);
    Ok(())
}

#[tokio::test]
async fn waiting_lines_cost_memory_from_the_second_on_until_all_are_taken() -> TestResult {
    let (inputs, budget) = inputs(1)?;
    let fixed = budget.charged();
    let port = inputs.open(ConnectionGeneration::new(3))?;
    assert_eq!(FIRST_OVERFLOW_SLOTS, 68);
    assert_eq!(MAX_OVERFLOW_SLOTS, 128);
    port.send(line(3, 1)?)?;
    assert_eq!(budget.charged(), fixed, "one line has its place");
    port.send(line(3, 2)?)?;
    assert_eq!(
        budget.charged(),
        fixed + 4_096,
        "one quantum has room for 68 lines"
    );
    for sequence in 3..=69 {
        port.send(line(3, sequence)?)?;
    }
    assert_eq!(
        budget.charged(),
        fixed + 4_096,
        "these are 68 lines behind the first one"
    );
    port.send(line(3, 70)?)?;
    assert_eq!(
        budget.charged(),
        fixed + 8_192,
        "two quanta have room for all 128"
    );
    for sequence in 71..=128 {
        port.send(line(3, sequence)?)?;
    }
    assert_eq!(budget.charged(), fixed + 8_192);
    assert!(matches!(
        port.send(line(3, 129)?),
        Err(InputRefusal::Closed)
    ));
    for sequence in 1..=127 {
        assert_line(inputs.recv().await, 3, sequence)?;
        assert_eq!(
            budget.charged(),
            fixed + 8_192,
            "the room stays until the queue is empty"
        );
    }
    assert_line(inputs.recv().await, 3, 128)?;
    assert_eq!(budget.charged(), fixed);
    port.send(line(3, 129)?)?;
    assert_eq!(budget.charged(), fixed, "again one line has its place");
    drop((port, inputs));
    assert_eq!(budget.charged(), 0);
    Ok(())
}

/// The first line has a place of its own. A line that comes when this place is free again goes
/// behind those that wait.
#[tokio::test]
async fn the_lines_of_a_connection_keep_their_order() -> TestResult {
    let (inputs, budget) = inputs(1)?;
    let fixed = budget.charged();
    let port = inputs.open(ConnectionGeneration::new(4))?;
    for sequence in 1..=3 {
        port.send(line(4, sequence)?)?;
    }
    assert_line(inputs.recv().await, 4, 1)?;
    port.send(line(4, 4)?)?;
    for sequence in 2..=4 {
        assert_line(inputs.recv().await, 4, sequence)?;
    }
    assert_eq!(budget.charged(), fixed);
    Ok(())
}

/// Otherwise a client whose lines wait would be cut off, although it has no more than it may.
#[tokio::test]
async fn a_full_queue_has_room_for_a_line_whenever_one_was_taken() -> TestResult {
    let (inputs, _) = inputs(1)?;
    let port = inputs.open(ConnectionGeneration::new(1))?;
    for sequence in 1..=128 {
        port.send(line(1, sequence)?)?;
    }
    for sequence in 1..=300 {
        assert_line(inputs.recv().await, 1, sequence)?;
        port.send(line(1, sequence + 128)?)?;
    }
    assert_eq!(inputs.len(), 128);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_reader_waits_for_memory_and_ends_if_none_comes() -> TestResult {
    let (inputs, budget) = inputs(2)?;
    let spare = budget.available();
    let hold = BackingReservationPort::new(Arc::clone(&budget))
        .reserve(usize::try_from(spare).map_err(|_| "spare")? - 256)?;
    assert_eq!(budget.available(), 0);
    let port = inputs.open(ConnectionGeneration::new(5))?;
    let task = tokio::spawn(run_reader(
        &b"PING :one\r\nPING :two\r\n"[..],
        ConnectionGeneration::new(5),
        limits(4),
        None,
        port,
        CancellationToken::root(),
        Arc::new(AtomicU64::new(0)),
    ));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        inputs.len(),
        1,
        "the second line has no memory to wait in the queue"
    );
    assert!(!task.is_finished());
    drop(hold);
    for sequence in 1..=3 {
        // The last one is the end of the stream.
        assert_line(inputs.recv().await, 5, sequence)?;
    }

    let hold = BackingReservationPort::new(Arc::clone(&budget))
        .reserve(usize::try_from(budget.available()).map_err(|_| "spare")? - 256)?;
    let starved = inputs.open(ConnectionGeneration::new(6))?;
    let task_two = tokio::spawn(run_reader(
        &b"PING :one\r\nPING :two\r\n"[..],
        ConnectionGeneration::new(6),
        limits(4),
        None,
        starved,
        CancellationToken::root(),
        Arc::new(AtomicU64::new(0)),
    ));
    assert_eq!(task_two.await?, CloseReason::ReadStall);
    assert_line(inputs.recv().await, 6, 1)?;
    assert_eq!(inputs.len(), 0);
    drop((hold, task));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_reader_reads_on_when_its_line_is_done_and_hears_of_the_end() -> TestResult {
    let (inputs, budget) = inputs(1)?;
    let port = inputs.open(ConnectionGeneration::new(7))?;
    let task = tokio::spawn(run_reader(
        &b"PING :one\r\nPING :two\r\nPING :three\r\n"[..],
        ConnectionGeneration::new(7),
        limits(1),
        None,
        port,
        CancellationToken::root(),
        Arc::new(AtomicU64::new(0)),
    ));
    let first = inputs.recv().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    assert_eq!(inputs.len(), 0);
    assert!(!task.is_finished());
    assert_line(first, 7, 1)?;
    let second = inputs.recv().await;
    assert_line(second, 7, 2)?;
    drop(inputs);
    assert_eq!(task.await?, CloseReason::Shutdown);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_waits_for_room_leaves_the_others_theirs() -> TestResult {
    let (inputs, _) = inputs(2)?;
    let port = inputs.open(ConnectionGeneration::new(7))?;
    let other = inputs.open(ConnectionGeneration::new(8))?;
    let wire = format!(
        "PING :{}\r\nPING :next\r\n",
        "a".repeat(MAX_PHYSICAL_LINE_BYTES - 8)
    );
    let _reader = tokio::spawn(run_reader(
        std::io::Cursor::new(wire.into_bytes()),
        ConnectionGeneration::new(7),
        ReaderLimits {
            requests: 128,
            arena_bytes: MAX_PHYSICAL_LINE_BYTES,
        },
        None,
        port,
        CancellationToken::root(),
        Arc::new(AtomicU64::new(0)),
    ));
    let unanswered = inputs.recv().await;
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    assert_eq!(inputs.len(), 0);
    other.send(line(8, 1)?)?;
    assert_line(inputs.recv().await, 8, 1)?;
    assert_line(unanswered, 7, 1)?;
    assert_line(inputs.recv().await, 7, 2)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_line_is_lost_if_all_send_at_the_same_time() -> TestResult {
    let (inputs, _) = inputs(8)?;
    let mut tasks = Vec::new();
    for generation in 1..=8 {
        let port = inputs.open(ConnectionGeneration::new(generation))?;
        tasks.push(tokio::spawn(async move {
            for sequence in 1..=128 {
                port.send(line(generation, sequence).map_err(|error| error.to_string())?)
                    .map_err(|error| error.to_string())?;
                tokio::task::yield_now().await;
            }
            Result::<(), String>::Ok(())
        }));
    }
    let mut observed = std::collections::BTreeMap::new();
    for _ in 0..1024 {
        let message = tokio::time::timeout(PATIENCE, inputs.recv()).await?;
        let StateCoreMessage::Line {
            generation,
            sequence,
            ..
        } = message
        else {
            return Err("unexpected message".into());
        };
        let previous = observed.entry(generation).or_insert(0);
        assert_eq!(sequence, *previous + 1);
        *previous = sequence;
    }
    for task in tasks {
        task.await??;
    }
    assert_eq!(observed.len(), 8);
    assert!(observed.values().all(|sequence| *sequence == 128));
    assert_eq!(inputs.len(), 0);
    Ok(())
}

#[tokio::test]
async fn a_client_that_always_sends_leaves_other_tasks_their_turn() -> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (inputs, _) = inputs(1)?;
    let port = inputs.open(ConnectionGeneration::new(1))?;
    port.send(line(1, 1)?)?;
    let observed = Arc::new(AtomicBool::new(false));
    let running = Arc::clone(&observed);
    let task = tokio::spawn(async move {
        running.store(true, Ordering::Release);
    });
    for sequence in 1..=512 {
        assert_line(inputs.recv().await, 1, sequence)?;
        port.send(line(1, sequence + 1)?)?;
    }
    assert!(observed.load(Ordering::Acquire));
    task.await?;
    Ok(())
}

/// A port makes more room while the queue is not locked. Meanwhile the queue can have become empty.
#[test]
fn more_room_is_kept_only_if_it_is_still_needed() -> TestResult {
    let budget = Arc::new(MemoryBudget::new(16 * 1_048_576));
    let backing = BackingReservationPort::new(Arc::clone(&budget));
    let mut state = QueueState {
        inline: None,
        overflow: None,
        scheduled: false,
    };
    assert_eq!(state.growth(), None, "the first line has its place");
    state.push(line(1, 1)?).map_err(|_| "no place")?;
    assert_eq!(state.growth(), Some(FIRST_OVERFLOW_SLOTS));
    let prepared = Overflow::reserve(&backing, FIRST_OVERFLOW_SLOTS)?;
    assert_eq!(budget.charged(), 4_096);
    assert_line(state.pop().ok_or("line 1")?, 1, 1)?;
    state.install(prepared);
    assert!(state.overflow.is_none());
    assert_eq!(budget.charged(), 0);

    state.push(line(1, 2)?).map_err(|_| "no place")?;
    let refused = state.push(line(1, 3)?).err().ok_or("there is no room")?;
    assert_line(refused, 1, 3)?;
    state.install(Overflow::reserve(&backing, 1)?);
    state.push(line(1, 3)?).map_err(|_| "no room")?;
    let refused = state.push(line(1, 4)?).err().ok_or("there is no room")?;
    assert_line(refused, 1, 4)?;
    assert_eq!(state.growth(), Some(MAX_OVERFLOW_SLOTS));
    state.install(Overflow::reserve(&backing, MAX_OVERFLOW_SLOTS)?);
    assert_eq!(budget.charged(), 8_192, "the smaller room is given back");
    assert_line(state.pop().ok_or("line 2")?, 1, 2)?;
    assert_line(state.pop().ok_or("line 3")?, 1, 3)?;
    assert!(state.pop().is_none());
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_line_waits_for_memory_and_is_refused_after_the_end() -> TestResult {
    use crate::connection::reader::inbox::ReaderInbox;
    let (inputs, budget) = inputs(1)?;
    let inbox = ReaderInbox::from(inputs.open(ConnectionGeneration::new(9))?);
    inbox.send(line(9, 1)?).await.map_err(|()| "first line")?;
    let hold = BackingReservationPort::new(Arc::clone(&budget))
        .reserve(usize::try_from(budget.available()).map_err(|_| "spare")? - 256)?;
    let retrying = tokio::spawn(async move {
        let outcome = inbox
            .send(line(9, 2).map_err(|error| error.to_string())?)
            .await;
        Ok::<_, String>((inbox, outcome))
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!retrying.is_finished(), "there is no memory for it");
    drop(hold);
    let (inbox, outcome) = retrying.await??;
    assert_eq!(outcome, Ok(()));
    assert_line(inputs.recv().await, 9, 1)?;
    assert_line(inputs.recv().await, 9, 2)?;
    drop(inputs);
    assert_eq!(inbox.send(line(9, 3)?).await, Err(()));
    Ok(())
}
