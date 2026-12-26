//! The writer of one connection. It sends the lines that wait in the queue, in their order.
//!
//! A client has 30 seconds to take a line. When the queue closes, it has 30 seconds to take all the
//! lines that are left.
//!
//! In between the writer sends the objects of the encrypted chats, of which it renders one line at
//! a time. Such a line and a line of the chat take turns, so that the chat never waits for a whole
//! object. When the queue closes, nothing more is sent of an object, but the lines of the chat are.

use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::objects::ObjectWriter;
use super::queue::{QueuePop, WriterQueue};
use super::sink::{ClientSink as _, SharedClientFrame};
use crate::cancel::CancellationToken;
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;
use crate::tls::WRITE_STALL_BUDGET;

/// Writes until the queue is closed and empty, the client takes nothing more, or the connection is
/// cut off. The stream stays open.
pub(crate) async fn run_writer<W: AsyncWrite + Unpin>(
    mut transport: W,
    queue: Arc<WriterQueue>,
    token: CancellationToken,
) -> CloseReason {
    let mut objects = ObjectWriter::new(Arc::clone(queue.objects()));
    let mut is_objects_turn = false;
    loop {
        let next = tokio::select! {
            () = token.cancelled() => {
                queue.close_at_once(CloseReason::Shutdown);
                Next::Closed(CloseReason::Shutdown)
            }
            next = queue.wait_for(|| find_next(&queue, &mut objects, is_objects_turn)) => next,
        };
        let failure = match &next {
            Next::Frame(frame) => {
                write_queued(&mut transport, &queue, frame.as_bytes(), &token).await
            }
            Next::ObjectLine(line) => {
                write_queued(&mut transport, &queue, line.as_bytes(), &token).await
            }
            Next::Closed(reason) => Some(*reason),
        };
        if let Some(reason) = failure {
            return reason;
        }
        is_objects_turn = matches!(next, Next::Frame(_));
        if !is_objects_turn {
            objects.line_written();
        }
    }
}

/// What the writer does next.
enum Next {
    Frame(SharedClientFrame),
    ObjectLine(String),
    Closed(CloseReason),
}

/// Looks for something to write, first where it was not found last.
fn find_next(
    queue: &WriterQueue,
    objects: &mut ObjectWriter,
    is_objects_turn: bool,
) -> Option<Next> {
    if is_objects_turn && let Some(line) = objects.next_line() {
        return Some(Next::ObjectLine(line));
    }
    match queue.pop() {
        QueuePop::Frame(frame) => Some(Next::Frame(frame)),
        QueuePop::Closed(reason) => Some(Next::Closed(reason)),
        QueuePop::Empty => objects.next_line().map(Next::ObjectLine),
    }
}

/// Writes one line. `Some` ends the writer.
async fn write_queued<W: AsyncWrite + Unpin>(
    transport: &mut W,
    queue: &WriterQueue,
    bytes: &[u8],
    token: &CancellationToken,
) -> Option<CloseReason> {
    let write_started = tokio::time::Instant::now();
    let started = queue
        .close_started()
        .unwrap_or(write_started)
        .min(write_started);
    let written = tokio::select! {
        written = write_frame(transport, bytes, started) => written,
        () = token.cancelled() => Err(CloseReason::Shutdown),
    };
    match written {
        Ok(()) => None,
        Err(reason) => {
            queue.close_at_once(reason);
            Some(reason)
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    transport: &mut W,
    bytes: &[u8],
    started: tokio::time::Instant,
) -> Result<(), CloseReason> {
    // A write already in progress when the queue closes has an earlier
    // deadline. Later writes share the first close's remaining budget.
    let deadline = started
        .checked_add(WRITE_STALL_BUDGET)
        .ok_or(CloseReason::WriteStall)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(CloseReason::WriteStall);
    }
    let write = async {
        transport.write_all(bytes).await?;
        transport.flush().await
    };
    match tokio::time::timeout_at(deadline, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(CloseReason::TransportLoss),
        Err(_) => Err(CloseReason::WriteStall),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::RuntimeError;
    use crate::budget::{MemoryBudget, allocation_charge};
    use crate::connection::{ClientQueueDemand, ConnectionGeneration, QueueLimits};

    fn three_lines() -> Result<(Arc<WriterQueue>, usize), RuntimeError> {
        use agenc_relay_client_wire::WireMessage;
        let budget = MemoryBudget::new(1_048_576);
        let queue = WriterQueue::new(ConnectionGeneration::new(1), QueueLimits::DEFAULT);
        let message = WireMessage::new("server.test", "ERROR", &[], Some("Closing connection"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let measured = message.measure().map_err(|_| RuntimeError::InvalidValue)?;
        let bytes = measured.bytes();
        let mut memory = budget.try_acquire(allocation_charge(bytes))?;
        let frame = measured.encode(&mut memory);
        let frame = Arc::new(frame.map_err(|_| RuntimeError::InvalidValue)?);
        let room = queue.try_reserve(ClientQueueDemand::new([bytes; 3]));
        let room = room.map_err(|_| RuntimeError::LimitExceeded)?;
        let places = queue.prepare(room, None);
        let places = places.map_err(|_| RuntimeError::MemoryExhausted)?;
        queue.commit(places, vec![frame; 3]);
        Ok((queue, bytes))
    }

    #[tokio::test(start_paused = true)]
    async fn all_lines_after_a_close_have_30_seconds_together() -> Result<(), RuntimeError> {
        use tokio::io::AsyncReadExt as _;
        let (queue, frame_bytes) = three_lines()?;
        let (mut peer, transport) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        queue.close_after_flush(CloseReason::SessionEnded);
        let reader_queue = Arc::clone(&queue);
        let reader = tokio::spawn(async move {
            let mut frame = vec![0; frame_bytes];
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if peer.read_exact(&mut frame).await.is_err() {
                    return;
                }
                reader_queue.close_after_flush(CloseReason::Shutdown);
            }
        });
        let reason = run_writer(transport, Arc::clone(&queue), CancellationToken::root()).await;
        reader.abort();
        assert_eq!(reason, CloseReason::WriteStall);
        assert_eq!(started.elapsed(), WRITE_STALL_BUDGET);
        assert_eq!(queue.line_bytes(), 0, "nothing waits any more");
        assert_eq!(queue.closed_reason(), Some(CloseReason::SessionEnded));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_30_seconds_begin_with_the_close_also_during_a_line() -> Result<(), RuntimeError> {
        use tokio::io::AsyncReadExt as _;
        let (queue, frame_bytes) = three_lines()?;
        let (mut peer, transport) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        let closing_queue = Arc::clone(&queue);
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            closing_queue.close_after_flush(CloseReason::SessionEnded);
        });
        let reader = tokio::spawn(async move {
            let mut frame = vec![0; frame_bytes];
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if peer.read_exact(&mut frame).await.is_err() {
                    return;
                }
            }
        });
        let reason = run_writer(transport, Arc::clone(&queue), CancellationToken::root()).await;
        reader.abort();
        closer.await.map_err(|_| RuntimeError::Cancelled)?;
        assert_eq!(reason, CloseReason::WriteStall);
        assert_eq!(started.elapsed(), Duration::from_secs(40));
        assert_eq!(queue.line_bytes(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_relay_that_stops_does_not_wait_for_a_client_that_has_gone()
    -> Result<(), RuntimeError> {
        let (queue, _) = three_lines()?;
        let (peer, transport) = tokio::io::duplex(1_024);
        drop(peer);
        queue.close_after_flush(CloseReason::Shutdown);
        let reason = run_writer(transport, Arc::clone(&queue), CancellationToken::root()).await;
        assert_eq!(reason, CloseReason::TransportLoss);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_cannot_hold_a_cancelled_connection()
    -> Result<(), RuntimeError> {
        let (queue, _) = three_lines()?;
        let (_peer, transport) = tokio::io::duplex(1);
        queue.close_after_flush(CloseReason::Shutdown);
        let token = CancellationToken::root();
        let started = tokio::time::Instant::now();
        let limit = Duration::from_secs(5);
        let cancel = async {
            tokio::time::sleep(limit).await;
            token.cancel();
        };
        let writer = run_writer(transport, Arc::clone(&queue), token.clone());
        let (reason, ()) = tokio::join!(writer, cancel);
        assert_eq!(reason, CloseReason::Shutdown);
        assert_eq!(started.elapsed(), limit);
        assert_eq!(queue.line_bytes(), 0);
        Ok(())
    }
}
