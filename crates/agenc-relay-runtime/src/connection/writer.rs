//! The writer task of one admitted connection.
//!
//! The writer drains the connection's queue in order. A write that stalls
//! for 30 seconds closes the connection. Closing the queue starts one
//! 30-second deadline for all accepted frames, followed by close-notify
//! with one second of grace. A cancelled token ends also a write that
//! stalls. Nothing here allocates
//! per frame: each frame arrives as a shared rendered message that owns its
//! permit.
//!
//! Between the frames the writer sends the objects of the encrypted chats, of
//! which it renders one line at a time. A frame and such a line take turns, so
//! that no frame waits for a whole object. An object ends with the connection,
//! while accepted frames are still written.

use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::objects::ObjectWriter;
use super::queue::{QueuePop, WriterQueue};
use super::sink::{ClientSink as _, SharedClientFrame};
use crate::cancel::CancellationToken;
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;
use crate::tls::{WRITE_STALL_BUDGET, close_with_notice};

/// Runs the writer until the queue closes, a write stalls, the transport
/// fails, or the token is cancelled.
pub async fn run_writer<W: AsyncWrite + Unpin>(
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
            Next::Closed(reason) => {
                close_with_notice(&mut transport).await;
                Some(*reason)
            }
        };
        if let Some(reason) = failure {
            // A relay that stops waits for this, also if the client has gone.
            queue.acknowledge_flush();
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
    use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort as _};
    use crate::connection::{ConnectionGeneration, QueueLimits};

    fn three_control_frames() -> Result<(Arc<WriterQueue>, usize), RuntimeError> {
        use crate::budget::{MemoryCharge, PermitCursor};
        use agenc_relay_client_wire::WireMessage;
        let budget = MemoryBudget::new(1_048_576);
        let queue = WriterQueue::new(ConnectionGeneration::new(1), QueueLimits::DEFAULT)?;
        let message = WireMessage::new("server.test", "ERROR", &[], Some("Closing connection"))
            .map_err(|_| RuntimeError::InvalidValue)?;
        let measured = message.measure().map_err(|_| RuntimeError::InvalidValue)?;
        let bytes = measured.bytes();
        let charge =
            MemoryCharge::allocation(u64::try_from(bytes).map_err(|_| RuntimeError::Overflow)?)?;
        let mut permits = budget.try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?;
        let frame = Arc::new(
            measured
                .encode(&mut PermitCursor::new(&mut permits))
                .map_err(|_| RuntimeError::InvalidValue)?,
        );
        for _ in 0..3 {
            queue
                .push_control(Arc::clone(&frame))
                .map_err(|_| RuntimeError::LimitExceeded)?;
        }
        Ok((queue, bytes))
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_queue_has_one_deadline_across_all_accepted_frames() -> Result<(), RuntimeError>
    {
        use tokio::io::AsyncReadExt as _;
        let (queue, frame_bytes) = three_control_frames()?;
        let (mut peer, transport) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        let _acknowledgement = queue.close_after_flush(CloseReason::SessionEnded);
        let reader_queue = Arc::clone(&queue);
        let reader = tokio::spawn(async move {
            let mut frame = vec![0; frame_bytes];
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if peer.read_exact(&mut frame).await.is_err() {
                    return;
                }
                let _repeated = reader_queue.close_after_flush(CloseReason::Shutdown);
            }
        });
        let reason = run_writer(transport, Arc::clone(&queue), CancellationToken::root()).await;
        reader.abort();
        assert_eq!(reason, CloseReason::WriteStall);
        assert_eq!(started.elapsed(), WRITE_STALL_BUDGET);
        assert_eq!(
            queue.control_bytes(),
            0,
            "deadline releases every queued permit"
        );
        assert_eq!(queue.closed_reason(), Some(CloseReason::SessionEnded));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn closing_during_a_write_bounds_every_following_frame() -> Result<(), RuntimeError> {
        use tokio::io::AsyncReadExt as _;
        let (queue, frame_bytes) = three_control_frames()?;
        let (mut peer, transport) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        let closing_queue = Arc::clone(&queue);
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let _acknowledgement = closing_queue.close_after_flush(CloseReason::SessionEnded);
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
        assert_eq!(queue.control_bytes(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn orderly_shutdown_acknowledges_only_after_the_writer_finishes()
    -> Result<(), RuntimeError> {
        let queue = WriterQueue::new(ConnectionGeneration::new(1), QueueLimits::DEFAULT)?;
        let (_peer, transport) = tokio::io::duplex(1_024);
        let acknowledgement = queue.shutdown_after_flush();
        assert!(!acknowledgement.is_acknowledged());
        let writer = tokio::spawn(run_writer(
            transport,
            Arc::clone(&queue),
            CancellationToken::root(),
        ));
        tokio::time::timeout(Duration::from_secs(1), acknowledgement.wait())
            .await
            .map_err(|_| RuntimeError::Cancelled)?;
        assert!(acknowledgement.is_acknowledged());
        assert_eq!(
            writer.await.map_err(|_| RuntimeError::Cancelled)?,
            CloseReason::Shutdown
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_relay_that_stops_does_not_wait_for_a_client_that_has_gone()
    -> Result<(), RuntimeError> {
        let (queue, _) = three_control_frames()?;
        let (peer, transport) = tokio::io::duplex(1_024);
        drop(peer);
        let acknowledgement = queue.shutdown_after_flush();
        let reason = run_writer(transport, Arc::clone(&queue), CancellationToken::root()).await;
        assert_eq!(reason, CloseReason::TransportLoss);
        assert!(acknowledgement.is_acknowledged());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_cannot_hold_a_cancelled_connection()
    -> Result<(), RuntimeError> {
        let (queue, _) = three_control_frames()?;
        let (_peer, transport) = tokio::io::duplex(1);
        let acknowledgement = queue.shutdown_after_flush();
        let token = CancellationToken::root();
        let started = tokio::time::Instant::now();
        let limit = Duration::from_secs(5);
        let cancel = async {
            tokio::time::sleep(limit).await;
            assert!(!acknowledgement.is_acknowledged());
            token.cancel();
        };
        let writer = run_writer(transport, Arc::clone(&queue), token.clone());
        let (reason, ()) = tokio::join!(writer, cancel);
        assert_eq!(reason, CloseReason::Shutdown);
        assert_eq!(started.elapsed(), limit);
        assert!(acknowledgement.is_acknowledged());
        assert_eq!(queue.control_bytes(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn orderly_shutdown_remembers_a_writer_that_already_finished() -> Result<(), RuntimeError>
    {
        let queue = WriterQueue::new(ConnectionGeneration::new(1), QueueLimits::DEFAULT)?;
        let (_peer, transport) = tokio::io::duplex(1_024);
        let writer = tokio::spawn(run_writer(
            transport,
            Arc::clone(&queue),
            CancellationToken::root(),
        ));
        let _flushed = queue.close_after_flush(CloseReason::Shutdown);
        assert_eq!(
            writer.await.map_err(|_| RuntimeError::Cancelled)?,
            CloseReason::Shutdown
        );

        let acknowledgement = queue.shutdown_after_flush();
        assert!(acknowledgement.is_acknowledged());
        acknowledgement.wait().await;
        Ok(())
    }
}
