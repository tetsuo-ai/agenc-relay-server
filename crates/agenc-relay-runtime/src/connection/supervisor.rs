//! One connection of a client, from the moment at which its listener has taken it to its end.
//!
//! StateCore decides whether it stays. Then its reader and its writer run in the same task until
//! one of them ends. StateCore hears of the end of every connection that it has taken, once.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use agenc_relay_conversations::login::ChannelBinding;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};

use super::queue::{QueueLimits, WriterQueue};
use super::reader::{ReaderLimits, inbox::ReaderInbox, run_reader};
use super::sink::{ClientSink, ConnectionGeneration};
use super::writer::run_writer;
use crate::budget::{CLIENT_CONNECTION_BASE_BYTES, MemoryPermit};
use crate::cancel::CancellationToken;
use crate::purpose::ListenerPurpose;
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::inbox::{
    CloseReason, ConnectionClosePermit, ConnectionOpenOutcome, PhysicalCloseNotice,
    SourceAddressKey, StateCoreMessage,
};
use crate::sync::Arc;
use crate::tls::close_and_drop_the_rest;

/// How long a connection waits for StateCore, once to be heard and once for the answer.
const INBOX_NOTICE_BUDGET: Duration = Duration::from_secs(30);

/// How much of one connection can wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionLimits {
    /// What the client has sent.
    pub reader: ReaderLimits,
    /// What the client is sent.
    pub queue: QueueLimits,
}

impl ConnectionLimits {
    /// The limits of a configuration that does not change them.
    pub const DEFAULT: Self = Self {
        reader: ReaderLimits::DEFAULT,
        queue: QueueLimits::DEFAULT,
    };
}

/// What a connection has from its listener, and what applies to it.
pub(crate) struct ConnectionPolicy {
    /// When its TLS handshake was over. From then on its time to register runs.
    pub(crate) started: Option<Instant>,
    /// The name of its TLS connection.
    pub(crate) channel_binding: Option<ChannelBinding>,
    pub(crate) limits: ConnectionLimits,
    /// Has the limits after a reload. Only tests do without it.
    pub(crate) runtime_config: Option<RuntimeConfigHandle>,
}

/// Which connection it is.
#[derive(Clone, Copy)]
pub struct AdmittedConnection {
    /// Its number. No other connection ever has the same.
    pub generation: ConnectionGeneration,
    /// The listener that it came through.
    pub purpose: ListenerPurpose,
    /// The network that it came from.
    pub source: SourceAddressKey,
}

/// What a connection holds until it ends.
pub struct ConnectionResources {
    /// Its memory.
    pub memory: MemoryPermit,
    /// Its place among all clients. An administrator has none.
    pub global_slot: Option<OwnedSemaphorePermit>,
    /// Its place at the listener.
    pub listener_slot: OwnedSemaphorePermit,
}

/// How a connection has ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionExit {
    /// Its number.
    pub generation: ConnectionGeneration,
    /// The listener that it came through.
    pub purpose: ListenerPurpose,
    /// Why it ended.
    pub reason: CloseReason,
}

type ReleaseAdmission = Box<dyn FnOnce() + Send>;

/// What has to happen when a connection ends, however it does: its address is told, and StateCore
/// if it has taken the connection.
pub(crate) struct AdmissionLease {
    /// Tells the limits for the address. It is there until that was done.
    release: Option<ReleaseAdmission>,
    /// The place for the notice to StateCore.
    close_permit: Option<ConnectionClosePermit>,
    taken: Option<TakenConnection>,
}

/// A connection that StateCore has taken.
struct TakenConnection {
    generation: ConnectionGeneration,
    accepted_lines: Arc<AtomicU64>,
    state_permit: MemoryPermit,
}

impl AdmissionLease {
    pub(crate) fn new(release: ReleaseAdmission, close_permit: ConnectionClosePermit) -> Self {
        Self {
            release: Some(release),
            close_permit: Some(close_permit),
            taken: None,
        }
    }

    pub(crate) fn release(mut self, reason: CloseReason) {
        self.finish(reason);
    }

    fn finish(&mut self, reason: CloseReason) {
        let Some(release) = self.release.take() else {
            return;
        };
        release();
        if let (Some(permit), Some(taken)) = (self.close_permit.take(), self.taken.take()) {
            permit.send(PhysicalCloseNotice {
                generation: taken.generation,
                reason,
                final_line_sequence: taken.accepted_lines.load(Ordering::Acquire),
                state_permit: taken.state_permit,
            });
        }
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        self.finish(CloseReason::TransportLoss);
    }
}

/// Runs a connection to its end. Then it gives back what it holds, except for the memory of the
/// connection itself, which StateCore gives back when it has forgotten the connection.
///
/// StateCore hears of the end before the client does. So a client that sees it can come back at
/// once, and its nickname is free.
pub(crate) async fn run_connection<T>(
    mut transport: T,
    admitted: AdmittedConnection,
    resources: ConnectionResources,
    policy: ConnectionPolicy,
    inbox: mpsc::Sender<StateCoreMessage>,
    token: CancellationToken,
    mut lease: AdmissionLease,
) -> ConnectionExit
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ConnectionResources {
        mut memory,
        global_slot,
        listener_slot,
    } = resources;
    let opened = match memory.split(CLIENT_CONNECTION_BASE_BYTES) {
        Some(state_permit) => open(&admitted, &policy, inbox, &token)
            .await
            .map(|(queue, reader_inbox)| (queue, reader_inbox, state_permit)),
        None => Err(CloseReason::Internal),
    };
    let reason = match opened {
        Ok((queue, reader_inbox, state_permit)) => {
            lease.taken = Some(TakenConnection {
                generation: admitted.generation,
                accepted_lines: Arc::clone(queue.line_counter()),
                state_permit,
            });
            supervise_tasks(
                &mut transport,
                admitted.generation,
                &queue,
                policy,
                reader_inbox,
                &token,
            )
            .await
        }
        Err(reason) => reason,
    };
    lease.release(reason);
    close_and_drop_the_rest(&mut transport, &token).await;
    drop((transport, memory, global_slot, listener_slot));
    ConnectionExit {
        generation: admitted.generation,
        purpose: admitted.purpose,
        reason,
    }
}

/// Makes the connection's queue and asks StateCore to take the connection. Each way in which it
/// does not has its own reason, so that the log can tell them apart.
async fn open(
    admitted: &AdmittedConnection,
    policy: &ConnectionPolicy,
    inbox: mpsc::Sender<StateCoreMessage>,
    token: &CancellationToken,
) -> Result<(Arc<WriterQueue>, ReaderInbox), CloseReason> {
    let queue = WriterQueue::of(admitted.generation, policy);
    let sink: Arc<dyn ClientSink> = queue.clone();
    let (acknowledgement, mut answer) = oneshot::channel();
    let opened = StateCoreMessage::Opened {
        generation: admitted.generation,
        purpose: admitted.purpose,
        source: admitted.source,
        sink,
        acknowledgement,
    };
    notify_state_core(&inbox, opened, token).await?;
    let answered = tokio::select! {
        () = token.cancelled() => Err(CloseReason::Shutdown),
        answered = tokio::time::timeout(INBOX_NOTICE_BUDGET, &mut answer) => match answered {
            Ok(Ok(outcome)) => Ok(outcome),
            // StateCore has gone without an answer.
            Ok(Err(_)) => Err(CloseReason::Shutdown),
            Err(_) => Err(CloseReason::Deadline),
        },
    };
    let outcome = answered.or_else(|reason| {
        // StateCore notices that nobody waits for its answer any more. One that it has given
        // counts, because from then on it waits to hear of the end of the connection.
        answer.close();
        answer.try_recv().map_err(|_| reason)
    })?;
    let reader_inbox = match outcome {
        ConnectionOpenOutcome::Accepted => ReaderInbox::from(inbox),
        ConnectionOpenOutcome::AcceptedInput(port) => ReaderInbox::of_client(port, queue.objects()),
        ConnectionOpenOutcome::Refused => return Err(CloseReason::Overload),
    };
    Ok((queue, reader_inbox))
}

async fn supervise_tasks<T>(
    transport: &mut T,
    generation: ConnectionGeneration,
    queue: &Arc<WriterQueue>,
    policy: ConnectionPolicy,
    inbox: ReaderInbox,
    token: &CancellationToken,
) -> CloseReason
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(reader_token) = token.child() else {
        return CloseReason::Internal;
    };
    let (read_half, write_half) = tokio::io::split(transport);
    let reader = run_reader(
        read_half,
        generation,
        policy.limits.reader,
        policy.runtime_config,
        inbox,
        reader_token.clone(),
        Arc::clone(queue.line_counter()),
    );
    let writer = run_writer(write_half, Arc::clone(queue), token.clone());
    tokio::pin!(reader);
    tokio::pin!(writer);
    let (reader_exit, last) = tokio::select! {
        reader_exit = &mut reader => {
            queue.close_at_once(reader_exit);
            let _writer_exit = writer.await;
            (reader_exit, reader_exit)
        }
        writer_exit = &mut writer => {
            reader_token.cancel();
            (reader.await, writer_exit)
        }
    };
    // What closed the queue first is why the connection ends. A client may
    // leave, or stop to read, while the last lines are still on their way.
    let reason = queue.closed_reason().unwrap_or(last);
    let has_quit = reader_exit == CloseReason::SessionEnded;
    if has_quit && reason == CloseReason::TransportLoss {
        // After `QUIT` a client need not wait for them.
        return CloseReason::SessionEnded;
    }
    reason
}

async fn notify_state_core(
    inbox: &mpsc::Sender<StateCoreMessage>,
    message: StateCoreMessage,
    token: &CancellationToken,
) -> Result<(), CloseReason> {
    tokio::select! {
        () = token.cancelled() => Err(CloseReason::Shutdown),
        sent = tokio::time::timeout(INBOX_NOTICE_BUDGET, inbox.send(message)) => match sent {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(CloseReason::Shutdown),
            Err(_) => Err(CloseReason::Deadline),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll};

    use agenc_relay_client_wire::WebSocketSubprotocol;
    use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
    use tokio::io::AsyncWriteExt as _;
    use tokio::task::JoinHandle;

    use crate::RuntimeError;
    use crate::budget::MemoryBudget;
    use crate::state_core::close_notice::CloseNotice;
    use crate::state_core::inbox::{ConnectionCloseInbox, connection_close_channel};
    use crate::tls::WRITE_STALL_BUDGET;
    use crate::wss::{WssBuffers, WssStream};

    use super::*;

    fn policy() -> ConnectionPolicy {
        ConnectionPolicy {
            started: None,
            channel_binding: None,
            limits: ConnectionLimits::DEFAULT,
            runtime_config: None,
        }
    }

    /// The reason is not the one of a relay that stops, so the log shows that StateCore hangs.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_state_core_does_not_answer_ends_and_gives_everything_back()
    -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        let global = Arc::new(tokio::sync::Semaphore::new(1));
        let listener = Arc::new(tokio::sync::Semaphore::new(1));
        let resources = ConnectionResources {
            memory: budget.try_acquire(CLIENT_CONNECTION_BASE_BYTES)?,
            global_slot: Some(
                Arc::clone(&global)
                    .try_acquire_owned()
                    .map_err(|_| RuntimeError::LimitExceeded)?,
            ),
            listener_slot: Arc::clone(&listener)
                .try_acquire_owned()
                .map_err(|_| RuntimeError::LimitExceeded)?,
        };
        let (port, _close_inbox) = connection_close_channel();
        let releases = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&releases);
        let lease = AdmissionLease::new(
            Box::new(move || {
                counted.fetch_add(1, Ordering::Relaxed);
            }),
            port.try_reserve()
                .map_err(|()| RuntimeError::LimitExceeded)?,
        );
        let (server_side, mut client_side) = tokio::io::duplex(4_096);
        let (inbox, mut receiver) = mpsc::channel(4);
        let admitted = AdmittedConnection {
            generation: ConnectionGeneration::new(9),
            purpose: ListenerPurpose::ClientTls,
            source: SourceAddressKey::ipv4([127, 0, 0, 1]),
        };
        let token = CancellationToken::root();
        let connection = tokio::spawn(run_connection(
            server_side,
            admitted,
            resources,
            policy(),
            inbox,
            token,
            lease,
        ));
        let Some(StateCoreMessage::Opened {
            generation,
            acknowledgement,
            sink,
            ..
        }) = receiver.recv().await
        else {
            return Err(RuntimeError::InvalidValue);
        };
        assert_eq!(generation, ConnectionGeneration::new(9));
        assert_eq!(releases.load(Ordering::Relaxed), 0);

        let exit = connection.await.map_err(|_| RuntimeError::Cancelled)?;
        assert_eq!(exit.reason, CloseReason::Deadline);
        assert_eq!(exit.generation, ConnectionGeneration::new(9));
        assert_eq!(releases.load(Ordering::Relaxed), 1);
        assert_eq!(global.available_permits(), 1);
        assert_eq!(listener.available_permits(), 1);
        drop(sink);
        assert_eq!(budget.available(), budget.capacity());
        let mut byte = [0_u8; 1];
        let read = tokio::io::AsyncReadExt::read(&mut client_side, &mut byte)
            .await
            .map_err(|_| RuntimeError::InvalidValue)?;
        assert_eq!(read, 0, "the transport is closed without a reply");
        assert!(
            acknowledgement
                .send(ConnectionOpenOutcome::Accepted)
                .is_err()
        );
        Ok(())
    }

    /// A connection of which StateCore has just heard.
    struct Opened {
        running: JoinHandle<ConnectionExit>,
        sink: Arc<dyn ClientSink>,
        answer: oneshot::Sender<ConnectionOpenOutcome>,
        closes: ConnectionCloseInbox,
        /// What it says to StateCore goes nowhere after this.
        _messages: mpsc::Receiver<StateCoreMessage>,
    }

    async fn opened<T>(transport: T, token: CancellationToken) -> Result<Opened, RuntimeError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        let slot = Arc::new(tokio::sync::Semaphore::new(1));
        let resources = ConnectionResources {
            memory: budget.try_acquire(CLIENT_CONNECTION_BASE_BYTES)?,
            global_slot: None,
            listener_slot: slot
                .try_acquire_owned()
                .map_err(|_| RuntimeError::LimitExceeded)?,
        };
        let admitted = AdmittedConnection {
            generation: ConnectionGeneration::new(9),
            purpose: ListenerPurpose::ClientTls,
            source: SourceAddressKey::ipv4([127, 0, 0, 0]),
        };
        let (port, closes) = connection_close_channel();
        let permit = port
            .try_reserve()
            .map_err(|()| RuntimeError::LimitExceeded)?;
        let lease = AdmissionLease::new(Box::new(|| {}), permit);
        let (inbox, mut messages) = mpsc::channel(1);
        let running = tokio::spawn(run_connection(
            transport,
            admitted,
            resources,
            policy(),
            inbox,
            token,
            lease,
        ));
        let Some(StateCoreMessage::Opened {
            sink,
            acknowledgement: answer,
            ..
        }) = messages.recv().await
        else {
            return Err(RuntimeError::InvalidValue);
        };
        Ok(Opened {
            running,
            sink,
            answer,
            closes,
            _messages: messages,
        })
    }

    /// StateCore takes a connection at the moment at which it is cut off. Which of the two the
    /// connection sees first is a matter of chance.
    #[tokio::test]
    async fn state_core_hears_of_the_end_of_every_connection_that_it_has_taken()
    -> Result<(), RuntimeError> {
        for _ in 0..32 {
            let (transport, _client) = tokio::io::duplex(4_096);
            let token = CancellationToken::root();
            let connection = opened(transport, token.clone()).await?;
            token.cancel();
            let answered = connection.answer.send(ConnectionOpenOutcome::Accepted);
            assert!(answered.is_ok());
            let exit = connection.running.await;
            let exit = exit.map_err(|_| RuntimeError::Cancelled)?;
            assert_eq!(exit.reason, CloseReason::Shutdown);
            assert_eq!(connection.closes.len(), 1);
        }
        Ok(())
    }

    /// Takes every line, but the end of the stream does not get through.
    struct Endless;

    impl AsyncWrite for Endless {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn state_core_hears_of_the_end_before_the_client_does() -> Result<(), RuntimeError> {
        let (from_client, _client) = tokio::io::duplex(1);
        let transport = tokio::io::join(from_client, Endless);
        let mut connection = opened(transport, CancellationToken::root()).await?;
        let answered = connection.answer.send(ConnectionOpenOutcome::Accepted);
        assert!(answered.is_ok());
        let started = tokio::time::Instant::now();
        connection.sink.close_after_flush(CloseReason::SessionEnded);
        let notice = connection.closes.recv().await;
        let reason = notice.map(|notice| notice.reason);
        assert_eq!(reason, Some(CloseReason::SessionEnded));
        assert_eq!(started.elapsed(), Duration::ZERO);
        let exit = connection.running.await;
        assert_eq!(exit.map(|exit| exit.reason).ok(), reason);
        assert_eq!(started.elapsed(), CLOSE_NOTIFY_GRACE);
        Ok(())
    }

    /// A socket that is closed with something unread can lose the last lines of the relay.
    #[tokio::test(start_paused = true)]
    async fn what_a_client_still_sends_is_read_until_it_goes_or_for_a_second()
    -> Result<(), RuntimeError> {
        for (goes, stops, time) in [
            (true, false, Duration::ZERO),
            (false, true, Duration::ZERO),
            (false, false, CLOSE_NOTIFY_GRACE),
        ] {
            let (transport, mut client) = tokio::io::duplex(4);
            let token = CancellationToken::root();
            let mut connection = opened(transport, token.clone()).await?;
            let answered = connection.answer.send(ConnectionOpenOutcome::Accepted);
            assert!(answered.is_ok());
            let started = tokio::time::Instant::now();
            connection.sink.close_after_flush(CloseReason::SessionEnded);
            assert!(connection.closes.recv().await.is_some());
            assert!(client.write_all(&[b'x'; 1_000]).await.is_ok());
            if goes {
                drop(client.shutdown().await);
            }
            if stops {
                token.cancel();
            }
            assert!(connection.running.await.is_ok());
            assert_eq!(started.elapsed(), time);
        }
        Ok(())
    }

    /// The client leaves while its last line is still on its way.
    #[tokio::test]
    async fn a_connection_ends_for_the_reason_that_closed_it_first() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(1_048_576);
        let queue = WriterQueue::new(
            ConnectionGeneration::new(1),
            ConnectionLimits::DEFAULT.queue,
        );
        CloseNotice::default().arm(&*queue, "server.test", &budget);
        queue.close_at_once(CloseReason::Overload);
        assert_ne!(queue.line_bytes(), 0);
        let (mut server_side, client_side) = tokio::io::duplex(4);
        let (inbox, _receiver) = mpsc::channel(1);
        let token = CancellationToken::root();
        let connection = supervise_tasks(
            &mut server_side,
            ConnectionGeneration::new(1),
            &queue,
            policy(),
            ReaderInbox::from(inbox),
            &token,
        );
        let leave = async {
            tokio::task::yield_now().await;
            drop(client_side);
        };
        let (reason, ()) = tokio::join!(connection, leave);
        assert_eq!(reason, CloseReason::Overload);
        Ok(())
    }

    /// The relay ends the stream of such a client, and not the client itself.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_breaks_the_rules_of_a_websocket_is_not_recorded_as_lost()
    -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(1_048_576);
        for (frame, reason) in [
            (&b"\x81\x04line"[..], CloseReason::ProtocolError),
            // The client does not take the answer to its ping.
            (b"\x89\x84\0\0\0\0ping", CloseReason::WriteStall),
        ] {
            let queue = WriterQueue::new(
                ConnectionGeneration::new(1),
                ConnectionLimits::DEFAULT.queue,
            );
            let (server_side, mut client_side) = tokio::io::duplex(4);
            let buffers = WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?;
            let mut stream = WssStream::new(server_side, buffers);
            let (inbox, _receiver) = mpsc::channel(1);
            let token = CancellationToken::root();
            let connection = supervise_tasks(
                &mut stream,
                ConnectionGeneration::new(1),
                &queue,
                policy(),
                ReaderInbox::from(inbox),
                &token,
            );
            let connection = tokio::time::timeout(2 * WRITE_STALL_BUDGET, connection);
            let (ended, _) = tokio::join!(connection, client_side.write_all(frame));
            assert_eq!(ended, Ok(reason));
        }
        Ok(())
    }

    #[tokio::test]
    async fn state_core_hears_of_the_end_of_a_connection_whose_task_was_dropped()
    -> Result<(), RuntimeError> {
        let (port, mut inbox) = connection_close_channel();
        let permit = port
            .try_reserve()
            .map_err(|()| RuntimeError::LimitExceeded)?;
        let releases = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&releases);
        let mut lease = AdmissionLease::new(
            Box::new(move || {
                counted.fetch_add(1, Ordering::Relaxed);
            }),
            permit,
        );
        let generation = ConnectionGeneration::new(7);
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        lease.taken = Some(TakenConnection {
            generation,
            accepted_lines: Arc::new(AtomicU64::new(3)),
            state_permit: budget.try_acquire(CLIENT_CONNECTION_BASE_BYTES)?,
        });
        drop(lease);

        let notice = inbox.recv().await.ok_or(RuntimeError::Cancelled)?;
        assert_eq!(releases.load(Ordering::Relaxed), 1);
        assert_eq!(notice.generation, generation);
        assert_eq!(notice.reason, CloseReason::TransportLoss);
        assert_eq!(notice.final_line_sequence, 3);
        assert_eq!(budget.available(), 0);
        drop(notice.state_permit);
        assert_eq!(budget.available(), CLIENT_CONNECTION_BASE_BYTES);
        Ok(())
    }
}
