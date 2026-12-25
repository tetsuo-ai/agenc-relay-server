//! The supervisor of one admitted connection.
//!
//! A connection supervisor exists only after the listener acquired both the
//! global and listener admission permits and the memory charges. It owns the
//! queue generation, runs the reader and writer with child tokens, completes
//! both before releasing any permit, and reports the connection's open and
//! close to StateCore through bounded channels.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_conversations::login::ChannelBinding;
use agenc_relay_types::MonotonicTick;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};

use super::queue::{QueueLimits, WriterQueue};
use super::reader::{ReaderLimits, inbox::ReaderInbox, run_reader_sequenced};
use super::sink::{ClientSink, ConnectionGeneration};
use super::writer::run_writer;
use crate::budget::{CLIENT_CONNECTION_BASE_BYTES, MemoryPermit, MemoryPermitBatch};
use crate::cancel::CancellationToken;
use crate::purpose::ListenerPurpose;
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::inbox::{
    CloseReason, ConnectionClosePermit, ConnectionOpenOutcome, ConnectionStatePermit,
    PhysicalCloseNotice, SourceAddressKey, StateCoreMessage,
};
use crate::sync::Arc;
use crate::tls::close_with_notice;

/// Time the supervisor waits for StateCore to take the open notice before
/// treating the inbox as gone; the reader's stall budget.
const INBOX_NOTICE_BUDGET: Duration = Duration::from_secs(30);

/// Validated reader and queue ceilings of one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionLimits {
    /// Reader ceilings.
    pub reader: ReaderLimits,
    /// Writer queue ceilings.
    pub queue: QueueLimits,
}

impl ConnectionLimits {
    /// The default connection shape.
    pub const DEFAULT: Self = Self {
        reader: ReaderLimits::DEFAULT,
        queue: QueueLimits::DEFAULT,
    };
}

#[derive(Clone)]
pub(crate) struct ConnectionPolicy {
    registration_started: Option<std::time::Instant>,
    channel_binding: Option<ChannelBinding>,
    limits: ConnectionLimits,
    runtime_config: Option<RuntimeConfigHandle>,
}

impl ConnectionPolicy {
    pub(crate) fn with_registration_started(mut self, started: std::time::Instant) -> Self {
        self.registration_started = Some(started);
        self
    }

    pub(crate) const fn with_channel_binding(mut self, binding: ChannelBinding) -> Self {
        self.channel_binding = Some(binding);
        self
    }

    pub(crate) const fn new(
        limits: ConnectionLimits,
        runtime_config: Option<RuntimeConfigHandle>,
    ) -> Self {
        Self {
            registration_started: None,
            channel_binding: None,
            limits,
            runtime_config,
        }
    }
}

/// The facts one admitted connection carries into its supervisor.
#[derive(Clone, Copy)]
pub struct AdmittedConnection {
    /// The queue generation issued for this connection.
    pub generation: ConnectionGeneration,
    /// The listener that accepted it.
    pub purpose: ListenerPurpose,
    /// The already-masked rate-prefix or onion admission key.
    pub source: SourceAddressKey,
}

/// The permits a connection holds for its whole lifetime.
pub struct ConnectionResources {
    /// The base charge and any remaining setup charge.
    pub permits: MemoryPermitBatch,
    /// The global client-count slot; absent for administrative listeners.
    pub global_slot: Option<OwnedSemaphorePermit>,
    /// The listener's own count slot.
    pub listener_slot: OwnedSemaphorePermit,
}

/// How one connection ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionExit {
    /// The queue generation that ended.
    pub generation: ConnectionGeneration,
    /// The listener that accepted the connection.
    pub purpose: ListenerPurpose,
    /// Why it ended.
    pub reason: CloseReason,
}

type ReleaseAdmission = Box<dyn FnOnce() -> Option<MonotonicTick> + Send>;

/// Single-consumption admission authority retained until the transport drops.
pub(crate) struct AdmissionLease {
    release: Option<ReleaseAdmission>,
    close_permit: Option<ConnectionClosePermit>,
    state_permit: Option<ConnectionStatePermit>,
    accepted_lines: Option<Arc<AtomicU64>>,
    generation: Option<ConnectionGeneration>,
    armed: bool,
}

impl AdmissionLease {
    pub(crate) fn new(release: ReleaseAdmission, close_permit: ConnectionClosePermit) -> Self {
        Self {
            release: Some(release),
            close_permit: Some(close_permit),
            state_permit: None,
            accepted_lines: None,
            generation: None,
            armed: false,
        }
    }

    pub(crate) fn assign_generation(&mut self, generation: ConnectionGeneration) {
        self.generation = Some(generation);
    }

    fn assign_state_permit(
        &mut self,
        permit: MemoryPermit,
        return_permit: oneshot::Sender<MemoryPermit>,
    ) {
        self.state_permit = Some(ConnectionStatePermit::new(permit, return_permit));
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn assign_line_counter(&mut self, accepted_lines: Arc<AtomicU64>) {
        self.accepted_lines = Some(accepted_lines);
    }

    fn finish(&mut self, reason: CloseReason) -> Option<MonotonicTick> {
        let closed_at = self.release.take().and_then(|release| release());
        let permit = self.close_permit.take();
        let state_permit = self.state_permit.take();
        let final_line_sequence = self
            .accepted_lines
            .take()
            .map_or(0, |accepted| accepted.load(Ordering::Acquire));
        if self.armed
            && let (Some(permit), Some(generation), Some(state_permit)) =
                (permit, self.generation, state_permit)
        {
            permit.send(PhysicalCloseNotice {
                generation,
                reason,
                closed_at,
                final_line_sequence,
                state_permit,
            });
        }
        closed_at
    }

    pub(crate) fn release(mut self, reason: CloseReason) -> Option<MonotonicTick> {
        self.finish(reason)
    }
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        let _closed_at = self.finish(CloseReason::TransportLoss);
    }
}

/// Runs one connection to completion. Count and queue permits leave after
/// the reader and writer, while the base permit stays until StateCore has
/// removed the logical connection state.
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
        mut permits,
        global_slot,
        listener_slot,
    } = resources;
    let (return_permit, _returned_permit) = oneshot::channel();
    let opened = match permits.split_exact(CLIENT_CONNECTION_BASE_BYTES) {
        Some(state_permit) => {
            lease.assign_state_permit(state_permit, return_permit);
            open(&admitted, &policy, inbox, &token).await
        }
        None => Err(CloseReason::Internal),
    };
    let reason = match opened {
        Ok((queue, reader_inbox)) => {
            let accepted_lines = Arc::new(AtomicU64::new(0));
            lease.assign_line_counter(Arc::clone(&accepted_lines));
            lease.arm();
            supervise_tasks(
                transport,
                admitted.generation,
                &queue,
                policy,
                reader_inbox,
                &token,
                accepted_lines,
            )
            .await
        }
        Err(reason) => {
            close_with_notice(&mut transport).await;
            drop(transport);
            reason
        }
    };
    drop((permits, global_slot, listener_slot));
    let _closed_at = lease.release(reason);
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
    let queue = match policy.runtime_config.clone() {
        Some(handle) => WriterQueue::new_live(admitted.generation, policy.limits.queue, handle),
        None => WriterQueue::new(admitted.generation, policy.limits.queue),
    };
    let queue = queue.map_err(CloseReason::of_failure)?;
    if let Some(started) = policy.registration_started {
        queue.set_registration_started(started);
    }
    if let Some(binding) = policy.channel_binding {
        queue.set_channel_binding(binding);
    }
    let sink: Arc<dyn ClientSink> = queue.clone();
    let (acknowledgement, answer) = oneshot::channel();
    let opened = StateCoreMessage::Opened {
        generation: admitted.generation,
        purpose: admitted.purpose,
        source: admitted.source,
        sink,
        acknowledgement,
    };
    notify_state_core(&inbox, opened, token).await?;
    let answered = tokio::select! {
        () = token.cancelled() => return Err(CloseReason::Shutdown),
        answered = tokio::time::timeout(INBOX_NOTICE_BUDGET, answer) => answered,
    };
    let reader_inbox = match answered {
        Ok(Ok(ConnectionOpenOutcome::Accepted)) => ReaderInbox::from(inbox),
        Ok(Ok(ConnectionOpenOutcome::AcceptedInput(port))) => {
            ReaderInbox::of_client(port, queue.objects())
        }
        Ok(Ok(ConnectionOpenOutcome::Refused)) => return Err(CloseReason::Overload),
        // StateCore has gone without an answer.
        Ok(Err(_)) => return Err(CloseReason::Shutdown),
        Err(_) => return Err(CloseReason::Deadline),
    };
    Ok((queue, reader_inbox))
}

async fn supervise_tasks<T>(
    mut transport: T,
    generation: ConnectionGeneration,
    queue: &Arc<WriterQueue>,
    policy: ConnectionPolicy,
    inbox: ReaderInbox,
    token: &CancellationToken,
    accepted_lines: Arc<AtomicU64>,
) -> CloseReason
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(reader_token) = token.child() else {
        close_with_notice(&mut transport).await;
        return CloseReason::Internal;
    };
    let (read_half, write_half) = tokio::io::split(transport);
    let reader = run_reader_sequenced(
        read_half,
        generation,
        policy.limits.reader,
        policy.runtime_config,
        inbox,
        reader_token.clone(),
        accepted_lines,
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
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::RuntimeError;
    use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge};
    use crate::state_core::close_notice::CloseNotice;
    use crate::state_core::inbox::connection_close_channel;

    use super::*;

    fn client_base_permit(budget: &MemoryBudget) -> Result<MemoryPermit, RuntimeError> {
        let charges =
            BoundedMemoryCharges::new(&[MemoryCharge::fixed(CLIENT_CONNECTION_BASE_BYTES)])?;
        let mut batch = budget.try_acquire_batch(charges)?;
        batch
            .split_exact(CLIENT_CONNECTION_BASE_BYTES)
            .ok_or(RuntimeError::InvalidValue)
    }

    /// StateCore that takes the open notice but never answers it ends the
    /// connection as a deadline, not a shutdown, so the daemon log can tell
    /// a stalled StateCore from a cancelled tree; every permit and slot
    /// returns exactly once and the admission is released once.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_open_notice_closes_as_a_deadline_and_returns_every_permit()
    -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        let permits =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(
                CLIENT_CONNECTION_BASE_BYTES,
            )])?)?;
        let global = Arc::new(tokio::sync::Semaphore::new(1));
        let listener = Arc::new(tokio::sync::Semaphore::new(1));
        let resources = ConnectionResources {
            permits,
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
                None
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
            ConnectionPolicy::new(ConnectionLimits::DEFAULT, None),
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

        // The acknowledgement stays alive and silent past the notice budget;
        // paused time advances only when every task is idle on the timer.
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

    /// The client leaves while its last line is still on its way.
    #[tokio::test]
    async fn a_connection_ends_for_the_reason_that_closed_it_first() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(1_048_576);
        let queue = WriterQueue::new(
            ConnectionGeneration::new(1),
            ConnectionLimits::DEFAULT.queue,
        )?;
        CloseNotice::default().arm(&*queue, "server.test", &budget);
        queue.close_at_once(CloseReason::Overload);
        assert_ne!(queue.control_bytes(), 0);
        let (server_side, client_side) = tokio::io::duplex(4);
        let (inbox, _receiver) = mpsc::channel(1);
        let token = CancellationToken::root();
        let connection = supervise_tasks(
            server_side,
            ConnectionGeneration::new(1),
            &queue,
            ConnectionPolicy::new(ConnectionLimits::DEFAULT, None),
            ReaderInbox::from(inbox),
            &token,
            Arc::new(AtomicU64::new(0)),
        );
        let leave = async {
            tokio::task::yield_now().await;
            drop(client_side);
        };
        let (reason, ()) = tokio::join!(connection, leave);
        assert_eq!(reason, CloseReason::Overload);
        Ok(())
    }

    #[tokio::test]
    async fn admission_lease_drop_releases_once_and_delivers_its_reserved_close()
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
                Some(MonotonicTick::from_ticks(55))
            }),
            permit,
        );
        let generation = ConnectionGeneration::new(7);
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        let (return_permit, returned_permit) = oneshot::channel();
        lease.assign_state_permit(client_base_permit(&budget)?, return_permit);
        lease.assign_generation(generation);
        lease.arm();
        drop(lease);

        let notice = inbox.recv().await.ok_or(RuntimeError::Cancelled)?;
        assert_eq!(releases.load(Ordering::Relaxed), 1);
        assert_eq!(notice.generation, generation);
        assert_eq!(notice.reason, CloseReason::TransportLoss);
        assert_eq!(notice.closed_at, Some(MonotonicTick::from_ticks(55)));
        assert_eq!(budget.available(), 0);
        drop(notice.state_permit);
        let returned = returned_permit.await.map_err(|_| RuntimeError::Cancelled)?;
        assert_eq!(budget.available(), 0);
        drop(returned);
        assert_eq!(budget.available(), CLIENT_CONNECTION_BASE_BYTES);
        Ok(())
    }

    #[tokio::test]
    async fn panicking_release_still_consumes_the_reserved_close_slot() -> Result<(), RuntimeError>
    {
        let (port, mut inbox) = connection_close_channel();
        let permit = port
            .try_reserve()
            .map_err(|()| RuntimeError::LimitExceeded)?;
        let releases = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&releases);
        let mut lease = AdmissionLease::new(
            Box::new(move || {
                let previous = counted.fetch_add(1, Ordering::Relaxed);
                assert_eq!(previous, u64::MAX, "injected release panic");
                None
            }),
            permit,
        );
        let generation = ConnectionGeneration::new(8);
        let budget = MemoryBudget::new(CLIENT_CONNECTION_BASE_BYTES);
        let (return_permit, returned_permit) = oneshot::channel();
        lease.assign_state_permit(client_base_permit(&budget)?, return_permit);
        lease.assign_generation(generation);
        lease.arm();

        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _closed_at = lease.release(CloseReason::Shutdown);
        }));
        assert!(panicked.is_err());
        let notice = inbox.recv().await.ok_or(RuntimeError::Cancelled)?;
        assert_eq!(releases.load(Ordering::Relaxed), 1);
        assert_eq!(notice.generation, generation);
        assert_eq!(notice.reason, CloseReason::TransportLoss);
        assert_eq!(notice.closed_at, None);
        assert_eq!(budget.available(), 0);
        drop(notice.state_permit);
        drop(returned_permit.await.map_err(|_| RuntimeError::Cancelled)?);
        assert_eq!(budget.available(), CLIENT_CONNECTION_BASE_BYTES);
        Ok(())
    }
}
