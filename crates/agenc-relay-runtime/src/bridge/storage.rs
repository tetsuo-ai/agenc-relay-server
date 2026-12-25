//! The storage bridge: one named thread that waits on blocking storage
//! completions and forwards every outcome to the sole StateCore receiver.
//!
//! `StoragePort::try_commit` never blocks, but its completion is consumed
//! with a blocking `wait`. That wait must not run on a Tokio worker, so the
//! bridge thread owns it and hands each outcome into a bounded Tokio
//! completion channel. The commit lane has exactly two slots; read and
//! checkpoint results use separate fixed-capacity lanes. Reads for which there
//! is no place yet wait in a line. Every receiver belongs to StateCore alone. A
//! lost sender, lost receiver, duplicate transaction, or unknown completion is
//! reported as an indeterminate failure and the bridge stops.
//!
//! This module keeps its tests in `tests/bridge_storage.rs` so the file can
//! be compiled unchanged under the loom scheduler for the schedule models.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::thread::{self, JoinHandle};

use agenc_relay_storage::{
    CheckpointOutcome, CommitOutcome, ReadPlan, ReadResult, StorageCompletion, StorageError,
    StorageMutationBatch, StoragePort,
};
use agenc_relay_types::TransactionId;
use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::bridge::{
    MAX_STORAGE_READS, STORAGE_CHECKPOINT_COMPLETION_CHANNEL_CAPACITY,
    STORAGE_COMPLETION_CHANNEL_CAPACITY, StorageCheckpointCompletionMessage, StorageCheckpointId,
    StorageCompletionMessage, StorageReadCompletionMessage, StorageReadId,
};
use crate::sync::{Arc, Mutex, lock};

/// Requests that may wait for the bridge thread: the reads, one batch, and one
/// checkpoint. The queue of the storage owner has room for more than that.
pub const STORAGE_HANDOFF_CAPACITY: usize = MAX_STORAGE_READS + 2;
/// The bridge thread name.
pub const STORAGE_BRIDGE_THREAD_NAME: &str = "arcd-storage-bridge";

/// A failure of the bridge itself; every variant is `Indeterminate` for the
/// state owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeFailure {
    /// A transaction identity was submitted while it was still in flight,
    /// or a completion named an identity that was never in flight.
    DuplicateTransaction,
    /// The storage owner dropped the completion sender before answering.
    SenderLost,
    /// StateCore dropped its receiver while outcomes were pending.
    ReceiverLost,
    /// The bridge already failed and refuses further work.
    Stopped,
}

impl fmt::Display for BridgeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTransaction => {
                formatter.write_str("storage bridge saw a duplicate transaction")
            }
            Self::SenderLost => formatter.write_str("storage owner dropped a completion"),
            Self::ReceiverLost => formatter.write_str("state owner dropped its completions"),
            Self::Stopped => formatter.write_str("storage bridge has stopped"),
        }
    }
}

/// Why a submission was refused before any completion existed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitError {
    /// The bridge refused; StateCore must treat this as indeterminate.
    Bridge(BridgeFailure),
    /// The storage owner refused the batch before admitting it (a full
    /// queue or a closed owner); nothing irreversible began.
    Storage(StorageError),
}

impl fmt::Display for SubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bridge(failure) => fmt::Display::fmt(failure, formatter),
            Self::Storage(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for BridgeFailure {}

impl std::error::Error for SubmitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bridge(failure) => Some(failure),
            Self::Storage(error) => Some(error),
        }
    }
}

struct LedgerState {
    in_flight: BTreeSet<TransactionId>,
    reads_in_flight: BTreeSet<StorageReadId>,
    checkpoint_in_flight: Option<StorageCheckpointId>,
    failed: Option<BridgeFailure>,
}

/// The set of transactions between submission and completion.
///
/// The ledger is the only state shared between the submitting thread and
/// the bridge thread. It is written with the crate-local mutex alias so the
/// schedule models can run it under loom.
pub struct CompletionLedger {
    state: Mutex<LedgerState>,
}

impl CompletionLedger {
    /// Creates an empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(LedgerState {
                in_flight: BTreeSet::new(),
                reads_in_flight: BTreeSet::new(),
                checkpoint_in_flight: None,
                failed: None,
            }),
        }
    }

    /// Records a submission; a duplicate identity fails the ledger.
    pub fn begin(&self, transaction_id: TransactionId) -> Result<(), BridgeFailure> {
        let mut state = lock(&self.state);
        if let Some(failure) = state.failed {
            return Err(failure);
        }
        if !state.in_flight.insert(transaction_id) {
            state.failed = Some(BridgeFailure::DuplicateTransaction);
            return Err(BridgeFailure::DuplicateTransaction);
        }
        Ok(())
    }

    /// Forgets a submission the storage owner never admitted.
    pub fn abandon(&self, transaction_id: TransactionId) {
        lock(&self.state).in_flight.remove(&transaction_id);
    }

    pub(super) fn begin_read(&self, read_id: StorageReadId) -> Result<(), StorageError> {
        let mut state = lock(&self.state);
        if state.failed.is_some() {
            return Err(StorageError::Unavailable);
        }
        if !state.reads_in_flight.insert(read_id) {
            state.failed = Some(BridgeFailure::DuplicateTransaction);
            return Err(StorageError::Unavailable);
        }
        Ok(())
    }

    pub(super) fn abandon_read(&self, read_id: StorageReadId) {
        lock(&self.state).reads_in_flight.remove(&read_id);
    }

    pub(super) fn finish_read(&self, read_id: StorageReadId) -> Result<(), BridgeFailure> {
        let mut state = lock(&self.state);
        if let Some(failure) = state.failed {
            return Err(failure);
        }
        if !state.reads_in_flight.remove(&read_id) {
            state.failed = Some(BridgeFailure::DuplicateTransaction);
            return Err(BridgeFailure::DuplicateTransaction);
        }
        Ok(())
    }

    pub(super) fn begin_checkpoint(
        &self,
        checkpoint_id: StorageCheckpointId,
    ) -> Result<(), StorageError> {
        let mut state = lock(&self.state);
        if state.failed.is_some() {
            return Err(StorageError::Unavailable);
        }
        if !state.in_flight.is_empty() || state.checkpoint_in_flight.is_some() {
            return Err(StorageError::QueueFull);
        }
        state.checkpoint_in_flight = Some(checkpoint_id);
        Ok(())
    }

    pub(super) fn abandon_checkpoint(&self, checkpoint_id: StorageCheckpointId) {
        let mut state = lock(&self.state);
        if state.checkpoint_in_flight == Some(checkpoint_id) {
            state.checkpoint_in_flight = None;
        }
    }

    pub(super) fn finish_checkpoint(
        &self,
        checkpoint_id: StorageCheckpointId,
    ) -> Result<(), BridgeFailure> {
        let mut state = lock(&self.state);
        if let Some(failure) = state.failed {
            return Err(failure);
        }
        if state.checkpoint_in_flight != Some(checkpoint_id) {
            state.failed = Some(BridgeFailure::DuplicateTransaction);
            return Err(BridgeFailure::DuplicateTransaction);
        }
        state.checkpoint_in_flight = None;
        Ok(())
    }

    /// Records a completion; an unknown identity fails the ledger.
    pub fn finish(&self, transaction_id: TransactionId) -> Result<(), BridgeFailure> {
        let mut state = lock(&self.state);
        if let Some(failure) = state.failed {
            return Err(failure);
        }
        if !state.in_flight.remove(&transaction_id) {
            state.failed = Some(BridgeFailure::DuplicateTransaction);
            return Err(BridgeFailure::DuplicateTransaction);
        }
        Ok(())
    }

    /// Marks the bridge failed; the first failure is retained.
    pub fn fail(&self, failure: BridgeFailure) {
        let mut state = lock(&self.state);
        if state.failed.is_none() {
            state.failed = Some(failure);
        }
    }

    /// Returns the retained failure, if any.
    #[must_use]
    pub fn failure(&self) -> Option<BridgeFailure> {
        lock(&self.state).failed
    }

    /// Returns the number of submissions awaiting completion.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        lock(&self.state).in_flight.len()
    }

    fn jobs(&self) -> usize {
        let state = lock(&self.state);
        let checkpoints = usize::from(state.checkpoint_in_flight.is_some());
        state.in_flight.len() + state.reads_in_flight.len() + checkpoints
    }
}

impl Default for CompletionLedger {
    fn default() -> Self {
        Self::new()
    }
}

enum PendingCompletion {
    Commit {
        transaction_id: TransactionId,
        completion: StorageCompletion<CommitOutcome>,
    },
    Read {
        read_id: StorageReadId,
        completion: StorageCompletion<ReadResult>,
        /// The place for the result.
        place: mpsc::OwnedPermit<StorageReadCompletionMessage>,
    },
    Checkpoint {
        checkpoint_id: StorageCheckpointId,
        completion: StorageCompletion<CheckpointOutcome>,
    },
}

/// The submitting half of the bridge, owned by StateCore.
pub struct StorageBridge {
    port: StoragePort,
    handoff: Option<mpsc::Sender<PendingCompletion>>,
    /// The lane ends with the bridge thread, so this end does not keep it open.
    read_outcomes: mpsc::WeakSender<StorageReadCompletionMessage>,
    /// The reads that wait for a place, in the order in which they came.
    waiting_reads: VecDeque<(StorageReadId, ReadPlan)>,
    ledger: Arc<CompletionLedger>,
    thread: Option<JoinHandle<()>>,
    next_read_id: u64,
    next_checkpoint_id: u64,
}

/// Pollable ownership of a storage bridge thread after its handoff is closed.
///
/// Normal async shutdown polls until the bridge finishes. Dropping is a joined
/// synchronous fallback for startup failure paths outside Tokio.
pub struct StorageBridgeShutdown {
    thread: Option<JoinHandle<()>>,
    result: Option<Result<(), RuntimeError>>,
}

impl Drop for StorageBridgeShutdown {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _join_result = thread.join();
        }
    }
}

impl StorageBridgeShutdown {
    /// Polls once, joining only after the bridge thread reports it has finished.
    pub fn try_complete(&mut self) -> Option<Result<(), RuntimeError>> {
        if let Some(result) = self.result {
            return Some(result);
        }
        let thread = self.thread.as_ref()?;
        if !thread.is_finished() {
            return None;
        }
        let result = self
            .thread
            .take()
            .and_then(|thread| thread.join().ok())
            .map_or_else(
                || Err(RuntimeError::Storage(StorageError::Unavailable)),
                |()| Ok(()),
            );
        self.result = Some(result);
        Some(result)
    }

    fn wait(mut self) -> Result<(), RuntimeError> {
        if let Some(result) = self.result {
            return result;
        }
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        thread
            .join()
            .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))
    }
}

/// A started bridge and its three sole StateCore completion receivers.
pub type StartedStorageBridge = (
    StorageBridge,
    mpsc::Receiver<StorageCompletionMessage>,
    mpsc::Receiver<StorageReadCompletionMessage>,
    mpsc::Receiver<StorageCheckpointCompletionMessage>,
);

impl StorageBridge {
    /// Starts the bridge thread and returns the sole commit, read, and
    /// checkpoint completion receivers.
    pub fn start(port: StoragePort) -> Result<StartedStorageBridge, RuntimeError> {
        let (handoff, mut pending) = mpsc::channel(STORAGE_HANDOFF_CAPACITY);
        let (outcomes, receiver) = mpsc::channel(STORAGE_COMPLETION_CHANNEL_CAPACITY);
        let (read_outcomes, read_receiver) = mpsc::channel(MAX_STORAGE_READS);
        let read_places = read_outcomes.downgrade();
        let (checkpoint_outcomes, checkpoint_receiver) =
            mpsc::channel(STORAGE_CHECKPOINT_COMPLETION_CHANNEL_CAPACITY);
        let ledger = Arc::new(CompletionLedger::new());
        let thread_ledger = Arc::clone(&ledger);
        let thread = thread::Builder::new()
            .name(STORAGE_BRIDGE_THREAD_NAME.to_owned())
            .spawn(move || {
                bridge_loop(
                    &mut pending,
                    &outcomes,
                    &checkpoint_outcomes,
                    &thread_ledger,
                );
                drop(read_outcomes);
            })
            .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
        Ok((
            Self {
                port,
                handoff: Some(handoff),
                read_outcomes: read_places,
                waiting_reads: VecDeque::new(),
                ledger,
                thread: Some(thread),
                next_read_id: 1,
                next_checkpoint_id: 1,
            },
            receiver,
            read_receiver,
            checkpoint_receiver,
        ))
    }

    /// Submits one complete batch without blocking and hands its completion
    /// to the bridge thread.
    ///
    /// The returned identity is the one StateCore must match against the
    /// forwarded outcome.
    pub fn submit(&self, batch: StorageMutationBatch) -> Result<TransactionId, SubmitError> {
        let transaction_id = batch.transaction_id();
        self.ledger
            .begin(transaction_id)
            .map_err(SubmitError::Bridge)?;
        let Some(handoff) = &self.handoff else {
            self.ledger.fail(BridgeFailure::Stopped);
            return Err(SubmitError::Bridge(BridgeFailure::Stopped));
        };
        let permit = match handoff.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.ledger.abandon(transaction_id);
                return Err(SubmitError::Storage(StorageError::QueueFull));
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.ledger.abandon(transaction_id);
                self.ledger.fail(BridgeFailure::Stopped);
                return Err(SubmitError::Bridge(BridgeFailure::Stopped));
            }
        };
        let completion = match self.port.try_commit(batch) {
            Ok(completion) => completion,
            Err(error) => {
                self.ledger.abandon(transaction_id);
                return Err(SubmitError::Storage(error));
            }
        };
        permit.send(PendingCompletion::Commit {
            transaction_id,
            completion,
        });
        Ok(transaction_id)
    }

    /// Has storage read something, and gives the read the number that its result carries. If all
    /// places are taken, the read waits for its turn.
    pub fn submit_read(&mut self, plan: ReadPlan) -> Result<StorageReadId, StorageError> {
        if self.ledger.failure().is_some() {
            return Err(StorageError::Unavailable);
        }
        let next = self
            .next_read_id
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let read_id = StorageReadId::new(self.next_read_id);
        match self.place_for_read() {
            Ok(place) if self.waiting_reads.is_empty() => {
                self.start_read(read_id, plan, place)
                    .map_err(|(error, _)| error)?;
            }
            Ok(_) | Err(StorageError::QueueFull) => self.waiting_reads.push_back((read_id, plan)),
            Err(error) => return Err(error),
        }
        self.next_read_id = next;
        Ok(read_id)
    }

    /// Starts the reads whose turn it is. StateCore calls this whenever it has taken the result of
    /// a read, because the place of that one is free then.
    pub fn continue_reads(&mut self) {
        while !self.waiting_reads.is_empty()
            && let Ok(place) = self.place_for_read()
            && let Some((read_id, plan)) = self.waiting_reads.pop_front()
        {
            if let Err((error, place)) = self.start_read(read_id, plan, place) {
                let result = Err(error);
                place.send(StorageReadCompletionMessage { read_id, result });
            }
        }
    }

    /// Takes the place for the result of one more read.
    fn place_for_read(
        &self,
    ) -> Result<mpsc::OwnedPermit<StorageReadCompletionMessage>, StorageError> {
        let outcomes = self.read_outcomes.upgrade();
        let outcomes = outcomes.ok_or(StorageError::Unavailable)?;
        outcomes.try_reserve_owned().map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => StorageError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => StorageError::Unavailable,
        })
    }

    /// Hands a read to the storage owner, or gives its place back with the reason.
    fn start_read(
        &self,
        read_id: StorageReadId,
        plan: ReadPlan,
        place: mpsc::OwnedPermit<StorageReadCompletionMessage>,
    ) -> Result<
        (),
        (
            StorageError,
            mpsc::OwnedPermit<StorageReadCompletionMessage>,
        ),
    > {
        if let Err(error) = self.ledger.begin_read(read_id) {
            return Err((error, place));
        }
        let permit = match self.handoff.as_ref().map(mpsc::Sender::try_reserve) {
            Some(Ok(permit)) => permit,
            Some(Err(mpsc::error::TrySendError::Full(()))) => {
                self.ledger.abandon_read(read_id);
                return Err((StorageError::QueueFull, place));
            }
            Some(Err(mpsc::error::TrySendError::Closed(()))) | None => {
                self.ledger.abandon_read(read_id);
                return Err((StorageError::Unavailable, place));
            }
        };
        match self.port.try_read(plan) {
            Ok(completion) => {
                permit.send(PendingCompletion::Read {
                    read_id,
                    completion,
                    place,
                });
                Ok(())
            }
            Err(error) => {
                self.ledger.abandon_read(read_id);
                Err((error, place))
            }
        }
    }

    /// Submits one integrity checkpoint at a StateCore safe point.
    pub fn submit_checkpoint(&mut self) -> Result<StorageCheckpointId, StorageError> {
        let next = self
            .next_checkpoint_id
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let checkpoint_id = StorageCheckpointId::new(self.next_checkpoint_id);
        self.ledger.begin_checkpoint(checkpoint_id)?;
        let Some(handoff) = &self.handoff else {
            self.ledger.abandon_checkpoint(checkpoint_id);
            return Err(StorageError::Unavailable);
        };
        let permit = match handoff.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.ledger.abandon_checkpoint(checkpoint_id);
                return Err(StorageError::QueueFull);
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.ledger.abandon_checkpoint(checkpoint_id);
                return Err(StorageError::Unavailable);
            }
        };
        let completion = match self.port.try_checkpoint() {
            Ok(completion) => completion,
            Err(error) => {
                self.ledger.abandon_checkpoint(checkpoint_id);
                return Err(error);
            }
        };
        permit.send(PendingCompletion::Checkpoint {
            checkpoint_id,
            completion,
        });
        self.next_checkpoint_id = next;
        Ok(checkpoint_id)
    }

    /// Returns the retained bridge failure, if any.
    #[must_use]
    pub fn failure(&self) -> Option<BridgeFailure> {
        self.ledger.failure()
    }

    /// Returns the number of batches awaiting their outcome.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.ledger.in_flight()
    }

    /// Returns the number of batches, reads and checkpoints that storage has not finished, with
    /// the reads that wait for their turn.
    #[must_use]
    pub fn jobs(&self) -> usize {
        self.ledger.jobs().saturating_add(self.waiting_reads.len())
    }

    /// Borrows the storage port for reads and backups.
    #[must_use]
    pub const fn port(&self) -> &StoragePort {
        &self.port
    }

    /// Closes the handoff and transfers the thread into pollable ownership.
    #[must_use]
    pub fn into_shutdown(mut self) -> StorageBridgeShutdown {
        drop(self.handoff.take());
        StorageBridgeShutdown {
            result: self.thread.is_none().then_some(Ok(())),
            thread: self.thread.take(),
        }
    }

    /// Closes the handoff and joins the bridge thread after it forwards
    /// every pending outcome.
    pub fn shutdown(self) -> Result<(), RuntimeError> {
        self.into_shutdown().wait()
    }
}

impl Drop for StorageBridge {
    /// Dropping closes the handoff and joins the thread. Production async
    /// ownership paths call [`StorageBridge::into_shutdown`] before Drop.
    fn drop(&mut self) {
        drop(self.handoff.take());
        if let Some(thread) = self.thread.take() {
            let _join_result = thread.join();
        }
    }
}

/// Maps one awaited completion to the outcome StateCore receives.
///
/// A completion whose sender was lost can only be reported as
/// `Indeterminate`: the storage owner may or may not have persisted the
/// batch.
#[must_use]
pub fn classify_completion(
    waited: Result<CommitOutcome, StorageError>,
) -> (CommitOutcome, Option<BridgeFailure>) {
    match waited {
        Ok(outcome) => (outcome, None),
        Err(_) => (
            CommitOutcome::Indeterminate,
            Some(BridgeFailure::SenderLost),
        ),
    }
}

fn bridge_loop(
    pending: &mut mpsc::Receiver<PendingCompletion>,
    outcomes: &mpsc::Sender<StorageCompletionMessage>,
    checkpoint_outcomes: &mpsc::Sender<StorageCheckpointCompletionMessage>,
    ledger: &CompletionLedger,
) {
    while let Some(next) = pending.blocking_recv() {
        let keep_running = match next {
            PendingCompletion::Commit {
                transaction_id,
                completion,
            } => forward_commit(transaction_id, completion, outcomes, ledger),
            PendingCompletion::Read {
                read_id,
                completion,
                place,
            } => forward_read(read_id, completion, place, ledger),
            PendingCompletion::Checkpoint {
                checkpoint_id,
                completion,
            } => forward_checkpoint(checkpoint_id, completion, checkpoint_outcomes, ledger),
        };
        if !keep_running {
            return;
        }
    }
}

fn forward_commit(
    transaction_id: TransactionId,
    completion: StorageCompletion<CommitOutcome>,
    outcomes: &mpsc::Sender<StorageCompletionMessage>,
    ledger: &CompletionLedger,
) -> bool {
    let (outcome, failure) = classify_completion(completion.wait());
    if let Err(mismatch) = ledger.finish(transaction_id) {
        ledger.fail(mismatch);
        return false;
    }
    if let Some(failure) = failure {
        ledger.fail(failure);
    }
    let message = StorageCompletionMessage {
        transaction_id,
        outcome,
    };
    if outcomes.blocking_send(message).is_err() {
        ledger.fail(BridgeFailure::ReceiverLost);
        return false;
    }
    failure.is_none()
}

fn forward_read(
    read_id: StorageReadId,
    completion: StorageCompletion<ReadResult>,
    place: mpsc::OwnedPermit<StorageReadCompletionMessage>,
    ledger: &CompletionLedger,
) -> bool {
    let result = completion.wait();
    if let Err(mismatch) = ledger.finish_read(read_id) {
        ledger.fail(mismatch);
        return false;
    }
    let outcomes = place.send(StorageReadCompletionMessage { read_id, result });
    if outcomes.is_closed() {
        ledger.fail(BridgeFailure::ReceiverLost);
        return false;
    }
    true
}

fn forward_checkpoint(
    checkpoint_id: StorageCheckpointId,
    completion: StorageCompletion<CheckpointOutcome>,
    checkpoint_outcomes: &mpsc::Sender<StorageCheckpointCompletionMessage>,
    ledger: &CompletionLedger,
) -> bool {
    let (outcome, failure) = match completion.wait() {
        Ok(outcome) => (outcome, None),
        Err(_) => (
            CheckpointOutcome::Indeterminate,
            Some(BridgeFailure::SenderLost),
        ),
    };
    if let Err(mismatch) = ledger.finish_checkpoint(checkpoint_id) {
        ledger.fail(mismatch);
        return false;
    }
    if let Some(failure) = failure {
        ledger.fail(failure);
    }
    let message = StorageCheckpointCompletionMessage {
        checkpoint_id,
        outcome,
    };
    if checkpoint_outcomes.blocking_send(message).is_err() {
        ledger.fail(BridgeFailure::ReceiverLost);
        return false;
    }
    failure.is_none()
}

/// Performs one bounded consistent read, blocking the calling thread. A busy storage is waited for.
///
/// Reconstruction calls this before the runtime serves traffic; a caller
/// inside the async runtime must use `spawn_blocking`.
pub fn read_blocking(port: &StoragePort, plan: ReadPlan) -> Result<ReadResult, RuntimeError> {
    Ok(port.read(plan)?)
}
