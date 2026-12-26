//! The way of batches, reads and checkpoints from StateCore to storage and back.
//!
//! Somebody has to wait for the answers of storage, and that must not be a thread of Tokio. So the
//! bridge has a thread of its own, which takes one answer after the other and hands it to
//! StateCore. Batches, reads and checkpoints have a channel each. Reads for which there is no
//! place yet wait in a line.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use agenc_relay_storage::{
    CheckpointOutcome, CommitOutcome, ReadPlan, ReadResult, StorageCompletion, StorageError,
    StorageMutationBatch, StoragePort,
};
use agenc_relay_types::TransactionId;
use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::bridge::{
    MAX_STORAGE_READS, StorageCheckpointCompletionMessage, StorageCheckpointId,
    StorageCompletionMessage, StorageReadCompletionMessage, StorageReadId,
};
use crate::sync::Arc;

/// Requests that may wait for the bridge thread: the reads, one batch, and one
/// checkpoint. The queue of the storage owner has room for more than that.
pub const STORAGE_HANDOFF_CAPACITY: usize = MAX_STORAGE_READS + 2;

/// A request that storage has, and how its answer comes.
enum PendingCompletion {
    Commit {
        transaction_id: TransactionId,
        completion: StorageCompletion<CommitOutcome>,
    },
    Read {
        read_id: StorageReadId,
        completion: StorageCompletion<ReadResult>,
        place: ReadPlace,
    },
    Checkpoint {
        checkpoint_id: StorageCheckpointId,
        completion: StorageCompletion<CheckpointOutcome>,
    },
}

/// The place for the result of one read.
type ReadPlace = mpsc::OwnedPermit<StorageReadCompletionMessage>;

/// The end of the bridge that StateCore has.
pub struct StorageBridge {
    port: StoragePort,
    /// Goes before the thread does, because the thread works until it has gone.
    handoff: mpsc::Sender<PendingCompletion>,
    thread: StorageBridgeShutdown,
    read_outcomes: mpsc::Sender<StorageReadCompletionMessage>,
    /// The reads that wait for a place, in the order in which they came.
    waiting_reads: VecDeque<(StorageReadId, ReadPlan)>,
    /// How many requests storage has not answered.
    unanswered: Arc<AtomicUsize>,
    next_read_id: u64,
    next_checkpoint_id: u64,
}

/// The thread of a bridge that takes no more requests. Dropping it waits for its end.
pub struct StorageBridgeShutdown {
    thread: Option<JoinHandle<()>>,
}

impl Drop for StorageBridgeShutdown {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _join_result = thread.join();
        }
    }
}

impl StorageBridgeShutdown {
    /// Whether the thread has ended.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// A started bridge, and where the answers to batches, reads and checkpoints come out.
pub type StartedStorageBridge = (
    StorageBridge,
    mpsc::Receiver<StorageCompletionMessage>,
    mpsc::Receiver<StorageReadCompletionMessage>,
    mpsc::Receiver<StorageCheckpointCompletionMessage>,
);

impl StorageBridge {
    /// Starts the thread.
    pub fn start(port: StoragePort) -> Result<StartedStorageBridge, RuntimeError> {
        let (handoff, pending) = mpsc::channel(STORAGE_HANDOFF_CAPACITY);
        // Storage has one batch and one checkpoint at a time.
        let (outcomes, receiver) = mpsc::channel(1);
        let (checkpoint_outcomes, checkpoint_receiver) = mpsc::channel(1);
        let (read_outcomes, read_receiver) = mpsc::channel(MAX_STORAGE_READS);
        let unanswered = Arc::new(AtomicUsize::new(0));
        let answers = Answers {
            pending,
            unanswered: Arc::clone(&unanswered),
            outcomes,
            checkpoint_outcomes,
        };
        let thread = thread::Builder::new()
            .name("arcd-storage-bridge".to_owned())
            .spawn(move || answers.forward())
            .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
        let bridge = Self {
            port,
            handoff,
            thread: StorageBridgeShutdown {
                thread: Some(thread),
            },
            read_outcomes,
            waiting_reads: VecDeque::new(),
            unanswered,
            next_read_id: 1,
            next_checkpoint_id: 1,
        };
        Ok((bridge, receiver, read_receiver, checkpoint_receiver))
    }

    /// Has storage store a batch. The outcome carries the number of its transaction.
    pub fn submit(&self, batch: StorageMutationBatch) -> Result<TransactionId, StorageError> {
        let transaction_id = batch.transaction_id();
        let handoff = self.handoff.try_reserve().map_err(refusal)?;
        let completion = self.port.try_commit(batch)?;
        self.unanswered.fetch_add(1, Ordering::AcqRel);
        handoff.send(PendingCompletion::Commit {
            transaction_id,
            completion,
        });
        Ok(transaction_id)
    }

    /// Has storage read something, and gives the read the number that its result carries. If all
    /// places are taken, the read waits for its turn.
    pub fn submit_read(&mut self, plan: ReadPlan) -> Result<StorageReadId, StorageError> {
        let read_id = StorageReadId::new(self.next_read_id);
        match self.place_for_read() {
            Ok(place) if self.waiting_reads.is_empty() => {
                self.start_read(read_id, plan, place)
                    .map_err(|(error, _)| error)?;
            }
            Ok(_) | Err(StorageError::QueueFull) => self.waiting_reads.push_back((read_id, plan)),
            Err(error) => return Err(error),
        }
        self.next_read_id += 1;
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

    fn place_for_read(&self) -> Result<ReadPlace, StorageError> {
        let outcomes = self.read_outcomes.clone();
        outcomes.try_reserve_owned().map_err(refusal)
    }

    /// Hands a read to storage, or gives its place back with the reason.
    fn start_read(
        &self,
        read_id: StorageReadId,
        plan: ReadPlan,
        place: ReadPlace,
    ) -> Result<(), (StorageError, ReadPlace)> {
        let handoff = match self.handoff.try_reserve() {
            Ok(handoff) => handoff,
            Err(error) => return Err((refusal(error), place)),
        };
        let completion = match self.port.try_read(plan) {
            Ok(completion) => completion,
            Err(error) => return Err((error, place)),
        };
        self.unanswered.fetch_add(1, Ordering::AcqRel);
        handoff.send(PendingCompletion::Read {
            read_id,
            completion,
            place,
        });
        Ok(())
    }

    /// Asks storage for an integrity checkpoint. No batch may be with storage at that time.
    pub fn submit_checkpoint(&mut self) -> Result<StorageCheckpointId, StorageError> {
        let checkpoint_id = StorageCheckpointId::new(self.next_checkpoint_id);
        let handoff = self.handoff.try_reserve().map_err(refusal)?;
        let completion = self.port.try_checkpoint()?;
        self.unanswered.fetch_add(1, Ordering::AcqRel);
        handoff.send(PendingCompletion::Checkpoint {
            checkpoint_id,
            completion,
        });
        self.next_checkpoint_id += 1;
        Ok(checkpoint_id)
    }

    /// The number of batches, reads and checkpoints that storage has not answered, with the reads
    /// that wait for their turn.
    #[must_use]
    pub fn jobs(&self) -> usize {
        self.unanswered.load(Ordering::Acquire) + self.waiting_reads.len()
    }

    /// Takes no more requests. The thread ends when it has all answers.
    #[must_use]
    pub fn into_shutdown(self) -> StorageBridgeShutdown {
        self.thread
    }
}

fn refusal<T>(error: mpsc::error::TrySendError<T>) -> StorageError {
    match error {
        mpsc::error::TrySendError::Full(_) => StorageError::QueueFull,
        mpsc::error::TrySendError::Closed(_) => StorageError::Unavailable,
    }
}

/// What the thread of the bridge has.
struct Answers {
    pending: mpsc::Receiver<PendingCompletion>,
    unanswered: Arc<AtomicUsize>,
    outcomes: mpsc::Sender<StorageCompletionMessage>,
    checkpoint_outcomes: mpsc::Sender<StorageCheckpointCompletionMessage>,
}

impl Answers {
    /// Hands every answer to StateCore. If StateCore has ended, nobody needs them.
    fn forward(mut self) {
        while let Some(next) = self.pending.blocking_recv() {
            match next {
                PendingCompletion::Commit {
                    transaction_id,
                    completion,
                } => {
                    // Without an answer nobody knows whether storage has the batch.
                    let outcome = self.wait(completion);
                    let outcome = outcome.unwrap_or(CommitOutcome::Indeterminate);
                    let message = StorageCompletionMessage {
                        transaction_id,
                        outcome,
                    };
                    let _is_heard = self.outcomes.blocking_send(message).is_ok();
                }
                PendingCompletion::Read {
                    read_id,
                    completion,
                    place,
                } => {
                    let result = self.wait(completion);
                    place.send(StorageReadCompletionMessage { read_id, result });
                }
                PendingCompletion::Checkpoint {
                    checkpoint_id,
                    completion,
                } => {
                    let outcome = self.wait(completion);
                    let outcome = outcome.unwrap_or(CheckpointOutcome::Indeterminate);
                    let message = StorageCheckpointCompletionMessage {
                        checkpoint_id,
                        outcome,
                    };
                    let _is_heard = self.checkpoint_outcomes.blocking_send(message).is_ok();
                }
            }
        }
    }

    fn wait<T>(&self, completion: StorageCompletion<T>) -> Result<T, StorageError> {
        let answer = completion.wait();
        self.unanswered.fetch_sub(1, Ordering::AcqRel);
        answer
    }
}
