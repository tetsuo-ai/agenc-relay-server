//! The ways of work from StateCore to storage and to the crypto workers, and of the results back.

pub mod crypto;
pub mod storage;

use agenc_relay_crypto::CryptoWorkerError;
use agenc_relay_storage::{CheckpointOutcome, CommitOutcome, ReadResult, StorageError};
use agenc_relay_types::TransactionId;

/// Most storage reads at a time. A read is over when StateCore has taken its
/// result. While a batch is pending StateCore takes none, so every read has a
/// place for its result from the start: otherwise the bridge thread could wait
/// for such a place, and the outcome of the batch behind the read with it.
pub const MAX_STORAGE_READS: usize = 16;

/// The number of a job for the crypto workers. Its result carries the same one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CryptoJobId(u64);

impl CryptoJobId {
    /// The bridge numbers the jobs.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// The number of a read. Its result carries the same one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorageReadId(u64);

impl StorageReadId {
    /// The bridge numbers the reads.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// The number of an integrity checkpoint. Its outcome carries the same one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorageCheckpointId(u64);

impl StorageCheckpointId {
    /// The bridge numbers the checkpoints.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// What has become of a batch.
pub struct StorageCompletionMessage {
    /// The transaction of the batch.
    pub transaction_id: TransactionId,
    /// Whether storage has stored it.
    pub outcome: CommitOutcome,
}

/// The result of a read.
pub struct StorageReadCompletionMessage {
    /// The number that [`storage::StorageBridge::submit_read`] gave it.
    pub read_id: StorageReadId,
    /// The rows, or why there are none.
    pub result: Result<ReadResult, StorageError>,
}

/// What has become of an integrity checkpoint.
pub struct StorageCheckpointCompletionMessage {
    /// The number that [`storage::StorageBridge::submit_checkpoint`] gave it.
    pub checkpoint_id: StorageCheckpointId,
    /// Whether storage has installed it.
    pub outcome: CheckpointOutcome,
}

/// The result of a job for the crypto workers.
pub struct CryptoCompletionMessage<O> {
    /// The number that [`crypto::CryptoBridge::submit`] gave it.
    pub job_id: CryptoJobId,
    /// What the worker has made, or why it has not.
    pub output: Result<O, CryptoWorkerError>,
}

#[cfg(test)]
#[path = "tests/waiting_jobs.rs"]
mod waiting_jobs;
