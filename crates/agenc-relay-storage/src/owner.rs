//! Bounded single-thread ownership port for all blocking storage operations.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};

use agenc_relay_crypto::SigningKey;
use agenc_relay_types::TransactionId;

use crate::{
    BackupDestination, BackupReceipt, CheckpointOutcome, CommitOutcome, ReadPlan, ReadResult,
    RecoveredStorageState, StorageError, StorageMutationBatch, StorageStatistics,
    engine::{
        StorageEngine, StorageLimitCell, StorageOpenConfig, StorageRuntimeLimits,
        storage_limit_pair,
    },
};

/// Requests that may wait for the storage owner. The relay has at most 16 reads at a time and one
/// each of everything else: a batch, a checkpoint, a backup and a sample of the statistics.
pub(crate) const STORAGE_REQUEST_QUEUE_CAPACITY: usize = 32;
/// Fixed number of results retained by an individual completion.
pub(crate) const STORAGE_COMPLETION_QUEUE_CAPACITY: usize = 2;
/// Operating-system thread that performs the blocking storage-owner join.
pub(crate) const STORAGE_SHUTDOWN_THREAD_NAME: &str = "arcd-storage-shutdown";

enum StorageRequest {
    Commit {
        batch: StorageMutationBatch,
        completion: SyncSender<Result<CommitOutcome, StorageError>>,
    },
    Read {
        plan: ReadPlan,
        completion: SyncSender<Result<ReadResult, StorageError>>,
    },
    Statistics {
        completion: SyncSender<Result<StorageStatistics, StorageError>>,
    },
    Backup {
        destination: BackupDestination,
        signing_key: SigningKey,
        created_at: u64,
        backup_id: [u8; 16],
        completion: SyncSender<Result<BackupReceipt, StorageError>>,
    },
    Checkpoint {
        completion: SyncSender<Result<CheckpointOutcome, StorageError>>,
    },
    LimitsChanged,
    Shutdown {
        completion: SyncSender<Result<(), StorageError>>,
    },
}

/// Sole StateCore-owned writer for the live storage-limit cell.
pub struct StorageLimitWriter {
    limits: StorageLimitCell,
    requests: SyncSender<StorageRequest>,
}

impl StorageLimitWriter {
    /// Reports whether the scan of a checkpoint has ended, so that
    /// [`StoragePort::try_checkpoint`] installs it in the time of a small batch.
    pub fn checkpoint_ready(&self) -> Result<bool, StorageError> {
        self.limits.checkpoint_ready()
    }

    /// Installs an unaudited candidate after checking authoritative current-use floors.
    pub fn activate(
        &self,
        candidate: StorageRuntimeLimits,
    ) -> Result<StorageRuntimeLimits, StorageError> {
        let previous = self.limits.activate(candidate)?;
        if let Err(error) = self.notify_owner() {
            self.limits.restore_unreserved(previous);
            return Err(error);
        }
        Ok(previous)
    }

    /// Reserves an audited candidate for one exact outcome commit.
    pub fn reserve(
        &self,
        token: TransactionId,
        candidate: StorageRuntimeLimits,
    ) -> Result<(), StorageError> {
        self.limits.reserve(token, candidate)?;
        if let Err(error) = self.notify_owner() {
            let _rolled_back = self.limits.rollback(token);
            return Err(error);
        }
        Ok(())
    }

    /// Makes one audited reservation permanent after its exact outcome commit.
    pub fn finalize(&self, token: TransactionId) -> Result<(), StorageError> {
        self.limits.finalize(token)?;
        self.notify_owner()
    }

    /// Replaces one audited reservation with another and wakes the owner once.
    ///
    /// The owner reads the limit cell when it wakes, so one notice carries both changes.
    pub fn replace_reservation(
        &self,
        replaced: TransactionId,
        token: TransactionId,
        candidate: StorageRuntimeLimits,
    ) -> Result<(), StorageError> {
        self.limits.rollback(replaced)?;
        self.limits.reserve(token, candidate)?;
        if let Err(error) = self.notify_owner() {
            let _rolled_back = self.limits.rollback(token);
            return Err(error);
        }
        Ok(())
    }

    /// Restores the prior limits when an audited outcome did not commit.
    pub fn rollback(&self, token: TransactionId) -> Result<(), StorageError> {
        self.limits.rollback(token)?;
        self.notify_owner()
    }

    fn notify_owner(&self) -> Result<(), StorageError> {
        match self.requests.try_send(StorageRequest::LimitsChanged) {
            Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
            Err(TrySendError::Disconnected(_)) => Err(StorageError::Unavailable),
        }
    }
}

/// Cloneable, nonblocking submission half of the storage-owner boundary.
#[derive(Clone)]
pub struct StoragePort {
    requests: SyncSender<StorageRequest>,
}

impl StoragePort {
    /// Submits one complete owned mutation batch without waiting for queue space.
    pub fn try_commit(
        &self,
        batch: StorageMutationBatch,
    ) -> Result<StorageCompletion<CommitOutcome>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .try_send(StorageRequest::Commit { batch, completion })
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }

    /// Submits one complete bounded read plan without waiting for queue space.
    pub fn try_read(&self, plan: ReadPlan) -> Result<StorageCompletion<ReadResult>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .try_send(StorageRequest::Read { plan, completion })
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }

    /// Performs one bounded read plan. Waits outside the async runtime, for queue space and then
    /// for the owner.
    pub fn read(&self, plan: ReadPlan) -> Result<ReadResult, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .send(StorageRequest::Read { plan, completion })
            .map_err(|_| StorageError::Unavailable)?;
        StorageCompletion { receiver }.wait()
    }

    /// Submits one coherent read-only statistics sample without waiting for
    /// queue space.
    pub fn try_statistics(&self) -> Result<StorageCompletion<StorageStatistics>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .try_send(StorageRequest::Statistics { completion })
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }

    /// Submits a complete signed-backup job for a new mode-0600 empty file.
    pub fn try_backup(
        &self,
        destination: BackupDestination,
        signing_key: SigningKey,
        created_at: u64,
        backup_id: [u8; 16],
    ) -> Result<StorageCompletion<BackupReceipt>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .try_send(StorageRequest::Backup {
                destination,
                signing_key,
                created_at,
                backup_id,
                completion,
            })
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }

    /// Asks for the installation of an integrity checkpoint without waiting for queue space.
    ///
    /// The owner scans for a checkpoint on its own when enough manifests have gathered, and serves
    /// all other requests meanwhile. This request installs the one whose scan has ended, or waits
    /// for a whole scan if there is none. The installation advances the head, so the caller
    /// submits no batch until it has the answer.
    pub fn try_checkpoint(&self) -> Result<StorageCompletion<CheckpointOutcome>, StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        self.requests
            .try_send(StorageRequest::Checkpoint { completion })
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }
}

/// One owned result handle. Dropping it never cancels work already admitted.
pub struct StorageCompletion<T> {
    receiver: Receiver<Result<T, StorageError>>,
}

impl<T> StorageCompletion<T> {
    /// Waits outside the async runtime for the owner to consume the request.
    pub fn wait(self) -> Result<T, StorageError> {
        self.receiver
            .recv()
            .map_err(|_| StorageError::Unavailable)?
    }

    /// Polls once without blocking.
    pub fn try_take(&self) -> Result<Option<Result<T, StorageError>>, StorageError> {
        match self.receiver.try_recv() {
            Ok(result) => Ok(Some(result)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(StorageError::Unavailable),
        }
    }
}

/// Lifetime owner of the joined blocking storage thread.
pub struct StorageOwner {
    requests: SyncSender<StorageRequest>,
    thread: Option<JoinHandle<()>>,
    shutdown_sender: Option<SyncSender<StorageShutdownWork>>,
    shutdown_thread: Option<JoinHandle<Result<(), StorageError>>>,
    recovered: RecoveredStorageState,
    limit_writer: Option<StorageLimitWriter>,
}

struct StorageShutdownWork {
    requests: SyncSender<StorageRequest>,
    thread: JoinHandle<()>,
}

impl StorageShutdownWork {
    fn run(self) -> Result<(), StorageError> {
        let (completion, receiver) = sync_channel(1);
        let shutdown_result = if self
            .requests
            .send(StorageRequest::Shutdown { completion })
            .is_ok()
        {
            match receiver.recv() {
                Ok(result) => result,
                Err(_) => Ok(()),
            }
        } else {
            Ok(())
        };
        self.thread.join().map_err(|_| StorageError::Unavailable)?;
        shutdown_result
    }
}

/// Pollable ownership of a storage thread prepared for bounded shutdown.
///
/// The named helper is created before the database owner starts, so shutdown
/// never needs to create an operating-system thread while resources are low.
pub struct StorageShutdown {
    work: Option<StorageShutdownWork>,
    sender: Option<SyncSender<StorageShutdownWork>>,
    thread: Option<JoinHandle<Result<(), StorageError>>>,
    result: Option<Result<(), StorageError>>,
}

impl StorageShutdown {
    /// Starts the blocking owner close on its named helper thread.
    pub fn start(&mut self) -> Result<(), StorageError> {
        if self.work.is_none() {
            return self.result.unwrap_or(Ok(()));
        }
        let work = self.work.take().ok_or(StorageError::Unavailable)?;
        let Some(sender) = self.sender.take() else {
            self.work = Some(work);
            return Err(StorageError::Unavailable);
        };
        match sender.try_send(work) {
            Ok(()) => {
                drop(sender);
                Ok(())
            }
            Err(TrySendError::Full(work) | TrySendError::Disconnected(work)) => {
                self.work = Some(work);
                Err(StorageError::Unavailable)
            }
        }
    }

    /// Polls once, joining only after the helper reports it has finished.
    pub fn try_complete(&mut self) -> Option<Result<(), StorageError>> {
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
            .unwrap_or(Err(StorageError::Unavailable));
        self.result = Some(result);
        Some(result)
    }

    fn wait(mut self) -> Result<(), StorageError> {
        if let Err(start_error) = self.start() {
            let cleanup = self.work.take().ok_or(StorageError::Unavailable)?.run();
            drop(self.sender.take());
            let helper = self
                .thread
                .take()
                .map(|thread| thread.join().map_err(|_| StorageError::Unavailable))
                .transpose()?;
            cleanup?;
            if let Some(result) = helper {
                result?;
            }
            return Err(start_error);
        }
        if let Some(result) = self.result {
            return result;
        }
        self.thread
            .take()
            .ok_or(StorageError::Unavailable)?
            .join()
            .map_err(|_| StorageError::Unavailable)?
    }
}

impl StorageOwner {
    /// Starts the sole storage thread and completes full startup validation before returning.
    pub fn start(config: StorageOpenConfig) -> Result<Self, StorageError> {
        let initial_limits = StorageRuntimeLimits::from_engine(config.limits)?;
        let (limit_cell, limit_reader) = storage_limit_pair(initial_limits);
        let (requests, receiver) = sync_channel(STORAGE_REQUEST_QUEUE_CAPACITY);
        let (shutdown_sender, shutdown_receiver) = sync_channel(1);
        let shutdown_thread = thread::Builder::new()
            .name(STORAGE_SHUTDOWN_THREAD_NAME.to_owned())
            .spawn(move || match shutdown_receiver.recv() {
                Ok(work) => StorageShutdownWork::run(work),
                Err(_) => Ok(()),
            })
            .map_err(|_| StorageError::Unavailable)?;
        let limit_writer = StorageLimitWriter {
            limits: limit_cell,
            requests: requests.clone(),
        };
        let (startup_sender, startup_receiver) = sync_channel(1);
        let Ok(thread) = thread::Builder::new()
            .name("arcd-storage-owner".to_owned())
            .spawn(move || {
                let engine = recover_owner(config, limit_reader);
                match engine {
                    Ok((mut engine, recovered)) => {
                        if startup_sender.send(Ok(recovered)).is_err() {
                            return;
                        }
                        run_owner(&mut engine, &receiver);
                    }
                    Err(error) => {
                        let _ = startup_sender.send(Err(error));
                    }
                }
            })
        else {
            drop(shutdown_sender);
            let _ = shutdown_thread.join();
            return Err(StorageError::Unavailable);
        };
        match startup_receiver.recv() {
            Ok(Ok(recovered)) => Ok(Self {
                requests,
                thread: Some(thread),
                shutdown_sender: Some(shutdown_sender),
                shutdown_thread: Some(shutdown_thread),
                recovered,
                limit_writer: Some(limit_writer),
            }),
            Ok(Err(error)) => {
                let work = StorageShutdownWork { requests, thread };
                if let Err(send_error) = shutdown_sender.send(work) {
                    let _ = send_error.0.run();
                }
                let _ = shutdown_thread.join();
                Err(error)
            }
            Err(_) => {
                let work = StorageShutdownWork { requests, thread };
                if let Err(send_error) = shutdown_sender.send(work) {
                    let _ = send_error.0.run();
                }
                let _ = shutdown_thread.join();
                Err(StorageError::Unavailable)
            }
        }
    }

    /// Returns another bounded submission handle.
    #[must_use]
    pub fn port(&self) -> StoragePort {
        StoragePort {
            requests: self.requests.clone(),
        }
    }

    /// Returns the state reconstructed before the owner accepted work.
    #[must_use]
    pub const fn recovered_state(&self) -> &RecoveredStorageState {
        &self.recovered
    }

    /// Transfers the sole live-limit writer to the StateCore composition.
    pub fn take_limit_writer(&mut self) -> Result<StorageLimitWriter, StorageError> {
        self.limit_writer.take().ok_or(StorageError::Unavailable)
    }

    /// Transfers the owner into a pollable shutdown value without blocking.
    #[must_use]
    pub fn into_shutdown(mut self) -> StorageShutdown {
        let work = self.thread.take().map(|thread| StorageShutdownWork {
            requests: self.requests.clone(),
            thread,
        });
        StorageShutdown {
            result: (work.is_none() && self.shutdown_thread.is_none()).then_some(Ok(())),
            work,
            sender: self.shutdown_sender.take(),
            thread: self.shutdown_thread.take(),
        }
    }

    /// Drains prior requests, closes the owner, and joins the blocking thread.
    pub fn shutdown(self) -> Result<(), StorageError> {
        self.into_shutdown().wait()
    }

    fn join_owner(&mut self) -> Result<(), StorageError> {
        let work = self.thread.take().map(|thread| StorageShutdownWork {
            requests: self.requests.clone(),
            thread,
        });
        if work.is_none() && self.shutdown_thread.is_none() {
            return Ok(());
        }
        StorageShutdown {
            result: None,
            work,
            sender: self.shutdown_sender.take(),
            thread: self.shutdown_thread.take(),
        }
        .wait()
    }
}

impl Drop for StorageOwner {
    /// Performs the same joined shutdown as [`StorageOwner::shutdown`] and discards its result.
    ///
    /// The owner thread gives up a backup or a checkpoint that is on its way: the holder of its
    /// completion receives `Unavailable`, and nothing of it is left. The close then persists the
    /// allocator state within its own bounded allowance. Callers that need the outcome must call
    /// `shutdown` instead.
    fn drop(&mut self) {
        let _ = self.join_owner();
    }
}

/// Bookkeeping carried across owner iterations.
struct OwnerState {
    deferred: VecDeque<StorageRequest>,
    backup_completion: Option<SyncSender<Result<BackupReceipt, StorageError>>>,
    checkpoint_completion: Option<SyncSender<Result<CheckpointOutcome, StorageError>>>,
}

impl OwnerState {
    fn new() -> Self {
        Self {
            deferred: VecDeque::with_capacity(STORAGE_REQUEST_QUEUE_CAPACITY),
            backup_completion: None,
            checkpoint_completion: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnerStep {
    Continue,
    Stop,
}

fn recover_owner(
    config: StorageOpenConfig,
    limits: crate::engine::StorageLimitReader,
) -> Result<(StorageEngine, RecoveredStorageState), StorageError> {
    let engine = StorageEngine::open_with_runtime_limits(config, limits)?;
    let recovered = engine.startup_scan()?;
    Ok((engine, recovered))
}

fn run_owner(engine: &mut StorageEngine, requests: &Receiver<StorageRequest>) {
    let mut state = OwnerState::new();
    while owner_step(engine, requests, &mut state) == OwnerStep::Continue {}
    // An owner that stops without a clean shutdown still takes the close duty within an
    // allowance; whatever its outcome, the next open repairs exactly as after a crash.
    if !engine.close_handled() {
        engine.close_bounded(false);
    }
}

/// Runs one owner iteration in priority order: a backup slice, a checkpoint slice, a deferred
/// request, the start of a checkpoint that is due, then one blocking request.
fn owner_step(
    engine: &mut StorageEngine,
    requests: &Receiver<StorageRequest>,
    state: &mut OwnerState,
) -> OwnerStep {
    engine.take_runtime_limit_change();
    if engine.backup_is_active() {
        return service_active_backup(engine, requests, state);
    }
    if engine.checkpoint_is_scanning() {
        return service_active_checkpoint(engine, requests, state);
    }
    if let Some(request) = state.deferred.pop_front() {
        return dispatch_or_start_backup(engine, request, state);
    }
    if engine.checkpoint_due() {
        engine.start_checkpoint();
        return OwnerStep::Continue;
    }
    let Ok(request) = requests.recv() else {
        return OwnerStep::Stop;
    };
    dispatch_or_start_backup(engine, request, state)
}

/// The long-running job the owner is currently slicing.
#[derive(Clone, Copy)]
enum ActiveJob {
    Backup,
    Checkpoint,
}

/// Serves the requests that wait beside an active job, and defers those that have to wait for its
/// end.
fn serve_beside(
    engine: &mut StorageEngine,
    requests: &Receiver<StorageRequest>,
    state: &mut OwnerState,
    job: ActiveJob,
) -> OwnerStep {
    // At most as many as the queue holds, so that the job goes on however many there are.
    for _ in 0..STORAGE_REQUEST_QUEUE_CAPACITY {
        if state.deferred.len() >= STORAGE_REQUEST_QUEUE_CAPACITY {
            break;
        }
        // An accepted long-running job still finishes for its completion holder after every
        // submission port is gone.
        let Ok(request) = requests.try_recv() else {
            break;
        };
        if defers_beside(engine, state, job, &request) {
            state.deferred.push_back(request);
        } else if dispatch_request(engine, request, state) == OwnerStep::Stop {
            return OwnerStep::Stop;
        }
    }
    OwnerStep::Continue
}

/// There is one long-running job at a time, and one request for a checkpoint. Only a checkpoint
/// whose scan has ended is installed beside a backup, which reads a snapshot of its own.
fn defers_beside(
    engine: &StorageEngine,
    state: &OwnerState,
    job: ActiveJob,
    request: &StorageRequest,
) -> bool {
    match (job, request) {
        (_, StorageRequest::Backup { .. }) => true,
        (ActiveJob::Backup, StorageRequest::Checkpoint { .. }) => !engine.checkpoint_is_scanned(),
        (ActiveJob::Checkpoint, StorageRequest::Checkpoint { .. }) => {
            state.checkpoint_completion.is_some()
        }
        _ => false,
    }
}

fn service_active_backup(
    engine: &mut StorageEngine,
    requests: &Receiver<StorageRequest>,
    state: &mut OwnerState,
) -> OwnerStep {
    if serve_beside(engine, requests, state, ActiveJob::Backup) == OwnerStep::Stop {
        return OwnerStep::Stop;
    }
    match engine.service_backup() {
        Ok(Some(receipt)) => finish_backup(state, Ok(receipt)),
        Ok(None) => {}
        Err(error) => finish_backup(state, Err(error)),
    }
    OwnerStep::Continue
}

fn finish_backup(state: &mut OwnerState, result: Result<BackupReceipt, StorageError>) {
    if let Some(completion) = state.backup_completion.take() {
        let _ = completion.send(result);
    }
}

fn service_active_checkpoint(
    engine: &mut StorageEngine,
    requests: &Receiver<StorageRequest>,
    state: &mut OwnerState,
) -> OwnerStep {
    if serve_beside(engine, requests, state, ActiveJob::Checkpoint) == OwnerStep::Stop {
        return OwnerStep::Stop;
    }
    engine.service_checkpoint();
    if engine.checkpoint_is_scanned()
        && let Some(completion) = state.checkpoint_completion.take()
    {
        return install_checkpoint(engine, &completion);
    }
    OwnerStep::Continue
}

/// Installs the checkpoint whose scan has ended and answers the request for it.
fn install_checkpoint(
    engine: &mut StorageEngine,
    completion: &SyncSender<Result<CheckpointOutcome, StorageError>>,
) -> OwnerStep {
    let outcome = engine.install_checkpoint();
    let closes_owner = matches!(outcome, CheckpointOutcome::Indeterminate);
    let _ = completion.send(Ok(outcome));
    if closes_owner {
        OwnerStep::Stop
    } else {
        OwnerStep::Continue
    }
}

fn dispatch_or_start_backup(
    engine: &mut StorageEngine,
    request: StorageRequest,
    state: &mut OwnerState,
) -> OwnerStep {
    engine.refresh_runtime_limits();
    let StorageRequest::Backup {
        destination,
        signing_key,
        created_at,
        backup_id,
        completion,
    } = request
    else {
        return dispatch_request(engine, request, state);
    };
    match engine.start_backup(destination, signing_key, created_at, backup_id) {
        Ok(()) => {
            state.backup_completion = Some(completion);
        }
        Err(error) => {
            let _ = completion.send(Err(error));
        }
    }
    OwnerStep::Continue
}

fn dispatch_request(
    engine: &mut StorageEngine,
    request: StorageRequest,
    state: &mut OwnerState,
) -> OwnerStep {
    engine.refresh_runtime_limits();
    match request {
        StorageRequest::Commit { batch, completion } => {
            let result = engine.commit(batch);
            let closes_owner = matches!(result, CommitOutcome::Indeterminate);
            let _ = completion.send(Ok(result));
            if closes_owner {
                OwnerStep::Stop
            } else {
                OwnerStep::Continue
            }
        }
        StorageRequest::Read { plan, completion } => {
            let _ = completion.send(engine.read(&plan));
            OwnerStep::Continue
        }
        StorageRequest::Statistics { completion } => {
            let _ = completion.send(engine.statistics());
            OwnerStep::Continue
        }
        StorageRequest::Backup { completion, .. } => {
            let _ = completion.send(Err(StorageError::QueueFull));
            OwnerStep::Continue
        }
        StorageRequest::Checkpoint { completion } => {
            if !engine.checkpoint_is_scanned() && !engine.checkpoint_is_scanning() {
                if !engine.checkpoint_cut_would_advance() {
                    let _ = completion.send(Ok(CheckpointOutcome::NotNeeded));
                    return OwnerStep::Continue;
                }
                engine.start_checkpoint();
            }
            if engine.checkpoint_is_scanned() {
                return install_checkpoint(engine, &completion);
            }
            state.checkpoint_completion = Some(completion);
            OwnerStep::Continue
        }
        StorageRequest::LimitsChanged => OwnerStep::Continue,
        StorageRequest::Shutdown { completion } => {
            // A backup or a checkpoint on its way is given up, not waited for: its holder learns
            // that the owner is closing. The next start undoes the manifests that a checkpoint
            // would have replaced.
            if engine.backup_is_active() {
                engine.abandon_backup();
                finish_backup(state, Err(StorageError::Unavailable));
            }
            engine.abandon_checkpoint();
            if let Some(checkpoint) = state.checkpoint_completion.take() {
                let _ = checkpoint.send(Err(StorageError::Unavailable));
            }
            engine.close_bounded(true);
            let _ = completion.send(Ok(()));
            OwnerStep::Stop
        }
    }
}

fn map_submission_error<T>(error: TrySendError<T>) -> StorageError {
    match error {
        TrySendError::Full(_) => StorageError::QueueFull,
        TrySendError::Disconnected(_) => StorageError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TableId;
    use crate::engine::tests::EngineFixture;
    use std::os::unix::fs::PermissionsExt as _;

    pub(super) type Completion<T> = Receiver<Result<T, StorageError>>;

    #[test]
    fn an_unavailable_helper_retains_and_synchronously_joins_the_owner() {
        let (requests, receiver) = sync_channel(STORAGE_REQUEST_QUEUE_CAPACITY);
        let owner = std::thread::spawn(move || {
            if let Ok(StorageRequest::Shutdown { completion }) = receiver.recv() {
                let _ = completion.send(Ok(()));
            }
        });
        let mut shutdown = StorageShutdown {
            work: Some(StorageShutdownWork {
                requests,
                thread: owner,
            }),
            sender: None,
            thread: None,
            result: None,
        };
        assert_eq!(shutdown.start(), Err(StorageError::Unavailable));
        assert!(shutdown.work.is_some(), "the real owner remains retained");
        assert_eq!(shutdown.wait(), Err(StorageError::Unavailable));
    }

    #[test]
    fn a_blocking_read_waits_until_a_busy_owner_has_room() -> Result<(), StorageError> {
        let (requests, receiver) = sync_channel(1);
        queue(&requests, StorageRequest::LimitsChanged)?;
        let port = StoragePort { requests };
        let plan = ReadPlan::exact(TableId::Account, EngineFixture::account_key(1)?);
        let reader = std::thread::spawn(move || port.read(plan));
        // The reader finds the queue full before the owner works again.
        std::thread::sleep(std::time::Duration::from_millis(50));
        while let Ok(request) = receiver.recv() {
            if let StorageRequest::Read { completion, .. } = request {
                let _ = completion.send(Err(StorageError::DatabaseRejected));
            }
        }
        let answer = reader.join().map_err(|_| StorageError::Unavailable)?;
        assert_eq!(answer.err(), Some(StorageError::DatabaseRejected));
        Ok(())
    }

    pub(super) fn read_request(
        byte: u8,
    ) -> Result<(StorageRequest, Completion<ReadResult>), StorageError> {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        let plan = ReadPlan::exact(TableId::Account, EngineFixture::account_key(byte)?);
        Ok((StorageRequest::Read { plan, completion }, receiver))
    }

    pub(super) fn commit_request(
        batch: StorageMutationBatch,
    ) -> (StorageRequest, Completion<CommitOutcome>) {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        (StorageRequest::Commit { batch, completion }, receiver)
    }

    pub(super) fn checkpoint_request() -> (StorageRequest, Completion<CheckpointOutcome>) {
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        (StorageRequest::Checkpoint { completion }, receiver)
    }

    pub(super) fn queue(
        sender: &SyncSender<StorageRequest>,
        request: StorageRequest,
    ) -> Result<(), StorageError> {
        sender.try_send(request).map_err(map_submission_error)
    }

    fn take<T>(completion: &Completion<T>) -> Result<T, StorageError> {
        completion.recv().map_err(|_| StorageError::Unavailable)?
    }

    pub(super) fn commit_account(engine: &mut StorageEngine, byte: u8) -> Result<(), StorageError> {
        let batch = EngineFixture::advancing_batch(engine, byte)?;
        match engine.commit(batch) {
            CommitOutcome::Committed(_) => Ok(()),
            CommitOutcome::Rejected(error) => Err(error),
            CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
        }
    }

    #[test]
    fn statistics_request_samples_current_state_and_the_exact_construction_sibling()
    -> Result<(), StorageError> {
        let mut fixture = EngineFixture::create()?;
        let state_path = fixture.path().to_path_buf();
        let output_name = state_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(StorageError::FilesystemRejected(
                crate::FilesystemCause::UnsafePath,
            ))?;
        let staging = state_path
            .parent()
            .ok_or(StorageError::FilesystemRejected(
                crate::FilesystemCause::UnsafePath,
            ))?
            .join(format!(".{output_name}{}", crate::restore::STAGING_SUFFIX));
        std::fs::create_dir(&staging).map_err(crate::filesystem_rejected)?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700))
            .map_err(crate::filesystem_rejected)?;

        let engine = fixture.engine_mut()?;
        commit_account(engine, 9)?;
        let (completion, receiver) = sync_channel(STORAGE_COMPLETION_QUEUE_CAPACITY);
        let mut state = OwnerState::new();
        assert_eq!(
            dispatch_request(
                engine,
                StorageRequest::Statistics { completion },
                &mut state,
            ),
            OwnerStep::Continue
        );
        let values = take(&receiver)?.values();
        std::fs::remove_dir(&staging).map_err(crate::filesystem_rejected)?;

        assert!(values[0] > 0);
        assert_eq!(values[1], 0);
        assert!(values[2] > 0);
        assert!(values[3] >= values[0]);
        assert!(values[4] > values[0]);
        assert!(values[5] >= values[4]);
        assert_eq!(values[6], 1);
        assert_eq!(values[7], 1);
        assert_eq!(values[8], 1);
        assert!(values[9] > 0);
        assert_eq!(values[13], 1);
        Ok(())
    }

    #[test]
    fn completion_distinguishes_pending_success_failure_and_disconnect() {
        let (sender, receiver) = sync_channel(1);
        let completion = StorageCompletion { receiver };
        assert_eq!(completion.try_take(), Ok(None));
        assert!(sender.send(Ok(7_u8)).is_ok());
        assert_eq!(completion.try_take(), Ok(Some(Ok(7))));
        drop(sender);
        assert_eq!(completion.try_take(), Err(StorageError::Unavailable));

        let (sender, receiver) = sync_channel(1);
        assert!(sender.send(Err(StorageError::StaleState)).is_ok());
        assert_eq!(
            StorageCompletion::<u8> { receiver }.wait(),
            Err(StorageError::StaleState)
        );

        let (sender, receiver) = sync_channel::<Result<u8, StorageError>>(1);
        drop(sender);
        assert_eq!(
            StorageCompletion { receiver }.wait(),
            Err(StorageError::Unavailable)
        );
    }

    #[test]
    fn submission_errors_tell_a_full_queue_from_a_closed_owner() {
        let (sender, receiver) = sync_channel(1);
        assert!(sender.try_send(1_u8).is_ok());
        assert_eq!(
            sender.try_send(2).err().map(map_submission_error),
            Some(StorageError::QueueFull)
        );
        drop(receiver);
        assert_eq!(
            sender.try_send(3).err().map(map_submission_error),
            Some(StorageError::Unavailable)
        );
    }
}

#[cfg(test)]
#[path = "owner/tests/backup_phases.rs"]
mod backup_phase_tests;

#[cfg(test)]
#[path = "owner/tests/checkpoints.rs"]
mod checkpoint_tests;

#[cfg(test)]
#[path = "owner/tests/limit_notices.rs"]
mod limit_notice_tests;
