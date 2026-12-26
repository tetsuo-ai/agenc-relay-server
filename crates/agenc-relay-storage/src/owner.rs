//! The one thread that works with the database, and how the others hand requests to it.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};

use agenc_relay_crypto::SigningKey;

use crate::{
    BackupDestination, BackupReceipt, CheckpointOutcome, CommitOutcome, ReadPlan, ReadResult,
    RecoveredStorageState, StorageError, StorageMutationBatch, StorageStatistics,
    engine::{EngineControl, StorageEngine, StorageOpenConfig, StorageRuntimeLimits},
};

/// Requests that may wait for the storage owner. The relay has at most 16 reads at a time and one
/// each of everything else: a batch, a checkpoint, a backup and a sample of the statistics.
pub(crate) const STORAGE_REQUEST_QUEUE_CAPACITY: usize = 32;

/// The way back for the one answer to a request. It has room for it, so the owner never waits for
/// whoever has asked.
type Answer<T> = SyncSender<Result<T, StorageError>>;

enum StorageRequest {
    Commit {
        batch: StorageMutationBatch,
        completion: Answer<CommitOutcome>,
    },
    Read {
        plan: ReadPlan,
        completion: Answer<ReadResult>,
    },
    Statistics {
        completion: Answer<StorageStatistics>,
    },
    Backup {
        destination: BackupDestination,
        signing_key: SigningKey,
        created_at: u64,
        backup_id: [u8; 16],
        completion: Answer<BackupReceipt>,
    },
    Checkpoint {
        completion: Answer<CheckpointOutcome>,
    },
    LimitsChanged,
    Shutdown,
}

/// What the state owner does with the storage besides its requests.
pub struct StorageControl {
    engine: EngineControl,
    requests: SyncSender<StorageRequest>,
}

impl StorageControl {
    /// Reports whether the scan of a checkpoint has ended, so that
    /// [`StoragePort::try_checkpoint`] installs it in the time of a small batch.
    #[must_use]
    pub fn checkpoint_ready(&self) -> bool {
        self.engine.is_checkpoint_ready()
    }

    /// Changes the limits for every request that comes after this. They may be below what is
    /// stored: then the storage refuses what would add to it.
    pub fn set_limits(&self, limits: StorageRuntimeLimits) {
        self.engine.set_limits(limits);
        // The owner may have a checkpoint to start now. Without room for this request it has
        // others, and looks at the limits with each of them.
        let _woken = self.requests.try_send(StorageRequest::LimitsChanged);
    }
}

/// Hands requests to the storage owner. Everybody who needs the storage has one.
#[derive(Clone)]
pub struct StoragePort {
    requests: SyncSender<StorageRequest>,
}

impl StoragePort {
    /// Hands over a request, unless the queue is full.
    fn submit<T>(
        &self,
        request: impl FnOnce(Answer<T>) -> StorageRequest,
    ) -> Result<StorageCompletion<T>, StorageError> {
        let (completion, receiver) = sync_channel(1);
        self.requests
            .try_send(request(completion))
            .map_err(map_submission_error)?;
        Ok(StorageCompletion { receiver })
    }

    /// Has a batch stored. Does not wait for room in the queue.
    pub fn try_commit(
        &self,
        batch: StorageMutationBatch,
    ) -> Result<StorageCompletion<CommitOutcome>, StorageError> {
        self.submit(|completion| StorageRequest::Commit { batch, completion })
    }

    /// Has rows read. Does not wait for room in the queue.
    pub fn try_read(&self, plan: ReadPlan) -> Result<StorageCompletion<ReadResult>, StorageError> {
        self.submit(|completion| StorageRequest::Read { plan, completion })
    }

    /// Reads rows. Waits outside the async runtime, for room in the queue and then for the owner.
    pub fn read(&self, plan: ReadPlan) -> Result<ReadResult, StorageError> {
        let (completion, receiver) = sync_channel(1);
        self.requests
            .send(StorageRequest::Read { plan, completion })
            .map_err(|_| StorageError::Unavailable)?;
        StorageCompletion { receiver }.wait()
    }

    /// Asks for the present figures of the storage. Does not wait for room in the queue.
    pub fn try_statistics(&self) -> Result<StorageCompletion<StorageStatistics>, StorageError> {
        self.submit(|completion| StorageRequest::Statistics { completion })
    }

    /// Has a signed backup written to a new file. Does not wait for room in the queue.
    pub fn try_backup(
        &self,
        destination: BackupDestination,
        signing_key: SigningKey,
        created_at: u64,
        backup_id: [u8; 16],
    ) -> Result<StorageCompletion<BackupReceipt>, StorageError> {
        self.submit(|completion| StorageRequest::Backup {
            destination,
            signing_key,
            created_at,
            backup_id,
            completion,
        })
    }

    /// Asks for the installation of an integrity checkpoint. Does not wait for room in the queue.
    ///
    /// The owner scans for a checkpoint on its own when enough manifests have gathered, and serves
    /// all other requests meanwhile. This request installs the one whose scan has ended, or waits
    /// for a whole scan if there is none. The installation advances the head, so the caller
    /// submits no batch until it has the answer.
    pub fn try_checkpoint(&self) -> Result<StorageCompletion<CheckpointOutcome>, StorageError> {
        self.submit(|completion| StorageRequest::Checkpoint { completion })
    }
}

/// Where the answer to one request comes. The owner does what it was asked for even if nobody
/// waits for the answer any more.
pub struct StorageCompletion<T> {
    receiver: Receiver<Result<T, StorageError>>,
}

impl<T> StorageCompletion<T> {
    /// Waits for the answer, outside the async runtime.
    pub fn wait(self) -> Result<T, StorageError> {
        self.receiver
            .recv()
            .map_err(|_| StorageError::Unavailable)?
    }
}

/// The open storage: the thread of the owner, and what it found when it opened the database.
///
/// Dropping it closes the storage as [`Self::shutdown`] does.
pub struct StorageOwner {
    thread: StorageShutdown,
    recovered: RecoveredStorageState,
    engine: EngineControl,
}

/// The thread of the owner. It closes the database after the requests that it has already. A backup
/// or a checkpoint that is on its way is given up: who waits for it receives `Unavailable`, and
/// nothing of it is left. Dropping this closes the database too and waits for the end of the
/// thread.
pub struct StorageShutdown {
    requests: SyncSender<StorageRequest>,
    is_asked: bool,
    thread: Option<JoinHandle<()>>,
}

impl StorageShutdown {
    /// Has the database closed, and says whether the thread has ended. A thread of the async
    /// runtime must not wait for that, so it asks again from time to time.
    pub fn is_complete(&mut self) -> bool {
        if !self.is_asked {
            // If the queue is full, the next call tries again. If the thread has ended already,
            // nobody needs the request.
            let asked = self.requests.try_send(StorageRequest::Shutdown);
            self.is_asked = !matches!(asked, Err(TrySendError::Full(_)));
        }
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn join(&mut self) -> Result<(), StorageError> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        if !self.is_asked {
            let _is_heard = self.requests.send(StorageRequest::Shutdown);
        }
        thread.join().map_err(|_panic| StorageError::Unavailable)
    }
}

impl Drop for StorageShutdown {
    fn drop(&mut self) {
        let _joined = self.join();
    }
}

impl StorageOwner {
    /// Starts the thread and waits until it has opened and checked the whole database.
    pub fn start(config: StorageOpenConfig) -> Result<Self, StorageError> {
        let (requests, receiver) = sync_channel(STORAGE_REQUEST_QUEUE_CAPACITY);
        let (opened, opening) = sync_channel(1);
        let thread = thread::Builder::new()
            .name("arcd-storage-owner".to_owned())
            .spawn(move || match recover_owner(config) {
                Ok((mut engine, recovered)) => {
                    let _is_heard = opened.send(Ok((recovered, engine.control())));
                    run_owner(&mut engine, &receiver);
                }
                Err(error) => {
                    let _is_heard = opened.send(Err(error));
                }
            })
            .map_err(|_| StorageError::NoThread)?;
        let thread = StorageShutdown {
            requests,
            is_asked: false,
            thread: Some(thread),
        };
        let (recovered, engine) = opening.recv().map_err(|_| StorageError::Unavailable)??;
        Ok(Self {
            thread,
            recovered,
            engine,
        })
    }

    /// Returns another way to hand requests to the owner.
    #[must_use]
    pub fn port(&self) -> StoragePort {
        StoragePort {
            requests: self.thread.requests.clone(),
        }
    }

    /// Returns what the owner found in the database before it took requests.
    #[must_use]
    pub const fn recovered_state(&self) -> &RecoveredStorageState {
        &self.recovered
    }

    /// Returns what the state owner needs besides the port.
    #[must_use]
    pub fn control(&self) -> StorageControl {
        StorageControl {
            engine: self.engine.clone(),
            requests: self.thread.requests.clone(),
        }
    }

    /// Returns the thread for somebody who closes the database without waiting.
    #[must_use]
    pub fn into_shutdown(self) -> StorageShutdown {
        self.thread
    }

    /// Closes the database and waits for the end of the thread. The only error is a panic of the
    /// thread.
    pub fn shutdown(mut self) -> Result<(), StorageError> {
        self.thread.join()
    }
}

/// What the owner keeps from one step to the next.
struct OwnerState {
    /// Requests that wait for the end of a backup or a checkpoint.
    deferred: VecDeque<StorageRequest>,
    backup_completion: Option<Answer<BackupReceipt>>,
    checkpoint_completion: Option<Answer<CheckpointOutcome>>,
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
) -> Result<(StorageEngine, RecoveredStorageState), StorageError> {
    let engine = StorageEngine::open(config)?;
    let recovered = engine.startup_scan()?;
    Ok((engine, recovered))
}

fn run_owner(engine: &mut StorageEngine, requests: &Receiver<StorageRequest>) {
    let mut state = OwnerState::new();
    while owner_step(engine, requests, &mut state) == OwnerStep::Continue {}
    // Nobody has asked for the end, or the disk has failed. The database is closed as well as it
    // goes, and otherwise the next opening repairs it as after a crash.
    if !engine.close_handled() {
        engine.close_bounded(false);
    }
}

/// Does the next thing: a slice of a backup or of a checkpoint, a request that has waited for the
/// end of one, the start of a checkpoint that is due, or the next request.
fn owner_step(
    engine: &mut StorageEngine,
    requests: &Receiver<StorageRequest>,
    state: &mut OwnerState,
) -> OwnerStep {
    if engine.backup_is_active() {
        return service_active_backup(engine, requests, state);
    }
    if engine.checkpoint_is_scanning() {
        return service_active_checkpoint(engine, requests, state);
    }
    if let Some(request) = state.deferred.pop_front() {
        return dispatch_request(engine, request, state);
    }
    if engine.checkpoint_due() {
        engine.start_checkpoint();
        return OwnerStep::Continue;
    }
    let Ok(request) = requests.recv() else {
        return OwnerStep::Stop;
    };
    dispatch_request(engine, request, state)
}

/// The long job that the owner does in slices.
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
        // The job goes on to its end even if nobody can send requests any more.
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
    completion: &Answer<CheckpointOutcome>,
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

fn dispatch_request(
    engine: &mut StorageEngine,
    request: StorageRequest,
    state: &mut OwnerState,
) -> OwnerStep {
    engine.refresh_limits();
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
        StorageRequest::Backup {
            destination,
            signing_key,
            created_at,
            backup_id,
            completion,
        } => {
            match engine.start_backup(destination, signing_key, created_at, backup_id) {
                Ok(()) => state.backup_completion = Some(completion),
                Err(error) => {
                    let _ = completion.send(Err(error));
                }
            }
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
        StorageRequest::Shutdown => {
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
    fn a_shutdown_asks_again_until_the_queue_has_room_and_is_over_with_the_thread()
    -> Result<(), StorageError> {
        let (requests, receiver) = sync_channel(1);
        queue(&requests, StorageRequest::LimitsChanged)?;
        let (held, release) = sync_channel::<()>(0);
        let thread = std::thread::spawn(move || {
            let _is_released = release.recv();
            while let Ok(request) = receiver.recv() {
                if matches!(request, StorageRequest::Shutdown) {
                    return;
                }
            }
        });
        let mut shutdown = StorageShutdown {
            requests,
            is_asked: false,
            thread: Some(thread),
        };
        assert!(!shutdown.is_complete());
        assert!(!shutdown.is_asked, "the queue is full");
        drop(held);
        while !shutdown.is_complete() {
            std::thread::yield_now();
        }
        assert!(shutdown.is_asked);
        Ok(())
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
        let (completion, receiver) = sync_channel(1);
        let plan = ReadPlan::exact(TableId::Account, EngineFixture::account_key(byte)?);
        Ok((StorageRequest::Read { plan, completion }, receiver))
    }

    pub(super) fn commit_request(
        batch: StorageMutationBatch,
    ) -> (StorageRequest, Completion<CommitOutcome>) {
        let (completion, receiver) = sync_channel(1);
        (StorageRequest::Commit { batch, completion }, receiver)
    }

    pub(super) fn checkpoint_request() -> (StorageRequest, Completion<CheckpointOutcome>) {
        let (completion, receiver) = sync_channel(1);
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
        let (completion, receiver) = sync_channel(1);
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
    fn a_completion_gives_the_answer_or_says_that_the_owner_has_gone() {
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
