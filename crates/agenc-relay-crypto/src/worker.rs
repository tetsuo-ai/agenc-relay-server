//! The threads for cryptographic work, which takes too long for those of Tokio.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use tokio::sync::oneshot;

use crate::CryptoWorkerError;

/// The memory that a worker may need.
pub const CRYPTO_WORKER_RESERVED_BYTES: u64 = 75_497_472;
/// A worker finds its next job in the pool, so that it need not wait until somebody has taken the
/// result of the last one.
const JOBS_PER_WORKER: usize = 2;

/// What a job is about.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum JobClass {
    /// The keys of channels.
    Channel,
    /// What accounts need: OPAQUE, sealed messages and the signatures of devices.
    Opaque,
    /// Checks for encrypted conversations. They get all workers but one, so that nobody has to
    /// wait for them with a login.
    Conversation,
}

/// Work for one of the threads.
pub trait CryptoJob: Send + 'static {
    /// The result.
    type Output: Send + 'static;

    /// Says which limit the job counts towards.
    fn class(&self) -> JobClass;

    /// Does the work.
    fn execute(self) -> Self::Output;
}

/// The number of workers, and how many jobs of each class they may have at a time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CryptoWorkerConfig {
    channel_job_limit: usize,
    opaque_job_limit: usize,
    workers: usize,
}

impl CryptoWorkerConfig {
    /// Takes the numbers that `docs/configuration.md` allows.
    pub const fn new(
        channel_job_limit: usize,
        opaque_job_limit: usize,
        workers: usize,
    ) -> Result<Self, CryptoWorkerError> {
        if channel_job_limit == 0
            || channel_job_limit > 64
            || opaque_job_limit == 0
            || opaque_job_limit > 128
            || workers == 0
            || workers > 128
            || workers > channel_job_limit + opaque_job_limit
        {
            return Err(CryptoWorkerError::InvalidConfiguration);
        }
        Ok(Self {
            channel_job_limit,
            opaque_job_limit,
            workers,
        })
    }

    /// The number of jobs that the pool holds at most.
    #[must_use]
    pub const fn capacity(self) -> usize {
        self.workers * JOBS_PER_WORKER
    }

    /// The number of jobs of a class that the pool holds at most.
    const fn job_limit(self, class: JobClass) -> usize {
        match class {
            JobClass::Channel => self.channel_job_limit,
            JobClass::Opaque => self.opaque_job_limit,
            JobClass::Conversation if self.workers > 1 => self.workers - 1,
            JobClass::Conversation => 1,
        }
    }
}

/// The jobs of each class that the pool holds.
#[derive(Default)]
struct HeldJobs {
    channel: AtomicUsize,
    opaque: AtomicUsize,
    conversation: AtomicUsize,
}

impl HeldJobs {
    const fn of(&self, class: JobClass) -> &AtomicUsize {
        match class {
            JobClass::Channel => &self.channel,
            JobClass::Opaque => &self.opaque,
            JobClass::Conversation => &self.conversation,
        }
    }
}

struct WorkItem<J: CryptoJob> {
    job: J,
    class: JobClass,
    cancelled: Arc<AtomicBool>,
    completion: oneshot::Sender<Result<J::Output, CryptoWorkerError>>,
}

/// A fixed number of threads, and the jobs that wait for them.
pub struct BoundedCryptoPool<J: CryptoJob> {
    config: CryptoWorkerConfig,
    held: Arc<HeldJobs>,
    /// Goes before the workers do, because they work until it has gone.
    sender: SyncSender<WorkItem<J>>,
    workers: CryptoPoolShutdown,
}

/// The threads of a pool that takes no more jobs. Dropping them waits for their end.
pub struct CryptoPoolShutdown {
    workers: Vec<JoinHandle<()>>,
}

impl Drop for CryptoPoolShutdown {
    fn drop(&mut self) {
        for worker in self.workers.drain(..) {
            let _join_result = worker.join();
        }
    }
}

impl CryptoPoolShutdown {
    /// Whether all threads have ended.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.workers.iter().all(JoinHandle::is_finished)
    }
}

impl<J: CryptoJob> BoundedCryptoPool<J> {
    /// Starts the threads.
    pub fn start(config: CryptoWorkerConfig) -> Result<Self, CryptoWorkerError> {
        let (sender, receiver) = sync_channel(config.capacity());
        let receiver = Arc::new(Mutex::new(receiver));
        let mut pool = Self {
            config,
            held: Arc::default(),
            sender,
            workers: CryptoPoolShutdown {
                workers: Vec::new(),
            },
        };
        for number in 0..config.workers {
            let receiver = Arc::clone(&receiver);
            let held = Arc::clone(&pool.held);
            let worker = thread::Builder::new()
                .name(format!("agenc-crypto-{number}"))
                .spawn(move || worker_loop(&receiver, &held))
                .map_err(|_| CryptoWorkerError::WorkerSpawnFailed)?;
            pool.workers.workers.push(worker);
        }
        Ok(pool)
    }

    /// Has a worker do the job. If the pool holds as many jobs as it may, or as many of this
    /// class, the job comes back.
    pub fn try_submit(&mut self, job: J) -> Result<JobHandle<J::Output>, J> {
        let class = job.class();
        let held = self.held.of(class);
        if held.load(Ordering::Acquire) >= self.config.job_limit(class) {
            return Err(job);
        }
        held.fetch_add(1, Ordering::AcqRel);
        let (completion, receiver) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let item = WorkItem {
            job,
            class,
            cancelled: Arc::clone(&cancelled),
            completion,
        };
        match self.sender.try_send(item) {
            Ok(()) => Ok(JobHandle {
                receiver,
                cancelled,
            }),
            Err(TrySendError::Full(item) | TrySendError::Disconnected(item)) => {
                held.fetch_sub(1, Ordering::AcqRel);
                Err(item.job)
            }
        }
    }

    /// Changes how many jobs of these classes the pool takes. Those that it holds already stay.
    pub fn reload_job_limits(&mut self, channel_job_limit: usize, opaque_job_limit: usize) {
        self.config.channel_job_limit = channel_job_limit;
        self.config.opaque_job_limit = opaque_job_limit;
    }

    /// Takes no more jobs. The threads end when they have done those that the pool holds and that
    /// nobody cancels.
    #[must_use]
    pub fn into_shutdown(self) -> CryptoPoolShutdown {
        self.workers
    }
}

fn worker_loop<J: CryptoJob>(receiver: &Mutex<Receiver<WorkItem<J>>>, held: &HeldJobs) {
    loop {
        let item = receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv();
        let Ok(item) = item else {
            return;
        };
        let result = if item.cancelled.load(Ordering::Acquire) {
            Err(CryptoWorkerError::CancelledBeforeStart)
        } else {
            Ok(item.job.execute())
        };
        held.of(item.class).fetch_sub(1, Ordering::AcqRel);
        let _is_heard = item.completion.send(result).is_ok();
    }
}

/// A job that the pool has taken.
pub struct JobHandle<O> {
    receiver: oneshot::Receiver<Result<O, CryptoWorkerError>>,
    cancelled: Arc<AtomicBool>,
}

/// Cancels a job, at the latest when it is dropped.
pub struct JobCancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl Drop for JobCancellationToken {
    fn drop(&mut self) {
        self.cancel_before_start();
    }
}

impl JobCancellationToken {
    /// Cancels the job, unless a worker has begun with it.
    pub fn cancel_before_start(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

impl<O> JobHandle<O> {
    /// The means to cancel the job while somebody waits for its result.
    #[must_use]
    pub fn cancellation_token(&self) -> JobCancellationToken {
        JobCancellationToken {
            cancelled: Arc::clone(&self.cancelled),
        }
    }

    /// Waits for the result.
    pub async fn completion(self) -> Result<O, CryptoWorkerError> {
        let outcome = self.receiver.await;
        outcome.unwrap_or(Err(CryptoWorkerError::ShuttingDown))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{
        BoundedCryptoPool, CryptoJob, CryptoWorkerConfig, CryptoWorkerError, JobClass, JobHandle,
    };

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;
    type JobResult = Result<u8, CryptoWorkerError>;

    const PATIENCE: Duration = Duration::from_secs(30);

    /// Says that it has begun, and ends when the test lets it.
    struct Job {
        number: u8,
        class: JobClass,
        begun: SyncSender<u8>,
        go_on: Arc<Mutex<Receiver<()>>>,
    }

    impl CryptoJob for Job {
        type Output = u8;

        fn class(&self) -> JobClass {
            self.class
        }

        fn execute(self) -> Self::Output {
            let _is_heard = self.begun.send(self.number).is_ok();
            if let Ok(go_on) = self.go_on.lock() {
                let _may_go_on = go_on.recv().is_ok();
            }
            self.number
        }
    }

    struct Stage {
        /// Goes first, so that no worker waits for a test that has failed.
        end_one: SyncSender<()>,
        has_begun: Receiver<u8>,
        begun: SyncSender<u8>,
        go_on: Arc<Mutex<Receiver<()>>>,
        pool: BoundedCryptoPool<Job>,
    }

    impl Stage {
        fn new(channel_jobs: usize, opaque_jobs: usize, workers: usize) -> TestResult<Self> {
            let (begun, has_begun) = sync_channel(8);
            let (end_one, go_on) = sync_channel(8);
            let config = CryptoWorkerConfig::new(channel_jobs, opaque_jobs, workers)?;
            Ok(Self {
                end_one,
                has_begun,
                begun,
                go_on: Arc::new(Mutex::new(go_on)),
                pool: BoundedCryptoPool::start(config)?,
            })
        }

        /// Gives the pool a job. If it comes back, the result is its number.
        fn submit(&mut self, number: u8, class: JobClass) -> Result<JobHandle<u8>, u8> {
            let job = Job {
                number,
                class,
                begun: self.begun.clone(),
                go_on: Arc::clone(&self.go_on),
            };
            self.pool.try_submit(job).map_err(|job| job.number)
        }

        /// Waits until this job is the next one that begins.
        fn begins(&self, number: u8) -> TestResult {
            assert_eq!(self.has_begun.recv_timeout(PATIENCE)?, number);
            Ok(())
        }

        /// Lets the jobs end, and returns their results.
        async fn end(&self, jobs: Vec<JobHandle<u8>>) -> TestResult<Vec<JobResult>> {
            for _ in &jobs {
                self.end_one.send(())?;
            }
            let mut results = Vec::new();
            for job in jobs {
                results.push(tokio::time::timeout(PATIENCE, job.completion()).await?);
            }
            Ok(results)
        }
    }

    #[test]
    fn there_are_limits_for_the_numbers_of_jobs_and_workers() {
        for (channel_jobs, opaque_jobs, workers) in [(1, 1, 1), (64, 128, 128), (1, 1, 2)] {
            assert!(CryptoWorkerConfig::new(channel_jobs, opaque_jobs, workers).is_ok());
        }
        for (channel_jobs, opaque_jobs, workers) in [
            (0, 1, 1),
            (65, 1, 1),
            (1, 0, 1),
            (1, 129, 1),
            (1, 1, 0),
            (64, 128, 129),
            (1, 1, 3),
        ] {
            let refused = CryptoWorkerConfig::new(channel_jobs, opaque_jobs, workers);
            assert_eq!(refused, Err(CryptoWorkerError::InvalidConfiguration));
        }
    }

    #[test]
    fn conversations_get_all_workers_but_one() -> TestResult {
        for (workers, limit) in [(1, 1), (2, 1), (4, 3)] {
            let config = CryptoWorkerConfig::new(1, 8, workers)?;
            assert_eq!(config.job_limit(JobClass::Conversation), limit);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_class_at_its_limit_leaves_room_for_the_others() -> TestResult {
        let mut stage = Stage::new(1, 1, 2)?;
        let classes = [JobClass::Channel, JobClass::Opaque, JobClass::Conversation];
        let mut jobs = Vec::new();
        for (number, class) in (1..).zip(classes) {
            jobs.push(stage.submit(number, class).map_err(|_| "no room")?);
            assert_eq!(stage.submit(9, class).err(), Some(9), "the job comes back");
        }
        assert_eq!(stage.end(jobs).await?, [Ok(1), Ok(2), Ok(3)]);
        Ok(())
    }

    #[tokio::test]
    async fn a_new_limit_counts_the_jobs_that_the_pool_holds() -> TestResult {
        for class in [JobClass::Channel, JobClass::Opaque] {
            let mut stage = Stage::new(2, 2, 2)?;
            let first = stage.submit(1, class).map_err(|_| "no room")?;
            let second = stage.submit(2, class).map_err(|_| "no room")?;
            stage.pool.reload_job_limits(1, 1);
            assert_eq!(stage.submit(3, class).err(), Some(3));
            stage.pool.reload_job_limits(3, 3);
            let third = stage.submit(3, class).map_err(|_| "no room")?;
            assert_eq!(stage.submit(4, class).err(), Some(4));
            let results = stage.end(vec![first, second, third]).await?;
            assert_eq!(results, [Ok(1), Ok(2), Ok(3)]);
            assert!(stage.submit(4, class).is_ok(), "there is room again");
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_a_job_that_no_worker_has_begun_can_be_cancelled() -> TestResult {
        let mut stage = Stage::new(1, 3, 1)?;
        let mut jobs = vec![stage.submit(1, JobClass::Opaque).map_err(|_| "no room")?];
        stage.begins(1)?;
        for number in [2, 3] {
            let job = stage.submit(number, JobClass::Opaque);
            jobs.push(job.map_err(|_| "no room")?);
        }
        for job in &jobs[..2] {
            drop(job.cancellation_token());
        }
        let cancelled = Err(CryptoWorkerError::CancelledBeforeStart);
        assert_eq!(stage.end(jobs).await?, [Ok(1), cancelled, Ok(3)]);
        stage.begins(3)?;
        Ok(())
    }

    #[tokio::test]
    async fn the_threads_end_when_the_last_job_is_done() -> TestResult {
        let mut stage = Stage::new(1, 1, 2)?;
        let job = stage.submit(1, JobClass::Opaque);
        let job = job.map_err(|_| "no room")?;
        stage.begins(1)?;
        let Stage { end_one, pool, .. } = stage;
        let threads = pool.into_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!threads.is_complete(), "one of them is still busy");
        end_one.send(())?;
        let ended = async {
            while !threads.is_complete() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            job.completion().await
        };
        assert_eq!(tokio::time::timeout(PATIENCE, ended).await?, Ok(1));
        Ok(())
    }
}
