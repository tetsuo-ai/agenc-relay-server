//! The crypto bridge: the closed runtime job set over the bounded crypto
//! pool and the bounded completion path back to StateCore.
//!
//! Every job copies only bounded owned inputs, and secret outputs are wrapped
//! in types without `Debug`. The pool holds two jobs per worker. The bridge
//! awaits each of them in a supervised task and forwards its outcome into a
//! channel of the same capacity. All other jobs wait in the bridge until
//! StateCore has taken a result.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::time::Duration;

use agenc_relay_auth::{AuthError, CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES};
use agenc_relay_client_wire::{MAX_CHANNEL_KEY_BYTES, MIN_CHANNEL_KEY_BYTES};
use agenc_relay_crypto::{
    BoundedCryptoPool, CRYPTO_QUEUE_SLOTS_PER_WORKER, CRYPTO_WORKER_RESERVED_BYTES, CryptoError,
    CryptoJob, CryptoPoolShutdown, CryptoPort as _, CryptoWorkerConfig, CryptoWorkerError,
    JobCancellationToken, JobClass,
};
use subtle::ConstantTimeEq as _;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::RuntimeError;
use crate::accounts::{AccountJob, AccountJobOutput};
use crate::bridge::{CryptoCompletionMessage, CryptoJobId};
use crate::conversations::{ConversationJob, ConversationJobOutput};
use crate::sync::Arc;

/// Delay between nonblocking crypto-worker shutdown polls.
const CRYPTO_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(1);
/// Channel keys that may wait for a worker. One keeps it busy much longer than anything else does,
/// and a client waits half a minute at most, so that later ones had better come again.
pub const MAX_WAITING_CHANNEL_KEYS: usize = 64;

/// The Argon2id derivation the runtime delegates to.
///
/// The daemon uses `agenc_relay_auth::derive_channel_key_verifier`. Tests use a cheap function.
pub trait ChannelKeyVerifier: Send + Sync {
    /// Derives the verifier hash of `secret` under `salt`.
    fn derive(
        &self,
        secret: &[u8],
        salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError>;
}

/// The domain-owned stored salt and hash of one channel secret.
pub use agenc_relay_domain::ChannelKeyVerifier as ChannelKeyVerifierRecord;

/// What a channel-key job compares against.
///
/// Every syntactically valid nonempty JOIN key runs exactly one derivation
/// in the same work class whether or not the channel exists or has a key; the
/// startup dummy record makes the absent case indistinguishable by timing and
/// never matches.
#[derive(Clone, Copy)]
pub enum ChannelKeyTarget {
    /// The channel's stored verifier.
    Stored(ChannelKeyVerifierRecord),
    /// The process-wide dummy verifier; the verdict is always `false`.
    Dummy(ChannelKeyVerifierRecord),
}

/// One channel-key verification.
pub struct ChannelKeyVerifyJob {
    verifier: Arc<dyn ChannelKeyVerifier>,
    target: ChannelKeyTarget,
    candidate: Zeroizing<Vec<u8>>,
}

impl ChannelKeyVerifyJob {
    /// Binds a candidate secret to its target. It has the length that a channel key may have.
    pub fn new(
        verifier: Arc<dyn ChannelKeyVerifier>,
        target: ChannelKeyTarget,
        candidate: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            verifier,
            target,
            candidate: channel_key(candidate)?,
        })
    }

    fn execute(self) -> ChannelKeyVerdict {
        let (record, real) = match self.target {
            ChannelKeyTarget::Stored(record) => (record, true),
            ChannelKeyTarget::Dummy(record) => (record, false),
        };
        let matches = match self.verifier.derive(&self.candidate, record.salt()) {
            Ok(derived) => bool::from(derived.ct_eq(record.hash())),
            Err(_) => false,
        };
        // A dummy target performs the full derivation but never matches; the
        // bitwise AND keeps the comparison result independent of the target.
        ChannelKeyVerdict {
            matches: matches & real,
        }
    }
}

/// One channel-key verifier construction.
pub struct ChannelKeyConstructJob {
    verifier: Arc<dyn ChannelKeyVerifier>,
    salt: [u8; CHANNEL_KEY_SALT_BYTES],
    candidate: Zeroizing<Vec<u8>>,
}

impl ChannelKeyConstructJob {
    /// Binds a candidate secret and fresh random salt to one derivation. The secret has the length
    /// that a channel key may have.
    pub fn new(
        verifier: Arc<dyn ChannelKeyVerifier>,
        salt: [u8; CHANNEL_KEY_SALT_BYTES],
        candidate: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            verifier,
            salt,
            candidate: channel_key(candidate)?,
        })
    }

    fn execute(self) -> Result<ChannelKeyVerifierRecord, CryptoError> {
        let hash = self.verifier.derive(&self.candidate, &self.salt)?;
        Ok(ChannelKeyVerifierRecord::new(self.salt, hash))
    }
}

fn channel_key(candidate: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let candidate = Zeroizing::new(candidate);
    if (MIN_CHANNEL_KEY_BYTES..=MAX_CHANNEL_KEY_BYTES).contains(&candidate.len()) {
        Ok(candidate)
    } else {
        Err(RuntimeError::InvalidValue)
    }
}

/// The outcome of one channel-key verification.
#[derive(Clone, Copy)]
pub struct ChannelKeyVerdict {
    matches: bool,
}

impl ChannelKeyVerdict {
    #[cfg(test)]
    pub(crate) const fn for_test(matches: bool) -> Self {
        Self { matches }
    }

    /// Returns whether the candidate matched a stored verifier.
    #[must_use]
    pub const fn matches(self) -> bool {
        self.matches
    }
}

/// The closed set of blocking crypto jobs the runtime submits.
pub enum RuntimeCryptoJob {
    /// One Argon2id channel-key verification.
    ChannelKeyVerify(ChannelKeyVerifyJob),
    /// One Argon2id channel-key verifier construction.
    ChannelKeyConstruct(ChannelKeyConstructJob),
    /// One step of a login.
    #[expect(private_interfaces, reason = "only the account service makes one")]
    Account(Box<AccountJob>),
    /// One check for an encrypted conversation.
    #[expect(private_interfaces, reason = "only the conversation service makes one")]
    Conversation(Box<ConversationJob>),
}

/// The closed set of job outputs; secret-bearing payloads have no `Debug`.
pub enum CryptoJobOutput {
    /// A channel-key verdict.
    ChannelKey(ChannelKeyVerdict),
    /// A newly derived channel-key verifier, or the closed crypto failure.
    ChannelKeyConstruct(Result<ChannelKeyVerifierRecord, CryptoError>),
    /// The result of one step of a login.
    #[expect(private_interfaces, reason = "only the account service reads one")]
    Account(Box<Result<AccountJobOutput, AuthError>>),
    /// The result of one check for an encrypted conversation.
    #[expect(private_interfaces, reason = "only the conversation service reads one")]
    Conversation(ConversationJobOutput),
}

impl CryptoJob for RuntimeCryptoJob {
    type Output = CryptoJobOutput;

    fn class(&self) -> JobClass {
        match self {
            Self::ChannelKeyVerify(_) | Self::ChannelKeyConstruct(_) => JobClass::Channel,
            Self::Account(_) => JobClass::Opaque,
            Self::Conversation(_) => JobClass::Conversation,
        }
    }

    fn execute(self) -> Self::Output {
        match self {
            Self::ChannelKeyVerify(job) => CryptoJobOutput::ChannelKey(job.execute()),
            Self::ChannelKeyConstruct(job) => CryptoJobOutput::ChannelKeyConstruct(job.execute()),
            Self::Account(job) => CryptoJobOutput::Account(Box::new(job.run())),
            Self::Conversation(job) => CryptoJobOutput::Conversation(job.run()),
        }
    }
}

/// The path from StateCore into the crypto pool and back.
pub struct CryptoBridge {
    pool: Option<BoundedCryptoPool<RuntimeCryptoJob>>,
    /// Each forwards the result of one job.
    waiters: JoinSet<()>,
    /// The jobs in the pool, until StateCore has taken their results.
    active: BTreeMap<CryptoJobId, JobCancellationToken>,
    /// The jobs that have to wait. Those of one class wait in the order in which they came.
    waiting: BTreeMap<JobClass, VecDeque<(CryptoJobId, RuntimeCryptoJob)>>,
    capacity: usize,
    completions: mpsc::Sender<CryptoCompletionMessage<CryptoJobOutput>>,
    next_job: u64,
}

struct CryptoBridgeShutdown {
    pool: Option<CryptoPoolShutdown>,
    waiters: JoinSet<()>,
}

impl CryptoBridgeShutdown {
    async fn wait(mut self) {
        self.waiters.shutdown().await;
        let Some(pool) = self.pool.as_mut() else {
            return;
        };
        while !pool.try_complete() {
            tokio::time::sleep(CRYPTO_SHUTDOWN_POLL_INTERVAL).await;
        }
    }
}

impl CryptoBridge {
    /// Starts the pool and returns the sole completion receiver.
    pub fn start(
        config: CryptoWorkerConfig,
    ) -> Result<
        (
            Self,
            mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
        ),
        RuntimeError,
    > {
        let reserved = config
            .reserved_memory_bytes()
            .map_err(worker_error_to_runtime)?;
        let workers = usize::try_from(reserved / CRYPTO_WORKER_RESERVED_BYTES)
            .map_err(|_| RuntimeError::Overflow)?;
        let capacity = workers
            .checked_mul(CRYPTO_QUEUE_SLOTS_PER_WORKER)
            .filter(|capacity| *capacity > 0)
            .ok_or(RuntimeError::InvalidValue)?;
        let pool = BoundedCryptoPool::start(config).map_err(worker_error_to_runtime)?;
        let (completions, receiver) = mpsc::channel(capacity);
        Ok((
            Self {
                pool: Some(pool),
                waiters: JoinSet::new(),
                active: BTreeMap::new(),
                waiting: BTreeMap::new(),
                capacity,
                completions,
                next_job: 1,
            },
            receiver,
        ))
    }

    /// Has a worker do a job, and gives the job the number that its result carries. If no worker
    /// has room, the job waits for its turn. A channel key is refused if too many wait already.
    ///
    /// Must be called on the Tokio runtime, because a task awaits the result.
    pub fn submit(&mut self, job: RuntimeCryptoJob) -> Result<CryptoJobId, CryptoWorkerError> {
        let class = job.class();
        let waiting = self.waiting.entry(class).or_default();
        if class == JobClass::Channel && waiting.len() >= MAX_WAITING_CHANNEL_KEYS {
            return Err(CryptoWorkerError::QueueFull);
        }
        let job_id = CryptoJobId::new(self.next_job);
        let next = self.next_job.checked_add(1);
        self.next_job = next.ok_or(CryptoWorkerError::ShuttingDown)?;
        waiting.push_back((job_id, job));
        self.start_waiting();
        Ok(job_id)
    }

    /// Starts the jobs whose turn it is, because StateCore has taken the result of this one.
    pub fn result_taken(&mut self, job_id: CryptoJobId) {
        self.active.remove(&job_id);
        self.start_waiting();
    }

    /// Gives the pool as many jobs as it has room for, in the order in which they came. One whose
    /// class has reached its limit lets the others pass.
    fn start_waiting(&mut self) {
        let mut held_back = Vec::new();
        while self.active.len() < self.capacity
            && let Some(pool) = &self.pool
        {
            let lines = self.waiting.iter_mut();
            let next = lines
                .filter(|(class, line)| !line.is_empty() && !held_back.contains(*class))
                .min_by_key(|(_, line)| line.front().map(|(job_id, _)| *job_id));
            let Some((class, line)) = next else {
                return;
            };
            let Some((job_id, job)) = line.pop_front() else {
                return;
            };
            match pool.try_submit(job) {
                Ok(handle) => {
                    self.active.insert(job_id, handle.cancellation_token());
                    self.forward(job_id, handle.completion());
                }
                Err(refused) if refused.reason() == CryptoWorkerError::QueueFull => {
                    line.push_front((job_id, refused.into_job()));
                    held_back.push(*class);
                }
                Err(refused) => {
                    self.forward(job_id, std::future::ready(Err(refused.reason())));
                }
            }
        }
    }

    /// Hands StateCore the result of a job once it is there.
    fn forward(
        &mut self,
        job_id: CryptoJobId,
        output: impl Future<Output = Result<CryptoJobOutput, CryptoWorkerError>> + Send + 'static,
    ) {
        while self.waiters.try_join_next().is_some() {}
        let completions = self.completions.clone();
        self.waiters.spawn(async move {
            let output = output.await;
            let message = CryptoCompletionMessage { job_id, output };
            let _is_heard = completions.send(message).await.is_ok();
        });
    }

    /// Drops a job whose result nobody needs any more. If a worker has it already, a result still
    /// arrives, which makes room for the next job.
    pub fn cancel(&mut self, job_id: CryptoJobId) {
        if let Some(cancellation) = self.active.get(&job_id) {
            cancellation.cancel_before_start();
            return;
        }
        for line in self.waiting.values_mut() {
            line.retain(|(waiting, _)| *waiting != job_id);
        }
    }

    /// The number of jobs whose results StateCore has not taken yet.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        let waiting: usize = self.waiting.values().map(VecDeque::len).sum();
        self.active.len().saturating_add(waiting)
    }

    pub(crate) fn reload_job_limits(&mut self, channel_job_limit: usize, opaque_job_limit: usize) {
        if let Some(pool) = &self.pool {
            pool.reload_job_limits(channel_job_limit, opaque_job_limit);
        }
        self.start_waiting();
    }

    /// The number of jobs that the pool holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Aborts every waiter and polls workers until every pool thread is joined.
    pub async fn shutdown(self) -> Result<(), RuntimeError> {
        self.into_shutdown().wait().await;
        Ok(())
    }

    fn into_shutdown(mut self) -> CryptoBridgeShutdown {
        self.cancel_all();
        self.waiters.abort_all();
        CryptoBridgeShutdown {
            pool: self.pool.take().map(BoundedCryptoPool::into_shutdown),
            waiters: std::mem::take(&mut self.waiters),
        }
    }

    fn cancel_all(&mut self) {
        for cancellation in self.active.values() {
            cancellation.cancel_before_start();
        }
        self.active.clear();
        self.waiting.clear();
    }
}

/// Dropping aborts waiters and joins pool workers. Production async ownership
/// paths call [`CryptoBridge::shutdown`] before Drop.
impl Drop for CryptoBridge {
    fn drop(&mut self) {
        self.cancel_all();
        self.waiters.abort_all();
        if let Some(pool) = self.pool.take() {
            pool.shutdown();
        }
    }
}

const fn worker_error_to_runtime(error: CryptoWorkerError) -> RuntimeError {
    match error {
        CryptoWorkerError::InvalidConfiguration => RuntimeError::InvalidValue,
        CryptoWorkerError::WorkerSpawnFailed
        | CryptoWorkerError::QueueFull
        | CryptoWorkerError::CancelledBeforeStart
        | CryptoWorkerError::WorkerPanicked
        | CryptoWorkerError::ShuttingDown => RuntimeError::LimitExceeded,
    }
}
