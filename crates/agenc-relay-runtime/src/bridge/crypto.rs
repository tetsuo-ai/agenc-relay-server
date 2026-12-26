//! The way of cryptographic work from StateCore to the crypto workers and back.
//!
//! The pool of the workers holds two jobs for each of them. For every job in
//! the pool a small task waits for the result and hands it to StateCore. All
//! other jobs wait here until StateCore has taken a result.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use agenc_relay_auth::{AuthError, CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES};
use agenc_relay_client_wire::{MAX_CHANNEL_KEY_BYTES, MIN_CHANNEL_KEY_BYTES};
use agenc_relay_crypto::{
    BoundedCryptoPool, CryptoError, CryptoJob, CryptoWorkerConfig, CryptoWorkerError,
    JobCancellationToken, JobClass, JobHandle,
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

/// The time between two looks at whether the workers have ended.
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

/// The salt and the hash that are stored of a channel key.
pub use agenc_relay_domain::ChannelKeyVerifier as ChannelKeyVerifierRecord;

/// What a key from a client is compared with.
///
/// If the channel has no key or does not exist, the work is done all the same. Otherwise the time
/// that it takes would tell.
#[derive(Clone, Copy)]
pub enum ChannelKeyTarget {
    /// What is stored of the key of the channel.
    Stored(ChannelKeyVerifierRecord),
    /// A made-up record, which no key matches.
    Dummy(ChannelKeyVerifierRecord),
}

/// The check of a key from a client.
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
        // The bitwise AND takes the same time for a made-up record.
        ChannelKeyVerdict {
            matches: matches & real,
        }
    }
}

/// Makes the record of a new key.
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

/// The result of the check of a key.
#[derive(Clone, Copy)]
pub struct ChannelKeyVerdict {
    matches: bool,
}

impl ChannelKeyVerdict {
    #[cfg(test)]
    pub(crate) const fn for_test(matches: bool) -> Self {
        Self { matches }
    }

    /// Whether the channel has this key.
    #[must_use]
    pub const fn matches(self) -> bool {
        self.matches
    }
}

/// The work that StateCore has for the crypto workers.
pub enum RuntimeCryptoJob {
    /// The check of a channel key.
    ChannelKeyVerify(ChannelKeyVerifyJob),
    /// The record of a new channel key.
    ChannelKeyConstruct(ChannelKeyConstructJob),
    /// One step of a login.
    #[expect(private_interfaces, reason = "only the account service makes one")]
    Account(Box<AccountJob>),
    /// One check for an encrypted conversation.
    #[expect(private_interfaces, reason = "only the conversation service makes one")]
    Conversation(Box<ConversationJob>),
}

/// The result of a job. It can hold secrets and therefore has no `Debug`.
pub enum CryptoJobOutput {
    /// Whether a channel key is right.
    ChannelKey(ChannelKeyVerdict),
    /// The record of a new channel key.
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
    /// The jobs in the pool, until StateCore has taken their results. They are cancelled before
    /// the pool goes, which waits for its workers.
    active: BTreeMap<CryptoJobId, JobCancellationToken>,
    pool: BoundedCryptoPool<RuntimeCryptoJob>,
    /// Each forwards the result of one job.
    waiters: JoinSet<()>,
    /// The jobs that have to wait. Those of one class wait in the order in which they came.
    waiting: BTreeMap<JobClass, VecDeque<(CryptoJobId, RuntimeCryptoJob)>>,
    capacity: usize,
    completions: mpsc::Sender<CryptoCompletionMessage<CryptoJobOutput>>,
    next_job: u64,
}

impl CryptoBridge {
    /// Starts the workers. StateCore takes the results from the receiver.
    pub fn start(
        config: CryptoWorkerConfig,
    ) -> Result<
        (
            Self,
            mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
        ),
        RuntimeError,
    > {
        let capacity = config.capacity();
        let pool = BoundedCryptoPool::start(config).map_err(|_| RuntimeError::LimitExceeded)?;
        let (completions, receiver) = mpsc::channel(capacity);
        Ok((
            Self {
                active: BTreeMap::new(),
                pool,
                waiters: JoinSet::new(),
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
        self.next_job += 1;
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
        while self.active.len() < self.capacity {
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
            match self.pool.try_submit(job) {
                Ok(handle) => {
                    self.active.insert(job_id, handle.cancellation_token());
                    self.forward(job_id, handle);
                }
                Err(job) => {
                    line.push_front((job_id, job));
                    held_back.push(*class);
                }
            }
        }
    }

    /// Hands StateCore the result of a job once it is there.
    fn forward(&mut self, job_id: CryptoJobId, handle: JobHandle<CryptoJobOutput>) {
        while self.waiters.try_join_next().is_some() {}
        let completions = self.completions.clone();
        self.waiters.spawn(async move {
            let output = handle.completion().await;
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

    /// The number of jobs that the pool has taken.
    #[cfg(test)]
    pub(crate) fn admitted(&self) -> usize {
        self.active.len()
    }

    pub(crate) fn reload_job_limits(&mut self, channel_job_limit: usize, opaque_job_limit: usize) {
        self.pool
            .reload_job_limits(channel_job_limit, opaque_job_limit);
        self.start_waiting();
    }

    /// The number of jobs that the pool holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Cancels all jobs, and waits until the workers have ended those that they have begun.
    pub async fn shutdown(self) {
        drop(self.active);
        let workers = self.pool.into_shutdown();
        while !workers.is_complete() {
            tokio::time::sleep(CRYPTO_SHUTDOWN_POLL_INTERVAL).await;
        }
    }
}
