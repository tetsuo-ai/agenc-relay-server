//! Jobs that wait for a worker. The keys of channels take one much longer than anything else, so
//! that only a few of them run at a time.
#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use agenc_relay_auth::{AccountStep, CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES};
use agenc_relay_crypto::{CryptoError, CryptoWorkerConfig, SealingKey};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::crypto::{
    ChannelKeyConstructJob, ChannelKeyVerifier, CryptoBridge, CryptoJobOutput, RuntimeCryptoJob,
};
use super::{CryptoCompletionMessage, CryptoJobId};
use crate::accounts::AccountJob;
use crate::sync::Arc;
use crate::test_support::{FIXTURE_NETWORK, TestResult};

const PATIENCE: Duration = Duration::from_secs(30);

/// Says that it has begun, and derives a hash when the test lets it.
struct Slow {
    begun: SyncSender<()>,
    go_on: Mutex<Receiver<()>>,
}

impl ChannelKeyVerifier for Slow {
    fn derive(
        &self,
        _secret: &[u8],
        _salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        let _is_heard = self.begun.send(()).is_ok();
        let go_on = self.go_on.lock();
        let go_on = go_on.map_err(|_| CryptoError::LimitExceeded)?;
        go_on.recv().map_err(|_| CryptoError::LimitExceeded)?;
        Ok([0; CHANNEL_KEY_HASH_BYTES])
    }
}

struct Workers {
    /// Goes first, so that no worker waits for a test that has failed.
    go_on: SyncSender<()>,
    begun: Receiver<()>,
    keys: Arc<Slow>,
    login: Arc<SealingKey>,
    bridge: CryptoBridge,
    results: mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
}

impl Workers {
    /// Two workers, one of which may derive the key of a channel.
    fn start() -> TestResult<Self> {
        Self::with(CryptoWorkerConfig::new(1, 2, 2)?)
    }

    fn with(config: CryptoWorkerConfig) -> TestResult<Self> {
        let (bridge, results) = CryptoBridge::start(config)?;
        let (begun, has_begun) = sync_channel(8);
        let (go_on, wait) = sync_channel(4);
        let keys = Slow {
            begun,
            go_on: Mutex::new(wait),
        };
        Ok(Self {
            go_on,
            begun: has_begun,
            keys: Arc::new(keys),
            login: Arc::new(SealingKey::generate()?),
            bridge,
            results,
        })
    }

    fn derive_key(&mut self) -> TestResult<CryptoJobId> {
        let salt = [1; CHANNEL_KEY_SALT_BYTES];
        let job = ChannelKeyConstructJob::new(self.keys.clone(), salt, b"secretkey".to_vec())?;
        let job = RuntimeCryptoJob::ChannelKeyConstruct(job);
        Ok(self.bridge.submit(job)?)
    }

    /// Opens a message that is none.
    fn log_in(&mut self) -> TestResult<CryptoJobId> {
        let job = AccountJob::Open {
            network: FIXTURE_NETWORK,
            step: AccountStep::LoginStart,
            key: self.login.clone(),
            message: Zeroizing::new(vec![0; 64]),
        };
        Ok(self
            .bridge
            .submit(RuntimeCryptoJob::Account(Box::new(job)))?)
    }

    /// Takes the next result, as StateCore does.
    async fn next(&mut self) -> TestResult<CryptoJobId> {
        let result = tokio::time::timeout(PATIENCE, self.results.recv()).await?;
        let job_id = result.ok_or("the bridge has ended")?.job_id;
        self.bridge.result_taken(job_id);
        Ok(job_id)
    }
}

#[tokio::test]
async fn a_login_passes_the_keys_that_have_to_wait() -> TestResult {
    let mut workers = Workers::start()?;
    let keys = [(); 6].map(|()| workers.derive_key());
    let login = workers.log_in()?;
    assert_eq!(workers.bridge.in_flight(), 7);
    assert_eq!(workers.next().await?, login);
    for key in keys {
        workers.go_on.send(())?;
        assert_eq!(workers.next().await?, key?);
    }
    assert_eq!(workers.bridge.in_flight(), 0);
    Ok(())
}

/// One worker has room for two jobs.
#[tokio::test]
async fn a_login_that_came_first_goes_before_a_key() -> TestResult {
    let mut workers = Workers::with(CryptoWorkerConfig::new(4, 4, 1)?)?;
    let (first, second) = (workers.derive_key()?, workers.derive_key()?);
    let login = workers.log_in()?;
    let last = workers.derive_key()?;
    workers.go_on.send(())?;
    assert_eq!(workers.next().await?, first);
    workers.go_on.send(())?;
    let mut done = [workers.next().await?, workers.next().await?];
    done.sort();
    assert_eq!(done, [second, login]);
    workers.go_on.send(())?;
    assert_eq!(workers.next().await?, last);
    Ok(())
}

#[tokio::test]
async fn a_key_that_nobody_needs_any_more_keeps_nobody_waiting() -> TestResult {
    let mut workers = Workers::start()?;
    let (running, waiting) = (workers.derive_key()?, workers.derive_key()?);
    let last = workers.derive_key()?;
    workers.bridge.cancel(waiting);
    workers.go_on.send(())?;
    assert_eq!(workers.next().await?, running);
    workers.go_on.send(())?;
    assert_eq!(workers.next().await?, last);
    assert_eq!(workers.bridge.in_flight(), 0);
    Ok(())
}

#[tokio::test]
async fn more_keys_run_at_a_time_when_the_limit_is_raised() -> TestResult {
    let mut workers = Workers::start()?;
    let (first, second) = (workers.derive_key()?, workers.derive_key()?);
    let login = workers.log_in()?;
    assert_eq!(workers.next().await?, login);
    workers.begun.recv_timeout(PATIENCE)?;
    workers.bridge.reload_job_limits(2, 2);
    workers.begun.recv_timeout(PATIENCE)?;
    workers.go_on.send(())?;
    workers.go_on.send(())?;
    let mut done = [workers.next().await?, workers.next().await?];
    done.sort();
    assert_eq!(done, [first, second]);
    Ok(())
}
