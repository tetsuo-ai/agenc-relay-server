#![forbid(unsafe_code)]

//! Jobs that cross the crypto bridge to a worker and back, shown with channel keys.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agenc_relay_auth::{CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES};
use agenc_relay_client_wire::{MAX_CHANNEL_KEY_BYTES, MIN_CHANNEL_KEY_BYTES};
use agenc_relay_crypto::{CryptoError, CryptoWorkerConfig, CryptoWorkerError};
use agenc_relay_runtime::bridge::crypto::{
    ChannelKeyConstructJob, ChannelKeyTarget, ChannelKeyVerifier, ChannelKeyVerifierRecord,
    ChannelKeyVerifyJob, CryptoBridge, CryptoJobOutput, MAX_WAITING_CHANNEL_KEYS, RuntimeCryptoJob,
};
use agenc_relay_runtime::bridge::{CryptoCompletionMessage, CryptoJobId};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PATIENCE: Duration = Duration::from_secs(30);

/// Derives a hash that repeats the first byte of the key combined with the first of the salt.
#[derive(Default)]
struct FirstByte {
    /// The first bytes of the salts that it has seen.
    salts: Mutex<Vec<u8>>,
}

impl FirstByte {
    fn salts(&self) -> Vec<u8> {
        self.salts
            .lock()
            .map(|salts| salts.clone())
            .unwrap_or_default()
    }
}

impl ChannelKeyVerifier for FirstByte {
    fn derive(
        &self,
        secret: &[u8],
        salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        let [first_of_salt, ..] = *salt;
        if let Ok(mut salts) = self.salts.lock() {
            salts.push(first_of_salt);
        }
        let first = secret.first().ok_or(CryptoError::LimitExceeded)?;
        Ok([first ^ first_of_salt; CHANNEL_KEY_HASH_BYTES])
    }
}

/// Never derives anything.
struct Broken;

impl ChannelKeyVerifier for Broken {
    fn derive(
        &self,
        _secret: &[u8],
        _salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        Err(CryptoError::LimitExceeded)
    }
}

/// Panics, which ends the relay outside of tests.
struct Panicking;

impl ChannelKeyVerifier for Panicking {
    fn derive(
        &self,
        secret: &[u8],
        _salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        assert!(secret.is_empty(), "no key is empty");
        Err(CryptoError::LimitExceeded)
    }
}

/// Says that it has started, and goes on when the test lets it.
struct Blocked {
    started: SyncSender<()>,
    release: Mutex<Receiver<()>>,
}

impl Blocked {
    fn new() -> (Arc<Self>, Receiver<()>, SyncSender<()>) {
        let (started, has_started) = sync_channel(4);
        let (release, released) = sync_channel(4);
        let blocked = Self {
            started,
            release: Mutex::new(released),
        };
        (Arc::new(blocked), has_started, release)
    }
}

impl ChannelKeyVerifier for Blocked {
    fn derive(
        &self,
        _secret: &[u8],
        _salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        let _ = self.started.send(());
        if let Ok(release) = self.release.lock() {
            let _ = release.recv();
        }
        Ok([0; CHANNEL_KEY_HASH_BYTES])
    }
}

/// What [`FirstByte`] derives for keys that begin with this byte.
fn record(salt: u8, first: u8) -> ChannelKeyVerifierRecord {
    ChannelKeyVerifierRecord::new(
        [salt; CHANNEL_KEY_SALT_BYTES],
        [salt ^ first; CHANNEL_KEY_HASH_BYTES],
    )
}

fn verify(
    verifier: Arc<dyn ChannelKeyVerifier>,
    target: ChannelKeyTarget,
    first: u8,
) -> TestResult<RuntimeCryptoJob> {
    let key = vec![first; MIN_CHANNEL_KEY_BYTES];
    let job = ChannelKeyVerifyJob::new(verifier, target, key)?;
    Ok(RuntimeCryptoJob::ChannelKeyVerify(job))
}

fn construct(verifier: Arc<dyn ChannelKeyVerifier>) -> TestResult<RuntimeCryptoJob> {
    let job = ChannelKeyConstructJob::new(
        verifier,
        [9; CHANNEL_KEY_SALT_BYTES],
        vec![4; MIN_CHANNEL_KEY_BYTES],
    )?;
    Ok(RuntimeCryptoJob::ChannelKeyConstruct(job))
}

/// A bridge to one worker.
struct Harness {
    bridge: CryptoBridge,
    completions: tokio::sync::mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
}

impl Harness {
    /// Admits this many channel key jobs at a time.
    fn start(jobs: usize) -> TestResult<Self> {
        let (bridge, completions) = CryptoBridge::start(CryptoWorkerConfig::new(jobs, 1, 1)?)?;
        Ok(Self {
            bridge,
            completions,
        })
    }

    fn submit(&mut self, job: RuntimeCryptoJob) -> TestResult<CryptoJobId> {
        Ok(self.bridge.submit(job)?)
    }

    /// Takes the next result.
    async fn next(&mut self) -> TestResult<CryptoCompletionMessage<CryptoJobOutput>> {
        let message = tokio::time::timeout(PATIENCE, self.completions.recv()).await?;
        let message = message.ok_or("the bridge has closed the channel")?;
        self.bridge.result_taken(message.job_id);
        Ok(message)
    }

    async fn run(&mut self, job: RuntimeCryptoJob) -> TestResult<CryptoJobOutput> {
        let number = self.submit(job)?;
        let message = self.next().await?;
        assert_eq!(message.job_id, number);
        Ok(message.output?)
    }

    async fn matches(&mut self, job: RuntimeCryptoJob) -> TestResult<bool> {
        match self.run(job).await? {
            CryptoJobOutput::ChannelKey(verdict) => Ok(verdict.matches()),
            _ => Err("this is not a verdict".into()),
        }
    }
}

#[test]
fn a_job_takes_only_a_key_of_the_length_that_a_client_may_send() {
    let verifier = Arc::new(FirstByte::default());
    let is_taken = |bytes: usize| {
        let stored = ChannelKeyTarget::Stored(record(1, 2));
        let salt = [3; CHANNEL_KEY_SALT_BYTES];
        [
            ChannelKeyVerifyJob::new(verifier.clone(), stored, vec![2; bytes]).is_ok(),
            ChannelKeyConstructJob::new(verifier.clone(), salt, vec![2; bytes]).is_ok(),
        ]
    };
    assert_eq!(is_taken(MIN_CHANNEL_KEY_BYTES - 1), [false; 2]);
    assert_eq!(is_taken(MIN_CHANNEL_KEY_BYTES), [true; 2]);
    assert_eq!(is_taken(MAX_CHANNEL_KEY_BYTES), [true; 2]);
    assert_eq!(is_taken(MAX_CHANNEL_KEY_BYTES + 1), [false; 2]);
}

#[tokio::test]
async fn a_key_matches_only_a_stored_record_and_costs_the_same_without_one() -> TestResult {
    let verifier = Arc::new(FirstByte::default());
    let mut harness = Harness::start(1)?;
    let stored = ChannelKeyTarget::Stored(record(1, 2));
    let dummy = ChannelKeyTarget::Dummy(record(1, 2));
    for (target, first, expected) in [(stored, 2, true), (stored, 3, false), (dummy, 2, false)] {
        let job = verify(verifier.clone(), target, first)?;
        assert_eq!(harness.matches(job).await?, expected);
    }
    assert_eq!(verifier.salts().len(), 3);
    let job = verify(Arc::new(Broken), stored, 2)?;
    assert!(
        !harness.matches(job).await?,
        "without a hash nothing matches"
    );
    assert_eq!(harness.bridge.in_flight(), 0);
    harness.bridge.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_new_record_holds_the_given_salt_and_the_derived_hash() -> TestResult {
    let mut harness = Harness::start(1)?;
    let output = harness.run(construct(Arc::new(FirstByte::default()))?);
    let CryptoJobOutput::ChannelKeyConstruct(record) = output.await? else {
        return Err("this is not a record".into());
    };
    let record = record?;
    assert_eq!(record.salt(), &[9; CHANNEL_KEY_SALT_BYTES]);
    assert_eq!(record.hash(), &[9 ^ 4; CHANNEL_KEY_HASH_BYTES]);

    let output = harness.run(construct(Arc::new(Broken))?);
    assert!(matches!(
        output.await?,
        CryptoJobOutput::ChannelKeyConstruct(Err(CryptoError::LimitExceeded))
    ));
    harness.bridge.shutdown().await?;
    Ok(())
}

/// One worker holds two jobs at a time.
#[tokio::test]
async fn jobs_wait_for_a_worker_in_the_order_in_which_they_came() -> TestResult {
    let salts: Vec<u8> = (0..20).collect();
    for limit in [1, 2, 8] {
        let verifier = Arc::new(FirstByte::default());
        let mut harness = Harness::start(limit)?;
        let mut jobs = BTreeSet::new();
        for salt in &salts {
            let target = ChannelKeyTarget::Stored(record(*salt, 1));
            jobs.insert(harness.submit(verify(verifier.clone(), target, 1)?)?);
        }
        while !jobs.is_empty() {
            assert_eq!(harness.bridge.in_flight(), jobs.len());
            let message = harness.next().await?;
            assert!(jobs.remove(&message.job_id), "{:?}", message.job_id);
            assert!(message.output.is_ok());
        }
        assert_eq!(harness.bridge.in_flight(), 0);
        assert_eq!(verifier.salts(), salts);
        harness.bridge.shutdown().await?;
    }
    Ok(())
}

/// Otherwise any number of results could pile up.
#[tokio::test]
async fn a_result_that_nobody_has_taken_yet_keeps_its_place() -> TestResult {
    let verifier = Arc::new(FirstByte::default());
    let mut harness = Harness::start(8)?;
    let job = |salt| {
        verify(
            verifier.clone(),
            ChannelKeyTarget::Stored(record(salt, 1)),
            1,
        )
    };
    harness.submit(job(1)?)?;
    harness.submit(job(2)?)?;
    let both = async {
        while harness.completions.len() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(PATIENCE, both).await?;
    harness.submit(job(3)?)?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(verifier.salts(), [1, 2], "the worker has room for two jobs");
    for _ in 0..3 {
        assert!(harness.next().await?.output.is_ok());
    }
    assert_eq!(verifier.salts(), [1, 2, 3]);
    harness.bridge.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn only_so_many_channel_keys_wait() -> TestResult {
    let (blocked, started, release) = Blocked::new();
    let target = ChannelKeyTarget::Stored(record(1, 1));
    let mut harness = Harness::start(1)?;
    let first = harness.submit(verify(blocked, target, 1)?)?;
    started.recv_timeout(PATIENCE)?;
    let quick = Arc::new(FirstByte::default());
    for _ in 0..MAX_WAITING_CHANNEL_KEYS {
        harness.submit(verify(quick.clone(), target, 1)?)?;
    }
    let refused = harness.bridge.submit(verify(quick.clone(), target, 1)?);
    assert_eq!(refused, Err(CryptoWorkerError::QueueFull));
    assert_eq!(harness.bridge.in_flight(), 1 + MAX_WAITING_CHANNEL_KEYS);

    release.send(())?;
    assert_eq!(harness.next().await?.job_id, first);
    harness.submit(verify(quick.clone(), target, 1)?)?;
    for _ in 0..=MAX_WAITING_CHANNEL_KEYS {
        assert!(harness.next().await?.output.is_ok());
    }
    assert_eq!(quick.salts().len(), MAX_WAITING_CHANNEL_KEYS + 1);
    harness.bridge.shutdown().await?;
    Ok(())
}

/// The worker has the first job and holds the second one. The third and the fourth wait.
#[tokio::test]
async fn a_cancelled_job_never_runs_and_the_others_are_answered() -> TestResult {
    let (blocked, started, release) = Blocked::new();
    let target = ChannelKeyTarget::Stored(record(1, 1));
    let mut harness = Harness::start(2)?;
    let first = harness.submit(verify(blocked.clone(), target, 1)?)?;
    started.recv_timeout(PATIENCE)?;
    let second = harness.submit(verify(blocked.clone(), target, 1)?)?;
    let third = harness.submit(verify(blocked, target, 1)?)?;
    let fourth = harness.submit(verify(Arc::new(FirstByte::default()), target, 1)?)?;
    harness.bridge.cancel(second);
    harness.bridge.cancel(third);
    harness.bridge.cancel(third);
    assert_eq!(harness.bridge.in_flight(), 3, "the worker has two of them");

    release.send(())?;
    let message = harness.next().await?;
    assert_eq!((message.job_id, message.output.is_ok()), (first, true));
    let message = harness.next().await?;
    let reason = message.output.err();
    let never_started = Some(CryptoWorkerError::CancelledBeforeStart);
    assert_eq!((message.job_id, reason), (second, never_started));
    let message = harness.next().await?;
    assert_eq!((message.job_id, message.output.is_ok()), (fourth, true));
    assert_eq!(harness.bridge.in_flight(), 0);
    assert!(started.try_recv().is_err());
    harness.bridge.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_job_that_no_worker_can_take_any_more_is_answered_with_the_reason() -> TestResult {
    let target = ChannelKeyTarget::Stored(record(1, 1));
    let mut harness = Harness::start(1)?;
    let mut jobs = vec![harness.submit(verify(Arc::new(Panicking), target, 1)?)?];
    for _ in 0..3 {
        jobs.push(harness.submit(verify(Arc::new(FirstByte::default()), target, 1)?)?);
    }
    let mut answered = Vec::new();
    for _ in 0..jobs.len() {
        let message = harness.next().await?;
        let reason = message.output.err();
        assert_eq!(reason, Some(CryptoWorkerError::WorkerPanicked));
        answered.push(message.job_id);
    }
    answered.sort_unstable();
    assert_eq!(answered, jobs);
    assert_eq!(harness.bridge.in_flight(), 0);
    harness.bridge.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn shutdown_waits_for_the_running_job_and_drops_the_waiting_one() -> TestResult {
    let (blocked, started, release) = Blocked::new();
    let target = ChannelKeyTarget::Stored(record(1, 1));
    let mut harness = Harness::start(2)?;
    harness.submit(verify(blocked.clone(), target, 1)?)?;
    started.recv_timeout(PATIENCE)?;
    harness.submit(verify(blocked, target, 1)?)?;

    let mut shutdown = tokio::spawn(harness.bridge.shutdown());
    let waiting = tokio::time::timeout(Duration::from_millis(200), &mut shutdown);
    assert!(waiting.await.is_err(), "the worker is still busy");
    release.send(())?;
    tokio::time::timeout(PATIENCE, shutdown).await???;
    assert!(started.try_recv().is_err());
    Ok(())
}
