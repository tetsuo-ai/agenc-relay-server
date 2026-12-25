#![forbid(unsafe_code)]

//! Adversarial tests for the public cryptographic adapter boundaries.

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use agenc_relay_crypto::{
    BoundedCryptoPool, CryptoError, CryptoJob, CryptoPort, CryptoWorkerConfig, CryptoWorkerError,
    DatabaseBinding, JobClass, LoginIndexKey, MAX_STORAGE_CIPHERTEXT_BYTES,
    MAX_STORAGE_PLAINTEXT_BYTES, OpaqueFakeCredentialKey, SealedStorageRecord, StorageDigest,
    StorageMasterKey, StorageNonce, StorageTable, TrackedStateHasher, derive_fake_credential_id,
    derive_login_index, derive_storage_index, derive_storage_record_key, open_storage_record,
    seal_storage_record, tracked_state_digest,
};
use agenc_relay_types::{DatabaseId, NetworkId, NormalizedLogin, ServerId, ServerIncarnation};
use sha2::{Digest as _, Sha256};

/// Upper bound for an OS worker thread to dequeue a job on a saturated host.
const WORKER_START_BUDGET: Duration = Duration::from_secs(30);

fn database_binding(seed: u8) -> DatabaseBinding {
    DatabaseBinding::new(
        NetworkId::from_bytes([seed; 32]),
        ServerId::from_bytes([seed.wrapping_add(1); 16]),
        ServerIncarnation::from_bytes([seed.wrapping_add(2); 16]),
        DatabaseId::from_bytes([seed.wrapping_add(3); 16]),
    )
}

#[test]
fn storage_adapter_rejects_all_key_nonce_aad_tag_and_limit_changes()
-> Result<(), Box<dyn core::error::Error>> {
    assert_eq!(StorageTable::new(29), Err(CryptoError::InvalidEncoding));
    let table = StorageTable::new(3)?;
    let master = StorageMasterKey::from_bytes([7_u8; 32]);
    let binding = database_binding(1);
    assert_eq!(
        derive_storage_record_key(&master, binding, table, 0).err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        derive_storage_index(&master, binding, table, 0, b"key").err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        derive_storage_index(&master, binding, table, 1, &vec![0_u8; 4_097]).err(),
        Some(CryptoError::LimitExceeded)
    );
    assert_eq!(
        SealedStorageRecord::from_bytes(vec![0_u8; 15]).err(),
        Some(CryptoError::InvalidEncoding)
    );
    let index = derive_storage_index(&master, binding, table, 1, b"semantic")?;
    let changed_index = derive_storage_index(&master, binding, table, 1, b"semantic-2")?;
    assert_ne!(
        index.expose_for_storage_key(),
        changed_index.expose_for_storage_key()
    );
    let key = derive_storage_record_key(&master, binding, table, 1)?;
    let nonce_bytes = [9_u8; 24];
    let sealed = seal_storage_record(
        &key,
        StorageNonce::from_reserved_bytes(nonce_bytes),
        1,
        b"record-key",
        b"secret value",
    )?;
    assert_eq!(
        seal_storage_record(
            &key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            0,
            b"record-key",
            b"secret value",
        )
        .err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        seal_storage_record(
            &key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            1,
            &vec![0_u8; 4_097],
            b"secret value",
        )
        .err(),
        Some(CryptoError::InvalidEncoding)
    );
    let nonce = StorageNonce::from_reserved_bytes(nonce_bytes);
    let opened = open_storage_record(&key, &nonce, 1, b"record-key", &sealed)?;
    assert_eq!(opened.expose_for_storage_codec(), b"secret value");
    assert_eq!(
        open_storage_record(&key, &nonce, 2, b"record-key", &sealed).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"different-key", &sealed).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes([8_u8; 24]),
            1,
            b"record-key",
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let wrong_key =
        derive_storage_record_key(&StorageMasterKey::from_bytes([6_u8; 32]), binding, table, 1)?;
    assert_eq!(
        open_storage_record(&wrong_key, &nonce, 1, b"record-key", &sealed).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let mut tampered = sealed.as_bytes().to_vec();
    let tag_byte = tampered.last_mut().ok_or("storage ciphertext is empty")?;
    *tag_byte ^= 1;
    let tampered = SealedStorageRecord::from_bytes(tampered)?;
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"record-key", &tampered).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let truncated_bytes = sealed
        .as_bytes()
        .get(..16)
        .ok_or("storage ciphertext is shorter than its tag")?;
    let truncated = SealedStorageRecord::from_bytes(truncated_bytes.to_vec())?;
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"record-key", &truncated).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn storage_ciphertext_rejects_the_maximum_plus_one() {
    assert_eq!(
        SealedStorageRecord::from_bytes(vec![0_u8; MAX_STORAGE_CIPHERTEXT_BYTES + 1]).err(),
        Some(CryptoError::InvalidEncoding)
    );
}

#[test]
fn storage_adapter_accepts_the_exact_maximum_plaintext_and_ciphertext()
-> Result<(), Box<dyn core::error::Error>> {
    assert!(SealedStorageRecord::from_bytes(vec![0_u8; MAX_STORAGE_CIPHERTEXT_BYTES]).is_ok());
    let table = StorageTable::new(3)?;
    let master = StorageMasterKey::from_bytes([7_u8; 32]);
    let key = derive_storage_record_key(&master, database_binding(1), table, 1)?;
    let plaintext = vec![0x5a_u8; MAX_STORAGE_PLAINTEXT_BYTES];
    let sealed = seal_storage_record(
        &key,
        StorageNonce::from_reserved_bytes([9_u8; 24]),
        1,
        b"record-key",
        &plaintext,
    )?;
    assert_eq!(sealed.as_bytes().len(), MAX_STORAGE_CIPHERTEXT_BYTES);
    let opened = open_storage_record(
        &key,
        &StorageNonce::from_reserved_bytes([9_u8; 24]),
        1,
        b"record-key",
        &sealed,
    )?;
    assert_eq!(opened.expose_for_storage_codec(), plaintext.as_slice());
    Ok(())
}

#[test]
fn keyed_hashes_are_domain_separated() -> Result<(), Box<dyn core::error::Error>> {
    let login = NormalizedLogin::prepare("alice")?;
    let login_digest = derive_login_index(
        &LoginIndexKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([2_u8; 32]),
        &login,
    )?;
    let other_network = derive_login_index(
        &LoginIndexKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([3_u8; 32]),
        &login,
    )?;
    let fake = derive_fake_credential_id(
        &OpaqueFakeCredentialKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([2_u8; 32]),
        &login,
    )?;
    assert_ne!(
        login_digest.expose_for_storage_key(),
        other_network.expose_for_storage_key()
    );
    assert_ne!(
        login_digest.expose_for_storage_key(),
        fake.expose_for_account_service()
    );
    Ok(())
}

#[test]
fn the_digest_of_the_tracked_rows_ends_with_their_number() -> Result<(), CryptoError> {
    let commitments = [1_u8, 2].map(|byte| StorageDigest::from_bytes([byte; 32]));
    for count in 0..=commitments.len() {
        let mut expected = Sha256::new();
        expected.update(b"agenc-chat tracked state digest v1");
        let mut hasher = TrackedStateHasher::default();
        for commitment in &commitments[..count] {
            expected.update(commitment.as_bytes());
            hasher.update(*commitment)?;
        }
        let record_count = u64::try_from(count).map_err(|_| CryptoError::Overflow)?;
        expected.update(record_count.to_be_bytes());
        let expected = StorageDigest::from_bytes(expected.finalize().into());
        assert_eq!(hasher.finalize(), (record_count, expected));
        assert_eq!(tracked_state_digest(&commitments[..count])?, expected);
    }
    Ok(())
}

struct BlockingJob {
    class: JobClass,
    started: SyncSender<()>,
    release: Receiver<()>,
}

struct PanickingJob {
    actual: u8,
    expected: u8,
}

impl CryptoJob for PanickingJob {
    type Output = u8;

    fn class(&self) -> JobClass {
        JobClass::Opaque
    }

    fn execute(self) -> Self::Output {
        assert_eq!(
            self.actual, self.expected,
            "intentional worker containment probe"
        );
        self.actual
    }
}

impl CryptoJob for BlockingJob {
    type Output = u8;

    fn class(&self) -> JobClass {
        self.class
    }

    fn execute(self) -> Self::Output {
        let _started = self.started.send(());
        let _released = self.release.recv();
        7
    }
}

#[tokio::test]
async fn worker_configuration_and_both_admission_classes_are_closed()
-> Result<(), Box<dyn core::error::Error>> {
    for invalid in [
        (0, 1, 1),
        (65, 1, 1),
        (1, 0, 1),
        (1, 129, 1),
        (1, 1, 0),
        (1, 1, 129),
        (1, 1, 3),
    ] {
        assert_eq!(
            CryptoWorkerConfig::new(invalid.0, invalid.1, invalid.2),
            Err(CryptoWorkerError::InvalidConfiguration)
        );
    }
    let default = CryptoWorkerConfig::default();
    assert_eq!(default.reserved_memory_bytes()?, 4 * 75_497_472);
    let pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(1, 1, 1)?)?;
    let (started_sender, started_receiver) = sync_channel(1);
    let (release_sender, release_receiver) = sync_channel(1);
    let first = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: started_sender,
            release: release_receiver,
        })
        .map_err(|error| error.reason())?;
    started_receiver.recv_timeout(WORKER_START_BUDGET)?;
    let (rejected_started, _unused_started) = sync_channel(1);
    let (_unused_release, rejected_release) = sync_channel(1);
    let rejected = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: rejected_started,
            release: rejected_release,
        })
        .err()
        .ok_or("channel class should be full")?;
    assert_eq!(rejected.reason(), CryptoWorkerError::QueueFull);
    assert_eq!(rejected.into_job().class, JobClass::Channel);
    release_sender.send(())?;
    assert_eq!(first.completion().await?, 7);

    let (started_sender, started_receiver) = sync_channel(1);
    let (release_sender, release_receiver) = sync_channel(1);
    let opaque = pool
        .try_submit(BlockingJob {
            class: JobClass::Opaque,
            started: started_sender,
            release: release_receiver,
        })
        .map_err(|error| error.reason())?;
    started_receiver.recv_timeout(WORKER_START_BUDGET)?;
    release_sender.send(())?;
    assert_eq!(opaque.completion().await?, 7);
    Ok(())
}

#[tokio::test]
async fn worker_panic_and_queued_cancellation_are_terminal_and_bounded()
-> Result<(), Box<dyn core::error::Error>> {
    let panicking_pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(1, 1, 1)?)?;
    let panicking = panicking_pool
        .try_submit(PanickingJob {
            actual: 0,
            expected: 1,
        })
        .map_err(|error| error.reason())?;
    assert_eq!(
        panicking.completion().await,
        Err(CryptoWorkerError::WorkerPanicked)
    );
    let refused = panicking_pool
        .try_submit(PanickingJob {
            actual: 0,
            expected: 1,
        })
        .err()
        .ok_or("failed crypto pool accepted a second job")?;
    assert_eq!(refused.reason(), CryptoWorkerError::WorkerPanicked);
    let _recovered = refused.into_job();

    let cancellation_pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(2, 1, 1)?)?;
    let (first_started_sender, first_started_receiver) = sync_channel(1);
    let (first_release_sender, first_release_receiver) = sync_channel(1);
    let first = cancellation_pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: first_started_sender,
            release: first_release_receiver,
        })
        .map_err(|error| error.reason())?;
    first_started_receiver.recv_timeout(WORKER_START_BUDGET)?;
    let (cancelled_started_sender, cancelled_started_receiver) = sync_channel(1);
    let (_cancelled_release_sender, cancelled_release_receiver) = sync_channel(1);
    let cancelled = cancellation_pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: cancelled_started_sender,
            release: cancelled_release_receiver,
        })
        .map_err(|error| error.reason())?;
    cancelled.cancel_before_start();
    first_release_sender.send(())?;
    assert_eq!(first.completion().await?, 7);
    assert_eq!(
        cancelled.completion().await,
        Err(CryptoWorkerError::CancelledBeforeStart)
    );
    assert!(cancelled_started_receiver.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn dropping_a_queued_handle_requests_prestart_cancellation()
-> Result<(), Box<dyn core::error::Error>> {
    let pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(2, 1, 1)?)?;
    let (first_started_sender, first_started_receiver) = sync_channel(1);
    let (first_release_sender, first_release_receiver) = sync_channel(1);
    let first = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: first_started_sender,
            release: first_release_receiver,
        })
        .map_err(|error| error.reason())?;
    first_started_receiver.recv_timeout(WORKER_START_BUDGET)?;

    let (cancelled_started_sender, cancelled_started_receiver) = sync_channel(1);
    let (_cancelled_release_sender, cancelled_release_receiver) = sync_channel(1);
    let cancelled = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: cancelled_started_sender,
            release: cancelled_release_receiver,
        })
        .map_err(|error| error.reason())?;
    drop(cancelled);

    first_release_sender.send(())?;
    assert_eq!(first.completion().await?, 7);
    drop(pool);
    assert!(cancelled_started_receiver.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn dropping_a_pending_completion_future_requests_prestart_cancellation()
-> Result<(), Box<dyn core::error::Error>> {
    let pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(2, 1, 1)?)?;
    let (first_started_sender, first_started_receiver) = sync_channel(1);
    let (first_release_sender, first_release_receiver) = sync_channel(1);
    let first = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: first_started_sender,
            release: first_release_receiver,
        })
        .map_err(|error| error.reason())?;
    first_started_receiver.recv_timeout(WORKER_START_BUDGET)?;

    let (queued_started_sender, queued_started_receiver) = sync_channel(1);
    let (queued_release_sender, queued_release_receiver) = sync_channel(1);
    let queued = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: queued_started_sender,
            release: queued_release_receiver,
        })
        .map_err(|error| error.reason())?;
    let timed_out = tokio::time::timeout(Duration::from_millis(10), queued.completion()).await;
    assert!(
        timed_out.is_err(),
        "queued job finished behind a blocked worker"
    );
    // A regression would start the queued job; releasing it here turns that
    // into a failed assertion below instead of a hung worker join.
    drop(queued_release_sender);

    first_release_sender.send(())?;
    assert_eq!(first.completion().await?, 7);
    drop(pool);
    assert!(queued_started_receiver.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn shutdown_joins_workers_after_in_flight_work_finishes()
-> Result<(), Box<dyn core::error::Error>> {
    let pool = BoundedCryptoPool::start(CryptoWorkerConfig::new(1, 1, 1)?)?;
    let (started_sender, started_receiver) = sync_channel(1);
    let (release_sender, release_receiver) = sync_channel(1);
    let job = pool
        .try_submit(BlockingJob {
            class: JobClass::Channel,
            started: started_sender,
            release: release_receiver,
        })
        .map_err(|error| error.reason())?;
    started_receiver.recv_timeout(WORKER_START_BUDGET)?;
    let shutdown = tokio::task::spawn_blocking(move || pool.shutdown());
    release_sender.send(())?;
    assert_eq!(job.completion().await?, 7);
    shutdown.await?;
    Ok(())
}
