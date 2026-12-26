//! Deterministic fault injection at every durable boundary of a live database and a backup.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;

use agenc_relay_crypto::{
    CryptoError, LoginIndexKey, RollbackGuardRootKey, SigningKey, StorageMasterKey,
};
use agenc_relay_storage::{
    CheckpointOutcome, CommitOutcome, InitialStorageRecord, LoginIndexKeyState,
    PersistentRecordValue, ReadPlan, RecordMutation, SCHEMA_GENERATION, StateDirectory,
    StorageError, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StorageInitializationConfig, StorageInitializationOutcome, StorageMutationBatch,
    StorageMutationHead, StorageOwner, StoredKey, TableId, initialize_storage,
};
use agenc_relay_types::{
    DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation, TransactionId,
};

use crate::support::{
    InitializedLiveFixture, TestDirectory, account_key_bytes, directory_names,
    initialized_live_fixture, live_open_config, test_limits, trusted_signer,
};

#[test]
fn fault_campaign_covers_before_and_after_of_every_site() -> Result<(), Box<dyn Error>> {
    let cases = StorageFaultCase::all()?;
    assert_eq!(cases.len(), StorageFaultSite::all().len() * 2);
    for case in cases {
        let schedule = StorageFaultInjector::new(case, 2)?;
        schedule.check(case.site, case.boundary)?;
        assert!(schedule.check(case.site, case.boundary).is_err());
        schedule.verify_fired()?;
    }
    let schedule = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::GuardRename,
            boundary: StorageFaultBoundary::After,
        },
        1,
    )?;
    schedule.check(StorageFaultSite::RecordRead, StorageFaultBoundary::After)?;
    assert!(schedule.verify_fired().is_err());
    let before_effect = std::cell::Cell::new(false);
    let before = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::RecordWrite,
            boundary: StorageFaultBoundary::Before,
        },
        1,
    )?;
    assert!(
        before
            .run(StorageFaultSite::RecordWrite, || {
                before_effect.set(true);
                Ok(())
            })
            .is_err()
    );
    assert!(!before_effect.get());
    before.verify_fired()?;
    let after_effect = std::cell::Cell::new(false);
    let after = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::RecordWrite,
            boundary: StorageFaultBoundary::After,
        },
        1,
    )?;
    assert!(
        after
            .run(StorageFaultSite::RecordWrite, || {
                after_effect.set(true);
                Ok(())
            })
            .is_err()
    );
    assert!(after_effect.get());
    after.verify_fired()?;
    Ok(())
}

#[test]
fn storage_errors_and_fault_controllers_cover_the_closed_failure_surface()
-> Result<(), Box<dyn Error>> {
    let errors = [
        (StorageError::InvalidEncoding, "storage encoding is invalid"),
        (
            StorageError::UnsupportedVersion,
            "storage version is unsupported",
        ),
        (
            StorageError::LimitExceeded,
            "storage input exceeds its limit",
        ),
        (StorageError::Overflow, "storage arithmetic overflowed"),
        (
            StorageError::AllocationFailed,
            "bounded storage allocation failed",
        ),
        (
            StorageError::AuthenticationFailed,
            "storage authentication failed",
        ),
        (
            StorageError::StaleState,
            "storage state is stale or inconsistent",
        ),
        (StorageError::QueueFull, "storage queue is full"),
        (StorageError::Unavailable, "storage owner is unavailable"),
        (
            StorageError::FilesystemRejected(agenc_relay_storage::FilesystemCause::IoFailure),
            "filesystem policy rejected storage: io_failure",
        ),
        (
            StorageError::WriterLocked,
            "storage writer is already locked",
        ),
        (
            StorageError::DatabaseRejected,
            "database rejected the operation",
        ),
        (
            StorageError::ResumeMismatch,
            "the named restore cannot be resumed",
        ),
        (
            StorageError::AllowanceRefused(agenc_relay_storage::AllowancePhase::Preparation),
            "storage growth allowance refused the operation during preparation",
        ),
        (
            StorageError::UnboundedRegion(4_294_967_296),
            "database region size 4294967296 bytes cannot grow under the bounded allowance; \
             recreate the database with 67108864-byte regions",
        ),
    ];
    for (error, expected) in errors {
        assert_eq!(error.to_string(), expected);
    }
    // The allowance phase set is closed and fixed-label as well.
    let mut phases = agenc_relay_storage::AllowancePhase::ALL
        .iter()
        .map(|phase| phase.label())
        .collect::<Vec<_>>();
    assert_eq!(phases.len(), 4);
    phases.sort_unstable();
    phases.dedup();
    assert_eq!(phases.len(), 4);
    for phase in agenc_relay_storage::AllowancePhase::ALL {
        assert!(phase.label().bytes().all(|byte| byte.is_ascii_lowercase()));
        assert_eq!(
            StorageError::AllowanceRefused(phase).to_string(),
            format!("storage growth allowance refused the operation during {phase}")
        );
    }
    // The cause set is closed and fixed-label: one distinct lowercase label per
    // cause, rendered inside the same outer rejection, and every classified
    // errno lands in the set with a generic fallback for the rest.
    use agenc_relay_storage::FilesystemCause;
    let mut labels = FilesystemCause::ALL
        .iter()
        .map(|cause| cause.label())
        .collect::<Vec<_>>();
    assert_eq!(labels.len(), 7);
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), 7);
    for cause in FilesystemCause::ALL {
        assert!(
            cause
                .label()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        );
        assert_eq!(
            StorageError::FilesystemRejected(cause).to_string(),
            format!("filesystem policy rejected storage: {}", cause.label())
        );
    }
    for (raw, expected) in [
        (2, FilesystemCause::MissingState),
        (13, FilesystemCause::PermissionRejected),
        (28, FilesystemCause::InsufficientCapacity),
        (5, FilesystemCause::IoFailure),
        (17, FilesystemCause::UnsafePath),
        (40, FilesystemCause::UnsafePath),
        (4, FilesystemCause::Unknown),
    ] {
        assert_eq!(
            FilesystemCause::from_io(&std::io::Error::from_raw_os_error(raw)),
            expected,
            "errno {raw}"
        );
    }
    assert_eq!(
        FilesystemCause::from_io(&std::io::Error::other("no errno")),
        FilesystemCause::Unknown
    );
    // A cause never changes the outer outcome class or leaks text: the
    // rendered rejection for a path-bearing OS error is the fixed label only.
    let leaky = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "/var/lib/arcd/state/rollback.guard secret-canary",
    );
    let rendered = agenc_relay_storage::filesystem_rejected(leaky).to_string();
    assert_eq!(
        rendered,
        "filesystem policy rejected storage: permission_rejected"
    );
    assert!(!rendered.contains("canary") && !rendered.contains('/'));

    let crypto_conversions = [
        (
            CryptoError::AuthenticationFailed,
            StorageError::AuthenticationFailed,
        ),
        (CryptoError::LimitExceeded, StorageError::LimitExceeded),
        (CryptoError::Overflow, StorageError::Overflow),
        (
            CryptoError::AllocationFailed,
            StorageError::AllocationFailed,
        ),
        (CryptoError::EntropyUnavailable, StorageError::Unavailable),
        (CryptoError::InvalidEncoding, StorageError::InvalidEncoding),
    ];
    for (source, expected) in crypto_conversions {
        assert_eq!(StorageError::from(source), expected);
    }

    let case = StorageFaultCase {
        site: StorageFaultSite::Batch,
        boundary: StorageFaultBoundary::After,
    };
    assert!(StorageFaultInjector::new(case, 0).is_err());
    let operation_error = StorageFaultInjector::new(case, 1)?;
    assert_eq!(
        operation_error.run(StorageFaultSite::Batch, || Err::<(), _>(
            StorageError::Overflow
        )),
        Err(StorageError::Overflow)
    );
    assert_eq!(
        operation_error.verify_fired(),
        Err(StorageError::StaleState)
    );

    let disabled = StorageFaultInjector::disabled();
    assert!(!disabled.is_enabled());
    disabled.check(StorageFaultSite::Batch, StorageFaultBoundary::Before)?;
    assert_eq!(
        disabled.run(StorageFaultSite::Batch, || Ok::<_, StorageError>(17))?,
        17
    );
    disabled.verify_fired()?;
    assert_eq!(
        disabled.arm_after_current(1),
        Err(StorageError::InvalidEncoding)
    );

    let armed = StorageFaultInjector::new(case, u64::MAX)?;
    assert!(armed.is_enabled());
    assert_eq!(
        armed.arm_after_current(0),
        Err(StorageError::InvalidEncoding)
    );
    armed.arm_after_current(1)?;
    assert_eq!(
        armed.check(StorageFaultSite::Batch, StorageFaultBoundary::After),
        Err(StorageError::DatabaseRejected)
    );
    armed.verify_fired()?;
    assert_eq!(armed.arm_after_current(1), Err(StorageError::StaleState));
    assert_eq!(
        armed.check(StorageFaultSite::Batch, StorageFaultBoundary::After),
        Ok(())
    );
    Ok(())
}

#[test]
fn fault_campaign_classifies_real_durable_file_effects() -> Result<(), Box<dyn Error>> {
    for case in StorageFaultCase::all()? {
        let directory = TestDirectory::create()?;
        let path = directory.path().join("fault-boundary.bin");
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        let schedule = StorageFaultInjector::new(case, 1)?;
        let result = schedule.run(case.site, || {
            file.write_all(&(case.site as u16).to_be_bytes())
                .map_err(agenc_relay_storage::filesystem_rejected)?;
            file.sync_all()
                .map_err(agenc_relay_storage::filesystem_rejected)?;
            Ok(())
        });
        assert!(result.is_err());
        schedule.verify_fired()?;
        drop(file);
        let bytes = fs::read(path)?;
        match case.boundary {
            StorageFaultBoundary::Before => assert!(bytes.is_empty()),
            StorageFaultBoundary::After => {
                assert_eq!(bytes, (case.site as u16).to_be_bytes())
            }
        }
    }
    Ok(())
}

#[test]
fn real_storage_initialization_injects_every_durable_boundary() -> Result<(), Box<dyn Error>> {
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let directory = TestDirectory::create()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::WriterLock,
                boundary,
            },
            1,
        )?;
        assert!(StateDirectory::open_with_faults(directory.path(), faults.clone(),).is_err());
        faults.verify_fired()?;
    }

    for site in [
        StorageFaultSite::CapacityAdmission,
        StorageFaultSite::Allocation,
        StorageFaultSite::RecordWrite,
        StorageFaultSite::TransactionBegin,
        StorageFaultSite::TransactionFlush,
        StorageFaultSite::DatabaseSync,
        StorageFaultSite::NonceDraw,
        StorageFaultSite::GuardTemporaryCreate,
        StorageFaultSite::GuardWrite,
        StorageFaultSite::GuardFileSync,
        StorageFaultSite::GuardRename,
        StorageFaultSite::GuardDirectorySync,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let outcome = initialize_with_faults(faults.clone())?;
            assert!(
                !matches!(outcome, Ok(StorageInitializationOutcome::Complete { .. })),
                "fault {site:?} {boundary:?} reported certain completion"
            );
            faults.verify_fired()?;
        }
    }
    Ok(())
}

#[test]
fn every_commit_fault_reopens_to_exact_prior_or_successor_state() -> Result<(), Box<dyn Error>> {
    for site in [
        StorageFaultSite::CapacityAdmission,
        StorageFaultSite::Allocation,
        StorageFaultSite::RecordWrite,
        StorageFaultSite::TransactionBegin,
        StorageFaultSite::TransactionFlush,
        StorageFaultSite::DatabaseSync,
        StorageFaultSite::NonceDraw,
        StorageFaultSite::Batch,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = initialized_live_fixture()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let guard = fixture.directory.path().join("rollback.guard");
            let guard_of_start = fs::read(&guard)?;
            faults.arm_after_current(1)?;
            let outcome = owner
                .port()
                .try_commit(first_account_batch(
                    &fixture,
                    site == StorageFaultSite::Allocation,
                )?)?
                .wait()?;
            assert!(
                !matches!(outcome, CommitOutcome::Committed(_)),
                "fault {site:?} {boundary:?} reported certain success"
            );
            faults.verify_fired()?;
            owner.shutdown()?;
            // A storage that ends with a failure leaves the guard to the next start.
            if matches!(outcome, CommitOutcome::Indeterminate) {
                assert_eq!(fs::read(&guard)?, guard_of_start, "{site:?} {boundary:?}");
            }

            let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
                fixture.directory.path(),
            )?))?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(
                    TableId::Account,
                    StoredKey::new(account_key_bytes(2))?,
                ))?
                .wait()?;
            match result.storage_commit_sequence {
                0 => assert!(result.records.is_empty()),
                1 => assert_eq!(result.records.len(), 1),
                sequence => return Err(format!("unexpected recovered commit {sequence}").into()),
            }
            reopened.shutdown()?;
        }
    }
    Ok(())
}

/// A database whose disk has failed takes nothing more until it is opened again. Nobody would open
/// it again if the storage went on and refused every change.
#[test]
fn a_storage_ends_after_a_failure_of_its_disk() -> Result<(), Box<dyn Error>> {
    for site in [StorageFaultSite::RecordRead, StorageFaultSite::Allocation] {
        let fixture = initialized_live_fixture()?;
        let failure = StorageFaultCase {
            site,
            boundary: StorageFaultBoundary::Before,
        };
        let faults = StorageFaultInjector::new(failure, u64::MAX)?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        faults.arm_after_current(1)?;
        let batch = first_account_batch(&fixture, true)?;
        let outcome = owner.port().try_commit(batch)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Indeterminate), "{site:?}");
        faults.verify_fired()?;
        owner.shutdown()?;

        let state_directory = StateDirectory::open(fixture.directory.path())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        let batch = first_account_batch(&fixture, true)?;
        let outcome = owner.port().try_commit(batch)?.wait()?;
        assert!(matches!(outcome, CommitOutcome::Committed(_)), "{site:?}");
        owner.shutdown()?;
    }
    Ok(())
}

#[test]
fn every_checkpoint_fault_reopens_to_a_verified_commit_or_checkpoint() -> Result<(), Box<dyn Error>>
{
    for site in [
        StorageFaultSite::CheckpointScan,
        StorageFaultSite::CheckpointInstall,
        StorageFaultSite::CheckpointPrune,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let fixture = initialized_live_fixture()?;
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let outcome = owner
                .port()
                .try_commit(first_account_batch(&fixture, false)?)?
                .wait()?;
            assert!(matches!(outcome, CommitOutcome::Committed(_)));
            let outcome = owner.port().try_checkpoint()?.wait()?;
            faults.verify_fired()?;
            owner.shutdown()?;
            // Behind its transaction the checkpoint is stored, although nobody could say so.
            let commits = match (site, boundary) {
                (StorageFaultSite::CheckpointScan, _) | (_, StorageFaultBoundary::Before) => {
                    assert!(matches!(
                        outcome,
                        CheckpointOutcome::Rejected(StorageError::DatabaseRejected)
                    ));
                    1
                }
                (_, StorageFaultBoundary::After) => {
                    assert!(matches!(outcome, CheckpointOutcome::Indeterminate));
                    2
                }
            };

            let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
                fixture.directory.path(),
            )?))?;
            let result = reopened
                .port()
                .try_read(ReadPlan::exact(
                    TableId::Account,
                    StoredKey::new(account_key_bytes(2))?,
                ))?
                .wait()?;
            assert_eq!(result.storage_commit_sequence, commits);
            assert_eq!(result.records.len(), 1);
            reopened.shutdown()?;
        }
    }
    Ok(())
}

fn first_account_batch(
    fixture: &InitializedLiveFixture,
    force_allocation: bool,
) -> Result<agenc_relay_storage::StorageMutationBatch, StorageError> {
    // A live account body is bounded; the allocation probe uses a table whose rows take any body.
    let (table, body) = if force_allocation {
        (TableId::SpentInvite, vec![0; 8 * 1_024 * 1_024])
    } else {
        (
            TableId::Account,
            crate::domain_records::live_body(TableId::Account, 1)?,
        )
    };
    StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([239; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            advances_state: true,
        },
        fixture.accounting(),
        vec![RecordMutation::put(
            table,
            StoredKey::new(if force_allocation {
                vec![2; 16]
            } else {
                account_key_bytes(2)
            })?,
            1,
            None,
            PersistentRecordValue::new(table, 1, 1, 1, None, Vec::new(), body)?.encode()?,
        )?],
        Vec::new(),
    )
}

#[test]
fn real_startup_and_backup_inject_read_and_publication_boundaries() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::RecordRead,
                boundary,
            },
            1,
        )?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        assert!(StorageOwner::start(live_open_config(state_directory)).is_err());
        faults.verify_fired()?;
    }

    for site in [
        StorageFaultSite::BackupRecord,
        StorageFaultSite::BackupFileSync,
        StorageFaultSite::BackupRename,
        StorageFaultSite::BackupDirectorySync,
    ] {
        for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
            let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
            let state_directory =
                StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
            let owner = StorageOwner::start(live_open_config(state_directory))?;
            let backup_directory = TestDirectory::create()?;
            let backup_name = format!("backup-{}-{boundary:?}.agenc", site as u16);
            let completion = owner.port().try_backup(
                agenc_relay_storage::BackupDestination::new(backup_directory.path(), &backup_name)?,
                SigningKey::from_seed(&[209; 64]),
                1,
                [210; 16],
            )?;
            assert!(completion.wait().is_err());
            faults.verify_fired()?;
            // Whatever side of whichever boundary failed, the backup
            // directory holds neither the final name nor a temporary.
            assert_eq!(
                directory_names(backup_directory.path())?,
                Vec::<String>::new(),
                "{site:?} {boundary:?}"
            );
            // The same name publishes on the retry with the same producer,
            // and the artifact is the exact verified stream for that cut.
            let receipt = owner
                .port()
                .try_backup(
                    agenc_relay_storage::BackupDestination::new(
                        backup_directory.path(),
                        &backup_name,
                    )?,
                    SigningKey::from_seed(&[209; 64]),
                    1,
                    [211; 16],
                )?
                .wait()?;
            assert_eq!(
                directory_names(backup_directory.path())?,
                vec![backup_name.clone()],
                "{site:?} {boundary:?}"
            );
            let bytes = fs::read(backup_directory.path().join(&backup_name))?;
            assert_eq!(u64::try_from(bytes.len())?, receipt.stream_bytes);
            let verified = agenc_relay_storage::verify_backup(
                bytes.as_slice(),
                &StorageMasterKey::from_bytes([207; 32]),
                &RollbackGuardRootKey::from_bytes([208; 32]),
                &[trusted_signer(&SigningKey::from_seed(&[209; 64]))?],
                receipt.stream_bytes,
            )?;
            assert_eq!(verified.receipt, receipt);
            owner.shutdown()?;
        }
    }
    Ok(())
}

/// A failure immediately after the no-replace rename must not leave the final
/// name occupied by an unverified artifact, and the same-name retry must succeed.
#[test]
fn a_failed_backup_rename_frees_the_final_name_for_a_retry() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let faults = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::BackupRename,
            boundary: StorageFaultBoundary::After,
        },
        1,
    )?;
    let state = StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
    let owner = StorageOwner::start(live_open_config(state))?;
    let backups = TestDirectory::create()?;
    let name = "renamed-backup.agenc";
    let result = owner
        .port()
        .try_backup(
            agenc_relay_storage::BackupDestination::new(backups.path(), name)?,
            SigningKey::from_seed(&[209; 64]),
            1,
            [210; 16],
        )?
        .wait();
    assert!(result.is_err());
    faults.verify_fired()?;
    let final_exists = backups.path().join(name).exists();
    let retry = owner
        .port()
        .try_backup(
            agenc_relay_storage::BackupDestination::new(backups.path(), name)?,
            SigningKey::from_seed(&[209; 64]),
            1,
            [211; 16],
        )?
        .wait();
    eprintln!("result={result:?} final_exists={final_exists} retry={retry:?}");
    owner.shutdown()?;
    assert!(
        !final_exists,
        "undifferentiated failure occupied the final name"
    );
    assert!(retry.is_ok(), "failed publication blocked same-name retry");
    Ok(())
}

fn initialize_with_faults(
    faults: StorageFaultInjector,
) -> Result<Result<StorageInitializationOutcome, StorageError>, Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let network = NetworkId::from_bytes([201; 32]);
    let server = ServerId::from_bytes([202; 16]);
    let login_key = LoginIndexKey::from_bytes([203; 32]);
    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let initial = InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?;
    let state_directory = StateDirectory::open_with_faults(directory.path(), faults)?;
    Ok(initialize_storage(StorageInitializationConfig {
        state_directory,
        header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([204; 16]),
            DatabaseId::from_bytes([205; 16]),
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([206; 16]),
        )?,
        storage_master_key: StorageMasterKey::from_bytes([207; 32]),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes([208; 32]),
        initial_records: vec![initial],
        state_generation: 0,
        limits: test_limits(),
    }))
}
