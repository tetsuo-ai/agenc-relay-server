//! Recovery and reference scratch is admitted and bounded, a refused admission is a determinate
//! rejection that leaves the owner usable, and startup proves the recovered state within the same
//! bound from either directory authority.
#![forbid(unsafe_code)]

use super::*;
use crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
use crate::scratch::SCRATCH_SLICE_BYTES;
use crate::scratch::ScratchAdmission as _;

const SCRATCH_PREFIX: &str = ".agenc-recovery-scratch-v1-";

fn scratch_entries(path: &Path) -> Result<Vec<String>, StorageError> {
    let mut names = std::fs::read_dir(path)
        .map_err(crate::filesystem_rejected)?
        .map(|entry| {
            entry
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .map_err(crate::filesystem_rejected)
        })
        .collect::<Result<Vec<_>, _>>()?;
    names.retain(|name| name.starts_with(SCRATCH_PREFIX));
    names.sort();
    Ok(names)
}

fn capacity_admission_faults() -> Result<StorageFaultInjector, StorageError> {
    StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::CapacityAdmission,
            boundary: StorageFaultBoundary::Before,
        },
        u64::MAX,
    )
}

/// Every scratch is bounded by `G`, admitted transaction by transaction, and its peak stays an
/// order of magnitude inside the allowance; the resident buffer never exceeds one byte budget
/// plus the row that crossed it.
fn assert_bounded(usage: ScratchUsage) -> Result<(), StorageError> {
    assert!(usage.transactions >= 2, "{usage:?}");
    assert!(usage.reclamations >= usage.transactions, "{usage:?}");
    assert_eq!(
        usage.allowance_bytes,
        MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH
    );
    assert_eq!(usage.cache_bytes, 8 * 1_048_576);
    assert!(usage.creation_bytes > 0, "{usage:?}");
    assert!(usage.peak_file_bytes >= usage.creation_bytes, "{usage:?}");
    assert!(usage.peak_transaction_bytes > 0, "{usage:?}");
    assert!(
        usage.peak_transaction_bytes <= MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH / 8,
        "{usage:?}"
    );
    assert!(
        usage.charged_bytes >= usage.peak_transaction_bytes,
        "{usage:?}"
    );
    let buffer_ceiling = u64::try_from(SCRATCH_SLICE_BYTES)
        .map_err(|_| StorageError::Overflow)?
        .checked_add(
            u64::try_from(crate::MAX_STORED_KEY_BYTES).map_err(|_| StorageError::Overflow)?,
        )
        .and_then(|bytes| bytes.checked_add(4_096))
        .ok_or(StorageError::Overflow)?;
    assert!(usage.peak_buffer_bytes > 0, "{usage:?}");
    assert!(usage.peak_buffer_bytes <= buffer_ceiling, "{usage:?}");
    Ok(())
}

#[test]
fn startup_reconstruction_is_admitted_bounded_and_metered_by_both_authorities()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    for byte in [44, 45, 46] {
        let batch = EngineFixture::advancing_batch(engine, byte)?;
        assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    }
    let recovered = engine.startup_scan()?;
    let verification = recovered.verification_scratch();
    let references = recovered.reference_scratch();
    assert_bounded(verification)?;
    assert_bounded(references)?;
    // The creation, one slice of rows and one slice of undone manifests.
    assert_eq!(verification.transactions, 3, "{verification:?}");
    assert_eq!(scratch_entries(&path)?, Vec::<String>::new());

    drop(fixture.engine.take());
    std::fs::remove_file(path.join("writer.lock")).map_err(crate::filesystem_rejected)?;
    let before = directory_fingerprint(&path)?;
    let inspected = StorageEngine::open_inspection(inspection_config(&path)?)?.startup_scan()?;
    assert_recovered_durable_facts_match(inspected, recovered);
    assert_bounded(inspected.verification_scratch())?;
    assert_bounded(inspected.reference_scratch())?;
    assert_eq!(
        inspected.verification_scratch().transactions,
        verification.transactions
    );
    // The anonymous scratch of an inspection never appears in the directory.
    assert_eq!(directory_fingerprint(&path)?, before);
    Ok(())
}

#[test]
fn a_refused_startup_scratch_admission_fails_closed_and_leaves_no_entry() -> Result<(), StorageError>
{
    for occurrence in 1..=2_u64 {
        let faults = capacity_admission_faults()?;
        let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
        let path = fixture.path().to_path_buf();
        let engine = fixture.engine_mut()?;
        let batch = EngineFixture::advancing_batch(engine, 47)?;
        assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
        faults.arm_after_current(occurrence)?;
        assert_eq!(
            engine.startup_scan().map(|_recovered| ()),
            Err(StorageError::DatabaseRejected),
            "admission {occurrence}"
        );
        faults.verify_fired()?;
        assert_eq!(scratch_entries(&path)?, Vec::<String>::new());
        // With the sample admitted again the same startup verifies from a fresh scratch.
        let recovered = engine.startup_scan()?;
        assert_bounded(recovered.verification_scratch())?;
        assert_bounded(recovered.reference_scratch())?;
        assert_eq!(scratch_entries(&path)?, Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn the_scratch_gate_admits_at_exactly_the_reserve_plus_the_allowance() -> Result<(), StorageError> {
    // The capacity sample is injected: available bytes are the reserve plus the headroom,
    // so the one-byte boundary does not depend on what else writes to this filesystem.
    let faults = StorageFaultInjector::disabled().with_capacity_headroom(1 << 40);
    let fixture = EngineFixture::create_with_faults(faults.clone())?;
    let engine = fixture.engine()?;
    let allowance = AllocationAllowance::new(1_048_576);
    for (headroom, admitted) in [
        (allowance.bytes() - 1, false),
        (allowance.bytes(), true),
        (allowance.bytes() + 1, true),
    ] {
        faults.set_capacity_headroom(headroom)?;
        let gate = ScratchGate {
            directory: &engine.state_directory,
            fixed_reserve_bytes: engine.limits.fixed_reserve_bytes,
            reserve_percent: engine.limits.reserve_percent,
        };
        let result = gate.admit_scratch(allowance);
        if admitted {
            assert_eq!(result, Ok(()), "headroom {headroom}");
        } else {
            assert_eq!(
                result,
                Err(StorageError::FilesystemRejected(
                    crate::FilesystemCause::InsufficientCapacity
                )),
                "headroom {headroom}"
            );
        }
    }
    Ok(())
}

/// Raises the reserve past anything the filesystem holds, which is what a disk below
/// `R(F) + G` looks like to the gate, and returns the reserve to restore.
fn exhaust_reserve(engine: &mut StorageEngine) -> u64 {
    let reserve = engine.limits.fixed_reserve_bytes;
    engine.limits.fixed_reserve_bytes = u64::MAX / 2;
    reserve
}

#[test]
fn an_unadmitted_startup_scratch_opens_with_writes_refused_and_verifies_before_the_first_write()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 51)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));

    // Below the reserve the writer still opens: the chain and the domain scan ran, the scratch
    // half is owed, and no scratch entry was left.
    let reserve = exhaust_reserve(engine);
    let recovered = engine.startup_scan()?;
    assert!(engine.verification_is_deferred());
    assert_eq!(recovered.verification_scratch(), ScratchUsage::default());
    assert_eq!(recovered.reference_scratch(), ScratchUsage::default());
    assert_eq!(scratch_entries(&path)?, Vec::<String>::new());

    // Reads are served; every durable write is refused with the capacity cause, determinately,
    // and the verification stays owed.
    let plan = ReadPlan::exact(TableId::Account, EngineFixture::account_key(51)?);
    assert_eq!(engine.read(&plan)?.records.len(), 1);
    let batch = EngineFixture::advancing_batch(engine, 52)?;
    assert!(matches!(
        engine.commit(batch),
        CommitOutcome::Rejected(StorageError::FilesystemRejected(
            crate::FilesystemCause::InsufficientCapacity
        ))
    ));
    assert!(matches!(
        run_checkpoint(engine),
        CheckpointOutcome::Rejected(StorageError::FilesystemRejected(
            crate::FilesystemCause::InsufficientCapacity
        ))
    ));
    assert!(engine.verification_is_deferred());

    // Space returns: the first write runs the owed verification, then commits.
    engine.limits.fixed_reserve_bytes = reserve;
    let batch = EngineFixture::advancing_batch(engine, 52)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    assert!(!engine.verification_is_deferred());
    assert_bounded(engine.startup_scan()?.verification_scratch())?;
    Ok(())
}

#[test]
fn a_deferred_verification_that_fails_closes_the_owner_before_the_write() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 53)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    let reserve = exhaust_reserve(engine);
    let _recovered = engine.startup_scan()?;
    assert!(engine.verification_is_deferred());

    // A record substituted while the verification was owed: same key, an envelope that still
    // decodes, a different identifier, no manifest.
    let key = EngineFixture::account_key(53)?;
    let mut encoded = engine
        .store
        .read_record(TableId::Account, key.as_bytes())?
        .ok_or(StorageError::StaleState)?;
    let byte = encoded.get_mut(48).ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 0x5a;
    let reservation = engine.reservation.encode()?;
    engine
        .store
        .commit_records(
            &[RedbWrite {
                table: TableId::Account,
                key: key.as_bytes(),
                value: Some(&encoded),
            }],
            &reservation,
            full_allowance(),
        )
        .map_err(|_| StorageError::DatabaseRejected)?;
    let state_before = *engine.state_meta.tbs();

    // With space back, the first write runs the owed verification, which fails: nothing is
    // written on the unverified state and the owner takes the fatal exit.
    engine.limits.fixed_reserve_bytes = reserve;
    let batch = EngineFixture::advancing_batch(engine, 54)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Indeterminate));
    assert_eq!(*engine.state_meta.tbs(), state_before);
    assert!(engine.verification_is_deferred());
    Ok(())
}

#[test]
fn a_checkpoint_does_not_cover_rows_whose_verification_is_owed() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 53)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    let reserve = exhaust_reserve(engine);
    let _recovered = engine.startup_scan()?;
    assert!(engine.verification_is_deferred());

    // Another version of the row that is as authentic and as long. Only the manifests, which the
    // checkpoint would replace, say that it is not the last one.
    let key = EngineFixture::account_key(53)?;
    let sealed =
        engine
            .seal_context()?
            .seal(TableId::Account, 1, [31; 24], &key, &account_plaintext(1)?)?;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::Account,
            key: key.as_bytes(),
            value: Some(&sealed.encode()?),
        }],
    )?;
    let state_before = *engine.state_meta.tbs();

    engine.limits.fixed_reserve_bytes = reserve;
    assert!(matches!(
        run_checkpoint(engine),
        CheckpointOutcome::Indeterminate
    ));
    assert_eq!(*engine.state_meta.tbs(), state_before);
    assert!(engine.verification_is_deferred());
    Ok(())
}

#[test]
fn an_inspection_never_defers_its_verification() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    drop(fixture.engine.take());
    std::fs::remove_file(path.join("writer.lock")).map_err(crate::filesystem_rejected)?;
    let mut inspected = StorageEngine::open_inspection(inspection_config(&path)?)?;
    let _reserve = exhaust_reserve(&mut inspected);
    assert_eq!(
        inspected.startup_scan().map(|_recovered| ()),
        Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::InsufficientCapacity
        ))
    );
    assert!(!inspected.verification_is_deferred());
    Ok(())
}
