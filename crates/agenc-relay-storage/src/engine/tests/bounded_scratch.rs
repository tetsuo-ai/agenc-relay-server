//! The checks for which a start needs room on the disk, and what happens if there is none.
#![forbid(unsafe_code)]

use super::*;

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

/// An error is no want of room, so the check is not put off.
#[test]
fn a_start_that_does_not_find_out_how_much_is_free_fails() -> Result<(), StorageError> {
    for occurrence in 1..=2_u64 {
        let case = StorageFaultCase {
            site: StorageFaultSite::CapacityAdmission,
            boundary: StorageFaultBoundary::Before,
        };
        let faults = StorageFaultInjector::new(case, u64::MAX)?;
        let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
        let path = fixture.path().to_path_buf();
        let engine = fixture.engine_mut()?;
        let batch = EngineFixture::advancing_batch(engine, 47)?;
        assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
        faults.arm_after_current(occurrence)?;
        assert_eq!(
            engine.startup_scan().map(|_recovered| ()),
            Err(StorageError::DatabaseRejected),
            "question {occurrence}"
        );
        faults.verify_fired()?;
        assert_eq!(scratch_entries(&path)?, Vec::<String>::new());
        engine.startup_scan()?;
        assert!(!engine.verification_is_deferred());
        assert_eq!(scratch_entries(&path)?, Vec::<String>::new());
    }
    Ok(())
}

/// Makes the reserve larger than any disk, and returns what it was.
fn exhaust_reserve(engine: &mut StorageEngine) -> u64 {
    let reserve = engine.limits.fixed_reserve_bytes;
    engine.limits.fixed_reserve_bytes = u64::MAX / 2;
    reserve
}

#[test]
fn a_start_without_room_for_its_checks_makes_up_for_them_before_the_first_change()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let path = fixture.path().to_path_buf();
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 51)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));

    let reserve = exhaust_reserve(engine);
    engine.startup_scan()?;
    assert!(engine.verification_is_deferred());
    assert_eq!(scratch_entries(&path)?, Vec::<String>::new());

    // Until there is room, everything can be read and nothing changed.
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

    engine.limits.fixed_reserve_bytes = reserve;
    let batch = EngineFixture::advancing_batch(engine, 52)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    assert!(!engine.verification_is_deferred());
    assert_eq!(scratch_entries(&path)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn if_a_check_fails_that_a_start_has_put_off_nothing_is_changed_any_more()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 53)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    let reserve = exhaust_reserve(engine);
    engine.startup_scan()?;
    assert!(engine.verification_is_deferred());

    // Another row under the same key, which no manifest names.
    let key = EngineFixture::account_key(53)?;
    let mut encoded = engine
        .store
        .read_record(TableId::Account, key.as_bytes())?
        .ok_or(StorageError::StaleState)?;
    let byte = encoded.get_mut(48).ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 0x5a;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::Account,
            key: key.as_bytes(),
            value: Some(&encoded),
        }],
    )?;
    let state_before = *engine.state_meta.tbs();

    engine.limits.fixed_reserve_bytes = reserve;
    let batch = EngineFixture::advancing_batch(engine, 54)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Indeterminate));
    assert_eq!(*engine.state_meta.tbs(), state_before);
    assert!(engine.verification_is_deferred());
    Ok(())
}

#[test]
fn a_checkpoint_does_not_cover_rows_that_have_not_been_checked() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = EngineFixture::advancing_batch(engine, 53)?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));
    let reserve = exhaust_reserve(engine);
    engine.startup_scan()?;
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
fn an_inspection_without_room_for_its_checks_is_refused() -> Result<(), StorageError> {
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
