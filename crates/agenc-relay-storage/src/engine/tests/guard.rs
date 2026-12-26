//! When the rollback guard is replaced, and next to which guard a database is opened.
#![forbid(unsafe_code)]

use agenc_relay_crypto::{StorageIntegrityContext, derive_storage_integrity_keys};

use super::*;
use crate::disk_log::{DiskEvent, DiskLog};
use crate::{FilesystemCause, RollbackGuard, RollbackGuardTbs};

const GUARD_SITES: [StorageFaultSite; 5] = [
    StorageFaultSite::GuardTemporaryCreate,
    StorageFaultSite::GuardWrite,
    StorageFaultSite::GuardFileSync,
    StorageFaultSite::GuardRename,
    StorageFaultSite::GuardDirectorySync,
];

/// The commits and the reserved nonces at one step of a database.
type StepNumbers = (u64, u64);

fn guard_root() -> RollbackGuardRootKey {
    RollbackGuardRootKey::from_bytes([28; 32])
}

fn guard_path(fixture: &EngineFixture) -> PathBuf {
    fixture.path.join("rollback.guard")
}

fn read_guard(fixture: &EngineFixture) -> Result<RollbackGuardTbs, StorageError> {
    let guard = std::fs::read(guard_path(fixture)).map_err(crate::filesystem_rejected)?;
    Ok(*RollbackGuard::decode_with_root(&guard, &guard_root())?.tbs())
}

fn write_guard(fixture: &EngineFixture, guard: &[u8]) -> Result<(), StorageError> {
    std::fs::write(guard_path(fixture), guard).map_err(crate::filesystem_rejected)
}

fn named_step(fixture: &EngineFixture) -> Result<StepNumbers, StorageError> {
    let guard = read_guard(fixture)?;
    Ok((guard.storage_commit_sequence, guard.nonces_reserved))
}

fn reached_step(fixture: &EngineFixture) -> Result<StepNumbers, StorageError> {
    let step = fixture.engine()?.reservation.tbs();
    Ok((step.storage_commit_sequence, step.nonces_reserved))
}

#[test]
fn every_64th_step_replaces_the_guard() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let mut named = named_step(&fixture)?;
    // The first batch takes two steps, because it also reserves nonces.
    for batch in 1..=150 {
        commit_advancing(fixture.engine_mut()?, batch)?;
        if [63, 127].contains(&batch) {
            named = reached_step(&fixture)?;
        }
        assert_eq!(named_step(&fixture)?, named, "after batch {batch}");
    }
    Ok(())
}

#[test]
fn an_ordinary_stop_and_every_start_make_the_guard_name_the_last_step() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    for (batch, is_ordinary) in [(1, true), (2, false), (3, true)] {
        commit_advancing(fixture.engine_mut()?, batch)?;
        let reached = reached_step(&fixture)?;
        fixture.engine_mut()?.close_bounded(is_ordinary);
        assert_eq!(named_step(&fixture)? == reached, is_ordinary);
        fixture.reopen()?;
        assert_eq!(named_step(&fixture)?, reached);
    }
    Ok(())
}

#[test]
fn a_stop_that_cannot_replace_the_guard_leaves_it_to_the_next_start() -> Result<(), StorageError> {
    let case = StorageFaultCase {
        site: StorageFaultSite::GuardTemporaryCreate,
        boundary: StorageFaultBoundary::Before,
    };
    let faults = StorageFaultInjector::new(case, 1)?;
    let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
    let created = named_step(&fixture)?;
    commit_advancing(fixture.engine_mut()?, 1)?;
    let reached = reached_step(&fixture)?;
    fixture.engine_mut()?.close_bounded(true);
    faults.verify_fired()?;
    assert_eq!(named_step(&fixture)?, created);
    fixture.reopen()?;
    assert!(!fixture.engine()?.startup_scan()?.database_repaired());
    assert_eq!(named_step(&fixture)?, reached);
    Ok(())
}

#[test]
fn a_start_that_cannot_replace_the_guard_fails() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    commit_advancing(fixture.engine_mut()?, 1)?;
    fixture.engine_mut()?.close_bounded(false);
    drop(fixture.engine.take());
    let older = std::fs::read(guard_path(&fixture)).map_err(crate::filesystem_rejected)?;
    let cases = StorageFaultCase::all()?.into_iter();
    for case in cases.filter(|case| GUARD_SITES.contains(&case.site)) {
        write_guard(&fixture, &older)?;
        let faults = StorageFaultInjector::new(case, 1)?;
        let started = open_fixture_engine(&fixture.path, faults.clone());
        assert!(started.is_err(), "{case:?}");
        faults.verify_fired()?;
    }
    Ok(())
}

#[test]
fn a_guard_that_names_the_last_step_stays_where_it_is() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    fixture.engine_mut()?.close_bounded(true);
    drop(fixture.engine.take());
    let log = DiskLog::new(&fixture.path);
    let faults = StorageFaultInjector::recording(log.clone());
    open_fixture_engine(&fixture.path, faults)?.close_bounded(true);
    let is_replacement = |event: &DiskEvent| matches!(event, DiskEvent::ReplaceGuard(_));
    assert!(!log.take().iter().any(is_replacement));
    Ok(())
}

/// If only the guard of a step is not replaced, then the step is there after a restart.
#[test]
fn a_step_is_on_the_disk_before_its_guard() -> Result<(), StorageError> {
    type Step = fn(&mut StorageEngine) -> bool;
    let reservation: Step = |engine| {
        let mut allowance = engine.operation_allowance().unwrap();
        let reserved = engine.reserve_nonces(0, &mut allowance);
        matches!(reserved, Err(EngineCommitFailure::Indeterminate))
    };
    let commit: Step = |engine| {
        let batch = advancing_batch(engine, 2).unwrap();
        matches!(engine.commit(batch), CommitOutcome::Indeterminate)
    };
    let checkpoint: Step =
        |engine| matches!(run_checkpoint(engine), CheckpointOutcome::Indeterminate);
    for case in StorageFaultCase::all()? {
        if !GUARD_SITES.contains(&case.site) {
            continue;
        }
        for (is_uncertain, commits, nonces) in [
            (reservation, 0, NONCE_BLOCK),
            (commit, 1, 0),
            (checkpoint, 1, 0),
        ] {
            let faults = StorageFaultInjector::new(case, u64::MAX)?;
            let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
            commit_advancing(fixture.engine_mut()?, 1)?;
            let before = reached_step(&fixture)?;
            let engine = fixture.engine_mut()?;
            engine.steps_since_guard = STEPS_PER_GUARD - 1;
            faults.arm_after_current(1)?;
            assert!(is_uncertain(engine), "{case:?}");
            faults.verify_fired()?;
            fixture.reopen()?;
            let after = (before.0 + commits, before.1 + nonces);
            assert_eq!(reached_step(&fixture)?, after, "{case:?}");
            assert_eq!(named_step(&fixture)?, after, "{case:?}");
        }
    }
    Ok(())
}

#[test]
fn a_start_refuses_a_damaged_a_missing_and_a_foreign_guard() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    drop(fixture.engine.take());
    let right = std::fs::read(guard_path(&fixture)).map_err(crate::filesystem_rejected)?;
    for place in 0..right.len() {
        let mut damaged = right.clone();
        damaged[place] ^= 1 << (place % 8);
        write_guard(&fixture, &damaged)?;
        assert!(fixture.reopen().is_err(), "byte {place}");
        write_guard(&fixture, &right[..place])?;
        assert_eq!(fixture.reopen(), Err(StorageError::InvalidEncoding));
    }

    let foreign = RollbackGuardTbs {
        database_instance_id: DatabaseId::from_bytes([99; 16]),
        ..*RollbackGuard::decode_with_root(&right, &guard_root())?.tbs()
    };
    let context = StorageIntegrityContext::new(
        foreign.network_id,
        foreign.server_id,
        foreign.database_instance_id,
    );
    let keys = derive_storage_integrity_keys(&guard_root(), context)?;
    let foreign = RollbackGuard::authenticate(foreign, &keys)?.encode()?;
    write_guard(&fixture, &foreign)?;
    assert_eq!(fixture.reopen(), Err(StorageError::AuthenticationFailed));

    std::fs::remove_file(guard_path(&fixture)).map_err(crate::filesystem_rejected)?;
    let missing = StorageError::FilesystemRejected(FilesystemCause::MissingState);
    assert_eq!(fixture.reopen(), Err(missing));
    write_guard(&fixture, &right)?;
    std::fs::set_permissions(
        guard_path(&fixture),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .map_err(crate::filesystem_rejected)?;
    fixture.reopen()
}
