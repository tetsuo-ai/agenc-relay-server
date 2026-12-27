//! The limits of a database.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn the_cache_is_not_empty_and_the_reserve_stays_in_its_range() {
    let fixed = |bytes| StorageEngineLimits {
        fixed_reserve_bytes: bytes,
        ..engine_limits()
    };
    let percent = |percent| StorageEngineLimits {
        reserve_percent: percent,
        ..engine_limits()
    };
    let no_cache = StorageEngineLimits {
        redb_cache_bytes: 0,
        ..engine_limits()
    };
    let larger_than_a_backup = StorageEngineLimits {
        database_max_bytes: engine_limits().backup_max_bytes + 1,
        ..engine_limits()
    };
    for limits in [
        engine_limits(),
        fixed(MIN_FIXED_RESERVE_BYTES),
        fixed(MAX_STORAGE_BYTES),
        percent(1),
        percent(25),
    ] {
        assert_eq!(limits.validate(), Ok(limits));
    }
    for limits in [
        no_cache,
        larger_than_a_backup,
        fixed(MIN_FIXED_RESERVE_BYTES - 1),
        fixed(MAX_STORAGE_BYTES + 1),
        percent(0),
        percent(26),
    ] {
        assert_eq!(limits.validate(), Err(StorageError::LimitExceeded));
    }
}

#[test]
fn a_database_fits_into_a_backup_and_both_stay_in_their_range() {
    let (small, large) = (MIN_STORAGE_BYTES, MAX_STORAGE_BYTES);
    let (few, many) = (MIN_CHECKPOINT_MANIFESTS, MAX_RETAINED_MANIFESTS);
    for (database, backup, manifests) in [
        (small, small, few),
        (large, large, many),
        (small, large, few),
    ] {
        assert!(StorageRuntimeLimits::new(database, backup, manifests).is_ok());
    }
    for (database, backup, manifests) in [
        (small - 1, small, few),
        (small - 1, small - 1, few),
        (large, large + 1, few),
        (large + 1, large + 1, few),
        (small + 1, small, few),
        (small, small, few - 1),
        (small, small, many + 1),
    ] {
        assert_eq!(
            StorageRuntimeLimits::new(database, backup, manifests),
            Err(StorageError::LimitExceeded)
        );
    }
}

#[test]
fn a_backup_keeps_the_limits_that_it_started_with() -> Result<(), StorageError> {
    let initial = StorageRuntimeLimits::new(
        MIN_STORAGE_BYTES * 2,
        MIN_STORAGE_BYTES * 3,
        MIN_CHECKPOINT_MANIFESTS + 1,
    )?;
    let replacement = StorageRuntimeLimits::new(
        MIN_STORAGE_BYTES,
        MIN_STORAGE_BYTES,
        MIN_CHECKPOINT_MANIFESTS,
    )?;
    let mut fixture = EngineFixture::create()?;
    let backup_directory = fixture.path().join("live-limit-backups");
    std::fs::create_dir(&backup_directory).map_err(crate::filesystem_rejected)?;
    std::fs::set_permissions(
        &backup_directory,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .map_err(crate::filesystem_rejected)?;
    let engine = fixture.engine_mut()?;
    let control = engine.control();
    control.set_limits(initial);
    engine.refresh_limits();
    assert_eq!(
        engine.limits.database_max_bytes,
        initial.database_max_bytes()
    );

    engine.start_backup(
        BackupDestination::new(&backup_directory, "frozen.backup")?,
        SigningKey::from_seed(&[91; 64]),
        1,
        [92; 16],
    )?;
    control.set_limits(replacement);
    engine.refresh_limits();
    assert_eq!(
        engine.limits.database_max_bytes,
        replacement.database_max_bytes()
    );
    assert_eq!(
        engine
            .backup_job
            .as_ref()
            .ok_or(StorageError::StaleState)?
            .maximum_bytes(),
        initial.backup_max_bytes()
    );
    Ok(())
}

#[test]
fn a_batch_is_refused_if_the_manifests_are_too_many_or_too_long() -> Result<(), StorageError> {
    for use_bytes in [false, true] {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let batch = mutation_batch(current_head(engine), engine.accounting())?;
        if use_bytes {
            engine.retained_manifest_bytes = MAX_RETAINED_MANIFEST_BYTES;
        } else {
            engine.retained_manifest_count = MAX_RETAINED_MANIFESTS;
        }
        assert!(matches!(
            engine.commit(batch),
            CommitOutcome::Rejected(StorageError::LimitExceeded)
        ));
    }
    Ok(())
}
