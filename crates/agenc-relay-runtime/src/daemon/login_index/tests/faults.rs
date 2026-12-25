//! A disk that fails while a step is written, and a storage that does not close.

use agenc_relay_storage::StorageFaultSite::{
    self, LoginIndexRotationFinish, LoginIndexRotationStart,
};
use agenc_relay_storage::{StorageFaultBoundary, StorageFaultCase, StorageFaultInjector};

use super::*;

/// The second of a step. It is later than every login.
const LATER: u64 = 4_000_000_000;

/// The storage on a disk that fails when it next passes this place.
fn failing(
    config: &Config,
    site: StorageFaultSite,
    boundary: StorageFaultBoundary,
) -> TestResult<(LiveStorage, StorageFaultInjector)> {
    let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
    let live = Start::new(config)?.open_storage_with(&faults)?;
    faults.arm_after_current(1)?;
    Ok((live, faults))
}

/// Starts a rotation on a relay with one account while the disk fails. Returns what was stored
/// before, and what is stored if the start succeeds.
async fn fail_to_start(
    relay: &Relay,
    boundary: StorageFaultBoundary,
) -> TestResult<(LoginIndexRotationError, Stored, Stored)> {
    run(&relay.config()?, async |relay| {
        relay.create_account("alice").await
    })
    .await?;
    let config = relay.config()?;
    let key = new_key_id(&config);
    relay.new_login_index_key()?;
    let before = stored(relay)?;
    let keys = before.keys.start_rotation(key, 1)?;
    let (error, after) = fail(
        relay,
        &before,
        Some(key),
        keys,
        LoginIndexRotationStart,
        boundary,
    )?;
    Ok((error, before, after))
}

/// Ends a rotation on a relay without accounts while the disk fails.
fn fail_to_finish(
    relay: &Relay,
    boundary: StorageFaultBoundary,
) -> TestResult<(LoginIndexRotationError, Stored, Stored)> {
    execute_login_index_start(relay.config_file(), &relay.new_login_index_key()?)?;
    relay.name_both_keys()?;
    let before = stored(relay)?;
    let keys = before.keys.finish()?;
    let (error, after) = fail(
        relay,
        &before,
        None,
        keys,
        LoginIndexRotationFinish,
        boundary,
    )?;
    Ok((error, before, after))
}

fn fail(
    relay: &Relay,
    before: &Stored,
    new_key: Option<LoginIndexKeyId>,
    keys: LoginIndexKeyState,
    site: StorageFaultSite,
    boundary: StorageFaultBoundary,
) -> TestResult<(LoginIndexRotationError, Stored)> {
    let config = relay.config()?;
    let (live, faults) = failing(&config, site, boundary)?;
    let (_, event) = prepare(&live, &config, before.keys, keys, LATER)?;
    let error = rotate(&live, &config, new_key, LATER).err();
    faults.verify_fired()?;
    let _closed = live.owner.shutdown();
    let after = Stored {
        keys,
        entries: before.entries.clone(),
        state_generation: before.state_generation + 1,
        events: [before.events.as_slice(), &[*event.tbs()]].concat(),
    };
    Ok((error.ok_or("nothing failed")?, after))
}

#[tokio::test]
async fn a_start_that_fails_before_its_commit_changes_nothing() -> TestResult {
    let relay = Relay::new()?;
    let (error, before, _) = fail_to_start(&relay, StorageFaultBoundary::Before).await?;
    assert!(
        matches!(
            error,
            LoginIndexRotationError::Refused(DaemonError::Storage(_))
        ),
        "{error:?}"
    );
    assert_eq!(stored(&relay)?, before);
    Ok(())
}

#[tokio::test]
async fn a_start_that_fails_after_its_commit_may_be_written() -> TestResult {
    let relay = Relay::new()?;
    let (error, _, after) = fail_to_start(&relay, StorageFaultBoundary::After).await?;
    assert!(
        matches!(error, LoginIndexRotationError::Indeterminate),
        "{error:?}"
    );
    relay.name_both_keys()?;
    assert_eq!(stored(&relay)?, after);
    Ok(())
}

#[test]
fn a_finish_that_fails_before_its_commit_changes_nothing() -> TestResult {
    let relay = Relay::new()?;
    let (error, before, _) = fail_to_finish(&relay, StorageFaultBoundary::Before)?;
    assert!(
        matches!(
            error,
            LoginIndexRotationError::Refused(DaemonError::Storage(_))
        ),
        "{error:?}"
    );
    assert_eq!(stored(&relay)?, before);
    Ok(())
}

#[test]
fn a_finish_that_fails_after_its_commit_may_be_written() -> TestResult {
    let relay = Relay::new()?;
    let (error, _, after) = fail_to_finish(&relay, StorageFaultBoundary::After)?;
    assert!(
        matches!(error, LoginIndexRotationError::Indeterminate),
        "{error:?}"
    );
    relay.forget_the_old_key()?;
    assert_eq!(stored(&relay)?, after);
    Ok(())
}

#[test]
fn a_step_is_written_although_the_storage_does_not_close() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let key = new_key_id(&config);
    relay.new_login_index_key()?;
    let before = stored(&relay)?;
    let live = Start::new(&config)?.open_storage()?;
    let result = rotate(&live, &config, Some(key), LATER);
    drop(live);
    let result = conclude(result, Err(StorageError::Unavailable));
    assert!(matches!(
        result.err(),
        Some(LoginIndexRotationError::NotClosed(
            StorageError::Unavailable
        ))
    ));
    relay.name_both_keys()?;
    let after = stored(&relay)?;
    assert_eq!(after.keys, before.keys.start_rotation(key, 0)?);
    assert_eq!(after.events.len(), 1);
    Ok(())
}
