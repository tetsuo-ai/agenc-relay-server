//! What stops a step before it writes anything.

use agenc_relay_admin::AdminAuditPhase;

use super::*;

/// Does something that has to be refused, and returns why.
fn refusal(
    relay: &Relay,
    step: impl FnOnce(&Path) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError>,
) -> TestResult<LoginIndexRotationError> {
    let before = stored(relay)?;
    let result = step(relay.config_file());
    assert_eq!(stored(relay)?, before);
    result.err().ok_or_else(|| "it was not refused".into())
}

#[test]
fn a_rotation_starts_only_after_the_end_of_the_last_one() -> TestResult {
    let relay = Relay::new()?;
    execute_login_index_start(relay.config_file(), &relay.new_login_index_key()?)?;
    relay.name_both_keys()?;
    let third = relay.secret_file("login-index-g3.key", &[3; 32])?;
    let error = refusal(&relay, |config| execute_login_index_start(config, &third))?;
    assert!(
        matches!(error, LoginIndexRotationError::AlreadyStarted),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn only_a_started_rotation_can_be_finished() -> TestResult {
    let relay = Relay::new()?;
    let error = refusal(&relay, execute_login_index_finish)?;
    assert!(
        matches!(error, LoginIndexRotationError::NotStarted),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_command_without_an_outcome_stops_both_steps() -> TestResult {
    let relay = Relay::new()?;
    run(&relay.config()?, async |relay| {
        relay
            .record("REHASH :reload now", AdminAuditPhase::Intent)
            .await
    })
    .await?;
    let key = relay.new_login_index_key()?;
    let start = refusal(&relay, |config| execute_login_index_start(config, &key))?;
    let finish = refusal(&relay, execute_login_index_finish)?;
    for error in [start, finish] {
        assert!(
            matches!(error, LoginIndexRotationError::CommandPending),
            "{error:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_that_an_operator_stopped_can_rotate() -> TestResult {
    let relay = Relay::new()?;
    run(&relay.config()?, async |relay| {
        relay
            .record("DIE :maintenance", AdminAuditPhase::Intent)
            .await
    })
    .await?;
    execute_login_index_start(relay.config_file(), &relay.new_login_index_key()?)?;
    Ok(())
}

#[test]
fn a_step_is_refused_while_the_relay_runs() -> TestResult {
    let relay = Relay::new()?;
    let key = relay.new_login_index_key()?;
    let config = relay.config()?;
    let running = Start::new(&config)?.open_storage()?;
    let result = execute_login_index_start(relay.config_file(), &key);
    running.owner.shutdown()?;
    assert!(matches!(
        result.err(),
        Some(LoginIndexRotationError::Refused(DaemonError::Storage(_)))
    ));
    Ok(())
}

#[test]
fn an_edge_that_knows_no_coordinator_yet_cannot_rotate() -> TestResult {
    let edge = Relay::public()?.new_edge()?;
    let key = edge.new_login_index_key()?;
    let start = refusal(&edge, |config| execute_login_index_start(config, &key))?;
    let finish = refusal(&edge, execute_login_index_finish)?;
    for error in [start, finish] {
        assert!(
            matches!(
                error,
                LoginIndexRotationError::Refused(DaemonError::NoCoordinator)
            ),
            "{error:?}"
        );
    }
    Ok(())
}

#[test]
fn a_refusal_counts_more_than_a_storage_that_does_not_close() {
    let refused = Err(LoginIndexRotationError::AlreadyStarted);
    let error = conclude(refused, Err(StorageError::Unavailable)).err();
    assert!(
        matches!(error, Some(LoginIndexRotationError::AlreadyStarted)),
        "{error:?}"
    );
}

#[test]
fn each_refusal_says_what_can_be_done() {
    let closed = LoginIndexRotationError::NotClosed(StorageError::Unavailable);
    for (error, text) in [
        (
            LoginIndexRotationError::Refused(DaemonError::NoCoordinator),
            DaemonError::NoCoordinator.to_string(),
        ),
        (
            LoginIndexRotationError::AlreadyStarted,
            "the login index has two keys: finish the last rotation first".into(),
        ),
        (
            LoginIndexRotationError::NotStarted,
            "the login index has one key: there is no rotation to finish".into(),
        ),
        (
            LoginIndexRotationError::EntriesLeft(3),
            "3 entries of the login index still need the old key".into(),
        ),
        (
            LoginIndexRotationError::CommandPending,
            "the last command of an operator has no outcome yet: start the server once".into(),
        ),
        (
            LoginIndexRotationError::Indeterminate,
            "the storage failed during the commit: the change may have been written".into(),
        ),
        (
            closed,
            format!(
                "the change was written, but the storage did not close: {}",
                StorageError::Unavailable
            ),
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
