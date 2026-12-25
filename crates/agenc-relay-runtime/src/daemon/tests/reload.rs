//! A reload: what it reads again, what it refuses, and how a shutdown waits for it.
#![forbid(unsafe_code)]

use std::fs;
use std::future::ready;
use std::time::Duration;

use agenc_relay_config::SchemaKey;
use agenc_relay_storage::{
    MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, StorageError, StorageFaultInjector,
};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::log::event_names;
use super::relay::Start;
use super::*;
use crate::daemon::recovery::LiveStorage;
use crate::daemon::reload::{
    PendingReloadWork, map_reload_storage_error, reload_preparation_future,
};
use crate::runtime_config::{
    ConfigRevision, PreparedReload, ReloadOutcome, ReloadPrepareFailure, ReloadRejection,
    RuntimeConfigHandle,
};
use crate::sync::Arc;
use crate::test_support::observer;

/// What a reload needs of a relay that runs.
struct Running<'a> {
    relay: &'a Relay,
    storage: LiveStorage,
    config: RuntimeConfigHandle,
}

impl<'a> Running<'a> {
    fn start(relay: &'a Relay) -> TestResult<Self> {
        Self::with(relay, Start::new(&relay.config()?)?.open_storage()?)
    }

    fn with(relay: &'a Relay, storage: LiveStorage) -> TestResult<Self> {
        let config = Start::new(&relay.config()?)?.snapshot()?;
        Ok(Self {
            relay,
            storage,
            config: RuntimeConfigHandle::new(Arc::new(config)),
        })
    }

    async fn reload(&self) -> Result<PreparedReload, ReloadPrepareFailure> {
        reload_preparation_future(
            self.relay.config_file(),
            &self.config,
            &self.storage.owner.port(),
        )
        .await
    }

    /// Replaces a value and returns why the reload was refused.
    async fn refusal(&self, old: &str, new: &str) -> TestResult<ReloadPrepareFailure> {
        self.relay.edit(old, new)?;
        let refusal = self.reload().await.err().ok_or("not refused")?;
        self.relay.edit(new, old)?;
        Ok(refusal)
    }
}

const NAME: &str = r#"display_name = "Example""#;

#[tokio::test]
async fn a_reload_reads_the_configuration_again() -> TestResult {
    let relay = Relay::new()?;
    let running = Running::start(&relay)?;
    let unchanged = running.reload().await?;
    assert!(unchanged.is_noop());
    drop(unchanged);

    relay.edit(NAME, r#"display_name = "Elsewhere""#)?;
    let changed = running.reload().await?;
    assert!(!changed.is_noop());
    assert_eq!(changed.candidate().display_name(), "Elsewhere".into());
    // Preparing alone changes nothing.
    assert_eq!(running.config.load().display_name(), "Example".into());
    Ok(())
}

#[tokio::test]
async fn a_reload_waits_for_the_end_of_the_last_one() -> TestResult {
    let relay = Relay::new()?;
    let running = Running::start(&relay)?;
    let first = running.reload().await?;
    let second = running.reload().await;
    assert_eq!(second.err(), Some(ReloadPrepareFailure::Busy));
    drop(first);
    running.reload().await?;
    Ok(())
}

#[tokio::test]
async fn a_reload_says_that_a_value_or_a_secret_needs_a_restart() -> TestResult {
    let relay = Relay::new()?;
    let running = Running::start(&relay)?;
    for (old, new, setting) in [
        (
            "memory_budget_bytes = 6442450944",
            "memory_budget_bytes = 7516192768",
            SchemaKey::new("server", "memory_budget_bytes"),
        ),
        (
            "connect_timeout_seconds = 10",
            "connect_timeout_seconds = 9",
            SchemaKey::new("federation", "connect_timeout_seconds"),
        ),
        (
            "[limits]\n",
            "[limits]\nfederation_output_bytes = 8388608\n",
            SchemaKey::new("limits", "federation_output_bytes"),
        ),
    ] {
        assert_eq!(
            running.refusal(old, new).await?,
            ReloadPrepareFailure::RestartRequired(vec![setting])
        );
    }
    let key = relay.config()?.accounts.invitation_key_file;
    fs::write(key.ok_or("no key for invitations")?, [7; 32])?;
    assert_eq!(
        running.reload().await.err(),
        Some(ReloadPrepareFailure::RestartMaterialChanged)
    );
    Ok(())
}

#[tokio::test]
async fn the_mistakes_of_a_configuration_are_told() -> TestResult {
    let relay = Relay::new()?;
    let running = Running::start(&relay)?;
    let unknown_key =
        "server: there is a key here that arcd does not know; look for a spelling mistake";
    assert_eq!(
        running
            .refusal("memory_budget_bytes = 6442450944", "memory_bytes = 1")
            .await?,
        ReloadPrepareFailure::InvalidConfig {
            setting: Some(SchemaKey::new("server", "")),
            mistakes: vec![unknown_key.to_owned()],
        }
    );
    Ok(())
}

#[tokio::test]
async fn an_edge_cannot_go_on_without_a_coordinator() -> TestResult {
    let coordinator = Relay::public()?;
    let edge = coordinator.new_edge()?;
    let running = Running::start(&edge)?;
    let Some(ReloadPrepareFailure::InvalidConfig { setting, mistakes }) =
        running.reload().await.err()
    else {
        return Err("not refused for a mistake".into());
    };
    assert_eq!(setting, None);
    assert_eq!(mistakes, [DaemonError::NoCoordinator.to_string()]);
    Ok(())
}

#[tokio::test]
async fn a_reload_needs_room_on_the_disk_for_the_next_change() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let disk = StorageFaultInjector::disabled().with_capacity_headroom(1 << 40);
    let running = Running::with(&relay, Start::new(&config)?.open_storage_with(&disk)?)?;
    disk.set_capacity_headroom(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)?;
    running.reload().await?;
    disk.set_capacity_headroom(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH - 1)?;
    assert_eq!(
        running.reload().await.err(),
        Some(ReloadPrepareFailure::NoRoom)
    );
    // Room on the disk would not help here.
    relay.edit("history_enabled = false", "history_enabled = true")?;
    assert!(matches!(
        running.reload().await,
        Err(ReloadPrepareFailure::RestartRequired(_))
    ));
    // The storage writes a last time when it closes.
    disk.set_capacity_headroom(1 << 40)?;
    Ok(running.storage.owner.shutdown()?)
}

#[test]
fn a_failure_of_the_storage_is_no_fault_of_the_configuration() {
    for (error, failure) in [
        (StorageError::QueueFull, ReloadPrepareFailure::Busy),
        (StorageError::Unavailable, ReloadPrepareFailure::Unavailable),
        (StorageError::StaleState, ReloadPrepareFailure::Unavailable),
    ] {
        assert_eq!(map_reload_storage_error(error), failure);
    }
}

/// A shutdown that begins while the daemon carries out this reload.
fn activating(outcome: impl Future<Output = ReloadOutcome> + Send + 'static) -> PendingReloadWork {
    PendingReloadWork {
        preparation: None,
        observe_discarded_signal_preparation: false,
        activation: Some(Box::pin(outcome)),
    }
}

/// A shutdown that begins while the daemon prepares a reload that somebody asked for.
fn preparing(by_signal: bool) -> PendingReloadWork {
    PendingReloadWork {
        preparation: Some(Box::pin(ready(Err(ReloadPrepareFailure::NoRoom)))),
        observe_discarded_signal_preparation: by_signal,
        activation: None,
    }
}

#[tokio::test]
async fn a_shutdown_tells_whether_the_last_reload_took_effect() -> TestResult {
    let revision = ConfigRevision::INITIAL;
    for (outcome, event) in [
        (ReloadOutcome::Applied(revision), "reload_applied"),
        (ReloadOutcome::NoChange(revision), "reload_applied"),
        (
            ReloadOutcome::Rejected(ReloadRejection::Quiescing),
            "reload_rejected",
        ),
    ] {
        assert_eq!(told_by(activating(ready(outcome))).await?, [event]);
    }
    Ok(())
}

#[tokio::test]
async fn a_shutdown_gives_up_a_reload_that_is_not_prepared_yet() -> TestResult {
    assert_eq!(told_by(preparing(true)).await?, ["reload_rejected"]);
    // An operator who asked for it gets an answer of its own.
    assert_eq!(told_by(preparing(false)).await?, [""; 0]);
    Ok(())
}

#[tokio::test]
async fn a_reload_goes_on_when_a_phase_of_the_shutdown_runs_out_of_time() -> TestResult {
    let (answer, outcome) = oneshot::channel();
    let mut pending = activating(async { outcome.await.expect("an outcome") });
    let (observer, observed) = observer();
    let first_phase = timeout(Duration::ZERO, pending.finish(&observer)).await;
    assert!(first_phase.is_err());
    let applied = ReloadOutcome::Applied(ConfigRevision::INITIAL);
    answer.send(applied).map_err(|_| "nobody waits")?;
    for _ in 0..2 {
        pending.finish(&observer).await;
    }
    drop(observer);
    assert_eq!(event_names(&observed.log().await)?, ["reload_applied"]);
    Ok(())
}

/// The events that the end of this reload leaves in the log.
pub(super) async fn told_by(mut pending: PendingReloadWork) -> TestResult<Vec<String>> {
    let (observer, observed) = observer();
    pending.finish(&observer).await;
    drop(observer);
    event_names(&observed.log().await)
}
