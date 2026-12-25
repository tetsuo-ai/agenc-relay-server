//! Reads the configuration again while the daemon runs.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use agenc_relay_config::{SecretSet, ValidationDepth, load_config};
use agenc_relay_storage::{
    MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, StorageError, StoragePort, StorageStatistics,
};

use super::DaemonError;
use super::prepare::{require_coordinator, runtime_parts};
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::ReloadRefusalReason;
use crate::offline::report_lines;
use crate::runtime_config::{
    PreparedReload, ReloadOutcome, ReloadPort, ReloadPrepareFailure, RuntimeConfigHandle,
};

pub(super) type ReloadPreparationFuture =
    Pin<Box<dyn Future<Output = Result<PreparedReload, ReloadPrepareFailure>> + Send + 'static>>;
pub(super) type ReloadActivationFuture =
    Pin<Box<dyn Future<Output = ReloadOutcome> + Send + 'static>>;

/// The reload that was under way when the shutdown began.
pub(super) struct PendingReloadWork {
    pub(super) preparation: Option<ReloadPreparationFuture>,
    pub(super) observe_discarded_signal_preparation: bool,
    pub(super) activation: Option<ReloadActivationFuture>,
}

impl PendingReloadWork {
    /// Waits for it and records what became of it.
    pub(super) async fn finish(&mut self, observer: &RuntimeObserver) {
        if let Some(preparation) = self.preparation.as_mut() {
            let _discarded = preparation.as_mut().await;
            self.preparation = None;
            if self.observe_discarded_signal_preparation {
                observer.reload_refused(ReloadRefusalReason::Busy, None);
            }
            self.observe_discarded_signal_preparation = false;
        }
        if let Some(activation) = self.activation.as_mut() {
            observe_activation(observer, activation.as_mut().await);
            self.activation = None;
        }
    }
}

/// Records how the reload of a signal ended.
pub(super) fn observe_activation(observer: &RuntimeObserver, outcome: ReloadOutcome) {
    match outcome {
        ReloadOutcome::Applied(_) | ReloadOutcome::NoChange(_) => observer.reload_applied(),
        ReloadOutcome::Rejected(rejection) => observer.reload_refused(rejection.reason(), None),
    }
}

pub(super) fn reload_preparation_future(
    config_path: &Path,
    runtime_config: &RuntimeConfigHandle,
    storage: &StoragePort,
) -> ReloadPreparationFuture {
    Box::pin(prepare_reload(
        config_path.to_path_buf(),
        runtime_config.clone(),
        storage.clone(),
    ))
}

pub(super) fn reload_activation_future(
    reload: &ReloadPort,
    prepared: PreparedReload,
) -> ReloadActivationFuture {
    let reload = reload.clone();
    Box::pin(async move { reload.activate_signal(prepared).await })
}

/// Reads the configuration again and prepares it, without changing anything that runs.
async fn prepare_reload(
    config_path: PathBuf,
    runtime_config: RuntimeConfigHandle,
    storage: StoragePort,
) -> Result<PreparedReload, ReloadPrepareFailure> {
    let lease = runtime_config.begin_reload()?;
    let active = runtime_config.load();
    let candidate = tokio::task::spawn_blocking(move || {
        let candidate = load_config(&config_path, ValidationDepth::Host)?;
        require_coordinator(&candidate)?;
        let secrets = SecretSet::load(&candidate)?;
        let (parts, _listeners) = runtime_parts(&candidate, &secrets)?;
        Ok::<_, DaemonError>((candidate, parts))
    })
    .await;
    let candidate = candidate.map_err(|_| ReloadPrepareFailure::Unavailable)?;
    let (candidate, parts) = candidate.map_err(|error| invalid_config(&error))?;
    // What only a restart can change is refused first, because the operator has to know that.
    let mut prepared = PreparedReload::new(&active, candidate, parts)?;
    prepared.attach_lease(lease);
    let statistics = reload_storage_statistics(&storage).await?;
    validate_reload_storage(statistics)?;
    Ok(prepared)
}

/// What an operator gets to know about the mistakes.
fn invalid_config(error: &DaemonError) -> ReloadPrepareFailure {
    let (setting, mistakes) = match error {
        DaemonError::Configuration(report) => {
            let first = report.issues().first().map(|issue| issue.key);
            (first, report_lines(report))
        }
        other => (None, vec![other.to_string()]),
    };
    ReloadPrepareFailure::InvalidConfig { setting, mistakes }
}

async fn reload_storage_statistics(
    storage: &StoragePort,
) -> Result<StorageStatistics, ReloadPrepareFailure> {
    let completion = storage.try_statistics().map_err(map_reload_storage_error)?;
    tokio::task::spawn_blocking(move || completion.wait())
        .await
        .map_err(|_| ReloadPrepareFailure::Unavailable)?
        .map_err(map_reload_storage_error)
}

/// Checks that the disk has room for the next transaction, or the reload could not be recorded.
/// Whether the new limits are below what is stored is up to the storage, when they take effect.
fn validate_reload_storage(statistics: StorageStatistics) -> Result<(), ReloadPrepareFailure> {
    let required_available = statistics
        .filesystem_reserve_bytes()
        .saturating_add(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH);
    if statistics.filesystem_available_bytes() < required_available {
        return Err(ReloadPrepareFailure::NoRoom);
    }
    Ok(())
}

pub(super) const fn map_reload_storage_error(error: StorageError) -> ReloadPrepareFailure {
    match error {
        StorageError::QueueFull => ReloadPrepareFailure::Busy,
        _ => ReloadPrepareFailure::Unavailable,
    }
}
