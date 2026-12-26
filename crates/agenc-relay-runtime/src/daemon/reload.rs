//! Reads the configuration again while the daemon runs.

use std::convert::Infallible;
use std::path::PathBuf;

use agenc_relay_config::{ConfigIssue, SecretSet, ValidationDepth, load_config};
use tokio::sync::{Notify, mpsc};

use super::DaemonError;
use super::open_files::allow_open_files;
use super::prepare::{require_coordinator, runtime_parts};
use crate::observe::adapter::RuntimeObserver;
use crate::offline::report_lines;
use crate::runtime_config::{
    ReloadOrder, ReloadPort, ReloadRefusal, Reloaded, RuntimeConfigHandle,
};
use crate::sync::Arc;

/// Carries out the reloads that signals and operators ask for, one after the other.
pub(super) struct Reloads {
    pub(super) config_path: PathBuf,
    pub(super) config: RuntimeConfigHandle,
    pub(super) state: ReloadPort,
    pub(super) orders: mpsc::Receiver<ReloadOrder>,
    pub(super) observer: Arc<RuntimeObserver>,
}

impl Reloads {
    /// Serves until the daemon drops this, and with it a reload that has not ended. `signal` asks
    /// for a reload of which nobody waits for the end.
    pub(super) async fn serve(mut self, signal: &Notify) -> Infallible {
        loop {
            let order = tokio::select! {
                Some(order) = self.orders.recv() => Some(order),
                () = signal.notified() => None,
            };
            let result = self.reload().await;
            match &result {
                Ok(_) => self.observer.reload_applied(),
                Err(refusal) => {
                    self.observer
                        .reload_refused(refusal.reason(), refusal.setting());
                }
            }
            if let Some(order) = order {
                let _told = order.send(result);
            }
        }
    }

    async fn reload(&self) -> Result<Reloaded, ReloadRefusal> {
        let config_path = self.config_path.clone();
        let read = tokio::task::spawn_blocking(move || {
            let config = load_config(&config_path, ValidationDepth::Host)?;
            require_coordinator(&config)?;
            let secrets = SecretSet::load(&config)?;
            let (parts, _listeners) = runtime_parts(&config, &secrets)?;
            allow_open_files(&config)?;
            Ok::<_, DaemonError>((config, parts))
        });
        let (config, parts) = match read.await {
            Ok(read) => read.map_err(|error| invalid_config(&error))?,
            // The relay is about to end.
            Err(_) => return std::future::pending().await,
        };
        match self.config.load().successor(config, parts)? {
            Some(next) => {
                self.state.apply(next).await?;
                Ok(Reloaded::Changed)
            }
            None => Ok(Reloaded::Unchanged),
        }
    }
}

/// What an operator gets to know about the mistakes.
fn invalid_config(error: &DaemonError) -> ReloadRefusal {
    let (setting, mistakes) = match error {
        DaemonError::Configuration(report) => {
            let first = report.issues().first().and_then(ConfigIssue::setting);
            (first, report_lines(report))
        }
        other => (None, vec![other.to_string()]),
    };
    ReloadRefusal::InvalidConfig { setting, mistakes }
}
