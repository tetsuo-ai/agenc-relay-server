//! A reload: the daemon reads the configuration again, and the state owner takes it over.
//!
//! Signals and operators ask for it. The daemon reads and checks the files while everything else
//! goes on. The state owner then changes all settings in one step, so that no work sees a mix of
//! old and new ones.

use agenc_relay_config::SchemaKey;
use tokio::sync::{mpsc, oneshot};

use super::{RuntimeConfigHandle, RuntimeConfigSnapshot};
use crate::admission::TransportAdmission;
use crate::observe::events::ReloadRefusalReason;
use crate::sync::Arc;

/// How a reload went well.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reloaded {
    /// The new configuration is in effect.
    Changed,
    /// The files say what they said before.
    Unchanged,
}

/// Why the configuration in effect stays.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReloadRefusal {
    /// The document, or a file that it names, has mistakes.
    InvalidConfig {
        /// The first setting that is wrong, if it is about one.
        setting: Option<SchemaKey>,
        /// What the operator reads, a line for each mistake.
        mistakes: Vec<String>,
    },
    /// These settings have changed and need a restart.
    RestartRequired(Vec<SchemaKey>),
    /// A secret or a trust manifest has changed that only a start reads.
    RestartMaterialChanged,
    /// This limit would be lower than what the database holds.
    BelowUse(SchemaKey),
}

impl ReloadRefusal {
    /// The word for the log.
    pub(crate) const fn reason(&self) -> ReloadRefusalReason {
        match self {
            Self::InvalidConfig { .. } => ReloadRefusalReason::InvalidConfig,
            Self::RestartRequired(_) | Self::RestartMaterialChanged => {
                ReloadRefusalReason::RestartRequired
            }
            Self::BelowUse(_) => ReloadRefusalReason::BelowUse,
        }
    }

    /// The first setting that is to blame.
    pub(crate) fn setting(&self) -> Option<SchemaKey> {
        match self {
            Self::InvalidConfig { setting, .. } => *setting,
            Self::RestartRequired(settings) => settings.first().copied(),
            Self::RestartMaterialChanged => None,
            Self::BelowUse(setting) => Some(*setting),
        }
    }

    /// What an operator needs to know besides the refusal, a line for each point.
    pub(crate) fn details(&self) -> Vec<String> {
        match self {
            Self::InvalidConfig { mistakes, .. } => mistakes.clone(),
            Self::RestartRequired(settings) => settings
                .iter()
                .map(|setting| format!("{setting} needs a restart"))
                .collect(),
            Self::RestartMaterialChanged => {
                vec!["a key file or a trust manifest has other content".to_owned()]
            }
            Self::BelowUse(setting) => vec![format!("{setting} is below what is stored")],
        }
    }
}

/// How somebody who has asked for a reload hears of its end.
pub(crate) type ReloadOrder = oneshot::Sender<Result<Reloaded, ReloadRefusal>>;

/// How the administration asks the daemon for a reload.
pub(crate) struct ReloadControl {
    orders: mpsc::Sender<ReloadOrder>,
}

impl ReloadControl {
    /// Returns when the reload is over. There is no answer if the relay stops in the meantime.
    pub(crate) async fn reload(&self) -> Result<Reloaded, ReloadRefusal> {
        let (order, answer) = oneshot::channel();
        let _is_given = self.orders.send(order).await.is_ok();
        answered(answer).await
    }
}

/// The way from the administration to the daemon.
pub(crate) fn reload_orders() -> (ReloadControl, mpsc::Receiver<ReloadOrder>) {
    let (orders, inbox) = mpsc::channel(1);
    (ReloadControl { orders }, inbox)
}

/// Asks the state owner to put a configuration into effect.
pub(crate) struct ReloadRequest {
    pub(crate) next: Arc<RuntimeConfigSnapshot>,
    pub(crate) reply: oneshot::Sender<Result<(), ReloadRefusal>>,
}

/// How the daemon asks the state owner.
pub(crate) struct ReloadPort {
    requests: mpsc::Sender<ReloadRequest>,
}

impl ReloadPort {
    /// Returns when the configuration is in effect. There is no answer if the relay stops in the
    /// meantime.
    pub(crate) async fn apply(
        &self,
        next: Arc<RuntimeConfigSnapshot>,
    ) -> Result<(), ReloadRefusal> {
        let (reply, answer) = oneshot::channel();
        let _is_sent = self
            .requests
            .send(ReloadRequest { next, reply })
            .await
            .is_ok();
        answered(answer).await
    }
}

/// What the state owner needs for the reloads.
pub(crate) struct ReloadInbox {
    pub(crate) requests: mpsc::Receiver<ReloadRequest>,
    pub(crate) handle: RuntimeConfigHandle,
    pub(crate) admission: Arc<TransportAdmission>,
}

/// The way from the daemon to the state owner.
pub(crate) fn reload_channel(
    handle: RuntimeConfigHandle,
    admission: Arc<TransportAdmission>,
) -> (ReloadPort, ReloadInbox) {
    let (sender, requests) = mpsc::channel(1);
    let inbox = ReloadInbox {
        requests,
        handle,
        admission,
    };
    (ReloadPort { requests: sender }, inbox)
}

/// Waits for an answer. When nobody is left to give one, the relay is about to stop, and then
/// whoever waits here is stopped as well.
async fn answered<T>(answer: oneshot::Receiver<T>) -> T {
    match answer.await {
        Ok(answer) => answer,
        Err(_) => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestResult, begun};

    /// Any answer would be wrong: the next start may use the new configuration or refuse it.
    #[tokio::test]
    async fn whoever_waits_for_a_relay_that_stops_gets_no_answer() -> TestResult {
        let (control, mut orders) = reload_orders();
        let asked = begun(control.reload()).await;
        drop(orders.recv().await.ok_or("no order")?);
        drop(begun(asked).await);
        drop(orders);
        drop(begun(control.reload()).await);
        Ok(())
    }
}
