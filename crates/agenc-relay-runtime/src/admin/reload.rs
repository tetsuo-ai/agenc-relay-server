//! Carries `REHASH` out: a new configuration comes into effect together with its event.

use std::pin::Pin;

use agenc_relay_admin::{AdminAuditEvent, AdminAuditPhase, AdminRefusal, SignedCommand};

use super::commands::Failure;
use super::owner::AdminOwner;
use crate::RuntimeError;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::ReloadRefusalReason;
use crate::runtime_config::{
    AuditedReloadResult, AuditedReloadStart, PreparedReload, ReloadAuditCommitOutcome,
    ReloadPreparationPort, ReloadRejection,
};

/// Nobody knows how the reload ended.
const LOST: Failure = Failure::Fatal(RuntimeError::Cancelled);

/// The steps that the state owner takes to change the configuration. It does nothing else until
/// the last one is done.
pub(super) type Activation = Pin<Box<dyn Future<Output = Activated> + Send>>;

/// How the steps ended.
pub(super) enum Activated {
    /// The new configuration is in effect, and the event of the success is stored.
    Success { has_changed: bool },
    /// The old configuration stays, and the event of the failure is stored.
    Failure(ReloadRejection),
    /// The old configuration stays, and nothing is stored.
    Refused(ReloadRejection),
    /// Nobody knows. The relay stops.
    Lost,
}

impl Activated {
    fn observe(&self, observer: &RuntimeObserver) {
        match self {
            Self::Success { .. } => observer.reload_applied(),
            Self::Failure(rejection) | Self::Refused(rejection) => {
                observer.reload_refused(rejection.reason(), None);
            }
            Self::Lost => {}
        }
    }
}

/// Takes the steps. The state owner stores the outcome together with the new limits of the
/// storage, so it gets both possible events and says which one it has stored.
async fn activate(
    reload: ReloadPreparationPort,
    prepared: PreparedReload,
    success: AdminAuditEvent,
    failure: AdminAuditEvent,
) -> Activated {
    let activation = match reload.activate(prepared, success, failure).await {
        AuditedReloadStart::Provisional(activation) => activation,
        AuditedReloadStart::Refused(rejection) => return Activated::Refused(rejection),
        AuditedReloadStart::Indeterminate => return Activated::Lost,
    };
    let ReloadAuditCommitOutcome::Committed(result) = reload.commit_outcome(activation).await
    else {
        return Activated::Lost;
    };
    if reload.finalize(activation).await.is_err() {
        return Activated::Lost;
    }
    match result {
        AuditedReloadResult::Success => Activated::Success {
            has_changed: activation.changes_live_state,
        },
        AuditedReloadResult::Failure(rejection) => Activated::Failure(rejection),
    }
}

impl AdminOwner {
    /// Reads the configuration again and puts it into effect.
    pub(super) async fn rehash(&mut self, signed: &SignedCommand) -> Result<&'static str, Failure> {
        let prepared = match self.services.reload.prepare().await {
            Ok(prepared) => prepared,
            Err(failure) => {
                let observer = &self.services.observer;
                observer.reload_refused(failure.reason(), failure.setting());
                return Err(Failure::Refused(
                    refusal(failure.reason()),
                    failure.details(),
                ));
            }
        };
        self.record(signed, AdminAuditPhase::Intent).await?;
        let Ok(now) = self.services.wall.utc_now() else {
            return Err(LOST);
        };
        let sign = |phase| {
            let event = self.audit.sign(signed, phase, now.get());
            event.map_err(Failure::Fatal)
        };
        let success = sign(AdminAuditPhase::OutcomeSuccess)?;
        let failure = sign(AdminAuditPhase::OutcomeFailure)?;
        let port = self.services.reload.clone();
        let steps = activate(port, prepared, success.clone(), failure.clone());
        // The owner keeps the steps, because they have to go on even if it gives this command up.
        let activated = self.activation.insert(Box::pin(steps)).await;
        self.activation = None;
        activated.observe(&self.services.observer);
        let (stored, result) = match activated {
            Activated::Success { has_changed: true } => {
                (success, Ok("The new configuration is in effect"))
            }
            Activated::Success { has_changed: false } => {
                (success, Ok("The configuration has not changed"))
            }
            Activated::Failure(rejection) => (failure, Err(refused(rejection))),
            Activated::Refused(rejection) => {
                let recorded = self.record_outcome(signed, false).await;
                recorded.map_err(Failure::Fatal)?;
                return Err(refused(rejection));
            }
            Activated::Lost => return Err(LOST),
        };
        self.audit.event_stored(&stored).map_err(Failure::Fatal)?;
        result
    }

    /// Takes the last steps of a reload whose command the owner has given up. Otherwise the state
    /// owner would wait for them and never stop.
    pub(super) async fn finish_activation(&mut self) {
        if let Some(steps) = self.activation.take() {
            steps.await.observe(&self.services.observer);
        }
    }
}

fn refused(rejection: ReloadRejection) -> Failure {
    Failure::Refused(refusal(rejection.reason()), rejection.details())
}

const fn refusal(reason: ReloadRefusalReason) -> AdminRefusal {
    match reason {
        ReloadRefusalReason::RestartRequired => AdminRefusal::RestartRequired,
        ReloadRefusalReason::InvalidConfig
        | ReloadRefusalReason::LimitRaised
        | ReloadRefusalReason::BelowUse => AdminRefusal::InvalidConfig,
        ReloadRefusalReason::Busy => AdminRefusal::Busy,
        ReloadRefusalReason::StorageUnavailable => AdminRefusal::StorageUnavailable,
    }
}
