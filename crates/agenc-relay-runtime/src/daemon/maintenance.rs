//! Work that comes with time.

use std::time::Duration;

use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::admission::TransportAdmission;
use crate::state_core::inbox::MaintenanceEvent;
use crate::sync::Arc;

const MAINTENANCE_MINUTE: Duration = Duration::from_secs(60);
const MAINTENANCE_HOUR: Duration = Duration::from_secs(3_600);

/// Wakes the state owner for the work that comes with time.
pub(super) async fn run_maintenance(
    token: crate::cancel::CancellationToken,
    inbox: mpsc::Sender<MaintenanceEvent>,
    admission: Arc<TransportAdmission>,
) -> Result<(), RuntimeError> {
    let mut minute = tokio::time::interval(MAINTENANCE_MINUTE);
    let mut hour = tokio::time::interval(MAINTENANCE_HOUR);
    let mut pending = PendingMaintenance::default();
    minute.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    hour.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    minute.tick().await;
    hour.tick().await;
    while maintenance_iteration(
        &token,
        &inbox,
        admission.as_ref(),
        &mut minute,
        &mut hour,
        &mut pending,
    )
    .await?
    {}
    Ok(())
}

pub(super) async fn maintenance_iteration(
    token: &crate::cancel::CancellationToken,
    inbox: &mpsc::Sender<MaintenanceEvent>,
    admission: &TransportAdmission,
    minute: &mut tokio::time::Interval,
    hour: &mut tokio::time::Interval,
    pending: &mut PendingMaintenance,
) -> Result<bool, RuntimeError> {
    tokio::select! {
        biased;
        () = token.cancelled() => Ok(false),
        () = inbox.closed() => Ok(false),
        _ = minute.tick() => {
            pending.minute = true;
            Ok(true)
        },
        () = wait_for_prefix_erasure(admission) => {
            admission.erase_idle();
            Ok(true)
        },
        _ = hour.tick() => {
            pending.hour = true;
            Ok(true)
        },
        permit = inbox.reserve(), if !pending.is_empty() => {
            let Ok(permit) = permit else {
                return Ok(false);
            };
            let event = pending.take().ok_or(RuntimeError::InvalidValue)?;
            permit.send(event);
            Ok(true)
        },
    }
}

/// What the state owner has not been told yet.
#[derive(Default)]
pub(super) struct PendingMaintenance {
    minute: bool,
    hour: bool,
}

impl PendingMaintenance {
    const fn is_empty(&self) -> bool {
        !self.minute && !self.hour
    }

    fn take(&mut self) -> Option<MaintenanceEvent> {
        if self.minute {
            self.minute = false;
            return Some(MaintenanceEvent::Minute);
        }
        if self.hour {
            self.hour = false;
            return Some(MaintenanceEvent::Hour);
        }
        None
    }
}

async fn wait_for_prefix_erasure(admission: &TransportAdmission) {
    loop {
        let changed = admission.prefix_expiry_changed();
        tokio::pin!(changed);
        let Some(delay) = admission.prefix_erasure_delay() else {
            changed.as_mut().await;
            continue;
        };
        tokio::select! {
            () = tokio::time::sleep(delay) => return,
            () = changed.as_mut() => {}
        }
    }
}
