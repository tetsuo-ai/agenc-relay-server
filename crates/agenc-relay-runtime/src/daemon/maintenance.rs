//! Work that comes with time.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval};

use crate::RuntimeError;
use crate::admission::TransportAdmission;
use crate::cancel::CancellationToken;
use crate::state_core::inbox::MaintenanceEvent;
use crate::sync::Arc;

const MAINTENANCE_MINUTE: Duration = Duration::from_secs(60);
const MAINTENANCE_HOUR: Duration = Duration::from_secs(3_600);

/// Wakes the state owner for the work that comes with time, and lets the listeners forget. It ends
/// when the relay stops or the state owner is gone.
pub(super) async fn run_maintenance(
    token: CancellationToken,
    inbox: mpsc::Sender<MaintenanceEvent>,
    admission: Arc<TransportAdmission>,
) -> Result<(), RuntimeError> {
    let mut minute = interval(MAINTENANCE_MINUTE);
    let mut hour = interval(MAINTENANCE_HOUR);
    minute.set_missed_tick_behavior(MissedTickBehavior::Delay);
    hour.set_missed_tick_behavior(MissedTickBehavior::Delay);
    minute.tick().await;
    hour.tick().await;
    let mut pending = PendingMaintenance::default();
    loop {
        tokio::select! {
            biased;
            () = token.cancelled() => return Ok(()),
            () = inbox.closed() => return Ok(()),
            _ = minute.tick() => {
                admission.forget_networks();
                pending.minute = true;
            }
            _ = hour.tick() => pending.hour = true,
            Ok(permit) = inbox.reserve(), if !pending.is_empty() => {
                if let Some(event) = pending.take() {
                    permit.send(event);
                }
            }
        }
    }
}

/// What the state owner has not been told yet.
#[derive(Default)]
struct PendingMaintenance {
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
