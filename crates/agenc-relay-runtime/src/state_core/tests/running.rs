//! What the loop serves besides the clients, and when it ends by itself.
#![forbid(unsafe_code)]

use std::time::Duration;

use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_types::UserId;
use tokio::time::timeout;

use super::*;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCoreContext,
};

/// Tells of the maintenance that it is asked for.
struct MaintenanceProbe(mpsc::Sender<MaintenanceEvent>);

impl CommandRouter for MaintenanceProbe {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn maintenance(&mut self, _context: &mut StateCoreContext, event: MaintenanceEvent) {
        let _sent = self.0.try_send(event);
    }
}

#[tokio::test]
async fn maintenance_does_not_wait_behind_the_lines_of_clients() -> TestResult {
    let (exit, _open) = run_core_with(
        false,
        |fixture| {
            let (maintenance, receiver) = mpsc::channel(64);
            let (observed, observation) = mpsc::channel(1);
            let state = fixture.state_mut()?;
            state.install_maintenance_inbox(receiver);
            state.router = Box::new(MaintenanceProbe(observed));
            Ok((maintenance, observation))
        },
        |inbox, lifecycle, _token, (maintenance, mut observation)| async move {
            while inbox.capacity() != 0 {
                inbox
                    .try_send(StateCoreMessage::Line {
                        generation: ConnectionGeneration::new(99),
                        sequence: 1,
                        message: Box::new(
                            parse_message(FramedLine::new("PING :busy")?)?.ok_or("message")?,
                        ),
                        place: None,
                    })
                    .map_err(|_| "client inbox prematurely closed")?;
            }
            maintenance
                .try_send(MaintenanceEvent::Hour)
                .map_err(|_| "maintenance blocked by client queue")?;
            assert!(matches!(
                timeout(Duration::from_secs(2), observation.recv()).await?,
                Some(MaintenanceEvent::Hour)
            ));
            lifecycle
                .request(LifecyclePhase::Stop)
                .await
                .map_err(|_| "stop")?;
            Ok(inbox)
        },
    )
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped));
    Ok(())
}

#[tokio::test]
async fn admin_requests_reach_a_running_core() -> TestResult {
    let (exit, (_open, results)) = run_core_with(
        false,
        |fixture| fixture.install_admin_port(),
        |inbox, lifecycle, _token, port| async move {
            let snapshot = port.snapshot().await;
            let kill = port.kill(UserId::from_bytes([9; 16])).await;
            let stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, (snapshot.is_ok(), kill.err(), stopped.is_ok())))
        },
    )
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(results.0, "snapshot");
    assert_eq!(results.1, Some(AdminCoreFailure::InvalidTarget));
    assert!(results.2, "stop");
    Ok(())
}

#[tokio::test]
async fn a_closed_inbox_ends_the_state_owner() -> TestResult {
    let (exit, ()) = run_core(false, |inbox, _lifecycle, _token| async move {
        drop(inbox);
        Ok(())
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::InboxClosed));
    Ok(())
}
