//! The phases of a stop.
#![forbid(unsafe_code)]

use super::support::run;
use super::*;
use crate::state_core::inbox::CloseReason;
use crate::test_support::{STOP, go_through, report_closed};

#[tokio::test]
async fn a_phase_can_be_asked_for_twice_and_left_out() -> TestResult {
    use LifecyclePhase::{Drain, Flush, Quiesce, Stop};
    for phases in [&[Quiesce, Quiesce, Drain, Drain, Flush, Stop][..], &[Stop]] {
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let (exit, _controls, _state) = run(fixture.take_run_parts()?, async |controls| {
            go_through(&controls.lifecycle, phases).await?;
            Ok(controls)
        })
        .await?;
        assert_eq!(exit, StateCoreExit::Stopped);
    }
    Ok(())
}

#[tokio::test]
async fn flush_waits_for_the_physical_close_and_the_stored_end_of_the_session() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let (exit, _controls, state) = run(fixture.take_run_parts()?, async |controls| {
        let sinks = connections(1);
        open_connections(&controls.inbox, &sinks).await?;
        let script = [
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
        ];
        drive_script(&controls.inbox, &sinks, &script).await?;
        go_through(&controls.lifecycle, &STOP[..2]).await?;
        let mut flushing = Box::pin(controls.lifecycle.request(LifecyclePhase::Flush));
        let early = tokio::time::timeout(Duration::from_millis(100), &mut flushing).await;
        assert!(
            early.is_err(),
            "it is not enough that the client has read all"
        );
        let client = ConnectionGeneration::new(1);
        report_closed(&controls.closes, client, CloseReason::Shutdown, 2)?;
        assert_eq!(tokio::time::timeout(PATIENCE, flushing).await?, Ok(()));
        go_through(&controls.lifecycle, &STOP[3..]).await?;
        Ok(controls)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    assert!(state.context.sessions.is_empty());
    assert_eq!(state.context.head.state_generation, 2);
    let checkpoint = fixture.storage_port()?.try_checkpoint()?.wait()?;
    let is_new = matches!(
        checkpoint,
        agenc_relay_storage::CheckpointOutcome::Installed(_)
    );
    assert!(is_new, "a stop makes no checkpoint: {checkpoint:?}");
    Ok(())
}
