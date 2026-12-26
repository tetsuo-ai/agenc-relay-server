//! The phases of a stop.
#![forbid(unsafe_code)]

use super::*;
use crate::state_core::inbox::CloseReason;
use crate::test_support::report_closed;

async fn drive_delayed_shutdown_close(
    inbox: mpsc::Sender<StateCoreMessage>,
    closes: crate::state_core::inbox::ConnectionClosePort,
    lifecycle: LifecycleControl,
) -> TestResult<(
    mpsc::Sender<StateCoreMessage>,
    crate::state_core::inbox::ConnectionClosePort,
    bool,
)> {
    let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
    open_connections(&inbox, &sinks).await?;
    drive_script(
        &inbox,
        &sinks,
        &[
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
        ],
    )
    .await?;
    lifecycle
        .request(LifecyclePhase::Quiesce)
        .await
        .map_err(|_| "quiesce")?;
    lifecycle
        .request(LifecyclePhase::Drain)
        .await
        .map_err(|_| "drain")?;
    let mut flushing = Box::pin(lifecycle.request(LifecyclePhase::Flush));
    let early = tokio::time::timeout(std::time::Duration::from_millis(100), &mut flushing).await;
    report_closed(
        &closes,
        ConnectionGeneration::new(1),
        CloseReason::Shutdown,
        2,
    )?;
    let waited = match early {
        Ok(result) => {
            result.map_err(|_| "early flush")?;
            false
        }
        Err(_) => {
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut flushing)
                .await?
                .map_err(|_| "flush")?;
            true
        }
    };
    drop(flushing);
    lifecycle
        .request(LifecyclePhase::Stop)
        .await
        .map_err(|_| "stop")?;
    Ok((inbox, closes, waited))
}

#[tokio::test]
async fn ordered_lifecycle_requests_stop_an_idle_core() -> TestResult {
    let (exit, (_open, replies)) = run_core(false, |inbox, lifecycle, _token| async move {
        let mut replies = Vec::new();
        for phase in [
            LifecyclePhase::Quiesce,
            LifecyclePhase::Quiesce,
            LifecyclePhase::Drain,
            LifecyclePhase::Flush,
            LifecyclePhase::Stop,
        ] {
            replies.push(lifecycle.request(phase).await);
        }
        Ok((inbox, replies))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(replies.iter().all(Result::is_ok), "{replies:?}");
    Ok(())
}

#[tokio::test]
async fn flush_waits_for_the_physical_close_and_the_stored_end_of_the_session() -> TestResult {
    let entropy = (0_u32..65_536)
        .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
        .collect();
    let mut fixture = StateCoreFixture::with_registration_router(entropy)?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (closes, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let driver = drive_delayed_shutdown_close(inbox, closes, lifecycle);
    let run = parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        CancellationToken::root(),
    );
    let (exit, result) = tokio::join!(run, driver);
    let (_inbox, _closes, waited_for_close) = result?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(
        waited_for_close,
        "the flush of the writers alone must not end this phase"
    );
    assert!(parts.state.context.sessions.is_empty());
    assert_eq!(parts.state.context.head.state_generation, 2);
    assert!(
        matches!(
            fixture.storage_port()?.try_checkpoint()?.wait()?,
            agenc_relay_storage::CheckpointOutcome::Installed(_)
        ),
        "a stop makes no checkpoint"
    );
    Ok(())
}

#[tokio::test]
async fn stop_may_skip_straight_past_earlier_phases() -> TestResult {
    let (exit, (_open, reply)) = run_core(false, |inbox, lifecycle, _token| async move {
        Ok((inbox, lifecycle.request(LifecyclePhase::Stop).await))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(reply.is_ok());
    Ok(())
}
