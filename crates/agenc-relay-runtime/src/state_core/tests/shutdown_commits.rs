//! What a shutdown waits for: the stored end of every session, but no login that is under way.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agenc_relay_client_wire::split_payload;
use agenc_relay_storage::CommitOutcome;

use super::support::{Controls, run_fixture, run_parts};
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::state_core::IndeterminateCause;
use crate::state_core::inbox::{CloseReason, LifecycleFailure};
use crate::test_support::varied_entropy;
use crate::test_support::{AccountClient, report_closed};

/// Longer than any phase of these shutdowns takes, so a phase that waits for something that never
/// comes fails its test.
const PATIENCE: Duration = Duration::from_secs(10);

async fn request(controls: &Controls, phase: LifecyclePhase) -> TestResult {
    let answer = tokio::time::timeout(PATIENCE, controls.lifecycle.request(phase)).await?;
    answer.map_err(|failure| format!("{phase:?}: {failure:?}").into())
}

/// Waits until the relay has answered the first message of a login.
async fn wait_for_challenge(sink: &FrameSink) -> TestResult {
    let is_answer = |line: &String| {
        line.split_once("AUTHENTICATE ")
            .is_some_and(|(_, payload)| payload != "+")
    };
    for _ in 0..5_000 {
        if sink.lines().iter().any(is_answer) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Err(format!("no challenge: {:?}", sink.lines()).into())
}

#[tokio::test]
async fn a_login_under_way_does_not_hold_up_the_shutdown() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let client = AccountClient::new(fixture.identity.network_id)?;
    let (asked, _proof) = client.start_login("nobody", "correct horse battery")?;
    let mut lines = vec![
        "CAP REQ :sasl".to_owned(),
        "AUTHENTICATE AGENC-PASSWORD".to_owned(),
        "WAIT AUTHENTICATE +".to_owned(),
    ];
    for chunk in split_payload(&asked.message) {
        lines.push(format!("AUTHENTICATE {}", chunk.as_str()));
    }
    let (exit, _inbox, _state) = run_fixture(&mut fixture, |controls| async move {
        let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
        open_connections(&controls.inbox, &sinks).await?;
        let script: Vec<_> = lines.iter().map(|line| (1, line.as_str())).collect();
        drive_script(&controls.inbox, &sinks, &script).await?;
        wait_for_challenge(&sinks[0]).await?;
        request(&controls, LifecyclePhase::Quiesce).await?;
        request(&controls, LifecyclePhase::Drain).await?;
        report_closed(
            &controls.closes,
            ConnectionGeneration::new(1),
            CloseReason::Shutdown,
            u64::try_from(script.len())? - 1,
        )?;
        request(&controls, LifecyclePhase::Flush).await?;
        request(&controls, LifecyclePhase::Stop).await?;
        Ok(controls.inbox)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(())
}

/// Hands the receipts on. Once `armed`, nobody can tell any more whether a batch was stored.
async fn forward_receipts(
    mut receipts: mpsc::Receiver<StorageCompletionMessage>,
    core: mpsc::Sender<StorageCompletionMessage>,
    armed: Arc<AtomicBool>,
) {
    while let Some(mut receipt) = receipts.recv().await {
        if armed.load(Ordering::SeqCst) {
            receipt.outcome = CommitOutcome::Indeterminate;
        }
        if core.send(receipt).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn a_session_whose_end_may_not_be_stored_stops_the_core_without_an_answer() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut parts = fixture.take_run_parts()?;
    let (core, receipts) = mpsc::channel(8);
    let armed = Arc::new(AtomicBool::new(false));
    let stored = std::mem::replace(&mut parts.storage, receipts);
    let forwarding = tokio::spawn(forward_receipts(stored, core, Arc::clone(&armed)));
    let (exit, (_inbox, flushed), state) = run_parts(parts, |controls| async move {
        let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
        open_connections(&controls.inbox, &sinks).await?;
        let script = [
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
        ];
        drive_script(&controls.inbox, &sinks, &script).await?;
        request(&controls, LifecyclePhase::Quiesce).await?;
        request(&controls, LifecyclePhase::Drain).await?;
        armed.store(true, Ordering::SeqCst);
        report_closed(
            &controls.closes,
            ConnectionGeneration::new(1),
            CloseReason::Shutdown,
            2,
        )?;
        let flushed = controls.lifecycle.request(LifecyclePhase::Flush).await;
        Ok((controls.inbox, flushed))
    })
    .await?;
    // The receipts end with the storage.
    drop((state, fixture));
    forwarding.await?;
    assert_eq!(
        exit,
        StateCoreExit::Indeterminate(IndeterminateCause::StorageIndeterminate)
    );
    assert_eq!(flushed, Err(LifecycleFailure::Unavailable));
    Ok(())
}
