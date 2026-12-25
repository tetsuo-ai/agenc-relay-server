//! How the administration ends with the relay.
#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use agenc_relay_admin::AdminAuditPhase::{Observed, OutcomeFailure};

use super::super::lifecycle::AdminOwnerGone;
use super::super::*;
use super::operator::{Played, Wire};
use super::support::{OPERATOR, Relay, TestResult, soon};
use super::tap::Step;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::inbox::CloseReason;

fn goodbye() -> (String, CloseReason) {
    (
        "ERROR :The relay stops\r\n".to_owned(),
        CloseReason::Shutdown,
    )
}

/// The connection ends without a word.
fn silence() -> (String, CloseReason) {
    (String::new(), CloseReason::Shutdown)
}

#[tokio::test]
async fn the_command_that_is_running_is_given_up() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut colleague = running.operator().await?;
    let mut question = running.tap.hold(Step::Event(Observed));
    operator.give("MOTD").await?;
    question.reached().await?;
    colleague.give("VERSION").await?;
    // The owner does not wait for the state owner any more.
    assert_eq!(soon(running.control.quiesce()).await?, Ok(()));
    question.release();
    assert_eq!(soon(running.control.drain()).await?, Ok(()));
    assert_eq!(operator.wire.end().await?, goodbye());
    assert_eq!(colleague.wire.end().await?, goodbye());
    let (result, _) = running.ended().await?;
    assert_eq!(result, Ok(()));
    // The state owner had the event already.
    assert_eq!(relay.log()?, [(Observed, "MOTD".to_owned())]);
    Ok(())
}

#[tokio::test]
async fn no_command_begins_when_the_relay_stops() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let tap = running.tap.clone();
    let mut operator = Played::log_in(&running, &OPERATOR).await?;
    // The owner finds both at once.
    let quiesce = soon(running.control.quiesce());
    let (quiesced, given) = tokio::join!(quiesce, operator.give("VERSION"));
    given?;
    assert_eq!(quiesced?, Ok(()));
    assert_eq!(soon(running.control.drain()).await?, Ok(()));
    let output = operator.output().await?.ok_or("no last word")?;
    let reason = output.close.ok_or("the connection goes on")?;
    assert_eq!((output.lines.concat(), reason), goodbye());
    assert_eq!(running.ended().await?.0, Ok(()));
    assert_eq!(tap.steps(), []);
    Ok(())
}

#[tokio::test]
async fn everybody_who_is_there_reads_that_the_relay_stops() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let operator = running.operator().await?;
    let mut visitor = running.connect(OPERATOR.peer())?;
    visitor.line().await?;
    assert_eq!(soon(running.control.quiesce()).await?, Ok(()));
    // Too late for the owner to take notice.
    let latecomer = running.connect(OPERATOR.peer())?;
    assert_eq!(soon(running.control.drain()).await?, Ok(()));
    assert_eq!(operator.wire.end().await?, goodbye());
    assert_eq!(visitor.end().await?, goodbye());
    assert_eq!(latecomer.end().await?, silence());
    assert_eq!(running.ended().await?.0, Ok(()));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_is_cut_off_waits_for_nothing() -> TestResult {
    for has_quiesced in [false, true] {
        let mut relay = Relay::new()?;
        let running = relay.start()?;
        let mut operator = running.operator().await?;
        let mut question = running.tap.hold(Step::Event(Observed));
        operator.give("MOTD").await?;
        question.reached().await?;
        if has_quiesced {
            assert_eq!(soon(running.control.quiesce()).await?, Ok(()));
        }
        running.token.cancel();
        assert_eq!(operator.wire.end().await?, silence());
        question.release();
        assert_eq!(running.ended().await?.0, Ok(()));
    }
    Ok(())
}

#[tokio::test]
async fn the_daemon_hears_that_the_owner_has_given_up() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let outcome = Step::Event(OutcomeFailure);
    running.tap.refuse(outcome, AdminCoreFailure::Busy);
    operator.give("KILL BgYGBgYGBgYGBgYGBgYGBg :spam").await?;
    assert_eq!(operator.wire.end().await?, silence());
    assert_eq!(soon(running.control.quiesce()).await?, Err(AdminOwnerGone));
    assert_eq!(soon(running.control.drain()).await?, Err(AdminOwnerGone));
    assert!(running.ended().await?.0.is_err());
    Ok(())
}

/// The listeners stop before the daemon tells the owner to.
#[tokio::test]
async fn the_owner_rests_when_there_are_no_listeners() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let Wire { stream, task } = running.operator().await?.wire;
    drop(stream);
    assert_eq!(soon(task).await??.reason, CloseReason::SessionEnded);
    running.port = admin_transport_channel(running.identity).0;
    let mut turns = [0; 2];
    for count in &mut turns {
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        *count = running.turns.load(Ordering::SeqCst);
    }
    let [before, after] = turns;
    assert!(after - before < 100, "{before} {after}");
    running.stop().await?;
    Ok(())
}
