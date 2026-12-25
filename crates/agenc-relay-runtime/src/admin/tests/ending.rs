//! `DIE` and `RESTART`.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::Intent;

use super::super::*;
use super::operator::done;
use super::support::{Relay, TestResult};
use super::tap::Step;

#[tokio::test]
async fn the_daemon_is_told_once_that_the_relay_ends() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    for (command, action, text) in [
        ("DIE :the end", AdminProcessAction::Die, "The relay stops"),
        (
            "RESTART :update",
            AdminProcessAction::Restart,
            "The relay starts again",
        ),
    ] {
        operator.ask(command).await?;
        assert_eq!(running.tap.steps(), []);
        assert!(running.orders.try_recv().is_err());
        assert_eq!(operator.confirm().await?, done(command, text));
        assert_eq!(running.tap.steps(), [Step::Event(Intent)]);
        // The daemon has not looked yet, and the operator wants it once more.
        assert_eq!(operator.insist(command).await?, done(command, text));
        assert_eq!(running.tap.steps(), [Step::Event(Intent)]);
        assert_eq!(running.orders.try_recv()?, action);
        assert!(running.orders.try_recv().is_err());
    }
    running.stop().await?;
    Ok(())
}
