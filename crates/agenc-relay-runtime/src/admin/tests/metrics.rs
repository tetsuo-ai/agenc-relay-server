//! What the figures and the log say of the commands of operators.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{Observed, OutcomeFailure};

use super::support::{Relay, TestResult, soon};
use super::tap::Step;
use crate::state_core::admin::AdminCoreFailure;

/// Counts the commands that were refused or have failed.
const REFUSED: &str = "operator_commands_rejected_60s";

#[tokio::test]
async fn a_command_is_carried_out_or_it_counts_as_refused() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let event = Step::Event(Observed);
    let failures = [
        None,
        Some(AdminCoreFailure::InvalidTarget),
        Some(AdminCoreFailure::Unavailable),
        Some(AdminCoreFailure::Busy),
        Some(AdminCoreFailure::StorageUnavailable),
    ];
    for (expected, failure) in (0..).zip(failures) {
        if let Some(failure) = failure {
            running.tap.refuse(event, failure);
        }
        operator.ask("MOTD").await?;
        assert_eq!(running.observed.rate(REFUSED)?, expected, "{failure:?}");
    }

    // It is carried out also if nobody is there any more to read the answer.
    let mut held = running.tap.hold(event);
    operator.give("MOTD").await?;
    held.reached().await?;
    operator.wire.task.abort();
    assert!(soon(operator.wire.task).await?.is_err());
    held.release();
    let mut colleague = running.operator().await?;
    assert_eq!(running.observed.rate(REFUSED)?, 4);

    // This is the last command of the relay.
    let outcome = Step::Event(OutcomeFailure);
    running.tap.refuse(outcome, AdminCoreFailure::Busy);
    colleague.give("KILL BgYGBgYGBgYGBgYGBgYGBg :spam").await?;
    let (result, observed) = running.ended().await?;
    assert!(result.is_err());
    assert_eq!(observed.rate(REFUSED)?, 5);
    let severities = observed.logged("admin_action", "severity").await;
    let [info, warning] = ["info", "warning"];
    let expected = [info, warning, warning, warning, warning, info, warning];
    assert_eq!(severities, expected);
    Ok(())
}
