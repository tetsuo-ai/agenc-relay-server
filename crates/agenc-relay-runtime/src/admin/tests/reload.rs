//! `REHASH`: the daemon carries the reload out, and the log says how it went. The tests play the
//! daemon.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{Intent, OutcomeFailure, OutcomeSuccess};
use agenc_relay_config::SchemaKey;
use agenc_relay_types::AdminPermission;

use super::operator::{BUSY, INVALID_CONFIG, Operator, RESTART_REQUIRED, done, explained, refused};
use super::running::Running;
use super::support::{COLLEAGUE, Relay, TestResult, soon};
use super::tap::Step;
use crate::runtime_config::{ReloadOrder, ReloadRefusal, Reloaded};
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::inbox::CloseReason;

const REHASH: &str = "REHASH :new rules";
const IN_EFFECT: &str = "The new configuration is in effect";

/// Waits until the daemon is asked for a reload.
async fn next_order(running: &mut Running) -> TestResult<ReloadOrder> {
    let order = soon(running.reloads.recv()).await?;
    order.ok_or_else(|| "nobody asks".into())
}

/// Gives the command, ends the reload like this, and returns what the operator reads.
async fn rehash(
    running: &mut Running,
    operator: &mut Operator<'_>,
    result: Result<Reloaded, ReloadRefusal>,
) -> TestResult<Vec<String>> {
    operator.give(REHASH).await?;
    let order = next_order(running).await?;
    order.send(result).map_err(|_| "nobody waits")?;
    operator.answer().await
}

#[tokio::test]
async fn a_reload_is_recorded_like_any_other_action() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    for (result, text) in [
        (Reloaded::Changed, IN_EFFECT),
        (Reloaded::Unchanged, "The configuration has not changed"),
    ] {
        let answer = rehash(&mut running, &mut operator, Ok(result)).await?;
        assert_eq!(answer, done(REHASH, text));
        let steps = [Step::Event(Intent), Step::Event(OutcomeSuccess)];
        assert_eq!(running.tap.steps(), steps);
    }
    running.stop().await?;
    let phases = [Intent, OutcomeSuccess, Intent, OutcomeSuccess];
    let log = phases.map(|phase| (phase, REHASH.to_owned()));
    assert_eq!(relay.log()?, log);
    Ok(())
}

#[tokio::test]
async fn a_refused_reload_is_recorded_and_explained() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let state = SchemaKey::new("storage", "state_dir");
    let address = SchemaKey::indexed("listeners.endpoint", 1, "bind");
    let mistakes = ["storage.state_dir: one mistake", "another mistake"];
    let cases: [(_, _, &[&str]); 4] = [
        (
            ReloadRefusal::InvalidConfig {
                setting: Some(state),
                mistakes: mistakes.map(str::to_owned).into(),
            },
            INVALID_CONFIG,
            &mistakes,
        ),
        (
            ReloadRefusal::RestartRequired(vec![address, state]),
            RESTART_REQUIRED,
            &[
                "listeners.endpoint[1].bind needs a restart",
                "storage.state_dir needs a restart",
            ],
        ),
        (
            ReloadRefusal::RestartMaterialChanged,
            RESTART_REQUIRED,
            &["a key file or a trust manifest has other content"],
        ),
        (
            ReloadRefusal::BelowUse(SchemaKey::new("storage", "backup_max_bytes")),
            INVALID_CONFIG,
            &["storage.backup_max_bytes is below what is stored"],
        ),
    ];
    for (refusal, reason, details) in cases {
        let answer = rehash(&mut running, &mut operator, Err(refusal)).await?;
        assert_eq!(answer, explained(REHASH, details, reason));
        let steps = [Step::Event(Intent), Step::Event(OutcomeFailure)];
        assert_eq!(running.tap.steps(), steps);
    }
    let seen = running.stop().await?;
    assert_eq!(seen.rate("operator_commands_rejected_60s")?, 4);
    Ok(())
}

#[tokio::test]
async fn nobody_reads_the_configuration_without_the_intent() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let intent = Step::Event(Intent);
    running.tap.refuse(intent, AdminCoreFailure::Busy);
    assert_eq!(operator.ask(REHASH).await?, refused(REHASH, BUSY));
    assert!(running.reloads.try_recv().is_err());

    // The next one is not held up.
    let answer = rehash(&mut running, &mut operator, Ok(Reloaded::Changed)).await?;
    assert_eq!(answer, done(REHASH, IN_EFFECT));
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn operators_who_remove_themselves_read_the_answer() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.give(REHASH).await?;
    let order = next_order(&mut running).await?;
    relay.set_operators(vec![COLLEAGUE.may(&AdminPermission::ALL)])?;
    assert!(order.send(Ok(Reloaded::Changed)).is_ok());
    assert_eq!(operator.answer().await?, done(REHASH, IN_EFFECT));
    let revoked = "ERROR :operator revoked\r\n".to_owned();
    let end = operator.wire.end().await?;
    assert_eq!(end, (revoked, CloseReason::Refused));
    running.log_in(&COLLEAGUE).await?;
    running.stop().await?;
    Ok(())
}

/// The next start reads the configuration, whether it was in effect already or not.
#[tokio::test]
async fn a_relay_that_stops_gives_up_a_reload() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.give(REHASH).await?;
    let mut order = next_order(&mut running).await?;
    let (seen, ()) = tokio::join!(running.stop(), order.closed());
    seen?;
    let goodbye = "ERROR :The relay stops\r\n".to_owned();
    let end = operator.wire.end().await?;
    assert_eq!(end, (goodbye, CloseReason::Shutdown));

    let running = relay.restart()?;
    running.operator().await?;
    assert_eq!(running.tap.steps(), [Step::Event(OutcomeSuccess)]);
    running.stop().await?;
    Ok(())
}
