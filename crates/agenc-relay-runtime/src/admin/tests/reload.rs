//! `REHASH`: a new configuration comes into effect together with the event that tells of it.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{Intent, Observed, OutcomeFailure, OutcomeSuccess};
use agenc_relay_admin::OperatorRegistry;
use agenc_relay_config::{Config, SchemaKey};
use agenc_relay_types::{AdminPermission, TransactionId};
use tokio::sync::mpsc;

use super::super::lifecycle::AdminOwnerGone;
use super::super::*;
use super::operator::{
    BUSY, INVALID_CONFIG, RESTART_REQUIRED, STORAGE_UNAVAILABLE, done, explained, refused,
};
use super::running::Running;
use super::support::{COLLEAGUE, NOW, Relay, TestResult, soon};
use super::tap::Step;
use crate::admission::TransportAdmission;
use crate::runtime_config::{
    AuditedReloadResult, AuditedReloadStart, ConfigRevision, PreparedReload, ReloadActivation,
    ReloadAuditCommitOutcome, ReloadCoreRequest, ReloadPort, ReloadPrepareFailure, ReloadRejection,
    RuntimeConfigParts, reload_channel, reload_preparation_channel,
};
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;
use crate::test_support::Observed as Seen;

const REHASH: &str = "REHASH :new rules";
const IN_EFFECT: &str = "The new configuration is in effect";
/// The message of the day of the new configuration.
const NEWS: &str = "Good evening";

/// Changes something that everybody can see.
fn with_news(_: &mut Config, parts: &mut RuntimeConfigParts) -> TestResult {
    parts.motd = Some(Arc::from(NEWS));
    Ok(())
}

/// Reads the configuration in the place of the daemon when the owner wants it.
async fn supply(
    running: &mut Running,
    read: Result<PreparedReload, ReloadPrepareFailure>,
) -> TestResult {
    let request = soon(running.reloads.recv()).await?.ok_or("no owner")?;
    request.send(read);
    Ok(())
}

/// What the log says of the reloads: how many came into effect, and why the others did not.
async fn reloads(seen: Seen) -> (usize, Vec<String>) {
    let log = seen.log().await;
    let applied = log
        .iter()
        .filter(|line| line.starts_with("event=reload_applied "));
    let refused = log.iter().filter_map(|line| {
        let rest = line.strip_prefix("event=reload_rejected ")?;
        let (_, rest) = rest.split_once(" reason=")?;
        Some(rest.split_once(" correlation=")?.0.to_owned())
    });
    (applied.count(), refused.collect())
}

#[tokio::test]
async fn a_new_configuration_comes_into_effect() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    for answer in [IN_EFFECT, "The configuration has not changed"] {
        operator.give(REHASH).await?;
        supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
        assert_eq!(operator.answer().await?, done(REHASH, answer));
        assert_eq!(relay.config.load().motd(), Some(NEWS));
        // The state owner stores the outcome by itself.
        assert_eq!(running.tap.steps(), [Step::Event(Intent)]);
    }
    let news = format!("NOTE MOTD TEXT :{NEWS}");
    assert_eq!(operator.ask("MOTD").await?.first(), Some(&news));
    assert_eq!(reloads(running.stop().await?).await, (2, Vec::new()));

    let phases = [Intent, OutcomeSuccess, Intent, OutcomeSuccess];
    let mut log: Vec<_> = phases.map(|phase| (phase, REHASH.to_owned())).into();
    log.push((Observed, "MOTD".to_owned()));
    assert_eq!(relay.log()?, log);
    let running = relay.restart()?;
    running.operator().await?;
    assert_eq!(running.tap.steps(), []);
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_configuration_that_cannot_be_read_leaves_nothing() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let state = SchemaKey::new("storage", "state_dir");
    let address = SchemaKey::indexed("listeners.endpoint", 1, "bind");
    let mistakes = ["storage.state_dir: one mistake", "another mistake"];
    let cases: [(_, _, &[&str]); 6] = [
        (
            ReloadPrepareFailure::InvalidConfig {
                setting: Some(state),
                mistakes: mistakes.map(str::to_owned).into(),
            },
            INVALID_CONFIG,
            &mistakes,
        ),
        (
            ReloadPrepareFailure::RestartRequired(vec![address, state]),
            RESTART_REQUIRED,
            &[
                "listeners.endpoint[1].bind needs a restart",
                "storage.state_dir needs a restart",
            ],
        ),
        (
            ReloadPrepareFailure::RestartMaterialChanged,
            RESTART_REQUIRED,
            &["a key file or a trust manifest has other content"],
        ),
        (
            ReloadPrepareFailure::NoRoom,
            STORAGE_UNAVAILABLE,
            &["the disk of the database is nearly full"],
        ),
        (ReloadPrepareFailure::Busy, BUSY, &[]),
        (ReloadPrepareFailure::Unavailable, STORAGE_UNAVAILABLE, &[]),
    ];
    for (failure, reason, details) in cases {
        operator.give(REHASH).await?;
        supply(&mut running, Err(failure)).await?;
        let expected = explained(REHASH, details, reason);
        assert_eq!(operator.answer().await?, expected);
    }
    // The daemon has no time for it any more.
    operator.give(REHASH).await?;
    drop(soon(running.reloads.recv()).await?);
    let answer = operator.answer().await?;
    assert_eq!(answer, refused(REHASH, STORAGE_UNAVAILABLE));

    assert_eq!(running.tap.steps(), []);
    let (applied, refused) = reloads(running.stop().await?).await;
    let expected = [
        "invalid_config setting=storage.state_dir",
        "restart_required setting=listeners.endpoint[1].bind",
        "restart_required",
        "storage_unavailable",
        "busy",
        "storage_unavailable",
        "storage_unavailable",
    ];
    assert_eq!(refused, expected);
    assert_eq!(applied, 0);
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn nothing_changes_without_the_intent() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let intent = Step::Event(Intent);
    running.tap.refuse(intent, AdminCoreFailure::Busy);
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    assert_eq!(operator.answer().await?, refused(REHASH, BUSY));
    assert_eq!(relay.config.load().motd(), None);

    // The next one is not held up.
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    assert_eq!(operator.answer().await?, done(REHASH, IN_EFFECT));
    running.stop().await?;
    Ok(())
}

/// The state owner stores the failure in the place of the success.
#[tokio::test]
async fn a_configuration_that_another_one_has_overtaken_is_not_used() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut intent = running.tap.hold(Step::Event(Intent));
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    intent.reached().await?;
    relay.configure(|_, _| Ok(()))?;
    intent.release();
    assert_eq!(operator.answer().await?, refused(REHASH, BUSY));
    assert_eq!(relay.config.load().motd(), None);
    // The log goes on with the event that is stored.
    let answer = operator.ask("PING").await?;
    assert_eq!(answer, done("PING", "The relay is here"));
    let answer = operator.ask("VERSION").await?.concat();
    assert!(answer.starts_with("NOTE VERSION OK"), "{answer}");

    let seen = running.stop().await?;
    assert_eq!(seen.rate("operator_commands_rejected_60s")?, 1);
    assert_eq!(reloads(seen).await, (0, vec!["busy".to_owned()]));
    let phases: Vec<_> = relay.log()?.into_iter().map(|(phase, _)| phase).collect();
    assert_eq!(phases, [Intent, OutcomeFailure, Observed]);
    Ok(())
}

#[tokio::test]
async fn an_operator_who_removes_himself_reads_the_answer() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.give(REHASH).await?;
    let without_him = relay.prepare(|config, parts| {
        with_news(config, parts)?;
        let colleague = COLLEAGUE.may(&AdminPermission::ALL);
        parts.operators = OperatorRegistry::from_records(vec![colleague])?;
        Ok(())
    })?;
    supply(&mut running, Ok(without_him)).await?;
    assert_eq!(operator.answer().await?, done(REHASH, IN_EFFECT));
    let revoked = "ERROR :operator revoked\r\n".to_owned();
    let end = operator.wire.end().await?;
    assert_eq!(end, (revoked, CloseReason::Refused));
    running.log_in(&COLLEAGUE).await?;
    running.stop().await?;
    Ok(())
}

/// Somebody who takes the new configurations in the place of the state owner.
fn taker(relay: &Relay) -> TestResult<(ReloadPort, mpsc::Receiver<ReloadCoreRequest>)> {
    let rates = relay.config.load().rates();
    let (budget, clock) = (Arc::clone(&relay.budget), Box::new(relay.ticks.clone()));
    let admission = Arc::new(TransportAdmission::new(rates, 1, budget, clock)?);
    let (port, inbox) = reload_channel(relay.config.clone(), admission);
    Ok((port, inbox.into_parts().0))
}

#[tokio::test]
async fn each_refusal_of_the_state_owner_is_recorded_and_told() -> TestResult {
    let mut relay = Relay::new()?;
    let (port, mut requests) = taker(&relay)?;
    let mut running = relay.start_with(port)?;
    let mut operator = running.operator().await?;
    let below_use: &[&str] = &["a limit is below what is in use"];
    for (rejection, reason, details) in [
        (ReloadRejection::Busy, BUSY, &[][..]),
        (ReloadRejection::Quiescing, BUSY, &[]),
        (ReloadRejection::StaleRevision, BUSY, &[]),
        (ReloadRejection::CurrentUse, INVALID_CONFIG, below_use),
        (
            ReloadRejection::StorageUnavailable,
            STORAGE_UNAVAILABLE,
            &[],
        ),
    ] {
        operator.give(REHASH).await?;
        supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
        let request = soon(requests.recv()).await?;
        let Some(ReloadCoreRequest::ActivateAudited { reply, .. }) = request else {
            return Err("another request".into());
        };
        assert!(reply.send(AuditedReloadStart::Refused(rejection)).is_ok());
        let expected = explained(REHASH, details, reason);
        assert_eq!(operator.answer().await?, expected);
        let steps = [Step::Event(Intent), Step::Event(OutcomeFailure)];
        assert_eq!(running.tap.steps(), steps, "{rejection}");
    }
    let (applied, refused) = reloads(running.stop().await?).await;
    let expected = ["busy", "busy", "busy", "below_use", "storage_unavailable"];
    assert_eq!(refused, expected);
    assert_eq!(applied, 0);
    Ok(())
}

/// What the state owner says to the last two steps of a reload. Without an answer it is gone.
#[derive(Clone, Copy)]
struct Script {
    outcome: Option<Result<AuditedReloadResult, ReloadRejection>>,
    end: Option<Result<ConfigRevision, ReloadRejection>>,
}

/// Plays the state owner as long as the script goes.
async fn play(
    mut requests: mpsc::Receiver<ReloadCoreRequest>,
    start: Option<Script>,
) -> TestResult {
    let Some(ReloadCoreRequest::ActivateAudited { reply, .. }) = requests.recv().await else {
        return Err("no start".into());
    };
    let Some(Script { outcome, end }) = start else {
        return Ok(());
    };
    let activation = ReloadActivation {
        revision: ConfigRevision::INITIAL,
        transaction_id: TransactionId::from_bytes([1; 16]),
        changes_live_state: true,
    };
    let _owner_waits = reply.send(AuditedReloadStart::Provisional(activation));
    let Some(ReloadCoreRequest::CommitOutcome { reply, .. }) = requests.recv().await else {
        return Err("no outcome".into());
    };
    let Some(outcome) = outcome else {
        return Ok(());
    };
    let _owner_waits = reply.send(outcome);
    if outcome.is_err() {
        return Ok(());
    }
    let Some(ReloadCoreRequest::Finalize { reply, .. }) = requests.recv().await else {
        return Err("no end".into());
    };
    if let Some(end) = end {
        let _owner_waits = reply.send(end);
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_stops_when_nobody_knows_how_a_reload_ended() -> TestResult {
    let success = Some(Ok(AuditedReloadResult::Success));
    let refused = ReloadRejection::Busy;
    let script = |outcome, end| Some(Script { outcome, end });
    for start in [
        None,
        script(None, None),
        script(Some(Err(refused)), None),
        script(success, None),
        script(success, Some(Err(refused))),
    ] {
        let mut relay = Relay::new()?;
        let (port, requests) = taker(&relay)?;
        let mut running = relay.start_with(port)?;
        let mut operator = running.operator().await?;
        operator.give(REHASH).await?;
        supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
        soon(play(requests, start)).await??;
        let end = operator.wire.end().await?;
        assert_eq!(end, (String::new(), CloseReason::Shutdown));
        let (result, seen) = running.ended().await?;
        assert_eq!(result, Err(RuntimeError::Cancelled));
        assert_eq!(seen.rate("operator_commands_rejected_60s")?, 1);
        // The log claims neither the one nor the other.
        assert_eq!(reloads(seen).await, (0, Vec::new()));

        // The next start reads the configuration anyway.
        let running = relay.restart()?;
        running.operator().await?;
        running.stop().await?;
        let rehash = |phase| (phase, REHASH.to_owned());
        assert_eq!(relay.log()?, [rehash(Intent), rehash(OutcomeFailure)]);
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_stops_when_it_cannot_say_when_a_reload_ended() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut intent = running.tap.hold(Step::Event(Intent));
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    intent.reached().await?;
    relay.clock.set(0);
    intent.release();
    assert_eq!(running.ended().await?.0, Err(RuntimeError::Cancelled));
    assert_eq!(relay.config.load().motd(), None);

    relay.clock.set(NOW);
    let running = relay.restart()?;
    running.operator().await?;
    assert_eq!(running.tap.steps(), [Step::Event(OutcomeFailure)]);
    running.stop().await?;
    Ok(())
}

/// The state owner does nothing else in the middle of a reload. It would never stop if nobody
/// told it how to go on.
#[tokio::test]
async fn a_reload_that_has_begun_goes_on_when_the_relay_stops() -> TestResult {
    let mut relay = Relay::new()?;
    let (port, mut requests) = taker(&relay)?;
    let (core, _admission) = relay.fixture.install_reload_port(relay.config.clone())?;
    let (core, _preparations) = reload_preparation_channel(core);
    let mut running = relay.start_with(port)?;
    let mut operator = running.operator().await?;
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    let Some(ReloadCoreRequest::ActivateAudited {
        prepared,
        success_event,
        failure_event,
        reply,
    }) = soon(requests.recv()).await?
    else {
        return Err("no start".into());
    };
    let start = core.activate(*prepared, *success_event, *failure_event);
    let start = soon(start).await?;
    let state_owner = async {
        let _owner_waits = reply.send(start);
        while let Some(request) = requests.recv().await {
            match request {
                ReloadCoreRequest::CommitOutcome { activation, reply } => {
                    let outcome = match core.commit_outcome(activation).await {
                        ReloadAuditCommitOutcome::Committed(result) => Ok(result),
                        _ => return Err("not stored"),
                    };
                    let _owner_waits = reply.send(outcome);
                }
                ReloadCoreRequest::Finalize { activation, reply } => {
                    let _owner_waits = reply.send(core.finalize(activation).await);
                }
                _ => return Err("another start"),
            }
        }
        Ok(())
    };
    let (seen, carried) = tokio::join!(running.stop(), soon(state_owner));
    carried??;
    assert_eq!(reloads(seen?).await, (1, Vec::new()));
    let rehash = |phase| (phase, REHASH.to_owned());
    assert_eq!(relay.log()?, [rehash(Intent), rehash(OutcomeSuccess)]);
    assert_eq!(relay.config.load().motd(), Some(NEWS));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_is_cut_off_does_not_wait_for_a_reload() -> TestResult {
    let mut relay = Relay::new()?;
    // Nobody ever answers what comes here.
    let (port, mut requests) = taker(&relay)?;
    let mut running = relay.start_with(port)?;
    let mut operator = running.operator().await?;
    operator.give(REHASH).await?;
    supply(&mut running, Ok(relay.prepare(with_news)?)).await?;
    let start = soon(requests.recv()).await?;
    assert!(matches!(
        start,
        Some(ReloadCoreRequest::ActivateAudited { .. })
    ));
    let cut_off = async {
        // The owner has heard by then that the relay stops.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        running.token.cancel();
    };
    let (quiesced, ()) = tokio::join!(soon(running.control.quiesce()), cut_off);
    assert_eq!(quiesced?, Err(AdminOwnerGone));
    assert_eq!(running.ended().await?.0, Ok(()));
    Ok(())
}
