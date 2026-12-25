//! What the daemon does while it runs: it serves reloads and waits for the end.
#![forbid(unsafe_code)]

use std::mem::replace;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use agenc_relay_types::MonotonicClock as _;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use super::log::{Log, logged_events, logged_lines};
use super::relay::Start;
use super::reload::told_by;
use super::*;
use crate::RuntimeError;
use crate::admin::{AdminProcessAction, admin_process_channel};
use crate::admission::{RateLimits, TransportAdmission};
use crate::clock::SystemMonotonicClock;
use crate::daemon::watch::{
    ShutdownTrigger, ShutdownWaitInputs, ShutdownWaitResult, wait_for_shutdown,
};
use crate::observe::health::{Liveness, SUPERVISOR_STALE_MILLIS};
use crate::runtime_config::{
    ConfigRevision, PreparedReload, ReloadCoreRequest, ReloadOutcome, ReloadPreparationPort,
    ReloadPrepareFailure, ReloadRejection, RuntimeConfigHandle, RuntimeConfigSnapshot,
    reload_channel, reload_preparation_channel,
};
use crate::state_core::{CorruptionCause, IndeterminateCause, StateCoreExit};
use crate::supervisor::{SIGNAL_EVENT_CAPACITY, SignalEvent};
use crate::sync::Arc;

/// Longer than anything here takes, however much the computer has to do.
const PATIENCE: Duration = Duration::from_secs(120);

/// How the parts of a running daemon reach the one who watches them. The tests play the parts.
struct Parts {
    signals: mpsc::Sender<SignalEvent>,
    operators: mpsc::Sender<AdminProcessAction>,
    reload: Option<ReloadPreparationPort>,
    /// The state owner gets the configurations that it shall use from now on.
    state_core: mpsc::Receiver<ReloadCoreRequest>,
    admin: oneshot::Sender<Result<(), RuntimeError>>,
    maintenance: oneshot::Sender<Result<(), RuntimeError>>,
    state: oneshot::Sender<StateCoreExit>,
    listeners: oneshot::Sender<()>,
    liveness: Arc<Liveness>,
    log: Log,
}

impl Parts {
    async fn signal(&self, signal: SignalEvent) -> TestResult {
        Ok(self.signals.send(signal).await?)
    }

    /// Asks for the changed configuration, as an operator does.
    async fn prepare(&self) -> TestResult<PreparedReload> {
        let port = self.reload.as_ref().ok_or("no administration")?;
        Ok(port.prepare().await?)
    }

    /// How often the one who watches has shown that it is not stuck.
    fn progress(&self) -> u64 {
        let now = SystemMonotonicClock::start().now();
        self.liveness.snapshot(now).supervisor_progress
    }

    /// Waits until this many events are in the log.
    async fn await_events(&self, number: usize) -> TestResult {
        while self.log.events().await?.len() < number {}
        Ok(())
    }

    /// Waits for the next configuration that the state owner gets, and answers.
    async fn use_next(&mut self, outcome: ReloadOutcome) -> TestResult<Arc<RuntimeConfigSnapshot>> {
        match self.state_core.recv().await {
            Some(ReloadCoreRequest::ActivateSignal { prepared, reply }) => {
                let configuration = prepared.candidate();
                drop(prepared);
                reply.send(outcome).map_err(|_| "nobody waits")?;
                Ok(configuration)
            }
            _ => Err("something else than a configuration".into()),
        }
    }
}

/// A part tells how it ended.
fn end<T>(part: &mut oneshot::Sender<T>, how: T) {
    let part = replace(part, oneshot::channel().0);
    assert!(part.send(how).is_ok());
}

/// A part ends without a word.
fn vanish<T>(part: &mut oneshot::Sender<T>) {
    *part = oneshot::channel().0;
}

/// Watches the parts of this relay while something happens to them, until the run ends.
async fn watch(
    relay: &Relay,
    happens: impl AsyncFnOnce(&mut Parts) -> TestResult,
) -> TestResult<ShutdownWaitResult> {
    let config = relay.config()?;
    let start = Start::new(&config)?;
    let storage = start.open_storage()?;
    let runtime_config = RuntimeConfigHandle::new(Arc::new(start.snapshot()?));
    let clock = SystemMonotonicClock::start();
    let budget = Arc::clone(&storage.budget);
    let admission = TransportAdmission::new(RateLimits::defaults(), 8, budget, Box::new(clock))?;
    let (port, state_core) = reload_channel(runtime_config.clone(), Arc::new(admission));
    let (reload, mut reload_preparation) = reload_preparation_channel(port.clone());
    let (signals, mut signal_inbox) = mpsc::channel(SIGNAL_EVENT_CAPACITY);
    let (operators, mut admin_process) = admin_process_channel();
    let (admin, mut admin_exited) = oneshot::channel();
    let (maintenance, mut maintenance_exited) = oneshot::channel();
    let (state, mut state_exited) = oneshot::channel();
    let (listeners, mut listener_exited) = oneshot::channel();
    let mut parts = Parts {
        signals,
        operators,
        reload: Some(reload),
        state_core: state_core.into_parts().0,
        admin,
        maintenance,
        state,
        listeners,
        liveness: Arc::new(Liveness::new()),
        log: Log::start(&config)?,
    };
    let storage_port = storage.owner.port();
    let watched = wait_for_shutdown(ShutdownWaitInputs {
        config_path: relay.config_file(),
        runtime_config: &runtime_config,
        reload: &port,
        reload_preparation: &mut reload_preparation,
        admin_exited: &mut admin_exited,
        admin_process: &mut admin_process,
        storage: &storage_port,
        signals: &mut signal_inbox,
        maintenance_exited: &mut maintenance_exited,
        state_exited: &mut state_exited,
        listener_exited: &mut listener_exited,
        liveness: Arc::clone(&parts.liveness),
        monotonic: clock,
        observer: Arc::clone(&parts.log.observer),
    });
    let watched = async { TestResult::Ok(watched.await) };
    let both = async { tokio::try_join!(watched, happens(&mut parts)) };
    Ok(timeout(PATIENCE, both).await??.0)
}

/// Why the run ended.
async fn end_of_run(
    happens: impl AsyncFnOnce(&mut Parts) -> TestResult,
) -> TestResult<Result<ShutdownTrigger, DaemonError>> {
    Ok(watch(&Relay::new()?, happens).await?.trigger)
}

#[tokio::test]
async fn a_signal_or_an_operator_ends_the_run() -> TestResult {
    for signal in [SignalEvent::Terminate, SignalEvent::Interrupt] {
        let end = end_of_run(async |parts| parts.signal(signal).await).await?;
        assert!(matches!(end, Ok(ShutdownTrigger::Signal)));
    }
    let end = end_of_run(async |parts| Ok(parts.operators.send(AdminProcessAction::Die).await?));
    assert!(matches!(end.await?, Ok(ShutdownTrigger::CommittedDie)));
    let end =
        end_of_run(async |parts| Ok(parts.operators.send(AdminProcessAction::Restart).await?));
    assert!(matches!(end.await?, Ok(ShutdownTrigger::CommittedRestart)));
    Ok(())
}

/// Why the run fails when this happens to a part.
async fn failure(happens: impl FnOnce(&mut Parts)) -> TestResult<DaemonError> {
    let end = end_of_run(async |parts| {
        happens(parts);
        Ok(())
    });
    end.await?
        .err()
        .ok_or_else(|| "the run did not fail".into())
}

#[tokio::test]
async fn the_run_ends_with_any_part_of_the_daemon() -> TestResult {
    let error = RuntimeError::InvalidValue;
    assert!(matches!(
        failure(|parts| end(&mut parts.admin, Err(error))).await?,
        DaemonError::Administration(reason) if reason == error
    ));
    let exit = StateCoreExit::Corrupt(CorruptionCause::ApplyFailed);
    assert!(matches!(
        failure(|parts| end(&mut parts.state, exit)).await?,
        DaemonError::StateCore(reason) if reason == exit
    ));
    let others: [fn(&mut Parts); 10] = [
        |parts| end(&mut parts.admin, Ok(())),
        |parts| vanish(&mut parts.admin),
        |parts| vanish(&mut parts.state),
        |parts| end(&mut parts.maintenance, Err(RuntimeError::InvalidValue)),
        |parts| vanish(&mut parts.maintenance),
        |parts| end(&mut parts.listeners, ()),
        |parts| vanish(&mut parts.listeners),
        |parts| parts.signals = mpsc::channel(1).0,
        |parts| parts.operators = mpsc::channel(1).0,
        |parts| parts.reload = None,
    ];
    for happens in others {
        assert!(matches!(failure(happens).await?, DaemonError::TaskFailed));
    }
    Ok(())
}

#[tokio::test]
async fn a_change_that_may_not_be_stored_is_logged_before_the_run_ends() -> TestResult {
    let unknown = StateCoreExit::Indeterminate(IndeterminateCause::StorageIndeterminate);
    let corrupt = StateCoreExit::Corrupt(CorruptionCause::ApplyFailed);
    for (exit, events) in [(unknown, vec!["storage_indeterminate"]), (corrupt, vec![])] {
        let relay = Relay::new()?;
        let watched = watch(&relay, async |parts| {
            end(&mut parts.state, exit);
            Ok(())
        });
        assert!(watched.await?.trigger.is_err());
        assert_eq!(logged_events(&relay.config()?)?, events);
    }
    Ok(())
}

#[tokio::test]
async fn the_run_goes_on_when_the_maintenance_has_ended_in_order() -> TestResult {
    let end = end_of_run(async |parts| {
        end(&mut parts.maintenance, Ok(()));
        // An answer shows that somebody is still there, also after the end was seen.
        for _ in 0..2 {
            parts.prepare().await?;
        }
        parts.signal(SignalEvent::Terminate).await
    });
    assert!(matches!(end.await?, Ok(ShutdownTrigger::Signal)));
    Ok(())
}

#[tokio::test]
async fn the_one_who_watches_shows_often_enough_that_it_is_not_stuck() -> TestResult {
    let end = end_of_run(async |parts| {
        parts.prepare().await?;
        let before = parts.progress();
        assert!(before >= 1);
        tokio::time::pause();
        tokio::time::sleep(Duration::from_millis(SUPERVISOR_STALE_MILLIS / 2)).await;
        tokio::time::resume();
        assert!(parts.progress() > before);
        parts.signal(SignalEvent::Terminate).await
    });
    end.await?.map(|_| ()).map_err(Into::into)
}

const APPLIED: ReloadOutcome = ReloadOutcome::Applied(ConfigRevision::INITIAL);
const NAME: &str = r#"display_name = "Example""#;
const OTHER_NAME: &str = r#"display_name = "Elsewhere""#;

#[tokio::test]
async fn a_hangup_makes_the_relay_use_the_changed_configuration() -> TestResult {
    let rejected = ReloadOutcome::Rejected(ReloadRejection::CurrentUse);
    let unchanged = ReloadOutcome::NoChange(ConfigRevision::INITIAL);
    for (outcome, event) in [
        (APPLIED, "reload_applied"),
        (unchanged, "reload_applied"),
        (rejected, "reload_rejected"),
    ] {
        let relay = Relay::new()?;
        let watched = watch(&relay, async |parts| {
            relay.edit(NAME, OTHER_NAME)?;
            parts.signal(SignalEvent::Reload).await?;
            let used = parts.use_next(outcome).await?;
            assert_eq!(used.display_name(), "Elsewhere".into());
            parts.await_events(1).await?;
            parts.signal(SignalEvent::Terminate).await
        });
        watched.await?.trigger?;
        assert_eq!(logged_events(&relay.config()?)?, [event]);
    }
    Ok(())
}

#[tokio::test]
async fn a_hangup_that_cannot_be_followed_is_only_logged() -> TestResult {
    for (before, after, reason, may_an_operator) in [
        (
            "[limits]",
            "[limits]\nchannels_per_session = 65",
            "limit_raised setting=limits.channels_per_session",
            true,
        ),
        (
            "whowas_records = 10000",
            "whowas_records = 9999",
            "restart_required setting=privacy.whowas_records",
            false,
        ),
        (
            NAME,
            "display_name = 7",
            "invalid_config setting=network.display_name",
            false,
        ),
    ] {
        let relay = Relay::new()?;
        let watched = watch(&relay, async |parts| {
            relay.edit(before, after)?;
            parts.signal(SignalEvent::Reload).await?;
            parts.await_events(1).await?;
            assert!(parts.state_core.try_recv().is_err());
            assert_eq!(parts.prepare().await.is_ok(), may_an_operator);
            parts.signal(SignalEvent::Terminate).await
        });
        watched.await?.trigger?;
        relay.edit(after, before)?;
        let [line] = &logged_lines(&relay.config()?)?[..] else {
            return Err("not exactly one line".into());
        };
        assert!(line.starts_with("event=reload_rejected "), "{line}");
        assert!(line.contains(&format!(" reason={reason} ")), "{line}");
    }
    Ok(())
}

#[tokio::test]
async fn hangups_during_a_reload_cause_a_single_further_one() -> TestResult {
    let relay = Relay::new()?;
    let watched = watch(&relay, async |parts| {
        for _ in 0..4 {
            parts.signal(SignalEvent::Reload).await?;
        }
        parts.use_next(APPLIED).await?;
        parts.use_next(APPLIED).await?;
        parts.await_events(2).await?;
        // Nothing else is under way.
        parts.prepare().await?;
        parts.signal(SignalEvent::Terminate).await
    });
    watched.await?.trigger?;
    assert_eq!(
        logged_events(&relay.config()?)?,
        ["reload_applied", "reload_applied"]
    );
    Ok(())
}

#[tokio::test]
async fn a_hangup_waits_until_the_reload_of_an_operator_is_over() -> TestResult {
    let relay = Relay::new()?;
    let watched = watch(&relay, async |parts| {
        let of_an_operator = parts.prepare().await?;
        relay.edit(NAME, OTHER_NAME)?;
        parts.signal(SignalEvent::Reload).await?;
        // The one who watches has seen that the hangup has to wait.
        while parts.prepare().await.is_ok() {}
        assert!(parts.state_core.try_recv().is_err());
        drop(of_an_operator);
        let used = parts.use_next(APPLIED).await?;
        assert_eq!(used.display_name(), "Elsewhere".into());
        parts.await_events(1).await?;
        parts.signal(SignalEvent::Terminate).await
    });
    watched.await?.trigger?;
    Ok(())
}

#[tokio::test]
async fn an_operator_learns_that_another_reload_is_under_way() -> TestResult {
    let end = end_of_run(async |parts| {
        parts.signal(SignalEvent::Reload).await?;
        let request = parts.state_core.recv().await;
        let refused = parts.prepare().await.err().ok_or("not refused")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&ReloadPrepareFailure::Busy),
            "{refused}"
        );
        drop(request);
        parts.await_events(1).await?;
        parts.prepare().await?;
        parts.signal(SignalEvent::Terminate).await
    });
    end.await?.map(|_| ()).map_err(Into::into)
}

#[tokio::test]
async fn a_reload_that_is_under_way_goes_to_the_shutdown() -> TestResult {
    // It was still reading the configuration.
    let relay = Relay::new()?;
    let ended = watch(&relay, async |parts| {
        parts.signal(SignalEvent::Reload).await?;
        parts.signal(SignalEvent::Terminate).await
    })
    .await?;
    assert_eq!(told_by(ended.pending_reload).await?, ["reload_rejected"]);

    // The state owner had not answered yet.
    let mut request = None;
    let ended = watch(&relay, async |parts| {
        parts.signal(SignalEvent::Reload).await?;
        request = parts.state_core.recv().await;
        parts.signal(SignalEvent::Terminate).await
    })
    .await?;
    let Some(ReloadCoreRequest::ActivateSignal { reply, .. }) = request else {
        return Err("no configuration".into());
    };
    assert!(reply.send(APPLIED).is_ok());
    assert_eq!(told_by(ended.pending_reload).await?, ["reload_applied"]);
    Ok(())
}

#[test]
fn an_operator_gets_no_reload_from_a_relay_that_stops() -> TestResult {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().max_blocking_threads(1).build()?;
    runtime.block_on(async {
        let relay = Relay::new()?;
        // While the only thread for files is busy, no configuration can be read.
        let (release, busy) = sync_channel::<()>(0);
        let ended = watch(&relay, async |parts| {
            let _busy = tokio::task::spawn_blocking(move || busy.recv());
            let port = parts.reload.clone().ok_or("no administration")?;
            let answer = tokio::spawn(async move { port.prepare().await.err() });
            while parts.progress() == 0 {
                tokio::task::yield_now().await;
            }
            // Whoever watches hears the question before the signal.
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            parts.signal(SignalEvent::Terminate).await?;
            assert_eq!(answer.await?, Some(ReloadPrepareFailure::Unavailable));
            Ok(())
        })
        .await?;
        release.send(())?;
        assert_eq!(told_by(ended.pending_reload).await?, [""; 0]);
        Ok(())
    })
}
