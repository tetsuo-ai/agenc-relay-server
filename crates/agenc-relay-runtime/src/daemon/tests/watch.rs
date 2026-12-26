//! What the daemon does while it runs: it serves reloads and waits for the end.
#![forbid(unsafe_code)]

use std::mem::replace;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use agenc_relay_config::SchemaKey;
use agenc_relay_types::MonotonicTick;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use super::log::{Log, logged_events, logged_lines};
use super::reload::{NAME, OTHER_NAME, state_owner, use_next};
use super::*;
use crate::RuntimeError;
use crate::admin::{AdminProcessAction, admin_process_channel};
use crate::clock::SystemMonotonicClock;
use crate::daemon::reload::Reloads;
use crate::daemon::watch::{ShutdownTrigger, ShutdownWaitInputs, wait_for_shutdown};
use crate::observe::health::{Liveness, SUPERVISOR_STALE_MILLIS};
use crate::runtime_config::{ReloadControl, ReloadInbox, ReloadRefusal, Reloaded, reload_orders};
use crate::state_core::{CorruptionCause, IndeterminateCause, StateCoreExit};
use crate::supervisor::{SIGNAL_EVENT_CAPACITY, SignalEvent};
use crate::sync::Arc;
use crate::test_support::begun;

/// Longer than anything here takes, however much the computer has to do.
const PATIENCE: Duration = Duration::from_secs(120);

/// How the parts of a running daemon reach the one who watches them. The tests play the parts.
struct Parts {
    signals: mpsc::Sender<SignalEvent>,
    operators: mpsc::Sender<AdminProcessAction>,
    reload: ReloadControl,
    state_core: ReloadInbox,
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

    /// Whether the one who watches has taken all signals.
    fn is_every_signal_taken(&self) -> bool {
        self.signals.capacity() == SIGNAL_EVENT_CAPACITY
    }

    /// Waits until this many events are in the log.
    async fn await_events(&self, number: usize) -> TestResult {
        while self.log.events().await?.len() < number {}
        Ok(())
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

/// Watches the parts of this relay while something happens to them, until the run ends, and
/// returns why it ended.
async fn watch(
    relay: &Relay,
    happens: impl AsyncFnOnce(&mut Parts) -> TestResult,
) -> TestResult<Result<ShutdownTrigger, DaemonError>> {
    let (port, state_core) = state_owner(relay)?;
    let (reload, orders) = reload_orders();
    let (signals, mut signal_inbox) = mpsc::channel(SIGNAL_EVENT_CAPACITY);
    let (operators, mut admin_process) = admin_process_channel();
    let (admin, mut admin_exited) = oneshot::channel();
    let (maintenance, mut maintenance_exited) = oneshot::channel();
    let (state, mut state_exited) = oneshot::channel();
    let (listeners, mut listener_exited) = oneshot::channel();
    let mut parts = Parts {
        signals,
        operators,
        reload,
        state_core,
        admin,
        maintenance,
        state,
        listeners,
        liveness: Arc::new(Liveness::new()),
        log: Log::start(&relay.config()?)?,
    };
    let reloads = Reloads {
        config_path: relay.config_file().to_owned(),
        config: parts.state_core.handle.clone(),
        state: port,
        orders,
        observer: Arc::clone(&parts.log.observer),
    };
    let watched = wait_for_shutdown(ShutdownWaitInputs {
        reloads,
        admin_exited: &mut admin_exited,
        admin_process: &mut admin_process,
        signals: &mut signal_inbox,
        maintenance_exited: &mut maintenance_exited,
        state_exited: &mut state_exited,
        listener_exited: &mut listener_exited,
        liveness: Arc::clone(&parts.liveness),
        monotonic: SystemMonotonicClock::start(),
        observer: Arc::clone(&parts.log.observer),
    });
    let watched = async { TestResult::Ok(watched.await) };
    let both = async { tokio::try_join!(watched, happens(&mut parts)) };
    Ok(timeout(PATIENCE, both).await??.0)
}

/// Watches a relay of its own.
async fn end_of_run(
    happens: impl AsyncFnOnce(&mut Parts) -> TestResult,
) -> TestResult<Result<ShutdownTrigger, DaemonError>> {
    watch(&Relay::new()?, happens).await
}

#[tokio::test]
async fn a_signal_or_an_operator_ends_the_run() -> TestResult {
    for signal in [SignalEvent::Terminate, SignalEvent::Interrupt] {
        let end = end_of_run(async |parts| parts.signal(signal).await).await?;
        assert_eq!(end?, ShutdownTrigger::Signal);
    }
    for (action, trigger) in [
        (AdminProcessAction::Die, ShutdownTrigger::CommittedDie),
        (
            AdminProcessAction::Restart,
            ShutdownTrigger::CommittedRestart,
        ),
    ] {
        let end = end_of_run(async |parts| Ok(parts.operators.send(action).await?));
        assert_eq!(end.await??, trigger);
    }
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
    let others: [fn(&mut Parts); 9] = [
        |parts| end(&mut parts.admin, Ok(())),
        |parts| vanish(&mut parts.admin),
        |parts| vanish(&mut parts.state),
        |parts| end(&mut parts.maintenance, Err(RuntimeError::InvalidValue)),
        |parts| vanish(&mut parts.maintenance),
        |parts| end(&mut parts.listeners, ()),
        |parts| vanish(&mut parts.listeners),
        |parts| parts.signals = mpsc::channel(1).0,
        |parts| parts.operators = mpsc::channel(1).0,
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
        assert!(watched.await?.is_err());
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
            assert_eq!(parts.reload.reload().await, Ok(Reloaded::Unchanged));
        }
        parts.signal(SignalEvent::Terminate).await
    });
    assert_eq!(end.await??, ShutdownTrigger::Signal);
    Ok(())
}

#[tokio::test]
async fn the_one_who_watches_shows_often_enough_that_it_is_not_stuck() -> TestResult {
    let end = end_of_run(async |parts| {
        // The one who watches writes down when it moves, in the place of this.
        let never = MonotonicTick::from_ticks(u64::MAX);
        parts.liveness.record_state_core(never);
        parts.liveness.record_supervisor(never);
        assert!(parts.liveness.is_live(never));
        tokio::time::pause();
        tokio::time::sleep(Duration::from_millis(SUPERVISOR_STALE_MILLIS / 2)).await;
        tokio::time::resume();
        assert!(!parts.liveness.is_live(never));
        parts.signal(SignalEvent::Terminate).await
    });
    end.await?.map(|_| ()).map_err(Into::into)
}

/// Why a state owner refuses a configuration.
fn below_use() -> ReloadRefusal {
    ReloadRefusal::BelowUse(SchemaKey::new("storage", "database_max_bytes"))
}

/// A signal can do what an operator can do, and raise a limit too.
#[tokio::test]
async fn a_hangup_makes_the_relay_use_the_changed_configuration() -> TestResult {
    for (answer, event) in [
        (Ok(()), "reload_applied"),
        (Err(below_use()), "reload_rejected"),
    ] {
        let relay = Relay::new()?;
        let watched = watch(&relay, async |parts| {
            relay.edit(NAME, OTHER_NAME)?;
            relay.edit("[limits]\n", "[limits]\nchannels_per_session = 65\n")?;
            parts.signal(SignalEvent::Reload).await?;
            let next = use_next(&mut parts.state_core, answer).await?;
            assert_eq!(&*next.display_name(), "Elsewhere");
            assert_eq!(next.operational_limits().values().channels_per_session, 65);
            parts.await_events(1).await?;
            parts.signal(SignalEvent::Terminate).await
        });
        watched.await??;
        assert_eq!(logged_events(&relay.config()?)?, [event]);
    }
    Ok(())
}

#[tokio::test]
async fn a_hangup_that_cannot_be_followed_is_only_logged() -> TestResult {
    for (before, after, reason) in [
        (
            "connect_timeout_seconds = 10",
            "connect_timeout_seconds = 9",
            "restart_required setting=federation.connect_timeout_seconds",
        ),
        (
            NAME,
            "display_name = 7",
            "invalid_config setting=network.display_name",
        ),
    ] {
        let relay = Relay::new()?;
        let watched = watch(&relay, async |parts| {
            relay.edit(before, after)?;
            parts.signal(SignalEvent::Reload).await?;
            parts.await_events(1).await?;
            assert!(parts.reload.reload().await.is_err());
            parts.signal(SignalEvent::Terminate).await
        });
        watched.await??;
        relay.edit(after, before)?;
        let lines = logged_lines(&relay.config()?)?;
        // The second line is about the operator, who has read the reason as well.
        assert_eq!(lines.len(), 2);
        for line in lines {
            assert!(line.starts_with("event=reload_rejected "), "{line}");
            assert!(line.contains(&format!(" reason={reason} ")), "{line}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn hangups_during_a_reload_cause_a_single_further_one() -> TestResult {
    let relay = Relay::new()?;
    let watched = watch(&relay, async |parts| {
        relay.edit(NAME, OTHER_NAME)?;
        parts.signal(SignalEvent::Reload).await?;
        let first = parts.state_core.requests.recv().await;
        let first = first.ok_or("nobody asks")?;
        for _ in 0..3 {
            parts.signal(SignalEvent::Reload).await?;
        }
        assert!(first.reply.send(Ok(())).is_ok());
        use_next(&mut parts.state_core, Ok(())).await?;
        parts.await_events(2).await?;
        // This is the third one, and no other was waiting.
        assert_eq!(parts.reload.reload().await, Ok(Reloaded::Unchanged));
        parts.signal(SignalEvent::Terminate).await
    });
    watched.await??;
    assert_eq!(logged_events(&relay.config()?)?, ["reload_applied"; 3]);
    Ok(())
}

/// The files may have changed again since the other reload has read them.
#[tokio::test]
async fn an_operator_gets_a_reload_of_their_own_after_the_one_that_is_under_way() -> TestResult {
    let relay = Relay::new()?;
    let watched = watch(&relay, async |parts| {
        relay.edit(NAME, OTHER_NAME)?;
        parts.signal(SignalEvent::Reload).await?;
        let of_the_signal = parts.state_core.requests.recv().await;
        let of_the_signal = of_the_signal.ok_or("nobody asks")?;
        relay.edit(OTHER_NAME, r#"display_name = "Nowhere""#)?;
        let answer = begun(parts.reload.reload()).await;
        assert!(of_the_signal.reply.send(Err(below_use())).is_ok());
        let (answer, next) = tokio::join!(answer, use_next(&mut parts.state_core, Ok(())));
        assert_eq!(answer, Ok(Reloaded::Changed));
        assert_eq!(&*next?.display_name(), "Nowhere");
        parts.signal(SignalEvent::Terminate).await
    });
    watched.await??;
    assert_eq!(
        logged_events(&relay.config()?)?,
        ["reload_rejected", "reload_applied"]
    );
    Ok(())
}

/// The next start reads the configuration anyway. Nobody waits for the state owner, which has
/// other things to do now.
#[tokio::test]
async fn a_relay_that_stops_gives_up_a_reload_that_is_not_in_effect() -> TestResult {
    let relay = Relay::new()?;
    let watched = watch(&relay, async |parts| {
        relay.edit(NAME, OTHER_NAME)?;
        let answer = begun(parts.reload.reload()).await;
        let request = parts.state_core.requests.recv().await;
        let mut request = request.ok_or("nobody asks")?;
        parts.signals.send(SignalEvent::Terminate).await?;
        request.reply.closed().await;
        // Whoever has asked is stopped too, and hears nothing.
        let _unanswered = begun(answer).await;
        Ok(())
    });
    assert_eq!(watched.await??, ShutdownTrigger::Signal);
    assert_eq!(logged_events(&relay.config()?)?, [""; 0]);
    Ok(())
}

#[test]
fn a_relay_that_stops_does_not_wait_for_files() -> TestResult {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().max_blocking_threads(1).build()?;
    runtime.block_on(async {
        // While the only thread for files is busy, no configuration can be read.
        let (release, busy) = sync_channel::<()>(0);
        let end = end_of_run(async |parts| {
            let _busy = tokio::task::spawn_blocking(move || busy.recv());
            parts.signal(SignalEvent::Reload).await?;
            while !parts.is_every_signal_taken() {
                tokio::task::yield_now().await;
            }
            parts.signal(SignalEvent::Terminate).await
        });
        assert_eq!(end.await??, ShutdownTrigger::Signal);
        Ok(release.send(())?)
    })
}
