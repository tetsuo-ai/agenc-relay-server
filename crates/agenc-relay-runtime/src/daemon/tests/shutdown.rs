//! The end of the daemon, phase by phase.
#![forbid(unsafe_code)]

use std::future::{pending, ready};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use agenc_relay_config::SecretSet;
use agenc_relay_storage::StorageOwner;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{Instant, timeout};

use super::log::{Log, logged_events};
use super::relay::Start;
use super::*;
use crate::RuntimeError;
use crate::admin::{AdminLifecycleControl, admin_lifecycle_channel};
use crate::admission::{RateLimits, TransportAdmission};
use crate::clock::SystemMonotonicClock;
use crate::daemon::owners::report_exit;
use crate::daemon::prepare::runtime_parts;
use crate::daemon::reload::PendingReloadWork;
use crate::daemon::shutdown::{
    NestedOwnerJoins, RuntimeShutdownHooks, TrackedLogFlush, join_or_abort_supervised_remainder,
    validate_shutdown_report,
};
use crate::daemon::watch::ShutdownTrigger;
use crate::daemon::{DaemonExit, finish_daemon_run};
use crate::listener::{ListenerContext, ListenerControl, ListenerSet, ListenerSource};
use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::observe::log::FileLogControl;
use crate::purpose::ListenerPurpose;
use crate::runtime_config::{ConfigRevision, ReloadOutcome, ReloadPrepareFailure};
use crate::state_core::inbox::{
    LifecycleControl, LifecycleFailure, LifecyclePhase, LifecycleRequest, connection_close_channel,
    lifecycle_channel,
};
use crate::supervisor::{
    ChildFailure, ChildName, ShutdownFailure, ShutdownHooks, ShutdownPhase, ShutdownPlan,
    SignalEvent, Supervisor, run_shutdown,
};
use crate::sync::Arc;
use crate::tls::{HandshakeLimiter, MAX_HANDSHAKES_IN_PROGRESS};

/// A shutdown that comes to a stop in one phase or fails there.
struct Played {
    phase: ShutdownPhase,
    failure: Option<ShutdownFailure>,
}

impl ShutdownHooks for Played {
    async fn run(&mut self, phase: ShutdownPhase, _: Duration) -> Result<(), ShutdownFailure> {
        if phase != self.phase {
            return Ok(());
        }
        match self.failure {
            Some(failure) => Err(failure),
            None => pending().await,
        }
    }

    fn stop_deadline_expired(&mut self) {}
}

#[tokio::test(start_paused = true)]
async fn the_first_phase_that_failed_or_took_too_long_is_reported() {
    for phase in ShutdownPhase::ALL {
        for failure in [Some(ShutdownFailure::Storage), None] {
            let (_signals, mut signals) = mpsc::channel(1);
            let mut hooks = Played { phase, failure };
            let report = run_shutdown(ShutdownPlan::DEFAULT, &mut hooks, &mut signals).await;
            let reported = validate_shutdown_report(report);
            assert!(match (reported, failure) {
                (Err(DaemonError::ShutdownFailed(at, reason)), Some(failure)) =>
                    at == phase && reason == failure,
                (Err(DaemonError::ShutdownPhaseTimeout(at)), None) => at == phase,
                _ => false,
            });
        }
    }
}

#[test]
fn a_run_ends_as_it_was_asked_to_if_nothing_failed() -> TestResult {
    let stopped = DaemonExit::Stopped;
    for (trigger, exit) in [
        (ShutdownTrigger::Signal, stopped),
        (ShutdownTrigger::CommittedDie, stopped),
        (
            ShutdownTrigger::CommittedRestart,
            DaemonExit::RestartRequested,
        ),
    ] {
        assert_eq!(finish_daemon_run(Ok(trigger), Ok(()))?, exit);
    }
    for trigger in [
        ShutdownTrigger::Signal,
        ShutdownTrigger::CommittedDie,
        ShutdownTrigger::CommittedRestart,
    ] {
        let ended = finish_daemon_run(Ok(trigger), Err(DaemonError::ShutdownTimeout));
        assert!(matches!(ended, Err(DaemonError::ShutdownTimeout)));
    }
    // The reason for the shutdown says more than what went wrong afterwards.
    let ended = finish_daemon_run(
        Err(DaemonError::TaskFailed),
        Err(DaemonError::ShutdownTimeout),
    );
    assert!(matches!(ended, Err(DaemonError::TaskFailed)));
    Ok(())
}

/// More time than a phase needs.
const PATIENCE: Duration = Duration::from_secs(30);

/// A daemon that is about to end. The test plays its owners.
struct Daemon {
    /// The socket of the operators on this computer.
    socket: PathBuf,
    storage: StorageOwner,
    log: Log,
    log_control: FileLogControl,
    supervisor: Supervisor,
    listeners: ListenerControl,
    listener_exited: oneshot::Receiver<()>,
    lifecycle: LifecycleControl,
    admin: AdminLifecycleControl,
    readiness: Arc<ReadinessGate>,
    signals: mpsc::Receiver<SignalEvent>,
    pending_reload: PendingReloadWork,
    /// The time for the first phase.
    quiesce: Duration,
}

/// What the owners hear during the shutdown.
struct Owners {
    state: mpsc::Receiver<LifecycleRequest>,
    /// What the state owner cannot do.
    refused: Option<LifecyclePhase>,
    admin: mpsc::Receiver<oneshot::Sender<()>>,
    /// The listeners end when this connection has ended.
    connection: oneshot::Sender<()>,
    signals: mpsc::Sender<SignalEvent>,
}

/// Who was asked to take the next step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Administration,
    StateOwner(LifecyclePhase),
}

const STEPS: [Step; 6] = [
    Step::Administration,
    Step::StateOwner(LifecyclePhase::Quiesce),
    Step::Administration,
    Step::StateOwner(LifecyclePhase::Drain),
    Step::StateOwner(LifecyclePhase::Flush),
    Step::StateOwner(LifecyclePhase::Stop),
];

impl Daemon {
    /// Starts what a shutdown closes: the storage, the log and the socket of the operators.
    fn start(config: &Config) -> TestResult<(Self, Owners)> {
        let storage = Start::new(config)?.open_storage()?;
        let log = Log::start(config)?;
        let (parts, mut listeners) = runtime_parts(config, &SecretSet::load(config)?)?;
        listeners.retain(|listener| listener.purpose == ListenerPurpose::AdminLocal);
        let Some(ListenerSource::Unix(socket)) = listeners.first().map(|only| &only.source) else {
            return Err("no socket for operators".into());
        };
        let socket = socket.clone();
        let clock = Box::new(SystemMonotonicClock::start());
        let budget = Arc::clone(&storage.budget);
        let admission = TransportAdmission::new(RateLimits::defaults(), 8, budget, clock)?;
        let mut supervisor = Supervisor::new();
        let listeners = ListenerSet::start(
            listeners,
            ListenerContext {
                budget: Arc::clone(&storage.budget),
                handshakes: HandshakeLimiter::new(MAX_HANDSHAKES_IN_PROGRESS)?,
                client_slots: Arc::new(Semaphore::new(1)),
                admission: Arc::new(admission),
                observer: Arc::clone(&log.observer) as _,
                inbox: mpsc::channel(1).0,
                connection_closes: connection_close_channel().0,
                admin: None,
                limits: parts.connection_limits,
                runtime_config: None,
                federation_accepts: None,
            },
            &supervisor.root_token(),
        )?;
        let control = listeners.control();
        let (connection, connection_ended) = oneshot::channel();
        let (listener_exit, listener_exited) = oneshot::channel();
        supervisor.spawn(ChildName::ListenerSet, |stop| async move {
            listeners.join().await?;
            let written = tokio::select! {
                ended = connection_ended => ended.is_ok(),
                () = stop.cancelled() => false,
            };
            if written {
                let _ = listener_exit.send(());
            }
            Ok(())
        })?;
        let (lifecycle, state) = lifecycle_channel();
        let (admin, admin_steps) = admin_lifecycle_channel();
        let (signal, signals) = mpsc::channel(1);
        let readiness = Arc::new(ReadinessGate::new());
        readiness.mark(ReadinessStage::StateCore);
        let daemon = Self {
            socket,
            storage: storage.owner,
            log_control: log.owner.control(),
            log,
            supervisor,
            listeners: control,
            listener_exited,
            lifecycle,
            admin,
            readiness,
            signals,
            pending_reload: PendingReloadWork {
                preparation: None,
                observe_discarded_signal_preparation: false,
                activation: None,
            },
            quiesce: PATIENCE,
        };
        let owners = Owners {
            state,
            refused: None,
            admin: admin_steps,
            connection,
            signals: signal,
        };
        Ok((daemon, owners))
    }

    async fn shut_down(mut self) -> Result<(), DaemonError> {
        let plan = ShutdownPlan::new(self.quiesce, PATIENCE, PATIENCE, PATIENCE)?;
        let mut hooks = RuntimeShutdownHooks {
            storage_shutdown: self.storage.into_shutdown(),
            supervisor: &mut self.supervisor,
            listeners: &self.listeners,
            lifecycle: &self.lifecycle,
            admin: &self.admin,
            listener_exited: &mut self.listener_exited,
            listener_joined: false,
            readiness: self.readiness,
            observer: self.log.observer,
            log_control: self.log_control,
            log_shutdown: self.log.owner.into_shutdown(),
            pending_reload: self.pending_reload,
            log_flush: TrackedLogFlush::default(),
            stop_failure: None,
        };
        validate_shutdown_report(run_shutdown(plan, &mut hooks, &mut self.signals).await)
    }
}

impl Owners {
    /// Takes every step that it is asked for and tells which ones, until the last one.
    async fn obey(mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        let mut connection = Some(self.connection);
        loop {
            tokio::select! {
                Some(done) = self.admin.recv() => {
                    steps.push(Step::Administration);
                    let _ = done.send(());
                }
                Some(request) = self.state.recv() => {
                    let (phase, reply) = request.into_parts();
                    steps.push(Step::StateOwner(phase));
                    let is_refused = self.refused == Some(phase);
                    let _ = reply.send(if is_refused {
                        Err(LifecycleFailure::Superseded)
                    } else {
                        Ok(())
                    });
                    if phase == LifecyclePhase::Flush
                        && let Some(connection) = connection.take()
                    {
                        let _ = connection.send(());
                    }
                    if phase == LifecyclePhase::Stop {
                        return steps;
                    }
                }
            }
        }
    }
}

/// The storage is closed if it can be opened.
fn assert_storage_closed(config: &Config) -> TestResult {
    Ok(Start::new(config)?.open_storage()?.owner.shutdown()?)
}

#[tokio::test]
async fn a_shutdown_goes_through_its_phases_and_closes_everything() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (daemon, owners) = Daemon::start(&config)?;
    let socket = daemon.socket.clone();
    drop(UnixStream::connect(&socket)?);
    let readiness = Arc::clone(&daemon.readiness);

    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    ended?;
    assert_eq!(steps, STEPS);
    assert!(!readiness.snapshot().state_core);
    assert!(UnixStream::connect(&socket).is_err());
    let mut events = logged_events(&config)?;
    events.retain(|event| event.starts_with("shutdown_"));
    let phases = ["quiesce", "drain", "flush", "stop"];
    assert_eq!(events, phases.map(|phase| format!("shutdown_{phase}")));
    assert_storage_closed(&config)
}

#[tokio::test]
async fn the_last_lines_of_the_clients_are_written_before_the_state_owner_stops() -> TestResult {
    let relay = Relay::new()?;
    let (daemon, mut owners) = Daemon::start(&relay.config()?)?;
    let served = async {
        for _ in 0..2 {
            let done = owners.admin.recv().await.ok_or("no administration")?;
            let _ = done.send(());
            let request = owners.state.recv().await.ok_or("no request")?;
            let _ = request.into_parts().1.send(Ok(()));
        }
        let flush = owners.state.recv().await.ok_or("no request")?;
        let _ = flush.into_parts().1.send(Ok(()));
        let early = timeout(Duration::from_millis(100), owners.state.recv()).await;
        assert!(early.is_err(), "a client still reads its last line");
        assert!(owners.connection.send(()).is_ok());
        let stop = owners.state.recv().await.ok_or("no request")?;
        let (phase, reply) = stop.into_parts();
        assert_eq!(phase, LifecyclePhase::Stop);
        let _ = reply.send(Ok(()));
        TestResult::Ok(())
    };
    let (ended, served) = tokio::join!(daemon.shut_down(), served);
    served?;
    Ok(ended?)
}

#[tokio::test]
async fn a_missing_owner_is_reported_and_everything_else_ends() -> TestResult {
    let failure = |ended: Result<(), DaemonError>| match ended {
        Err(DaemonError::ShutdownFailed(phase, failure)) => Some((phase, failure)),
        _ => None,
    };
    let relay = Relay::new()?;
    let config = relay.config()?;

    let (daemon, mut owners) = Daemon::start(&config)?;
    owners.admin = mpsc::channel(1).1;
    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    assert_eq!(
        failure(ended),
        Some((ShutdownPhase::Quiesce, ShutdownFailure::Administration))
    );
    let mut expected = STEPS.to_vec();
    expected.retain(|step| *step != Step::Administration);
    assert_eq!(steps, expected);
    assert_storage_closed(&config)?;

    let (daemon, mut owners) = Daemon::start(&config)?;
    owners.connection = oneshot::channel().0;
    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    assert_eq!(
        failure(ended),
        Some((ShutdownPhase::Flush, ShutdownFailure::Writer))
    );
    assert_eq!(steps, STEPS);
    assert_storage_closed(&config)?;

    let (mut daemon, owners) = Daemon::start(&config)?;
    // The log ends together with its owner.
    daemon.log_control = Log::start(&Relay::new()?.config()?)?.owner.control();
    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    assert_eq!(
        failure(ended),
        Some((ShutdownPhase::Flush, ShutdownFailure::Writer))
    );
    assert_eq!(steps, STEPS);
    assert_storage_closed(&config)?;

    let (daemon, mut owners) = Daemon::start(&config)?;
    drop(owners.state);
    let obedient = async {
        while let Some(done) = owners.admin.recv().await {
            let _ = done.send(());
        }
    };
    let ended = tokio::select! {
        biased;
        () = obedient => return Err("the administration is not asked any more".into()),
        ended = daemon.shut_down() => ended,
    };
    assert_eq!(
        failure(ended),
        Some((ShutdownPhase::Quiesce, ShutdownFailure::StateCore))
    );
    assert_storage_closed(&config)
}

#[tokio::test]
async fn the_first_failure_is_reported_when_everything_is_closed() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    for (refused, first) in [
        (None, ShutdownFailure::Join),
        (Some(LifecyclePhase::Stop), ShutdownFailure::StateCore),
    ] {
        let (mut daemon, mut owners) = Daemon::start(&config)?;
        owners.refused = refused;
        let failing = |_| async { Err(RuntimeError::InvalidValue) };
        daemon
            .supervisor
            .spawn(ChildName::MaintenanceTask, failing)?;
        let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
        assert!(matches!(
            ended,
            Err(DaemonError::ShutdownFailed(ShutdownPhase::Stop, failure)) if failure == first
        ));
        assert_eq!(steps, STEPS);
        assert_storage_closed(&config)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_second_signal_closes_everything_without_the_other_phases() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (daemon, mut owners) = Daemon::start(&config)?;
    let impatient = async {
        // The administration never says that it is done.
        let _done = owners.admin.recv().await;
        owners.signals.send(SignalEvent::Interrupt).await?;
        let request = owners.state.recv().await.ok_or("no request")?;
        let (phase, reply) = request.into_parts();
        assert_eq!(phase, LifecyclePhase::Stop);
        let _ = reply.send(Ok(()));
        TestResult::Ok(())
    };
    let (ended, impatient) = tokio::join!(daemon.shut_down(), impatient);
    impatient?;
    ended?;
    assert_storage_closed(&config)
}

#[tokio::test]
async fn a_reload_that_is_under_way_ends_before_the_state_owner_does() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (mut daemon, owners) = Daemon::start(&config)?;
    let refused = Err(ReloadPrepareFailure::NoRoom);
    daemon.pending_reload.preparation = Some(Box::pin(ready(refused)));
    daemon.pending_reload.observe_discarded_signal_preparation = true;
    let (ended, _steps) = tokio::join!(daemon.shut_down(), owners.obey());
    ended?;
    let events = logged_events(&config)?;
    assert!(events.contains(&"reload_rejected".to_owned()), "{events:?}");
    Ok(())
}

#[tokio::test]
async fn a_reload_that_outlasts_the_first_phase_still_ends_before_the_daemon() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (mut daemon, mut owners) = Daemon::start(&config)?;
    let (answer, outcome) = oneshot::channel();
    let activation = async { outcome.await.expect("an outcome") };
    daemon.pending_reload.activation = Some(Box::pin(activation));
    daemon.quiesce = Duration::from_secs(1);
    let later = async move {
        // The first step belongs to the second phase, because the first one did not get that far.
        let done = owners.admin.recv().await.ok_or("no administration")?;
        let applied = ReloadOutcome::Applied(ConfigRevision::INITIAL);
        answer.send(applied).map_err(|_| "nobody waits")?;
        let _ = done.send(());
        TestResult::Ok(owners.obey().await)
    };
    let (ended, steps) = tokio::join!(daemon.shut_down(), later);
    assert!(matches!(
        ended,
        Err(DaemonError::ShutdownPhaseTimeout(ShutdownPhase::Quiesce))
    ));
    assert_eq!(steps?, STEPS[3..]);
    let events = logged_events(&config)?;
    assert!(events.contains(&"reload_applied".to_owned()), "{events:?}");
    assert_storage_closed(&config)
}

#[tokio::test(start_paused = true)]
async fn a_task_is_only_aborted_when_the_owners_have_ended() -> TestResult {
    let mut supervisor = Supervisor::new();
    let quick = |_| async { Ok(()) };
    supervisor.spawn(ChildName::AdminOwner, quick)?;
    supervisor.spawn(ChildName::ListenerSet, quick)?;
    let (release, released) = oneshot::channel::<()>();
    supervisor.spawn(ChildName::StateCoreTask, |_| async {
        let _ = released.await;
        Ok(())
    })?;
    supervisor.spawn(ChildName::MaintenanceTask, |_| pending())?;

    let limit = Duration::from_secs(1);
    let owners = NestedOwnerJoins::default();
    let first =
        join_or_abort_supervised_remainder(&mut supervisor, Instant::now() + limit, owners).await;
    assert_eq!(first.unfinished, 2);
    assert!(first.exits.iter().all(|exit| exit.outcome.is_ok()));

    let mut owners = NestedOwnerJoins::default();
    owners.observe_report(&first);
    let _ = release.send(());
    let rest =
        join_or_abort_supervised_remainder(&mut supervisor, Instant::now() + limit, owners).await;
    assert_eq!(rest.unfinished, 0);
    let ends = rest.exits.iter().map(|exit| (exit.name, exit.outcome));
    assert_eq!(
        ends.collect::<Vec<_>>(),
        [
            (ChildName::StateCoreTask, Ok(())),
            (ChildName::MaintenanceTask, Err(ChildFailure::Cancelled)),
        ]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_flush_of_the_log_goes_on_in_the_next_phase() -> TestResult {
    let (written, end) = oneshot::channel::<()>();
    let mut flush = TrackedLogFlush {
        future: Some(Box::pin(async {
            end.await.map_err(|_| ShutdownFailure::Writer)
        })),
        result: None,
    };
    let limit = Duration::from_secs(1);
    assert!(timeout(limit, flush.finish()).await.is_err());
    let _ = written.send(());
    assert_eq!(flush.finish().await, Ok(()));

    // A failure is not forgotten either.
    flush.future = Some(Box::pin(ready(Err(ShutdownFailure::Writer))));
    for _ in 0..2 {
        assert_eq!(flush.finish().await, Err(ShutdownFailure::Writer));
    }
    Ok(())
}

#[tokio::test]
async fn the_end_of_an_owner_is_known_before_its_task_is_joined() -> TestResult {
    let mut supervisor = Supervisor::new();
    let (exit, exited) = oneshot::channel();
    let failure = RuntimeError::InvalidValue;
    supervisor.spawn(ChildName::AdminOwner, |_| {
        report_exit(ready(Err(failure)), exit)
    })?;
    assert_eq!(exited.await?, Err(failure));
    assert_eq!(supervisor.live_children(), 1);
    let exit = supervisor.next_exit().await.ok_or("no exit")?;
    assert_eq!(exit.name, ChildName::AdminOwner);
    assert_eq!(exit.outcome, Err(ChildFailure::Failed(failure)));
    Ok(())
}
