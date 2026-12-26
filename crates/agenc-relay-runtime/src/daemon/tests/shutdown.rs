//! The end of the daemon, phase by phase.
#![forbid(unsafe_code)]

use std::env;
use std::future::{pending, ready};
use std::mem::replace;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use agenc_relay_config::{RateTable, SecretSet, ShutdownPhases, ValidationDepth, load_config};
use tokio::runtime::Runtime;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::timeout;

use super::log::{Log, logged_events};
use super::relay::Start;
use super::*;
use crate::RuntimeError;
use crate::admin::admin_lifecycle_channel;
use crate::admission::TransportAdmission;
use crate::clock::SystemMonotonicClock;
use crate::daemon::owners::report_exit;
use crate::daemon::prepare::runtime_parts;
use crate::daemon::shutdown::RuntimeShutdownHooks;
use crate::daemon::watch::ShutdownTrigger;
use crate::daemon::{DaemonExit, finish_daemon_run};
use crate::listener::{ListenerContext, ListenerSet, ListenerSource};
use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::{
    LifecyclePhase, LifecycleRequest, connection_close_channel, lifecycle_channel,
};
use crate::state_core::{CorruptionCause, StateCoreExit};
use crate::supervisor::{
    CRASH_EXIT_CODE, Part, ShutdownPhase, ShutdownProblem, SignalEvent, Supervisor,
};
use crate::sync::Arc;
use crate::tls::{HandshakeLimiter, MAX_HANDSHAKES_IN_PROGRESS};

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
        let ended = finish_daemon_run(Ok(trigger), Err(DaemonError::RuntimeStart));
        assert!(matches!(ended, Err(DaemonError::RuntimeStart)));
    }
    // The reason for the shutdown says more than what went wrong afterwards.
    let ended = finish_daemon_run(Err(DaemonError::CoreDumps), Err(DaemonError::RuntimeStart));
    assert!(matches!(ended, Err(DaemonError::CoreDumps)));
    Ok(())
}

/// More time than a phase needs, however much the computer has to do.
const PATIENCE: ShutdownPhases = ShutdownPhases {
    quiesce_seconds: 60,
    drain_seconds: 60,
    flush_seconds: 60,
    stop_seconds: 60,
};

/// A daemon that is about to end. The test plays its owners.
struct Daemon {
    /// The socket of the operators on this computer.
    socket: PathBuf,
    hooks: RuntimeShutdownHooks,
    phases: ShutdownPhases,
    signals: mpsc::Receiver<SignalEvent>,
}

/// What the owners hear during the shutdown.
struct Owners {
    state: mpsc::Receiver<LifecycleRequest>,
    /// The state owner ends when it is asked for this, and why.
    fails: Option<(LifecyclePhase, StateCoreExit)>,
    state_exit: oneshot::Sender<StateCoreExit>,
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

/// The steps without those that this part takes.
fn steps_without(part: Part) -> Vec<Step> {
    let taker = |step: &Step| match step {
        Step::Administration => Part::Administration,
        Step::StateOwner(_) => Part::StateOwner,
    };
    STEPS
        .into_iter()
        .filter(|step| taker(step) != part)
        .collect()
}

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
        let admission = TransportAdmission::new(RateTable::defaults(), 8, budget, clock);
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
        supervisor.spawn(Part::Listeners, |stop| async move {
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
        let (state_exit, state_exited) = oneshot::channel();
        let (admin, admin_steps) = admin_lifecycle_channel();
        let (signal, signals) = mpsc::channel(1);
        let readiness = Arc::new(ReadinessGate::new());
        readiness.mark(ReadinessStage::StateCore);
        readiness.mark(ReadinessStage::Federation);
        let daemon = Self {
            socket,
            hooks: RuntimeShutdownHooks {
                storage: storage.owner.into_shutdown(),
                log: log.owner,
                supervisor,
                listeners: control,
                listener_exited,
                admin,
                lifecycle,
                state_exited,
                readiness,
                observer: log.observer,
            },
            phases: PATIENCE,
            signals,
        };
        let owners = Owners {
            state,
            fails: None,
            state_exit,
            admin: admin_steps,
            connection,
            signals: signal,
        };
        Ok((daemon, owners))
    }

    async fn shut_down(mut self) -> Result<DaemonExit, DaemonError> {
        let trigger = Ok(ShutdownTrigger::Signal);
        let config_file = Path::new("config.toml");
        let ended = self
            .hooks
            .shut_down(trigger, self.phases, &mut self.signals, config_file);
        Box::pin(ended).await
    }
}

impl Owners {
    /// Takes every step that it is asked for and tells which ones, until nobody can ask any more.
    async fn obey(mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        loop {
            tokio::select! {
                Some(done) = self.admin.recv() => {
                    steps.push(Step::Administration);
                    let _ = done.send(());
                }
                Some(request) = self.state.recv() => {
                    steps.push(Step::StateOwner(request.phase));
                    self.play_state_owner(request);
                }
                else => return steps,
            }
        }
    }

    fn play_state_owner(&mut self, request: LifecycleRequest) {
        let LifecycleRequest { phase, reply } = request;
        if let Some((at, exit)) = self.fails
            && at == phase
        {
            // It does not answer, and nobody can ask it any more.
            self.state = mpsc::channel(1).1;
            return end(&mut self.state_exit, exit);
        }
        let _ = reply.send(());
        match phase {
            LifecyclePhase::Quiesce | LifecyclePhase::Drain => {}
            LifecyclePhase::Flush => end(&mut self.connection, ()),
            LifecyclePhase::Stop => end(&mut self.state_exit, StateCoreExit::Stopped),
        }
    }
}

/// A part tells how it ends.
fn end<T>(part: &mut oneshot::Sender<T>, how: T) {
    let _ = replace(part, oneshot::channel().0).send(how);
}

/// The storage is closed if it can be opened.
fn assert_storage_closed(config: &Config) -> TestResult {
    Ok(Start::new(config)?.open_storage()?.owner.shutdown()?)
}

/// What went wrong in a shutdown that did not end in order.
fn problem(ended: Result<DaemonExit, DaemonError>) -> Option<ShutdownProblem> {
    match ended {
        Err(DaemonError::Shutdown(problem)) => Some(problem),
        _ => None,
    }
}

#[tokio::test]
async fn a_shutdown_goes_through_its_phases_and_closes_everything() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (daemon, owners) = Daemon::start(&config)?;
    let socket = daemon.socket.clone();
    drop(UnixStream::connect(&socket)?);
    let readiness = Arc::clone(&daemon.hooks.readiness);

    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    assert_eq!(ended?, DaemonExit::Stopped);
    assert_eq!(steps, STEPS);
    assert!(!readiness.ready());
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
            let _ = request.reply.send(());
        }
        let flush = owners.state.recv().await.ok_or("no request")?;
        let _ = flush.reply.send(());
        let early = timeout(Duration::from_millis(100), owners.state.recv()).await;
        assert!(early.is_err(), "a client still reads its last line");
        assert!(owners.connection.send(()).is_ok());
        let stop = owners.state.recv().await.ok_or("no request")?;
        assert_eq!(stop.phase, LifecyclePhase::Stop);
        let _ = stop.reply.send(());
        TestResult::Ok(())
    };
    let (ended, served) = tokio::join!(daemon.shut_down(), served);
    served?;
    assert_eq!(ended?, DaemonExit::Stopped);
    Ok(())
}

#[tokio::test]
async fn a_missing_owner_is_named_and_everything_else_ends() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    for (part, phase) in [
        (Part::Administration, ShutdownPhase::Quiesce),
        (Part::StateOwner, ShutdownPhase::Quiesce),
        (Part::Listeners, ShutdownPhase::Flush),
    ] {
        let (daemon, mut owners) = Daemon::start(&config)?;
        match part {
            Part::Administration => owners.admin = mpsc::channel(1).1,
            Part::StateOwner => owners.state = mpsc::channel(1).1,
            _ => owners.connection = oneshot::channel().0,
        }
        let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
        assert_eq!(problem(ended), Some(ShutdownProblem::Failed(phase, part)));
        assert_eq!(steps, steps_without(part));
        assert_storage_closed(&config)?;
    }
    Ok(())
}

/// The phase that waits for it only finds that it is gone.
#[tokio::test]
async fn a_state_owner_that_fails_during_the_shutdown_says_why() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let exit = StateCoreExit::Corrupt(CorruptionCause::ApplyFailed);
    for phase in [LifecyclePhase::Drain, LifecyclePhase::Stop] {
        let (daemon, mut owners) = Daemon::start(&config)?;
        owners.fails = Some((phase, exit));
        let (ended, _) = tokio::join!(daemon.shut_down(), owners.obey());
        assert!(matches!(ended, Err(DaemonError::StateCore(reason)) if reason == exit));
        assert_storage_closed(&config)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_task_that_failed_is_named_when_everything_is_closed() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (mut daemon, owners) = Daemon::start(&config)?;
    let failing = |_| ready(Err(RuntimeError::InvalidValue));
    let supervisor = &mut daemon.hooks.supervisor;
    supervisor.spawn(Part::Maintenance, failing)?;
    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    let failed = ShutdownProblem::Failed(ShutdownPhase::Stop, Part::Maintenance);
    assert_eq!(problem(ended), Some(failed));
    assert_eq!(steps, STEPS);
    assert_storage_closed(&config)
}

/// The daemon has seen the end of the listeners then, and cannot wait for it a second time.
#[tokio::test]
async fn listeners_that_ended_before_the_shutdown_are_not_waited_for() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (mut daemon, mut owners) = Daemon::start(&config)?;
    daemon.hooks.listeners.stop_accepting();
    end(&mut owners.connection, ());
    (&mut daemon.hooks.listener_exited).await?;
    let (ended, steps) = tokio::join!(daemon.shut_down(), owners.obey());
    assert_eq!(ended?, DaemonExit::Stopped);
    assert_eq!(steps, STEPS);
    assert_storage_closed(&config)
}

#[tokio::test]
async fn a_second_signal_closes_everything_without_the_other_phases() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (daemon, mut owners) = Daemon::start(&config)?;
    let impatient = async {
        // The administration never says that it is done.
        let _done = owners.admin.recv().await;
        owners.signals.send(SignalEvent::Stop).await?;
        let request = owners.state.recv().await.ok_or("no request")?;
        assert_eq!(request.phase, LifecyclePhase::Stop);
        let _ = request.reply.send(());
        TestResult::Ok(())
    };
    let (ended, impatient) = tokio::join!(daemon.shut_down(), impatient);
    impatient?;
    assert_eq!(ended?, DaemonExit::Stopped);
    assert_storage_closed(&config)
}

#[tokio::test]
async fn a_phase_that_takes_too_long_does_not_hold_up_the_others() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let (mut daemon, mut owners) = Daemon::start(&config)?;
    daemon.phases.quiesce_seconds = 1;
    let slow = async {
        // The administration does not answer before the second phase asks it again.
        let _done = owners.admin.recv().await;
        owners.obey().await
    };
    let (ended, steps) = tokio::join!(daemon.shut_down(), slow);
    let late = ShutdownProblem::TookTooLong(ShutdownPhase::Quiesce);
    assert_eq!(problem(ended), Some(late));
    assert_eq!(steps, STEPS[2..]);
    assert_storage_closed(&config)
}

/// Everything would wait for the part that does not end, so the process has to go. The test starts
/// itself once more to see how.
#[test]
fn a_relay_that_cannot_stop_ends_and_says_why() -> TestResult {
    const HANGS: &str = "AGENC_RELAY_TEST_HANGS";
    if let Some(config_file) = env::var_os(HANGS) {
        let config = load_config(Path::new(&config_file), ValidationDepth::Document)?;
        return Runtime::new()?.block_on(async {
            let (mut daemon, owners) = Daemon::start(&config)?;
            let supervisor = &mut daemon.hooks.supervisor;
            supervisor.spawn(Part::Links, |_| pending())?;
            daemon.phases.stop_seconds = 1;
            let (ended, _) = tokio::join!(daemon.shut_down(), owners.obey());
            ended?;
            Ok(())
        });
    }
    let relay = Relay::new()?;
    let name = "daemon::tests::shutdown::a_relay_that_cannot_stop_ends_and_says_why";
    let ended = Command::new(env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(HANGS, relay.config_file())
        .output()?;
    let said = String::from_utf8(ended.stderr)?;
    assert_eq!(ended.status.code(), Some(CRASH_EXIT_CODE), "{said}");
    let reason = "arcd: the relay did not stop in time: stop_seconds ";
    assert!(said.starts_with(reason), "{said}");
    Ok(())
}

#[tokio::test]
async fn the_end_of_an_owner_is_known_before_its_task_is_joined() -> TestResult {
    let mut supervisor = Supervisor::new();
    let (exit, exited) = oneshot::channel();
    let failure = RuntimeError::InvalidValue;
    supervisor.spawn(Part::Administration, |_| {
        report_exit(ready(Err(failure)), exit)
    })?;
    assert_eq!(exited.await?, Err(failure));
    assert_eq!(supervisor.join_all().await, Err(Part::Administration));
    Ok(())
}
