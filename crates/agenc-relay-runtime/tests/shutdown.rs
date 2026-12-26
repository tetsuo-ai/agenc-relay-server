#![forbid(unsafe_code)]

//! A relay stops in four phases. Each has its time, and a second signal leads straight to the last.
//! The clock is the one of the tests.

use std::future::Future;
use std::iter::zip;
use std::time::Duration;

use agenc_relay_config::ShutdownPhases;
use agenc_relay_runtime::supervisor::{
    Part, ShutdownHooks, ShutdownPhase, ShutdownProblem, ShutdownReport, SignalEvent, run_shutdown,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

const PHASES: ShutdownPhases = ShutdownPhases {
    quiesce_seconds: 5,
    drain_seconds: 20,
    flush_seconds: 10,
    stop_seconds: 6,
};
/// The same in the order of the phases.
const SECONDS: [u64; 4] = [5, 20, 10, 6];
const SECOND: Duration = Duration::from_secs(1);
const TOO_LONG: Duration = Duration::from_secs(1_000);

/// Phases that are done at once, but for the exceptions that a test names.
#[derive(Default)]
struct Hooks {
    slow: Option<(ShutdownPhase, Duration)>,
    failing: Option<(ShutdownPhase, Part)>,
    begun: Vec<ShutdownPhase>,
}

fn of<T: Copy>(exception: Option<(ShutdownPhase, T)>, phase: ShutdownPhase) -> Option<T> {
    exception
        .filter(|(exceptional, _)| *exceptional == phase)
        .map(|(_, value)| value)
}

impl ShutdownHooks for Hooks {
    fn run(
        &mut self,
        phase: ShutdownPhase,
        limit: Duration,
    ) -> impl Future<Output = Result<(), Part>> + Send {
        assert_eq!(limit, phase.limit(PHASES));
        self.begun.push(phase);
        let delay = of(self.slow, phase).unwrap_or_default();
        let result = of(self.failing, phase).map_or(Ok(()), Err);
        async move {
            sleep(delay).await;
            result
        }
    }
}

/// Stops with these signals, each one second after the one before it, and a channel that is closed
/// after the last. Returns the report and the time that it took.
async fn stop(hooks: &mut Hooks, signals: &[SignalEvent]) -> (ShutdownReport, Duration) {
    let started = Instant::now();
    // Nobody takes a signal during the last phase, so there is room for all of them.
    let (sender, mut receiver) = mpsc::channel(4);
    let stopping = async {
        let report = run_shutdown(PHASES, hooks, &mut receiver).await;
        (report, started.elapsed())
    };
    let signalling = async move {
        for signal in signals {
            sleep(SECOND).await;
            let _ = sender.send(*signal).await;
        }
    };
    tokio::join!(stopping, signalling).0
}

const IN_ORDER: ShutdownReport = ShutdownReport {
    problem: None,
    is_over: true,
};

#[tokio::test(start_paused = true)]
async fn the_phases_follow_one_another() {
    let mut hooks = Hooks::default();
    let (report, _) = stop(&mut hooks, &[]).await;
    assert_eq!(hooks.begun, ShutdownPhase::ALL);
    assert_eq!(report, IN_ORDER);
}

#[tokio::test(start_paused = true)]
async fn a_phase_that_takes_too_long_is_left_when_its_time_is_over() {
    for (phase, seconds) in zip(ShutdownPhase::ALL, SECONDS) {
        let mut hooks = Hooks {
            slow: Some((phase, TOO_LONG)),
            ..Hooks::default()
        };
        let (report, time) = stop(&mut hooks, &[]).await;
        assert_eq!(time, Duration::from_secs(seconds));
        assert_eq!(hooks.begun, ShutdownPhase::ALL);
        assert_eq!(report.problem, Some(ShutdownProblem::TookTooLong(phase)));
        // Nothing is left to do after the last phase but to give up.
        assert_eq!(report.is_over, phase != ShutdownPhase::Stop);
    }
}

#[tokio::test(start_paused = true)]
async fn the_phases_after_a_failed_one_still_run() {
    for phase in ShutdownPhase::ALL {
        let mut hooks = Hooks {
            failing: Some((phase, Part::Administration)),
            ..Hooks::default()
        };
        let (report, _) = stop(&mut hooks, &[]).await;
        assert_eq!(hooks.begun, ShutdownPhase::ALL);
        let failed = ShutdownProblem::Failed(phase, Part::Administration);
        assert_eq!(report.problem, Some(failed));
        assert!(report.is_over);
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_problem_of_several_is_reported() {
    let mut hooks = Hooks {
        slow: Some((ShutdownPhase::Stop, TOO_LONG)),
        failing: Some((ShutdownPhase::Drain, Part::StateOwner)),
        ..Hooks::default()
    };
    let (report, _) = stop(&mut hooks, &[]).await;
    let first = ShutdownProblem::Failed(ShutdownPhase::Drain, Part::StateOwner);
    assert_eq!(report.problem, Some(first));
    assert!(!report.is_over);
}

#[tokio::test(start_paused = true)]
async fn a_second_signal_to_stop_leads_straight_to_the_last_phase() {
    let mut hooks = Hooks {
        slow: Some((ShutdownPhase::Drain, TOO_LONG)),
        ..Hooks::default()
    };
    // A signal to load the configuration again changes nothing.
    let signals = [SignalEvent::Reload, SignalEvent::Stop];
    let (report, time) = stop(&mut hooks, &signals).await;
    assert_eq!(time, 2 * SECOND);
    assert_eq!(report, IN_ORDER);
    let begun = [
        ShutdownPhase::Quiesce,
        ShutdownPhase::Drain,
        ShutdownPhase::Stop,
    ];
    assert_eq!(hooks.begun, begun);
}

#[tokio::test(start_paused = true)]
async fn no_signal_cuts_the_last_phase_short() {
    let mut hooks = Hooks {
        slow: Some((ShutdownPhase::Stop, 3 * SECOND)),
        ..Hooks::default()
    };
    let signals = [SignalEvent::Stop, SignalEvent::Stop];
    let (report, time) = stop(&mut hooks, &signals).await;
    assert_eq!(time, 3 * SECOND);
    assert_eq!(report, IN_ORDER);
}
