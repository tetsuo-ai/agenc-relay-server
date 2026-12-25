#![forbid(unsafe_code)]

//! A relay stops in four phases. Each has its time, and a second signal leads straight to the last.
//! The clock is the one of the tests.

use std::error::Error;
use std::future::Future;
use std::time::Duration;

use agenc_relay_runtime::supervisor::SignalEvent;
use agenc_relay_runtime::supervisor::{
    PhaseOutcome, ShutdownFailure, ShutdownHooks, ShutdownPhase, ShutdownPlan, ShutdownProblem,
    ShutdownProblemKind, ShutdownReport, run_shutdown,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

type TestResult = Result<(), Box<dyn Error>>;

const PLAN: ShutdownPlan = ShutdownPlan::DEFAULT;
const SECOND: Duration = Duration::from_secs(1);
const TOO_LONG: Duration = Duration::from_secs(1_000);

/// Phases that are done at once, but for the exceptions that a test names.
#[derive(Default)]
struct Hooks {
    slow: Option<(ShutdownPhase, Duration)>,
    failing: Option<(ShutdownPhase, ShutdownFailure)>,
    begun: Vec<ShutdownPhase>,
    is_out_of_time: bool,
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
        budget: Duration,
    ) -> impl Future<Output = Result<(), ShutdownFailure>> + Send {
        assert_eq!(budget, PLAN.budget(phase));
        self.begun.push(phase);
        let delay = of(self.slow, phase).unwrap_or_default();
        let result = of(self.failing, phase).map_or(Ok(()), Err);
        async move {
            sleep(delay).await;
            result
        }
    }

    fn stop_deadline_expired(&mut self) {
        self.is_out_of_time = true;
    }
}

/// Stops with these signals, each one second after the one before it, and a channel that is closed
/// after the last. Returns the report and the time that it took.
async fn stop(hooks: &mut Hooks, signals: &[SignalEvent]) -> (ShutdownReport, Duration) {
    let started = Instant::now();
    let (sender, mut receiver) = mpsc::channel(1);
    let stopping = async {
        let report = run_shutdown(PLAN, hooks, &mut receiver).await;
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

fn outcomes(report: &ShutdownReport) -> [PhaseOutcome; 4] {
    ShutdownPhase::ALL.map(|phase| report.outcome(phase))
}

const fn failure(phase: ShutdownPhase, failure: ShutdownFailure) -> Option<ShutdownProblem> {
    Some(ShutdownProblem {
        phase,
        kind: ShutdownProblemKind::Failed(failure),
    })
}

#[tokio::test(start_paused = true)]
async fn the_phases_follow_one_another() -> TestResult {
    let mut hooks = Hooks::default();
    let (report, _) = stop(&mut hooks, &[]).await;
    assert_eq!(hooks.begun, ShutdownPhase::ALL);
    assert_eq!(outcomes(&report), [PhaseOutcome::Completed; 4]);
    assert_eq!(report.first_problem(), None);
    assert!(!report.interrupted() && !hooks.is_out_of_time);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_phase_that_takes_too_long_is_left_when_its_time_is_over() -> TestResult {
    for phase in ShutdownPhase::ALL {
        let mut hooks = Hooks {
            slow: Some((phase, TOO_LONG)),
            ..Hooks::default()
        };
        let (report, time) = stop(&mut hooks, &[]).await;
        assert_eq!(time, PLAN.budget(phase));
        assert_eq!(hooks.begun, ShutdownPhase::ALL);
        assert_eq!(report.outcome(phase), PhaseOutcome::TimedOut);
        let kind = ShutdownProblemKind::TimedOut;
        assert_eq!(
            report.first_problem(),
            Some(ShutdownProblem { phase, kind })
        );
        assert_eq!(hooks.is_out_of_time, phase == ShutdownPhase::Stop);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_phases_after_a_failed_one_still_run() -> TestResult {
    for phase in ShutdownPhase::ALL {
        let mut hooks = Hooks {
            failing: Some((phase, ShutdownFailure::Storage)),
            ..Hooks::default()
        };
        let (report, _) = stop(&mut hooks, &[]).await;
        assert_eq!(hooks.begun, ShutdownPhase::ALL);
        assert_eq!(
            report.outcome(phase),
            PhaseOutcome::Failed(ShutdownFailure::Storage)
        );
        assert_eq!(
            report.first_problem(),
            failure(phase, ShutdownFailure::Storage)
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_second_signal_to_stop_leads_straight_to_the_last_phase() -> TestResult {
    let mut hooks = Hooks {
        slow: Some((ShutdownPhase::Drain, TOO_LONG)),
        ..Hooks::default()
    };
    // A signal to load the configuration again changes nothing.
    let signals = [SignalEvent::Reload, SignalEvent::Interrupt];
    let (report, time) = stop(&mut hooks, &signals).await;
    assert_eq!(time, 2 * SECOND);
    assert!(report.interrupted());
    let skipped = PhaseOutcome::Skipped;
    let completed = PhaseOutcome::Completed;
    assert_eq!(outcomes(&report), [completed, skipped, skipped, completed]);
    let begun = [
        ShutdownPhase::Quiesce,
        ShutdownPhase::Drain,
        ShutdownPhase::Stop,
    ];
    assert_eq!(hooks.begun, begun);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn no_signal_cuts_the_last_phase_short() -> TestResult {
    let mut hooks = Hooks {
        slow: Some((ShutdownPhase::Stop, 3 * SECOND)),
        ..Hooks::default()
    };
    let signals = [SignalEvent::Terminate, SignalEvent::Interrupt];
    let (report, time) = stop(&mut hooks, &signals).await;
    assert_eq!(time, 3 * SECOND);
    assert_eq!(outcomes(&report), [PhaseOutcome::Completed; 4]);
    assert!(!report.interrupted());
    Ok(())
}
