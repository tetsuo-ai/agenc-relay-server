//! The four phases in which a relay stops.
//!
//! The configuration says how long each phase may take. If one fails or takes longer, the next one
//! begins all the same. A second signal to stop leads straight to the last phase, and a signal to
//! read the configuration again changes nothing.

use std::future::Future;
use std::time::Duration;

use agenc_relay_config::ShutdownPhases;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{Part, SignalEvent};

/// The phases of a stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownPhase {
    /// Nobody gets in any more, and nothing new is begun.
    Quiesce,
    /// Started work is finished.
    Drain,
    /// The clients read their last lines, and all sessions end.
    Flush,
    /// The tasks end, and the database and the log are closed.
    Stop,
}

impl ShutdownPhase {
    /// The phases in their order.
    pub const ALL: [Self; 4] = [Self::Quiesce, Self::Drain, Self::Flush, Self::Stop];

    /// The name of the phase, as its setting has it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Quiesce => "quiesce",
            Self::Drain => "drain",
            Self::Flush => "flush",
            Self::Stop => "stop",
        }
    }

    /// How long the phase may take.
    #[must_use]
    pub const fn limit(self, phases: ShutdownPhases) -> Duration {
        Duration::from_secs(match self {
            Self::Quiesce => phases.quiesce_seconds,
            Self::Drain => phases.drain_seconds,
            Self::Flush => phases.flush_seconds,
            Self::Stop => phases.stop_seconds,
        })
    }
}

/// What went wrong in a phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownProblem {
    /// The phase took longer than it may.
    TookTooLong(ShutdownPhase),
    /// This part of the relay failed in the phase.
    Failed(ShutdownPhase, Part),
}

/// How a stop went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    /// What went wrong first.
    pub problem: Option<ShutdownProblem>,
    /// Whether the last phase was over in time. If not, something still runs.
    pub is_over: bool,
}

/// What a relay does in each phase.
pub trait ShutdownHooks {
    /// Does the work of a phase. It is given up if it takes longer than `limit`.
    fn run(
        &mut self,
        phase: ShutdownPhase,
        limit: Duration,
    ) -> impl Future<Output = Result<(), Part>> + Send;
}

/// Goes through the phases.
pub async fn run_shutdown<H: ShutdownHooks>(
    phases: ShutdownPhases,
    hooks: &mut H,
    signals: &mut mpsc::Receiver<SignalEvent>,
) -> ShutdownReport {
    let [first @ .., last] = ShutdownPhase::ALL;
    let mut problem = None;
    for phase in first {
        tokio::select! {
            biased;
            ended = run_phase(phases, hooks, phase) => problem = problem.or(ended.err()),
            () = second_signal(signals) => break,
        }
    }
    let ended = run_phase(phases, hooks, last).await;
    ShutdownReport {
        problem: problem.or(ended.err()),
        is_over: !matches!(ended, Err(ShutdownProblem::TookTooLong(_))),
    }
}

async fn run_phase<H: ShutdownHooks>(
    phases: ShutdownPhases,
    hooks: &mut H,
    phase: ShutdownPhase,
) -> Result<(), ShutdownProblem> {
    let limit = phase.limit(phases);
    match timeout(limit, hooks.run(phase, limit)).await {
        Ok(ended) => ended.map_err(|part| ShutdownProblem::Failed(phase, part)),
        Err(_) => Err(ShutdownProblem::TookTooLong(phase)),
    }
}

/// Waits until the relay is told again to stop.
async fn second_signal(signals: &mut mpsc::Receiver<SignalEvent>) {
    while let Some(signal) = signals.recv().await {
        if signal == SignalEvent::Stop {
            return;
        }
    }
    std::future::pending().await
}
