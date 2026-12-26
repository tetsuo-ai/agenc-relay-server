//! The signals that stop the relay or make it read its configuration again.

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::cancel::CancellationToken;

/// How many signals can wait until the daemon looks at them.
pub const SIGNAL_EVENT_CAPACITY: usize = 64;

/// What a signal asks of the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalEvent {
    /// SIGTERM and SIGINT: stop. The second one leads straight to the last phase.
    Stop,
    /// SIGHUP: read the configuration again.
    Reload,
}

/// Collects every SIGHUP from now on for [`run_signal_task`]. Without this the signal ends the
/// process.
pub fn collect_hangups() -> Result<Signal, RuntimeError> {
    signal(SignalKind::hangup()).map_err(|_| RuntimeError::InvalidValue)
}

/// Hands on the signals until the token is cancelled, or nobody hears them any more.
pub async fn run_signal_task(
    token: CancellationToken,
    mut hangup: Signal,
    sender: mpsc::Sender<SignalEvent>,
) -> Result<(), RuntimeError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| RuntimeError::InvalidValue)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| RuntimeError::InvalidValue)?;
    let hand_on = async {
        loop {
            let event = tokio::select! {
                _ = terminate.recv() => SignalEvent::Stop,
                _ = interrupt.recv() => SignalEvent::Stop,
                _ = hangup.recv() => SignalEvent::Reload,
            };
            if sender.send(event).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = token.cancelled() => {}
        () = hand_on => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustix::process::{self, getpid, kill_process};
    use tokio::task::yield_now;
    use tokio::time::timeout;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn every_signal_is_handed_on() -> TestResult {
        let token = CancellationToken::root();
        let (sender, mut signals) = mpsc::channel(1);
        let task = tokio::spawn(run_signal_task(token.clone(), collect_hangups()?, sender));
        // The task collects the other signals as soon as it runs.
        yield_now().await;
        for (signal, event) in [
            (process::Signal::TERM, SignalEvent::Stop),
            (process::Signal::INT, SignalEvent::Stop),
            (process::Signal::HUP, SignalEvent::Reload),
            (process::Signal::TERM, SignalEvent::Stop),
        ] {
            kill_process(getpid(), signal)?;
            assert_eq!(signals.recv().await, Some(event));
        }
        token.cancel();
        Ok(task.await??)
    }

    /// In the last phase of a stop nobody looks at the signals any more.
    #[tokio::test]
    async fn the_task_can_end_although_nobody_takes_its_signals() -> TestResult {
        let token = CancellationToken::root();
        let (sender, _signals) = mpsc::channel(1);
        sender.try_send(SignalEvent::Reload)?;
        let task = tokio::spawn(run_signal_task(token.clone(), collect_hangups()?, sender));
        yield_now().await;
        let mut hangups = collect_hangups()?;
        kill_process(getpid(), process::Signal::HUP)?;
        hangups.recv().await;
        // Now the task has it too, and wants to hand it on.
        yield_now().await;
        token.cancel();
        Ok(timeout(Duration::from_secs(60), task).await???)
    }
}
