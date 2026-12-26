//! How the state owner comes to its end: phase after phase, each when the one before is over.

use agenc_relay_client_wire::WireMessage;

use super::inbox::{CloseReason, LifecyclePhase, LifecycleRequest};
use super::{StateCore, StateCoreExit};

/// How far a stop has come.
#[derive(Default)]
pub(super) struct Stopping {
    /// Who waits for the end of a phase.
    waiting: Vec<LifecycleRequest>,
    /// Whether the clients have been told.
    is_told: bool,
}

impl Stopping {
    /// Takes a request of the daemon. The state owner takes nothing new any more. [`Drain`] and
    /// [`Flush`] have to wait for work; [`Stop`] ends the state owner at once.
    ///
    /// [`Drain`]: LifecyclePhase::Drain
    /// [`Flush`]: LifecyclePhase::Flush
    /// [`Stop`]: LifecyclePhase::Stop
    pub(super) fn ask(&mut self, request: LifecycleRequest) -> Option<StateCoreExit> {
        match request.phase {
            LifecyclePhase::Drain | LifecyclePhase::Flush => {
                self.waiting.push(request);
                None
            }
            LifecyclePhase::Quiesce => {
                let _told = request.reply.send(());
                None
            }
            LifecyclePhase::Stop => {
                let _told = request.reply.send(());
                Some(StateCoreExit::Stopped)
            }
        }
    }

    /// Whether somebody waits for the end of this phase or of a later one.
    pub(super) fn waits_for(&self, phase: LifecyclePhase) -> bool {
        self.waiting.iter().any(|request| request.phase >= phase)
    }

    /// This phase is over, and those before it.
    fn finish(&mut self, phase: LifecyclePhase) {
        for request in self
            .waiting
            .extract_if(.., |request| request.phase <= phase)
        {
            let _told = request.reply.send(());
        }
    }
}

impl StateCore {
    /// Goes on with a stop, now that all work is done which was begun.
    pub(super) fn continue_stop(&mut self, stopping: &mut Stopping) {
        if !stopping.waits_for(LifecyclePhase::Drain) {
            return;
        }
        if !stopping.is_told {
            stopping.is_told = true;
            self.tell_clients_of_stop();
        }
        stopping.finish(LifecyclePhase::Drain);
        // A connection ends when its client has read everything. All work that was begun is done, so
        // the ends of the sessions are stored as well.
        if self.context.sessions.is_empty() {
            stopping.finish(LifecyclePhase::Flush);
        }
    }

    /// Writes a last line to every client. Its connection closes when it has read everything.
    fn tell_clients_of_stop(&mut self) {
        let connections: Vec<_> = self.context.sessions.generations().collect();
        for generation in connections {
            let prefix = self.context.server_prefix();
            let farewell = WireMessage::new(prefix, "ERROR", &[], Some("Server shutting down"));
            self.context
                .part_with(generation, farewell.ok(), CloseReason::Shutdown);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;

    use super::*;

    /// Asks for a phase and returns what the daemon waits on.
    fn ask(
        stopping: &mut Stopping,
        phase: LifecyclePhase,
    ) -> (Option<StateCoreExit>, oneshot::Receiver<()>) {
        let (reply, answer) = oneshot::channel();
        (stopping.ask(LifecycleRequest { phase, reply }), answer)
    }

    #[test]
    fn everybody_who_waits_for_a_phase_hears_of_its_end() {
        let mut stopping = Stopping::default();
        assert!(!stopping.waits_for(LifecyclePhase::Quiesce));
        let (exit, mut quiesced) = ask(&mut stopping, LifecyclePhase::Quiesce);
        assert_eq!((exit, quiesced.try_recv()), (None, Ok(())));
        let (_, mut drained) = ask(&mut stopping, LifecyclePhase::Drain);
        assert!(!stopping.waits_for(LifecyclePhase::Flush));
        let (exit, mut flushed) = ask(&mut stopping, LifecyclePhase::Flush);
        let (_, mut flushed_as_well) = ask(&mut stopping, LifecyclePhase::Flush);
        assert_eq!(exit, None);
        assert!(drained.try_recv().is_err() && flushed.try_recv().is_err());
        stopping.finish(LifecyclePhase::Drain);
        assert_eq!(drained.try_recv(), Ok(()));
        assert!(flushed.try_recv().is_err());
        assert!(stopping.waits_for(LifecyclePhase::Drain));
        stopping.finish(LifecyclePhase::Flush);
        assert_eq!(
            [flushed.try_recv(), flushed_as_well.try_recv()],
            [Ok(()), Ok(())]
        );
        assert!(!stopping.waits_for(LifecyclePhase::Quiesce));
    }

    #[test]
    fn the_last_phase_waits_for_nothing() {
        let mut stopping = Stopping::default();
        let (_, mut flushed) = ask(&mut stopping, LifecyclePhase::Flush);
        let (exit, mut stopped) = ask(&mut stopping, LifecyclePhase::Stop);
        assert_eq!(exit, Some(StateCoreExit::Stopped));
        assert_eq!(stopped.try_recv(), Ok(()));
        assert!(flushed.try_recv().is_err());
    }
}
