//! What the router has to say to one client line.

use agenc_relay_client_wire::{Answer, ParsedMessage, WireMessage};

use crate::RuntimeError;
use crate::client_render::send_answer;
use crate::connection::ConnectionGeneration;
use crate::observe::metrics::ResultClass;
use crate::state_core::{CommandObservation, StateCoreContext};

/// One client line while the router works on it.
///
/// What the router sends because of the line is collected here and leaves as
/// one marked answer when the line is finished. A line that is handed over is
/// answered by its new owner, and nothing more is sent for it here.
pub(super) struct ClientLine {
    observation: Option<CommandObservation>,
    answer: Answer,
    frames: Vec<WireMessage>,
    result: ResultClass,
}

impl ClientLine {
    pub(super) fn new(message: &ParsedMessage, observation: CommandObservation) -> Self {
        Self {
            observation: Some(observation),
            answer: message.answer().clone(),
            ..Self::none()
        }
    }

    /// The router acts on its own, so what it sends answers no line.
    pub(super) fn none() -> Self {
        Self {
            observation: None,
            answer: Answer::default(),
            frames: Vec::new(),
            result: ResultClass::Ok,
        }
    }

    pub(super) fn say(&mut self, frame: WireMessage) {
        self.frames.push(frame);
    }

    pub(super) fn say_all(&mut self, frames: impl IntoIterator<Item = WireMessage>) {
        self.frames.extend(frames);
    }

    /// Notes a result; the worst one of the line counts.
    pub(super) fn record(&mut self, result: ResultClass) {
        if rank(result) > rank(self.result) {
            self.result = result;
        }
    }

    /// Leaves the answer and its observation to the caller.
    pub(super) fn hand_over(&mut self) -> Option<CommandObservation> {
        self.answer = Answer::default();
        self.observation.take()
    }

    /// Sends the answer of a line that ends here.
    pub(super) fn finish(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) -> Result<(), RuntimeError> {
        let line = std::mem::replace(self, Self::none());
        let sent = send_answer(context, generation, &line.answer, line.frames);
        if let Some(observation) = line.observation {
            let result = if sent.is_ok() {
                line.result
            } else {
                ResultClass::Error
            };
            context.complete_command_observation(observation, result);
        }
        sent
    }

    /// Ends the line together with its connection: a farewell still leaves,
    /// but nothing is acknowledged.
    pub(super) fn close(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        if self.frames.is_empty() {
            self.answer = Answer::default();
        }
        let _connection_ends = self.finish(context, generation);
    }
}

const fn rank(result: ResultClass) -> u8 {
    match result {
        ResultClass::Ok => 0,
        ResultClass::Rejected => 1,
        ResultClass::Busy => 2,
        ResultClass::Closed => 3,
        ResultClass::Error => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worst_result_of_a_line_counts() {
        let ranked = [
            ResultClass::Ok,
            ResultClass::Rejected,
            ResultClass::Busy,
            ResultClass::Closed,
            ResultClass::Error,
        ];
        for (rank, noted) in ranked.iter().enumerate() {
            for (other, candidate) in ranked.iter().enumerate() {
                let mut line = ClientLine::none();
                line.record(*noted);
                line.record(*candidate);
                assert_eq!(Some(&line.result), ranked.get(rank.max(other)));
            }
        }
    }
}
