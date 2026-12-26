//! The wait before a client reads that there is no such channel.
//!
//! JOIN, NAMES, TOPIC and MODE say the same about a channel that is hidden from the client as about
//! one that does not exist. So that the time does not tell the two apart either, this answer goes
//! out no sooner than `privacy.secret_lookup_floor_milliseconds` after the relay has begun with the
//! command. That makes it harder to measure, not impossible.
//!
//! The next commands of the client wait until then. What the relay says to it by itself, such as a
//! `PING`, goes out behind the answer. Only what others do reaches the client at once.

use std::collections::BTreeMap;

use agenc_relay_client_wire::{MAX_COMMAND_BYTES, WireMessage};
use agenc_relay_types::MonotonicTick;

use super::StateCoreContext;
use super::fanout::FanoutRefused;
use super::timers::{TimedId, TimerKind};
use crate::budget::MemoryPermit;
use crate::connection::ConnectionGeneration;

/// An answer that waits, and what the client hears after it.
struct Hold {
    deadline: MonotonicTick,
    groups: Vec<Vec<WireMessage>>,
    _permit: MemoryPermit,
}

/// The answers that wait, at most one for each client.
pub(crate) struct SecretFloor {
    millis: u64,
    /// When the relay has begun with the command that it carries out now.
    started: Option<(ConnectionGeneration, MonotonicTick)>,
    holds: BTreeMap<ConnectionGeneration, Hold>,
}

impl SecretFloor {
    /// Lets answers wait for so many milliseconds. Zero switches this off.
    pub(crate) const fn new(millis: u64) -> Self {
        Self {
            millis,
            started: None,
            holds: BTreeMap::new(),
        }
    }

    /// Notes that the relay begins with a command of this client.
    fn begin(&mut self, generation: ConnectionGeneration, now: MonotonicTick) {
        self.started = Some((generation, now));
    }

    /// Until when an answer for this client has to wait. `None` if it can go out now.
    fn deadline(
        &self,
        generation: ConnectionGeneration,
        now: MonotonicTick,
    ) -> Option<MonotonicTick> {
        let start = match self.started {
            Some((started, at)) if started == generation => at,
            _ => now,
        };
        let deadline = start.get().checked_add(self.millis)?;
        (deadline > now.get()).then(|| MonotonicTick::from_ticks(deadline))
    }

    /// Whether this client waits for an answer.
    fn pending(&self, generation: ConnectionGeneration) -> bool {
        self.holds.contains_key(&generation)
    }

    /// Takes the answer and what comes after it, if its time has come.
    fn take_due(
        &mut self,
        generation: ConnectionGeneration,
        now: MonotonicTick,
    ) -> Option<Vec<Vec<WireMessage>>> {
        let hold = self.holds.get(&generation)?;
        if hold.deadline > now {
            return None;
        }
        self.holds.remove(&generation).map(|hold| hold.groups)
    }

    /// Forgets a client that has left.
    fn discard(&mut self, generation: ConnectionGeneration) {
        self.holds.remove(&generation);
        if self.started.is_some_and(|(client, _)| client == generation) {
            self.started = None;
        }
    }
}

impl StateCoreContext {
    /// Notes that the relay begins with a command of this client.
    pub(crate) fn begin_secret_floor(&mut self, generation: ConnectionGeneration) {
        let now = self.now();
        self.secret_floor.begin(generation, now);
    }

    /// Whether this client waits for an answer, so that its next commands have to wait too.
    #[must_use]
    pub(crate) fn secret_floor_pending(&self, generation: ConnectionGeneration) -> bool {
        self.secret_floor.pending(generation)
    }

    /// Keeps the answer that there is no such channel until its time has come. Gives it back if it
    /// can go out now. Without memory or a timer for it, it goes out now as well.
    pub(crate) fn hold_secret_floor(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<(), Vec<WireMessage>> {
        let Some((deadline, permit)) = self.deadline_and_memory(generation, frames.len()) else {
            return Err(frames);
        };
        let hold = Hold {
            deadline,
            groups: vec![frames],
            _permit: permit,
        };
        self.secret_floor.holds.insert(generation, hold);
        Ok(())
    }

    /// Sets the timer for an answer of so many lines and takes its memory.
    fn deadline_and_memory(
        &mut self,
        generation: ConnectionGeneration,
        lines: usize,
    ) -> Option<(MonotonicTick, MemoryPermit)> {
        if self.secret_floor.pending(generation) {
            return None;
        }
        let deadline = self.secret_floor.deadline(generation, self.now())?;
        let bytes = lines.checked_mul(MAX_COMMAND_BYTES)?;
        let permit = self.reserve_output_backing(bytes).ok()?;
        let client = TimedId::Connection(generation);
        self.timers
            .schedule(deadline, TimerKind::SecretChannelFloor, client)
            .ok()?;
        Some((deadline, permit))
    }

    /// Sends the answer and what comes after it, if its time has come, and says whether it has. After
    /// an error the rest is lost, so the connection has to end.
    pub(crate) fn release_secret_floor(
        &mut self,
        generation: ConnectionGeneration,
    ) -> Result<bool, FanoutRefused> {
        let now = self.now();
        self.publish_held(generation, now)
    }

    /// Sends it at once, because the relay ends the connection. When it does so says nothing about
    /// the command.
    pub(super) fn end_secret_floor(&mut self, generation: ConnectionGeneration) {
        let _published = self.publish_held(generation, MonotonicTick::from_ticks(u64::MAX));
    }

    fn publish_held(
        &mut self,
        generation: ConnectionGeneration,
        now: MonotonicTick,
    ) -> Result<bool, FanoutRefused> {
        let Some(groups) = self.secret_floor.take_due(generation, now) else {
            return Ok(false);
        };
        for frames in groups {
            self.send_to(generation, frames)?;
        }
        Ok(true)
    }

    /// Puts lines behind the answer that this client waits for. Gives them back if it waits for
    /// none.
    pub(super) fn queue_behind_secret_floor(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Option<Vec<WireMessage>> {
        let Some(hold) = self.secret_floor.holds.get_mut(&generation) else {
            return Some(frames);
        };
        hold.groups.push(frames);
        None
    }

    /// Forgets the answer for a client that has left.
    pub(crate) fn discard_secret_floor(&mut self, generation: ConnectionGeneration) {
        self.secret_floor.discard(generation);
    }
}

#[cfg(test)]
#[path = "tests/secret_floor.rs"]
mod tests;
