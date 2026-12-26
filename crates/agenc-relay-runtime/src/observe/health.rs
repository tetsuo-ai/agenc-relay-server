//! What `INFO` says of the relay: whether it is ready to serve clients, and whether it is alive.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use agenc_relay_types::MonotonicTick;

/// The supervisor is stuck if it has not moved for so long. It does so every five seconds.
pub const SUPERVISOR_STALE_MILLIS: u64 = 30_000;
/// The state owner is stuck if it has not moved for so long. It does so every five seconds.
pub const STATE_CORE_STALE_MILLIS: u64 = 60_000;

/// What a relay needs to be ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadinessStage {
    /// The state owner runs.
    StateCore,
    /// An edge has the link to its coordinator. Every other relay has this from the start.
    Federation,
}

/// What of it is there.
#[derive(Default)]
pub struct ReadinessGate {
    state_core: AtomicBool,
    federation: AtomicBool,
}

impl ReadinessGate {
    /// Creates the gate of a relay that has nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Says that this is there.
    pub fn mark(&self, stage: ReadinessStage) {
        self.flag(stage).store(true, Ordering::Release);
    }

    /// Says that this is gone.
    pub fn clear(&self, stage: ReadinessStage) {
        self.flag(stage).store(false, Ordering::Release);
    }

    /// Returns whether everything is there.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.state_core.load(Ordering::Acquire) && self.federation.load(Ordering::Acquire)
    }

    const fn flag(&self, stage: ReadinessStage) -> &AtomicBool {
        match stage {
            ReadinessStage::StateCore => &self.state_core,
            ReadinessStage::Federation => &self.federation,
        }
    }
}

/// When the supervisor and the state owner have last moved.
#[derive(Default)]
pub struct Liveness {
    supervisor: AtomicU64,
    state_core: AtomicU64,
}

impl Liveness {
    /// Counts from the start of the relay.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Says that the supervisor moves.
    pub fn record_supervisor(&self, now: MonotonicTick) {
        self.supervisor.store(now.get(), Ordering::Release);
    }

    /// Says that the state owner moves.
    pub fn record_state_core(&self, now: MonotonicTick) {
        self.state_core.store(now.get(), Ordering::Release);
    }

    /// Returns whether both have moved lately.
    #[must_use]
    pub fn is_live(&self, now: MonotonicTick) -> bool {
        let silent = |last: &AtomicU64| now.get().saturating_sub(last.load(Ordering::Acquire));
        silent(&self.supervisor) < SUPERVISOR_STALE_MILLIS
            && silent(&self.state_core) < STATE_CORE_STALE_MILLIS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_is_ready_when_nothing_is_missing() {
        let gate = ReadinessGate::new();
        assert!(!gate.ready());
        for (stage, other) in [
            (ReadinessStage::StateCore, ReadinessStage::Federation),
            (ReadinessStage::Federation, ReadinessStage::StateCore),
        ] {
            gate.mark(stage);
            assert!(!gate.ready(), "{other:?} is missing");
            gate.mark(other);
            assert!(gate.ready());
            gate.clear(stage);
            assert!(!gate.ready(), "{stage:?} is gone");
            gate.clear(other);
        }
    }

    #[test]
    fn a_relay_is_alive_as_long_as_the_supervisor_and_the_state_owner_move() {
        let tick = MonotonicTick::from_ticks;
        let liveness = Liveness::new();
        liveness.record_supervisor(tick(1_000));
        liveness.record_state_core(tick(1_000));
        assert!(liveness.is_live(tick(1_000)));
        assert!(liveness.is_live(tick(1_000 + SUPERVISOR_STALE_MILLIS - 1)));
        assert!(!liveness.is_live(tick(1_000 + SUPERVISOR_STALE_MILLIS)));
        liveness.record_supervisor(tick(1_000 + STATE_CORE_STALE_MILLIS));
        assert!(liveness.is_live(tick(1_000 + STATE_CORE_STALE_MILLIS - 1)));
        assert!(!liveness.is_live(tick(1_000 + STATE_CORE_STALE_MILLIS)));
    }
}
