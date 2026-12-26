//! The timers of the state owner, and the check of the clock.
//!
//! All deadlines are in one heap; there is no task per timer. A timer that is set again or cancelled
//! leaves an old entry in the heap. Old entries are ignored when their time comes, and removed
//! together when there are more of them than of the others.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use agenc_relay_types::{MonotonicTick, ServerId, UtcSecond};

use crate::RuntimeError;
use crate::connection::sink::ConnectionGeneration;

/// How many entries the heap can have, old ones included. This is enough for the timers of 250,000
/// connections, of which each has five at most.
pub const MAX_TIMER_ENTRIES: usize = 4_194_304;
/// So many old entries may stay in the heap, and as many again as there are timers.
const TOLERATED_STALE_ENTRIES: usize = 1_024;
/// `privacy.secret_lookup_floor_milliseconds` in the tests.
#[cfg(test)]
pub(crate) const SECRET_CHANNEL_FLOOR_MILLIS: u64 = 5;
/// The two clocks agree if they differ by no more.
const DRIFT_TOLERANCE_SECONDS: u64 = 1;
/// Nobody trusts a clock that is off by more.
const DRIFT_JUMP_SECONDS: u64 = 300;
/// Nobody trusts a clock that has not agreed for so long.
const DRIFT_DISTRUST_MILLIS: u64 = 300_000;
/// The clock is trusted again when it has agreed for so long.
const DRIFT_RECOVERY_MILLIS: u64 = 600_000;

/// What happens when the time has come.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TimerKind {
    /// A client that has not registered is closed.
    RegistrationDeadline,
    /// A client that has said nothing for a while gets a PING.
    Ping,
    /// A client that has not answered the PING is closed.
    Pong,
    /// A client gets the next part of a long answer if it has read enough of the last one.
    Batch,
    /// A client reads that there is no such channel, no sooner than for one that is secret.
    SecretChannelFloor,
    /// A command that still waits for a channel key or for stored messages is given up.
    CommandDeadline,
    /// The users of an edge that has not come back are gone.
    FederationGrace,
    /// An edge has not taken its copy of the state in time.
    FederationSnapshotExpiry,
    /// An edge has not asked for the rest of a long answer in time.
    DirectoryQueryExpiry,
    /// The next deletion of stored rows whose time is over.
    ExpiredRows,
    /// The next look at the encrypted conversations.
    ConversationSweep,
}

/// Whose timer it is.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TimedId {
    /// A client's.
    Connection(ConnectionGeneration),
    /// Another relay's.
    Peer(ServerId),
    /// That of a command with this number.
    Sequence(u64),
    /// The relay's own.
    Global,
}

/// Tells a timer from the ones that were set before it for the same kind and owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerGeneration(u64);

/// A timer whose time has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerEntry {
    /// For when it was set.
    pub deadline: MonotonicTick,
    /// What happens.
    pub kind: TimerKind,
    /// Whose it is.
    pub id: TimedId,
    /// What [`TimerHeap::schedule`] has returned for it.
    pub generation: TimerGeneration,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct HeapEntry {
    deadline: MonotonicTick,
    kind: TimerKind,
    id: TimedId,
    generation: u64,
}

/// All timers of the state owner.
pub struct TimerHeap {
    heap: BinaryHeap<Reverse<HeapEntry>>,
    /// The entry that counts for each kind and owner.
    live: HashMap<(TimerKind, TimedId), u64>,
    next_generation: u64,
    ceiling: usize,
}

impl TimerHeap {
    /// Has no timer, and room for [`MAX_TIMER_ENTRIES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_ceiling(MAX_TIMER_ENTRIES)
    }

    /// Has no timer, and room for so many entries.
    #[must_use]
    pub fn with_ceiling(ceiling: usize) -> Self {
        Self {
            heap: BinaryHeap::new(),
            live: HashMap::new(),
            next_generation: 1,
            ceiling,
        }
    }

    /// Sets the timer of this kind and owner. It takes the place of the one that was set before.
    pub fn schedule(
        &mut self,
        deadline: MonotonicTick,
        kind: TimerKind,
        id: TimedId,
    ) -> Result<TimerGeneration, RuntimeError> {
        let tolerated = self.live.len().saturating_add(TOLERATED_STALE_ENTRIES);
        let stale = self.heap.len().saturating_sub(self.live.len());
        if stale > tolerated || self.heap.len() >= self.ceiling {
            self.compact();
        }
        if self.heap.len() >= self.ceiling {
            return Err(RuntimeError::LimitExceeded);
        }
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or(RuntimeError::Overflow)?;
        self.live.insert((kind, id), generation);
        self.heap.push(Reverse(HeapEntry {
            deadline,
            kind,
            id,
            generation,
        }));
        Ok(TimerGeneration(generation))
    }

    /// Cancels the timer of this kind and owner, and says whether there was one.
    pub fn cancel(&mut self, kind: TimerKind, id: TimedId) -> bool {
        self.live.remove(&(kind, id)).is_some()
    }

    /// Takes the earliest timer whose time has come.
    pub fn pop_due(&mut self, now: MonotonicTick) -> Option<TimerEntry> {
        loop {
            let Reverse(head) = self.heap.peek().copied()?;
            if head.deadline > now {
                return None;
            }
            self.heap.pop();
            if self.is_live(head) {
                self.live.remove(&(head.kind, head.id));
                return Some(TimerEntry {
                    deadline: head.deadline,
                    kind: head.kind,
                    id: head.id,
                    generation: TimerGeneration(head.generation),
                });
            }
        }
    }

    /// When the next timer fires.
    pub fn next_deadline(&mut self) -> Option<MonotonicTick> {
        loop {
            let Reverse(head) = self.heap.peek().copied()?;
            if self.is_live(head) {
                return Some(head.deadline);
            }
            self.heap.pop();
        }
    }

    /// How many timers are set.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.live.len()
    }

    fn is_live(&self, entry: HeapEntry) -> bool {
        self.live.get(&(entry.kind, entry.id)) == Some(&entry.generation)
    }

    /// Removes the old entries.
    fn compact(&mut self) {
        let live = &self.live;
        self.heap
            .retain(|Reverse(entry)| live.get(&(entry.kind, entry.id)) == Some(&entry.generation));
    }
}

impl Default for TimerHeap {
    fn default() -> Self {
        Self::new()
    }
}

/// What a look at the two clocks has changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriftTransition {
    /// Nothing.
    Unchanged,
    /// The clock is not trusted any more.
    Distrusted,
    /// The clock is trusted again.
    Trusted,
}

/// Compares the clock of the computer with the monotonic one.
///
/// Both are measured from the same moment, the anchor. A clock that is off by more than five minutes
/// loses the trust at once, and one that is off by more than a second when this has lasted for five
/// minutes. Then every look at a clock that does not agree is a new anchor. When the clock has
/// agreed for ten minutes, it is trusted again, but not before it has reached the last time that was
/// trusted. So what has expired cannot become valid again because somebody has set the clock back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriftMonitor {
    anchor_monotonic: MonotonicTick,
    anchor_wall: UtcSecond,
    last_accepted_wall: UtcSecond,
    trusted: bool,
    disagreement_since: Option<MonotonicTick>,
    agreement_since: Option<MonotonicTick>,
}

impl DriftMonitor {
    /// Trusts the clock that it finds. Both times are those of the same moment.
    #[must_use]
    pub const fn new(monotonic: MonotonicTick, wall: UtcSecond) -> Self {
        Self {
            anchor_monotonic: monotonic,
            anchor_wall: wall,
            last_accepted_wall: wall,
            trusted: true,
            disagreement_since: None,
            agreement_since: None,
        }
    }

    /// Returns whether the clock is trusted.
    #[cfg(test)]
    pub(crate) const fn wall_trusted(self) -> bool {
        self.trusted
    }

    /// Looks at both clocks, once a minute. A clock that cannot be read does not agree.
    pub fn observe(
        &mut self,
        monotonic: MonotonicTick,
        wall: Option<UtcSecond>,
    ) -> DriftTransition {
        let agrees = wall.is_some_and(|wall| self.agrees(monotonic, wall));
        if self.trusted {
            return self.observe_trusted(monotonic, wall, agrees);
        }
        self.observe_untrusted(monotonic, wall, agrees)
    }

    /// Whether something may be deleted or refused because of this time. A clock that has jumped
    /// since the last look is noticed here.
    #[must_use]
    pub fn accepts_wall(self, monotonic: MonotonicTick, wall: UtcSecond) -> bool {
        self.trusted
            && wall >= self.last_accepted_wall
            && self.disagreement_seconds(monotonic, wall) <= DRIFT_JUMP_SECONDS
    }

    fn disagreement_seconds(self, monotonic: MonotonicTick, wall: UtcSecond) -> u64 {
        let elapsed = monotonic.get().saturating_sub(self.anchor_monotonic.get()) / 1_000;
        self.anchor_wall
            .get()
            .saturating_add(elapsed)
            .abs_diff(wall.get())
    }

    fn agrees(self, monotonic: MonotonicTick, wall: UtcSecond) -> bool {
        self.disagreement_seconds(monotonic, wall) <= DRIFT_TOLERANCE_SECONDS
    }

    fn observe_trusted(
        &mut self,
        monotonic: MonotonicTick,
        wall: Option<UtcSecond>,
        agrees: bool,
    ) -> DriftTransition {
        if agrees {
            self.disagreement_since = None;
            if let Some(wall) = wall {
                self.last_accepted_wall = wall;
            }
            return DriftTransition::Unchanged;
        }
        let has_jumped = wall
            .is_some_and(|wall| self.disagreement_seconds(monotonic, wall) > DRIFT_JUMP_SECONDS);
        let since = *self.disagreement_since.get_or_insert(monotonic);
        let lasts = monotonic.get().saturating_sub(since.get());
        if has_jumped || lasts >= DRIFT_DISTRUST_MILLIS {
            self.trusted = false;
            self.disagreement_since = None;
            self.agreement_since = None;
            return DriftTransition::Distrusted;
        }
        DriftTransition::Unchanged
    }

    fn observe_untrusted(
        &mut self,
        monotonic: MonotonicTick,
        wall: Option<UtcSecond>,
        agrees_with_anchor: bool,
    ) -> DriftTransition {
        let Some(wall) = wall else {
            self.agreement_since = None;
            return DriftTransition::Unchanged;
        };
        let continuing = self.agreement_since.is_some() && agrees_with_anchor;
        if !continuing {
            self.anchor_monotonic = monotonic;
            self.anchor_wall = wall;
            self.agreement_since = Some(monotonic);
            return DriftTransition::Unchanged;
        }
        let Some(since) = self.agreement_since else {
            return DriftTransition::Unchanged;
        };
        if wall < self.last_accepted_wall {
            self.agreement_since = None;
            return DriftTransition::Unchanged;
        }
        if monotonic.get().saturating_sub(since.get()) >= DRIFT_RECOVERY_MILLIS {
            self.trusted = true;
            self.agreement_since = None;
            self.last_accepted_wall = wall;
            return DriftTransition::Trusted;
        }
        DriftTransition::Unchanged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tick(millis: u64) -> MonotonicTick {
        MonotonicTick::from_ticks(millis)
    }

    fn wall(seconds: u64) -> UtcSecond {
        UtcSecond::from_unix_seconds(seconds)
    }

    fn peer(byte: u8) -> TimedId {
        TimedId::Peer(ServerId::from_bytes([byte; 16]))
    }

    #[test]
    fn timers_fire_in_the_order_of_their_times_and_only_as_they_were_set_last()
    -> Result<(), RuntimeError> {
        let mut heap = TimerHeap::new();
        assert!(heap.next_deadline().is_none());
        heap.schedule(tick(300), TimerKind::Ping, peer(1))?;
        let first = heap.schedule(tick(100), TimerKind::Pong, peer(2))?;
        heap.schedule(tick(200), TimerKind::Ping, peer(3))?;
        let replaced = heap.schedule(tick(250), TimerKind::Ping, peer(1))?;
        assert_ne!(first, replaced);
        assert_eq!(heap.len(), 3);
        assert!(heap.pop_due(tick(99)).is_none());
        assert_eq!(heap.next_deadline(), Some(tick(100)));
        let due = heap.pop_due(tick(100)).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(due.kind, TimerKind::Pong);
        assert_eq!(due.id, peer(2));
        assert_eq!(due.generation, first);
        assert!(heap.cancel(TimerKind::Ping, peer(3)));
        assert!(!heap.cancel(TimerKind::Ping, peer(3)));
        let due = heap
            .pop_due(tick(1_000))
            .ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(
            (due.kind, due.id, due.deadline),
            (TimerKind::Ping, peer(1), tick(250))
        );
        assert!(heap.pop_due(tick(1_000)).is_none());
        assert_eq!(heap.len(), 0);
        Ok(())
    }

    #[test]
    fn a_full_heap_refuses_only_if_all_its_entries_count() -> Result<(), RuntimeError> {
        let mut heap = TimerHeap::with_ceiling(3);
        let mut set = |time, id| heap.schedule(tick(time), TimerKind::Batch, id).err();
        for _ in 0..3 {
            assert_eq!(set(10, TimedId::Sequence(1)), None);
        }
        assert_eq!(set(20, TimedId::Sequence(2)), None);
        assert_eq!(set(30, TimedId::Sequence(3)), None);
        assert_eq!(
            set(40, TimedId::Sequence(4)),
            Some(RuntimeError::LimitExceeded)
        );
        assert_eq!(heap.next_deadline(), Some(tick(10)));
        Ok(())
    }

    /// A client sets its idle timer again with each of its lines.
    #[test]
    fn a_timer_that_is_often_set_again_takes_no_more_memory() -> Result<(), RuntimeError> {
        let mut heap = TimerHeap::new();
        heap.schedule(tick(500_000), TimerKind::Pong, peer(1))?;
        for passed in 0..100_000 {
            heap.schedule(tick(600_000 + passed), TimerKind::Ping, peer(1))?;
            heap.schedule(tick(600_000 + passed), TimerKind::Ping, peer(2))?;
            assert!(heap.heap.len() <= 6 + 1_024 + 1, "{}", heap.heap.len());
        }
        let mut due = Vec::new();
        while let Some(timer) = heap.pop_due(tick(1_000_000)) {
            due.push((timer.deadline, timer.kind, timer.id));
        }
        let last = tick(699_999);
        let expected = [
            (tick(500_000), TimerKind::Pong, peer(1)),
            (last, TimerKind::Ping, peer(1)),
            (last, TimerKind::Ping, peer(2)),
        ];
        assert_eq!(due, expected);
        Ok(())
    }

    #[test]
    fn a_clock_that_has_jumped_is_trusted_again_after_ten_minutes() {
        let mut monitor = DriftMonitor::new(tick(0), wall(1_000));
        assert!(monitor.wall_trusted());
        // One second is nothing.
        assert_eq!(
            monitor.observe(tick(60_000), Some(wall(1_060))),
            DriftTransition::Unchanged
        );
        assert_eq!(
            monitor.observe(tick(120_000), Some(wall(1_121))),
            DriftTransition::Unchanged
        );
        let accepts = |time| monitor.accepts_wall(tick(120_000), wall(time));
        assert_eq!(
            [1_120, 1_121, 1_420, 1_421].map(accepts),
            [false, true, true, false]
        );
        // Ten minutes are a jump.
        assert_eq!(
            monitor.observe(tick(180_000), Some(wall(1_780))),
            DriftTransition::Distrusted
        );
        assert!(!monitor.wall_trusted());
        assert!(!monitor.accepts_wall(tick(180_000), wall(1_180)));
        // From here on it agrees.
        assert_eq!(
            monitor.observe(tick(540_000), Some(wall(2_140))),
            DriftTransition::Unchanged
        );
        assert_eq!(
            monitor.observe(tick(1_139_999), Some(wall(2_740))),
            DriftTransition::Unchanged
        );
        assert!(!monitor.wall_trusted());
        assert_eq!(
            monitor.observe(tick(1_140_000), Some(wall(2_740))),
            DriftTransition::Trusted
        );
        assert!(monitor.wall_trusted());
        let accepts = |time| monitor.accepts_wall(tick(1_140_000), wall(time));
        assert_eq!([2_739, 2_740].map(accepts), [false, true]);
    }

    #[test]
    fn a_clock_that_is_off_by_two_seconds_loses_the_trust_after_five_minutes() {
        let mut monitor = DriftMonitor::new(tick(0), wall(5_000));
        assert_eq!(
            monitor.observe(tick(60_000), Some(wall(5_062))),
            DriftTransition::Unchanged
        );
        assert!(monitor.wall_trusted());
        assert_eq!(
            monitor.observe(tick(359_999), Some(wall(5_362))),
            DriftTransition::Unchanged
        );
        assert!(monitor.wall_trusted());
        assert_eq!(
            monitor.observe(tick(360_000), Some(wall(5_362))),
            DriftTransition::Distrusted
        );
        assert!(!monitor.wall_trusted());
    }

    #[test]
    fn the_ten_minutes_begin_anew_when_the_clock_fails_or_jumps_and_not_in_the_past() {
        let mut monitor = DriftMonitor::new(tick(0), wall(5_000));
        assert_eq!(
            monitor.observe(tick(360_000), Some(wall(9_360))),
            DriftTransition::Distrusted
        );
        // They begin at 420 s, and a clock that cannot be read ends them.
        assert_eq!(
            monitor.observe(tick(420_000), Some(wall(9_420))),
            DriftTransition::Unchanged
        );
        assert_eq!(
            monitor.observe(tick(480_000), None),
            DriftTransition::Unchanged
        );
        assert_eq!(
            monitor.observe(tick(540_000), Some(wall(9_540))),
            DriftTransition::Unchanged
        );
        // They begin again at 540 s, and another jump at 600 s.
        assert_eq!(
            monitor.observe(tick(600_000), Some(wall(9_660))),
            DriftTransition::Unchanged
        );
        assert_eq!(
            monitor.observe(tick(1_140_000), Some(wall(10_200))),
            DriftTransition::Unchanged
        );
        assert!(
            !monitor.wall_trusted(),
            "only nine minutes since the restart"
        );
        assert_eq!(
            monitor.observe(tick(1_200_000), Some(wall(10_260))),
            DriftTransition::Trusted
        );
        // A clock that was set back has to reach the old time first.
        let mut backward = DriftMonitor::new(tick(0), wall(50_000));
        for step in 1..=6 {
            backward.observe(tick(step * 60_000), Some(wall(1_000 + step * 60)));
        }
        assert!(!backward.wall_trusted());
        assert_eq!(
            backward.observe(tick(420_000), Some(wall(1_420))),
            DriftTransition::Unchanged
        );
        for step in 8..=13 {
            assert_eq!(
                backward.observe(tick(step * 60_000), Some(wall(1_000 + step * 60))),
                DriftTransition::Unchanged
            );
        }
        assert_eq!(
            backward.observe(tick(1_200_000), Some(wall(2_200))),
            DriftTransition::Unchanged
        );
        assert!(!backward.wall_trusted());
        let trusted_none = DriftMonitor::new(tick(0), wall(1)).observe(tick(60_000), None);
        assert_eq!(trusted_none, DriftTransition::Unchanged);
    }
}
