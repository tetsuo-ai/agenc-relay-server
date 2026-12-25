//! Puts the lines of objects together and charges the memory that this takes.
//!
//! When there is no memory for an object, only this object is lost.

use std::time::Duration;

use agenc_relay_conversations::framing::{FramingError, Incoming, Kind, Line, Received};
use agenc_relay_conversations::limits::UNFINISHED_OBJECT_SECONDS;
use tokio::time::Instant;

use super::ServiceObject;
use crate::budget::{BackingReservationPort, MemoryPermit};

/// How long an unfinished object may be without a new line.
const PATIENCE: Duration = Duration::from_secs(UNFINISHED_OBJECT_SECONDS);

/// An object of which every line has arrived.
pub struct Joined {
    /// What it is.
    pub kind: Kind,
    /// Its number.
    pub id: u32,
    /// The object, or `None` if there was no memory for it.
    pub object: Option<ServiceObject>,
}

impl Joined {
    /// How many bytes it has.
    pub(super) fn len(&self) -> usize {
        self.object
            .as_ref()
            .map_or(0, |object| object.bytes().len())
    }

    /// The memory that it occupies, in bytes.
    pub(super) fn memory_bytes(&self) -> u64 {
        let memory = self
            .object
            .as_ref()
            .and_then(|object| object.memory.as_ref());
        memory.map_or(0, MemoryPermit::bytes)
    }
}

/// Puts the objects of one connection together, one after the other.
pub struct Joining {
    incoming: Incoming,
    budget: BackingReservationPort,
    buffer: Buffer,
    last_line: Instant,
}

/// What the unfinished object occupies.
#[derive(Default)]
struct Buffer {
    capacity: usize,
    memory: Option<MemoryPermit>,
}

impl Buffer {
    /// Reserves `bytes` more. If there is no memory for them, everything is given back, because
    /// the object is lost.
    fn grow(&mut self, budget: &BackingReservationPort, bytes: usize) -> bool {
        self.capacity = self.capacity.saturating_add(bytes);
        let memory = match self.memory.take() {
            Some(mut memory) => budget.enlarge(&mut memory, self.capacity).map(|()| memory),
            None => budget.reserve(self.capacity),
        };
        self.memory = memory.ok();
        self.memory.is_some()
    }
}

impl Joining {
    /// Accepts objects of these kinds.
    pub(crate) fn new(kinds: &'static [Kind], budget: BackingReservationPort) -> Self {
        Self {
            incoming: Incoming::new(kinds),
            budget,
            buffer: Buffer::default(),
            last_line: Instant::now(),
        }
    }

    /// Whether an object has started and not ended.
    pub(crate) const fn is_unfinished(&self) -> bool {
        self.incoming.is_unfinished()
    }

    /// The memory that the unfinished object occupies, in bytes.
    pub(crate) fn memory_bytes(&self) -> u64 {
        self.buffer.memory.as_ref().map_or(0, MemoryPermit::bytes)
    }

    /// Takes the next line. Returns the object when this was its last line.
    ///
    /// After an error the connection has to end.
    pub(crate) fn push(
        &mut self,
        line: &Line<'_>,
        limit: usize,
    ) -> Result<Option<Joined>, FramingError> {
        let Self {
            incoming,
            budget,
            buffer,
            ..
        } = self;
        let received = incoming.push(line, limit, |bytes| buffer.grow(budget, bytes))?;
        self.last_line = Instant::now();
        let Some(Received { kind, id, bytes }) = received else {
            return Ok(None);
        };
        // The bytes are copied once more, so that they can be shared. Then the buffer goes.
        let _buffer = std::mem::take(&mut self.buffer);
        let object = bytes.and_then(|bytes| {
            let memory = self.budget.reserve(bytes.len()).ok()?;
            Some(ServiceObject::new(bytes, Some(memory)))
        });
        Ok(Some(Joined { kind, id, object }))
    }

    /// When the connection has to end, because the unfinished object gets no new line.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.is_unfinished().then(|| self.last_line + PATIENCE)
    }

    /// Leaves out a time in which the relay itself has not read.
    pub(crate) fn postpone(&mut self, time: Duration) {
        self.last_line += time;
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_conversations::framing::Outgoing;
    use agenc_relay_conversations::limits::MAX_OBJECT_BYTES;

    use super::*;
    use crate::budget::{MemoryBudget, MemoryCharge};
    use crate::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const LINE: usize = 6_144;

    fn joining(bytes: u64) -> (Joining, Arc<MemoryBudget>) {
        let budget = Arc::new(MemoryBudget::new(bytes));
        let port = BackingReservationPort::new(Arc::clone(&budget));
        (Joining::new(&[Kind::Call, Kind::Return], port), budget)
    }

    fn lines(id: u32, length: usize) -> Result<Vec<String>, FramingError> {
        Ok(Outgoing::new(Kind::Return, id, vec![7; length].into())?.collect())
    }

    #[test]
    fn a_complete_object_is_charged_for_its_whole_length() -> TestResult {
        for length in [1, LINE, 65_536, 65_537, 200_000, MAX_OBJECT_BYTES] {
            // The buffer and the shared copy exist at the same time for a moment.
            let (mut joining, budget) = joining(1 << 21);
            let mut joined = None;
            for line in lines(9, length)? {
                assert!(joined.is_none());
                joined = joining.push(&Line::parse(&line)?, MAX_OBJECT_BYTES)?;
            }
            let joined = joined.ok_or("unfinished")?;
            assert_eq!((joined.kind, joined.id), (Kind::Return, 9));
            assert_eq!(joined.len(), length);
            let charge = MemoryCharge::allocation(u64::try_from(length)?)?.bytes();
            assert_eq!((joined.memory_bytes(), budget.charged()), (charge, charge));
            assert_eq!(joining.memory_bytes(), 0);
            let object = joined.object.ok_or("lost")?;
            assert_eq!(**object.bytes(), *vec![7; length]);
            drop(object);
            assert_eq!(budget.charged(), 0);
        }
        Ok(())
    }

    #[test]
    fn the_buffer_grows_with_the_lines_and_not_with_the_announced_length() -> TestResult {
        let (mut joining, budget) = joining(1 << 20);
        let lines = lines(1, MAX_OBJECT_BYTES)?;
        let step = MemoryCharge::allocation(65_536)?.bytes();
        for (index, line) in lines.iter().take(12).enumerate() {
            joining.push(&Line::parse(line)?, MAX_OBJECT_BYTES)?;
            let expected = if index < 10 { step } else { step + 65_536 };
            assert_eq!(joining.memory_bytes(), expected, "line {index}");
            assert_eq!(budget.charged(), expected);
        }
        drop(joining);
        assert_eq!(budget.charged(), 0);
        Ok(())
    }

    /// What did not fit is lost as a whole, and what comes after it arrives.
    #[test]
    fn an_object_without_memory_is_lost_and_gives_its_memory_back_at_once() -> TestResult {
        // There is no memory for the first line, for the eleventh, and for the shared copy.
        for (memory, length, occupied_lines) in [
            (4_096, 60_000, 0),
            (100_000, 140_000, 10),
            (80_000, 60_000, 9),
        ] {
            let (mut joining, budget) = joining(memory);
            let long = lines(1, length)?;
            let last = long.len() - 1;
            for (index, line) in long.iter().enumerate() {
                let joined = joining.push(&Line::parse(line)?, MAX_OBJECT_BYTES)?;
                let is_kept = index < occupied_lines;
                assert_eq!(budget.charged() > 0, is_kept, "line {index}");
                assert_eq!(joining.memory_bytes(), budget.charged());
                assert_eq!(joined.is_some(), index == last);
                if let Some(joined) = joined {
                    assert_eq!((joined.kind, joined.id), (Kind::Return, 1));
                    assert_eq!((joined.len(), joined.memory_bytes()), (0, 0));
                    assert!(joined.object.is_none());
                }
            }
            for line in lines(2, 1)? {
                let joined = joining.push(&Line::parse(&line)?, MAX_OBJECT_BYTES)?;
                assert_eq!(
                    joined.ok_or("unfinished")?.len(),
                    usize::from(memory > 4_096)
                );
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_unfinished_object_has_a_deadline_and_each_line_moves_it() -> TestResult {
        let (mut joining, _budget) = joining(1 << 20);
        let lines = lines(1, 2 * LINE)?;
        let [first, second] = lines.as_slice() else {
            return Err("two lines".into());
        };
        assert_eq!(joining.deadline(), None);
        tokio::time::advance(Duration::from_secs(5)).await;
        joining.push(&Line::parse(first)?, MAX_OBJECT_BYTES)?;
        let started = Instant::now();
        assert_eq!(
            joining.deadline(),
            Some(started + Duration::from_secs(60)),
            "counted from the line"
        );
        joining.postpone(Duration::from_secs(7));
        assert_eq!(joining.deadline(), Some(started + Duration::from_secs(67)));
        tokio::time::advance(Duration::from_secs(50)).await;
        assert!(
            joining
                .push(&Line::parse(second)?, MAX_OBJECT_BYTES)?
                .is_some()
        );
        assert_eq!(joining.deadline(), None, "a complete object has none");
        Ok(())
    }
}
