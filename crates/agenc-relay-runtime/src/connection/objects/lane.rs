//! The objects that wait to be written to one connection.

use std::collections::VecDeque;

use agenc_relay_conversations::framing::{FramingError, Kind, Outgoing};

use super::ServiceObject;
use crate::budget::MemoryPermit;
use crate::sync::Arc;

/// For how many entries an empty lane keeps its allocation.
const KEPT_ENTRIES: usize = 4;

/// How many notices may wait.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NoticeLimits {
    /// Their number.
    pub(crate) count: usize,
    /// Their bytes together.
    pub(crate) bytes: usize,
}

/// An object on its way out. It keeps its memory until it is dropped.
pub(crate) struct Leaving {
    // The bytes are freed before their memory is given back.
    lines: Outgoing,
    memory: Option<MemoryPermit>,
    /// The bytes that it takes of the notices' limit, if it is a notice.
    notice: Option<usize>,
}

impl Leaving {
    /// The text of the next line, without the command word.
    pub(crate) fn next_line(&mut self) -> Option<String> {
        self.lines.next()
    }

    /// Whether every line has been taken.
    pub(crate) fn is_over(&self) -> bool {
        self.lines.len() == 0
    }

    /// Whether nobody asked for it.
    pub(crate) const fn is_notice(&self) -> bool {
        self.notice.is_some()
    }

    /// The memory that it occupies, in bytes.
    pub(crate) fn memory_bytes(&self) -> u64 {
        self.memory.as_ref().map_or(0, MemoryPermit::bytes)
    }
}

/// The objects that wait to be written to one connection, in the order in which they came.
///
/// Calls and answers wait until they are written. Notices only save time, so there is a limit for
/// them: when it is reached, one notice takes the place of all that wait.
pub(crate) struct Lane {
    waiting: VecDeque<Leaving>,
    notices: usize,
    notice_bytes: usize,
    limits: NoticeLimits,
    notice_kind: Kind,
    /// Makes the notice that says that others were lost.
    lost: fn() -> Arc<[u8]>,
}

impl Lane {
    /// Creates an empty lane. `lost` makes the notice that takes the place of others.
    pub(crate) const fn new(
        notice_kind: Kind,
        limits: NoticeLimits,
        lost: fn() -> Arc<[u8]>,
    ) -> Self {
        Self {
            waiting: VecDeque::new(),
            notices: 0,
            notice_bytes: 0,
            limits,
            notice_kind,
            lost,
        }
    }

    /// Adds a call or an answer. An empty or too long one is refused.
    pub(crate) fn push(
        &mut self,
        kind: Kind,
        id: u32,
        object: ServiceObject,
    ) -> Result<(), FramingError> {
        let (bytes, memory) = object.into_parts();
        self.waiting.push_back(Leaving {
            lines: Outgoing::new(kind, id, bytes)?,
            memory,
            notice: None,
        });
        Ok(())
    }

    /// Adds a notice, or replaces all that wait when there are too many.
    pub(crate) fn notice(&mut self, notice: ServiceObject) {
        let total = self.notice_bytes.saturating_add(notice.bytes().len());
        let has_room = self.notices < self.limits.count && total <= self.limits.bytes;
        if !has_room || self.push_notice(notice).is_err() {
            self.lose_notices();
        }
    }

    /// Replaces all notices that wait, because one could not be added.
    pub(crate) fn lose_notices(&mut self) {
        self.waiting.retain(|object| !object.is_notice());
        (self.notices, self.notice_bytes) = (0, 0);
        // A notice that cannot be framed is only a hint less for the client.
        let _framed = self.push_notice(ServiceObject::new((self.lost)(), None));
    }

    fn push_notice(&mut self, notice: ServiceObject) -> Result<(), FramingError> {
        let length = notice.bytes().len();
        self.push(self.notice_kind, 0, notice)?;
        if let Some(object) = self.waiting.back_mut() {
            object.notice = Some(length);
        }
        self.notices += 1;
        self.notice_bytes += length;
        Ok(())
    }

    /// Takes the oldest object.
    pub(crate) fn pop(&mut self) -> Option<Leaving> {
        let object = self.waiting.pop_front()?;
        if let Some(bytes) = object.notice {
            self.notices -= 1;
            self.notice_bytes -= bytes;
        }
        if self.waiting.is_empty() {
            self.waiting.shrink_to(KEPT_ENTRIES);
        }
        Some(object)
    }

    /// Drops everything.
    pub(crate) fn clear(&mut self) {
        self.waiting = VecDeque::new();
        (self.notices, self.notice_bytes) = (0, 0);
    }

    /// The memory that the waiting objects occupy, in bytes.
    pub(crate) fn memory_bytes(&self) -> u64 {
        self.waiting.iter().map(Leaving::memory_bytes).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{BackingReservationPort, MemoryBudget};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const LIMITS: NoticeLimits = NoticeLimits {
        count: 3,
        bytes: 20,
    };

    fn lost() -> Arc<[u8]> {
        b"lost".as_slice().into()
    }

    fn lane() -> Lane {
        Lane::new(Kind::Notify, LIMITS, lost)
    }

    fn port() -> (BackingReservationPort, Arc<MemoryBudget>) {
        let budget = Arc::new(MemoryBudget::new(1 << 20));
        (BackingReservationPort::new(Arc::clone(&budget)), budget)
    }

    /// The first lines of everything that waits.
    fn lines(lane: &mut Lane) -> Vec<String> {
        let objects = std::iter::from_fn(|| lane.pop());
        objects
            .filter_map(|mut object| object.next_line())
            .collect()
    }

    fn object(length: usize) -> ServiceObject {
        ServiceObject::new(vec![0; length], None)
    }

    fn notice(lane: &mut Lane, length: usize) {
        lane.notice(object(length));
    }

    #[test]
    fn objects_leave_in_the_order_in_which_they_came() -> TestResult {
        let mut lane = lane();
        lane.push(Kind::Return, 5, object(1))?;
        notice(&mut lane, 1);
        lane.push(Kind::Call, 2, object(1))?;
        notice(&mut lane, 2);
        assert_eq!(
            lines(&mut lane),
            [
                "RETURN 5 1 0 :AA",
                "NOTIFY 0 1 0 :AA",
                "CALL 2 1 0 :AA",
                "NOTIFY 0 2 0 :AAA"
            ]
        );
        assert!(lane.pop().is_none());
        Ok(())
    }

    #[test]
    fn one_notice_takes_the_place_of_too_many_and_of_nothing_else() -> TestResult {
        for lengths in [[1, 1, 1, 1].as_slice(), &[10, 10, 1], &[21], &[0]] {
            let mut lane = lane();
            lane.push(Kind::Return, 1, object(1))?;
            for length in lengths {
                notice(&mut lane, *length);
            }
            assert_eq!(
                lines(&mut lane),
                ["RETURN 1 1 0 :AA", "NOTIFY 0 4 0 :bG9zdA"],
                "{lengths:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn as_many_notices_as_allowed_wait_and_each_that_leaves_makes_room() {
        for length in [1, 6] {
            let mut lane = lane();
            for _ in 0..10 {
                notice(&mut lane, length);
                if lane.waiting.len() == LIMITS.count {
                    assert!(lane.pop().is_some_and(|object| object.is_notice()));
                }
            }
            assert_eq!(lane.notices, 2);
            assert_eq!(lane.notice_bytes, 2 * length);
        }
        // What was lost counts as one notice from then on.
        let mut lane = lane();
        for _ in 0..5 {
            notice(&mut lane, 1);
        }
        assert_eq!((lane.notices, lane.notice_bytes), (2, 5));
    }

    #[test]
    fn an_object_that_cannot_be_framed_is_refused_and_nothing_waits() {
        let mut lane = lane();
        let empty = lane.push(Kind::Return, 1, object(0));
        assert_eq!(empty, Err(FramingError::Limit));
        let wrong = lane.push(Kind::Return, 0, object(1));
        assert_eq!(wrong, Err(FramingError::Order));
        assert!(lane.pop().is_none());
    }

    #[test]
    fn memory_comes_back_with_the_last_use_of_an_object() -> TestResult {
        let (port, budget) = port();
        let mut lane = lane();
        let charged = |length: usize| -> TestResult<ServiceObject> {
            let memory = port.reserve(length)?;
            Ok(ServiceObject::new(vec![0; length], Some(memory)))
        };
        lane.push(Kind::Return, 1, charged(10_000)?)?;
        lane.notice(charged(1)?);
        assert_eq!(lane.memory_bytes(), 12_288 + 4_096);
        let mut leaving = lane.pop().ok_or("no object")?;
        assert_eq!(lane.memory_bytes(), 4_096);
        assert!(!leaving.is_over());
        while leaving.next_line().is_some() {}
        assert!(leaving.is_over());
        assert_eq!(budget.charged(), 12_288 + 4_096);
        drop(leaving);
        assert_eq!(budget.charged(), 4_096);
        for _ in 0..LIMITS.count {
            notice(&mut lane, 1);
        }
        assert_eq!(budget.charged(), 0, "a lost notice gives its memory back");
        lane.push(Kind::Return, 2, charged(1)?)?;
        lane.clear();
        assert_eq!(budget.charged(), 0);
        assert!(lane.pop().is_none());
        Ok(())
    }

    #[test]
    fn an_empty_lane_keeps_no_large_allocation() {
        let mut lane = Lane::new(
            Kind::Notify,
            NoticeLimits {
                count: 64,
                bytes: 64,
            },
            lost,
        );
        for _ in 0..64 {
            notice(&mut lane, 1);
        }
        while lane.pop().is_some() {}
        assert!(lane.waiting.capacity() <= 2 * KEPT_ENTRIES);
    }
}
