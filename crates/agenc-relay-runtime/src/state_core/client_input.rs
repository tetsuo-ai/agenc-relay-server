//! The lines of the clients on their way from the readers to the state owner. Each connection has a
//! queue of its own, and the state owner takes one line of each in turn.
//!
//! The first line that waits is part of the queue, and the connection has paid for it. Only a second
//! one needs memory, which is free again when no more than one waits.

use std::collections::VecDeque;
use std::fmt;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::inbox::{MAX_REQUESTS_PER_CONNECTION, StateCoreMessage};
use crate::RuntimeError;
use crate::budget::{
    ALLOCATION_BOOKKEEPING_BYTES, BackingReservationPort, MEMORY_QUANTUM_BYTES, MemoryPermit,
};
use crate::connection::objects::RequestPort;
use crate::connection::sink::ConnectionGeneration;
use crate::listener::MAX_CLIENT_CONNECTIONS;
use crate::sync::{Arc, Mutex, lock};

/// What the list of the queues takes besides its places.
const OWNER_BACKING_BYTES: usize = 4096;
/// The first memory that a queue takes. It is the smallest amount that the pool gives.
pub(crate) const FIRST_OVERFLOW_SLOTS: usize =
    (MEMORY_QUANTUM_BYTES - ALLOCATION_BOOKKEEPING_BYTES) as usize / size_of::<StateCoreMessage>();
/// All lines that can wait. When the inline one was taken, the others and one more are here.
pub(crate) const MAX_OVERFLOW_SLOTS: usize = MAX_REQUESTS_PER_CONNECTION;

/// The lines of a queue but for the first.
struct Overflow {
    // Rust drops the fields in their order, so the memory is free before its permit is.
    messages: VecDeque<StateCoreMessage>,
    _backing: MemoryPermit,
}

impl Overflow {
    fn reserve(backing: &BackingReservationPort, slots: usize) -> Result<Self, RuntimeError> {
        let bytes = slots
            .checked_mul(size_of::<StateCoreMessage>())
            .ok_or(RuntimeError::Overflow)?;
        let permit = backing.reserve(bytes)?;
        let mut messages = VecDeque::new();
        messages
            .try_reserve_exact(slots)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        Ok(Self {
            messages,
            _backing: permit,
        })
    }

    fn has_room(&self) -> bool {
        self.messages.len() < self.messages.capacity()
    }
}

struct QueueState {
    /// The oldest line, if nothing was in the overflow when it came.
    inline: Option<StateCoreMessage>,
    overflow: Option<Overflow>,
    /// Whether the queue is in the list of those that have a line.
    scheduled: bool,
}

impl QueueState {
    fn len(&self) -> usize {
        usize::from(self.inline.is_some())
            + self
                .overflow
                .as_ref()
                .map_or(0, |overflow| overflow.messages.len())
    }

    fn is_empty(&self) -> bool {
        self.inline.is_none() && self.overflow.is_none()
    }

    /// How many places the overflow needs for one more line, if it has none left. `None` as well if
    /// the queue is full.
    fn growth(&self) -> Option<usize> {
        if self.len() >= MAX_REQUESTS_PER_CONNECTION {
            return None;
        }
        let Some(overflow) = &self.overflow else {
            return self.inline.is_some().then_some(FIRST_OVERFLOW_SLOTS);
        };
        (!overflow.has_room()).then_some(MAX_OVERFLOW_SLOTS)
    }

    /// Moves the lines into the larger overflow, unless there is room again by now.
    fn install(&mut self, mut prepared: Overflow) {
        if self.growth().is_none() {
            return;
        }
        if let Some(mut current) = self.overflow.take() {
            prepared.messages.extend(current.messages.drain(..));
        }
        self.overflow = Some(prepared);
    }

    /// Adds a line, or gives it back if there is no room.
    fn push(&mut self, message: StateCoreMessage) -> Result<(), StateCoreMessage> {
        if self.is_empty() {
            self.inline = Some(message);
            return Ok(());
        }
        match self.overflow.as_mut() {
            Some(overflow) if overflow.has_room() => {
                overflow.messages.push_back(message);
                Ok(())
            }
            _ => Err(message),
        }
    }

    fn pop(&mut self) -> Option<StateCoreMessage> {
        if let Some(message) = self.inline.take() {
            return Some(message);
        }
        let message = self.overflow.as_mut()?.messages.pop_front();
        if self
            .overflow
            .as_ref()
            .is_some_and(|overflow| overflow.messages.is_empty())
        {
            self.overflow = None;
        }
        message
    }

    fn clear(&mut self) {
        self.inline = None;
        self.overflow = None;
    }
}

struct Queue {
    generation: ConnectionGeneration,
    state: Mutex<QueueState>,
    _slot: OwnedSemaphorePermit,
}

/// The queues that have a line, in the order of their turns.
struct ReadyState {
    queues: VecDeque<Arc<Queue>>,
    /// The lines in all queues.
    messages: usize,
    closed: bool,
}

struct Shared {
    state: Mutex<ReadyState>,
    available: Notify,
    closed: Notify,
    backing: BackingReservationPort,
    _backing: MemoryPermit,
}

/// Why a line was not taken.
pub(crate) enum InputRefusal {
    /// The state owner has ended. Or this is no line of the connection, or more than it may send.
    Closed,
    /// There is no memory for it now. The reader can try again a little later.
    MemoryExhausted(StateCoreMessage),
}

impl fmt::Debug for InputRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("Closed"),
            Self::MemoryExhausted(_) => formatter.write_str("MemoryExhausted"),
        }
    }
}

impl fmt::Display for InputRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("client input is closed"),
            Self::MemoryExhausted(_) => formatter.write_str("client input storage exhausted"),
        }
    }
}

impl std::error::Error for InputRefusal {}

/// Where the reader of a connection puts the lines.
pub struct ClientInputPort {
    queue: Arc<Queue>,
    shared: Arc<Shared>,
    requests: Option<RequestPort>,
}

impl fmt::Debug for ClientInputPort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientInputPort")
            .finish_non_exhaustive()
    }
}

impl ClientInputPort {
    /// Where the requests of this client go, if the state owner takes any.
    pub(crate) fn requests(&self) -> Option<&RequestPort> {
        self.requests.as_ref()
    }

    /// Puts a line into the queue.
    pub(crate) fn send(&self, message: StateCoreMessage) -> Result<(), InputRefusal> {
        let generation = match &message {
            StateCoreMessage::Line { generation, .. } => *generation,
            _ => return Err(InputRefusal::Closed),
        };
        if generation != self.queue.generation {
            return Err(InputRefusal::Closed);
        }
        // Nobody else makes this queue larger, so the memory is still enough when the state owner
        // takes lines meanwhile.
        let growth = lock(&self.queue.state).growth();
        let prepared = match growth {
            Some(slots) => match Overflow::reserve(&self.shared.backing, slots) {
                Ok(prepared) => Some(prepared),
                Err(_) => return Err(InputRefusal::MemoryExhausted(message)),
            },
            None => None,
        };
        // The shared lock always comes before that of the queue. A queue is in the list exactly
        // while it has a line.
        let mut ready = lock(&self.shared.state);
        let mut queue = lock(&self.queue.state);
        if ready.closed || queue.len() >= MAX_REQUESTS_PER_CONNECTION {
            return Err(InputRefusal::Closed);
        }
        let messages = ready.messages.checked_add(1).ok_or(InputRefusal::Closed)?;
        if let Some(prepared) = prepared {
            queue.install(prepared);
        }
        // There is room, because it was made for this line.
        queue.push(message).map_err(|_| InputRefusal::Closed)?;
        if !queue.scheduled {
            queue.scheduled = true;
            ready.queues.push_back(Arc::clone(&self.queue));
        }
        ready.messages = messages;
        drop(queue);
        drop(ready);
        self.shared.available.notify_one();
        Ok(())
    }

    /// Returns when the state owner has ended.
    pub(crate) async fn closed(&self) {
        let closed = self.shared.closed.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        if !lock(&self.shared.state).closed {
            closed.await;
        }
    }
}

/// The queues of all connections, as the state owner sees them.
pub(crate) struct ClientInputs {
    shared: Arc<Shared>,
    slots: Arc<Semaphore>,
    /// The way of the requests, which do not wait here.
    requests: Option<RequestPort>,
}

impl ClientInputs {
    /// Lets clients that connect from now on send requests.
    pub(crate) fn with_requests(mut self, requests: RequestPort) -> Self {
        self.requests = Some(requests);
        self
    }

    /// Room for so many connections.
    pub(crate) fn new(
        capacity: usize,
        backing: BackingReservationPort,
    ) -> Result<Self, RuntimeError> {
        if !(1..=MAX_CLIENT_CONNECTIONS).contains(&capacity) {
            return Err(RuntimeError::InvalidValue);
        }
        let bytes = capacity
            .checked_mul(size_of::<Arc<Queue>>())
            .and_then(|bytes| bytes.checked_add(OWNER_BACKING_BYTES))
            .ok_or(RuntimeError::Overflow)?;
        let permit = backing.reserve(bytes)?;
        let mut queues = VecDeque::new();
        queues
            .try_reserve_exact(capacity)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        Ok(Self {
            shared: Arc::new(Shared {
                state: Mutex::new(ReadyState {
                    queues,
                    messages: 0,
                    closed: false,
                }),
                available: Notify::new(),
                closed: Notify::new(),
                backing,
                _backing: permit,
            }),
            slots: Arc::new(Semaphore::new(capacity)),
            requests: None,
        })
    }

    /// Opens the queue of a connection. An error means that there are too many.
    pub(crate) fn open(
        &self,
        generation: ConnectionGeneration,
    ) -> Result<ClientInputPort, RuntimeError> {
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| RuntimeError::LimitExceeded)?;
        Ok(ClientInputPort {
            queue: Arc::new(Queue {
                generation,
                state: Mutex::new(QueueState {
                    inline: None,
                    overflow: None,
                    scheduled: false,
                }),
                _slot: slot,
            }),
            shared: Arc::clone(&self.shared),
            requests: self.requests.clone(),
        })
    }

    /// How many lines wait.
    pub(crate) fn len(&self) -> usize {
        lock(&self.shared.state).messages
    }

    fn take(&self) -> Option<StateCoreMessage> {
        let mut ready = lock(&self.shared.state);
        let connection = ready.queues.pop_front()?;
        let mut queue = lock(&connection.state);
        let message = queue.pop()?;
        if queue.is_empty() {
            queue.scheduled = false;
        } else {
            ready.queues.push_back(Arc::clone(&connection));
        }
        ready.messages -= 1;
        Some(message)
    }

    /// The next line. Only one task can wait for it.
    pub(crate) async fn recv(&self) -> StateCoreMessage {
        // The channels of tokio also let other tasks run when there is always something in them.
        tokio::task::coop::consume_budget().await;
        loop {
            let available = self.shared.available.notified();
            if let Some(message) = self.take() {
                return message;
            }
            available.await;
        }
    }
}

impl Drop for ClientInputs {
    fn drop(&mut self) {
        let pending = {
            let mut ready = lock(&self.shared.state);
            ready.closed = true;
            ready.messages = 0;
            std::mem::take(&mut ready.queues)
        };
        // The readers may still have their queues. The memory of the lines is free all the same.
        for queue in pending {
            lock(&queue.state).clear();
        }
        self.shared.closed.notify_waiters();
    }
}

#[cfg(test)]
mod tests;
