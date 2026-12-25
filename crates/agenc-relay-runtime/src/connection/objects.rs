//! Objects of the encrypted chats on one connection (section 11.1 of their protocol).
//!
//! A client sends requests and gets answers and notices. Each of them is an object that travels in
//! consecutive lines of the command `CONV`, and lines of the chat may stand between them. The
//! reader of a connection puts the requests together, and the writer cuts answers and notices into
//! lines. What the bytes mean is the matter of the state owner.
//!
//! [`Joining`] and [`Lane`] do this for any connection, also for the link of two relays.
//! [`Objects`] adds the rules for clients: their requests have consecutive numbers, and the state
//! owner gets the next one only when the answer to the one before is written.

mod joining;
mod lane;
mod pacing;
mod reading;
mod writing;

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::Duration;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::{FramingError, Kind, RequestNumbers};
use agenc_relay_conversations::service::Notice;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

pub use joining::{Joined, Joining};
pub(crate) use lane::{Lane, Leaving, NoticeLimits};
pub(super) use reading::ObjectReader;
pub(super) use writing::ObjectWriter;

use super::sink::ConnectionGeneration;
use crate::budget::{BackingReservationPort, MemoryPermit};
use crate::state_core::inbox::CloseReason;
use crate::sync::{Arc, Mutex, lock};

/// How many notices may wait for one client.
const NOTICE_LIMITS: NoticeLimits = NoticeLimits {
    count: 64,
    bytes: 262_144,
};

/// While complete requests with more bytes than this wait, the relay reads nothing more.
const MAX_WAITING_BYTES: usize = 1 << 20;

/// A request, an answer or a notice of the encrypted chats, with the memory that is reserved for
/// it.
pub struct ServiceObject {
    // The bytes are freed before their memory is given back.
    bytes: Arc<[u8]>,
    /// Small ones need none.
    memory: Option<MemoryPermit>,
}

impl ServiceObject {
    pub(crate) fn new(bytes: impl Into<Arc<[u8]>>, memory: Option<MemoryPermit>) -> Self {
        Self {
            bytes: bytes.into(),
            memory,
        }
    }

    pub(crate) const fn bytes(&self) -> &Arc<[u8]> {
        &self.bytes
    }

    pub(crate) fn into_parts(self) -> (Arc<[u8]>, Option<MemoryPermit>) {
        (self.bytes, self.memory)
    }
}

/// Which request of a client an answer is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientRequest {
    /// The connection.
    pub generation: ConnectionGeneration,
    /// The number of the request on this connection.
    pub number: u32,
}

/// A request of a client on its way to the state owner.
pub struct ServiceRequest {
    /// The connection.
    pub generation: ConnectionGeneration,
    /// The number of the request on this connection, which the answer has to carry as well.
    pub number: u32,
    /// The encoded request, or `None` if there was no memory for it.
    pub object: Option<ServiceObject>,
}

/// What a connection needs so that its client can send requests.
#[derive(Clone)]
pub(crate) struct RequestPort {
    requests: mpsc::Sender<ServiceRequest>,
    budget: BackingReservationPort,
    /// What each line that goes out begins with.
    line_start: Arc<str>,
}

impl RequestPort {
    /// `server` is the name that stands at the beginning of the lines of this relay.
    pub(crate) fn new(
        requests: mpsc::Sender<ServiceRequest>,
        budget: BackingReservationPort,
        server: &str,
    ) -> Self {
        Self {
            requests,
            budget,
            line_start: format!(":{server} CONV ").into(),
        }
    }
}

/// How far the request is that the state owner has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Open {
    Asked(u32),
    /// The answer to it waits or is being written.
    Answered,
}

struct State {
    /// The most bytes that a new request may have. With 0 the client may not send any.
    allowance: usize,
    numbers: RequestNumbers,
    /// Complete requests that the state owner does not have yet.
    waiting: VecDeque<Joined>,
    waiting_bytes: usize,
    open: Option<Open>,
    lane: Lane,
    /// The memory of the unfinished request and of the object that is being written.
    unfinished_memory: u64,
    leaving_memory: u64,
    last_line: Option<Instant>,
    /// The connection closes. Nothing more is taken, handed over or written.
    is_over: bool,
}

impl State {
    fn next_request(&mut self) -> Option<Joined> {
        if self.is_over || self.open.is_some() {
            return None;
        }
        let request = self.waiting.pop_front()?;
        self.waiting_bytes -= request.len();
        self.open = Some(Open::Asked(request.id));
        Some(request)
    }
}

/// What the reader, the writer and the state owner share about the objects of one client.
pub(crate) struct Objects {
    state: Mutex<State>,
    port: OnceLock<RequestPort>,
    /// Wakes the hand-over: a request is complete, or the answer to the one before is written.
    ready: Notify,
    /// Wakes the reader: fewer requests wait.
    room: Notify,
}

impl Objects {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                allowance: 0,
                numbers: RequestNumbers::default(),
                waiting: VecDeque::new(),
                waiting_bytes: 0,
                open: None,
                lane: Lane::new(Kind::Client, NOTICE_LIMITS, changed),
                unfinished_memory: 0,
                leaving_memory: 0,
                last_line: None,
                is_over: false,
            }),
            port: OnceLock::new(),
            ready: Notify::new(),
            room: Notify::new(),
        }
    }

    /// Connects this client with the state owner. Before that it can send no requests and gets no
    /// notices.
    pub(crate) fn connect(&self, port: RequestPort) {
        let _connected = self.port.set(port);
    }

    /// Sets how many bytes a new request may have.
    pub(super) fn allow(&self, limit: usize) {
        lock(&self.state).allowance = limit;
    }

    /// Takes the answer to the request that the state owner has. Returns whether it is one.
    pub(super) fn answer(&self, number: u32, answer: ServiceObject) -> bool {
        let mut state = lock(&self.state);
        if state.is_over {
            return true;
        }
        if state.open != Some(Open::Asked(number)) {
            return false;
        }
        state.open = Some(Open::Answered);
        state.lane.push(Kind::Client, number, answer).is_ok()
    }

    /// Takes a notice. Without memory for it the client only gets to know that something changed.
    pub(super) fn notice(&self, bytes: Arc<[u8]>) {
        let Some(port) = self.port.get() else { return };
        let memory = port.budget.reserve(bytes.len());
        let mut state = lock(&self.state);
        if state.is_over {
            return;
        }
        match memory {
            Ok(memory) => state.lane.notice(ServiceObject::new(bytes, Some(memory))),
            Err(_) => state.lane.lose_notices(),
        }
    }

    /// Drops all objects, because the connection closes. The reader and the writer drop theirs when
    /// they end.
    pub(super) fn end(&self) {
        let mut state = lock(&self.state);
        state.is_over = true;
        state.lane.clear();
        state.waiting = VecDeque::new();
        state.waiting_bytes = 0;
        state.unfinished_memory = 0;
        state.leaving_memory = 0;
        drop(state);
        self.room.notify_one();
    }

    /// The memory that comes back when this connection closes, in bytes. The request that the
    /// state owner has does not count.
    pub(super) fn memory_bytes(&self) -> u64 {
        let state = lock(&self.state);
        let waiting: u64 = state.waiting.iter().map(Joined::memory_bytes).sum();
        waiting + state.lane.memory_bytes() + state.unfinished_memory + state.leaving_memory
    }

    /// How long the client has been silent since the last line of a request, if there was one. As
    /// long as the relay reads nothing, the client cannot be called silent.
    pub(super) fn silence(&self) -> Option<Duration> {
        let state = lock(&self.state);
        if state.waiting_bytes > MAX_WAITING_BYTES {
            return Some(Duration::ZERO);
        }
        state.last_line.map(|line| line.elapsed())
    }

    /// Gives the requests of the client to the state owner, one after the other. Ends when the
    /// state owner is gone.
    pub(super) async fn hand_over(&self, generation: ConnectionGeneration) -> CloseReason {
        let Some(port) = self.port.get() else {
            return std::future::pending().await;
        };
        loop {
            let Some(request) = lock(&self.state).next_request() else {
                self.ready.notified().await;
                continue;
            };
            self.room.notify_one();
            let request = ServiceRequest {
                generation,
                number: request.id,
                object: request.object,
            };
            if port.requests.send(request).await.is_err() {
                return CloseReason::Shutdown;
            }
        }
    }

    // What the reader needs.

    fn allowance(&self) -> usize {
        lock(&self.state).allowance
    }

    fn is_over(&self) -> bool {
        lock(&self.state).is_over
    }

    /// Checks the number of a request with its first line.
    fn begin_request(&self, number: u32) -> Result<(), FramingError> {
        lock(&self.state).numbers.check_request(number)
    }

    /// Notes a line of a request. `unfinished` is the memory of the request that it left
    /// unfinished, and `complete` the one that it completed.
    fn line_arrived(&self, unfinished: u64, complete: Option<Joined>) {
        let mut state = lock(&self.state);
        if state.is_over {
            return;
        }
        state.last_line = Some(Instant::now());
        state.unfinished_memory = unfinished;
        if let Some(request) = complete {
            state.waiting_bytes += request.len();
            state.waiting.push_back(request);
            self.ready.notify_one();
        }
    }

    /// Waits while too many requests wait.
    async fn has_room(&self) {
        while lock(&self.state).waiting_bytes > MAX_WAITING_BYTES {
            self.room.notified().await;
        }
    }

    // What the writer needs.

    fn line_start(&self) -> Option<&str> {
        self.port.get().map(|port| &*port.line_start)
    }

    /// Gives the writer the next object if it has none, and takes everything from it when the
    /// connection closes.
    fn supply(&self, leaving: &mut Option<Leaving>) {
        let mut state = lock(&self.state);
        if state.is_over {
            *leaving = None;
        } else if leaving.is_none() {
            *leaving = state.lane.pop();
            state.leaving_memory = leaving.as_ref().map_or(0, Leaving::memory_bytes);
        }
    }

    /// The last line of the answer goes out. Once the client has read it, it may already send
    /// another request.
    fn answer_leaves(&self) {
        let _number = lock(&self.state).numbers.next_answer();
    }

    /// The last line of an object is in the socket.
    fn object_written(&self, is_answer: bool) {
        let mut state = lock(&self.state);
        state.leaving_memory = 0;
        if is_answer {
            state.open = None;
            self.ready.notify_one();
        }
    }
}

/// The notice that takes the place of others.
fn changed() -> Arc<[u8]> {
    Notice::Changed.encode().unwrap_or_default().into()
}

#[cfg(test)]
mod tests;
