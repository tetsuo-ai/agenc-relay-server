//! How the state owner takes the requests of the clients for the encrypted chats.
//!
//! Work comes from two sides. Clients send lines of the chat, and they send requests, for which the
//! router may have more to do later. Whatever one side does can stage a batch, and then all of them
//! wait for storage. So the two sides take [turns](Turns): neither waits for more than one batch of
//! the other, however much of it there is.

use tokio::sync::mpsc;

use super::StateCore;
use super::inbox::SERVICE_REQUEST_CAPACITY;
use crate::connection::ServiceRequest;

/// How many lines are handled in one turn if none of them stages a batch.
const LINES_PER_TURN: usize = 64;

/// Whose turn it is while lines as well as requests wait.
pub(super) struct Turns {
    /// How many lines still come before the requests.
    lines_left: usize,
}

impl Turns {
    pub(super) const fn new() -> Self {
        Self {
            lines_left: LINES_PER_TURN,
        }
    }

    /// Whether requests and the work of the router may be done now.
    pub(super) const fn is_requests_turn(&self, lines_wait: bool) -> bool {
        self.lines_left == 0 || !lines_wait
    }

    pub(super) const fn requests_handled(&mut self) {
        self.lines_left = LINES_PER_TURN;
    }

    pub(super) const fn line_handled(&mut self, has_staged: bool) {
        self.lines_left = if has_staged {
            0
        } else {
            self.lines_left.saturating_sub(1)
        };
    }
}

/// Waits for the next request.
pub(super) async fn next_request(
    requests: Option<&mut mpsc::Receiver<ServiceRequest>>,
) -> ServiceRequest {
    if let Some(requests) = requests
        && let Some(request) = requests.recv().await
    {
        return request;
    }
    std::future::pending().await
}

impl StateCore {
    pub(super) fn waiting_requests(&self) -> usize {
        self.requests.as_ref().map_or(0, mpsc::Receiver::len)
    }

    /// Hands the requests that wait to the router and lets it work on them, until something stages
    /// a batch. So requests that came while storage was busy can be stored together.
    pub(super) fn step_requests(&mut self, first: ServiceRequest) {
        self.hand_to_router(first);
        for _ in 1..SERVICE_REQUEST_CAPACITY {
            if self.storage_is_busy() {
                break;
            }
            let next = self.requests.as_mut().map(mpsc::Receiver::try_recv);
            let Some(Ok(request)) = next else { break };
            self.hand_to_router(request);
        }
        self.step_work();
    }

    /// Requests of a connection that has ended are dropped. The same goes for all requests once the
    /// node shuts down.
    fn hand_to_router(&mut self, request: ServiceRequest) {
        let sink = self
            .context
            .sessions
            .sink_for_generation(request.generation);
        if sink.is_some() && !self.context.quiescing {
            self.router.requested(&mut self.context, request);
        }
    }

    /// Lets the router do some of its own work.
    pub(super) fn step_work(&mut self) {
        if !self.storage_is_busy() && self.router.has_work(&self.context) {
            self.router.work(&mut self.context);
        }
        let _evicted = self.context.shed_overloaded_connections();
    }
}
