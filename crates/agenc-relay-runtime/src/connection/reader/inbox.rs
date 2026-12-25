//! Reader delivery through its admitted queue or an explicit in-process fixture inbox.

#![forbid(unsafe_code)]

use std::time::Duration;

use crate::connection::objects::Objects;
use crate::state_core::client_input::{ClientInputPort, InputRefusal};
use crate::state_core::inbox::StateCoreMessage;
use crate::sync::Arc;
use tokio::sync::mpsc;

/// First pause after the memory budget refused input overflow storage.
const INPUT_MEMORY_RETRY_FIRST: Duration = Duration::from_millis(5);
/// Longest pause between input overflow retries; the reader's stall budget
/// bounds the whole wait.
const INPUT_MEMORY_RETRY_MAX: Duration = Duration::from_millis(250);

pub(crate) struct ReaderInbox {
    lines: Lines,
    /// For requests, if the state owner takes any.
    objects: Option<Arc<Objects>>,
}

enum Lines {
    Shared(mpsc::Sender<StateCoreMessage>),
    Connection(ClientInputPort),
}

impl From<mpsc::Sender<StateCoreMessage>> for ReaderInbox {
    fn from(sender: mpsc::Sender<StateCoreMessage>) -> Self {
        Self {
            lines: Lines::Shared(sender),
            objects: None,
        }
    }
}

impl From<ClientInputPort> for ReaderInbox {
    fn from(port: ClientInputPort) -> Self {
        Self {
            lines: Lines::Connection(port),
            objects: None,
        }
    }
}

impl ReaderInbox {
    /// Delivers the requests of the client as well, if its input has a way for them.
    pub(crate) fn of_client(port: ClientInputPort, objects: &Arc<Objects>) -> Self {
        let requests = port.requests().cloned();
        let mut inbox = Self::from(port);
        if let Some(requests) = requests {
            objects.connect(requests);
            inbox.objects = Some(Arc::clone(objects));
        }
        inbox
    }

    pub(crate) fn objects(&self) -> Option<Arc<Objects>> {
        self.objects.clone()
    }

    /// Delivers one line. When input overflow storage cannot be charged the
    /// reader stays paused and retries, so the caller's stall budget decides
    /// when a starved connection closes.
    pub(crate) async fn send(&self, message: StateCoreMessage) -> Result<(), ()> {
        match &self.lines {
            Lines::Shared(sender) => sender.send(message).await.map_err(|_| ()),
            Lines::Connection(port) => publish_with_retry(port, message).await,
        }
    }

    pub(crate) async fn closed(&self) {
        match &self.lines {
            Lines::Shared(sender) => sender.closed().await,
            Lines::Connection(port) => port.closed().await,
        }
    }
}

/// Publishes one line to its connection queue, pausing while the memory
/// budget refuses the queue's overflow storage and returning the line to the
/// next attempt untouched.
async fn publish_with_retry(port: &ClientInputPort, message: StateCoreMessage) -> Result<(), ()> {
    let mut message = message;
    let mut pause = INPUT_MEMORY_RETRY_FIRST;
    loop {
        message = match port.send(message) {
            Ok(()) => return Ok(()),
            Err(InputRefusal::Closed) => return Err(()),
            Err(InputRefusal::MemoryExhausted(returned)) => returned,
        };
        tokio::time::sleep(pause).await;
        pause = pause.saturating_mul(2).min(INPUT_MEMORY_RETRY_MAX);
    }
}
