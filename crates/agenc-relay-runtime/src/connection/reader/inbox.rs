//! Where a reader puts what its client has sent, for the state owner.

#![forbid(unsafe_code)]

use std::time::Duration;

use crate::connection::objects::Objects;
use crate::state_core::client_input::{ClientInputPort, InputRefusal};
use crate::state_core::inbox::StateCoreMessage;
use crate::sync::Arc;
use tokio::sync::mpsc;

/// If there is no memory for a line, the reader tries again after this time, and then after twice
/// as long each time.
const INPUT_MEMORY_RETRY_FIRST: Duration = Duration::from_millis(5);
/// The longest time between two tries.
const INPUT_MEMORY_RETRY_MAX: Duration = Duration::from_millis(250);

pub(crate) struct ReaderInbox {
    lines: Lines,
    /// For requests, if the state owner takes any.
    objects: Option<Arc<Objects>>,
}

enum Lines {
    /// Tests can read what arrives here themselves.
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

    /// Delivers one line, and waits as long as there is no memory for it. The caller decides how
    /// long this may take. It fails if the state owner takes nothing any more.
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

async fn publish_with_retry(
    port: &ClientInputPort,
    mut message: StateCoreMessage,
) -> Result<(), ()> {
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
