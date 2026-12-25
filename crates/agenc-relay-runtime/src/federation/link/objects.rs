//! The objects of the encrypted chats on a link (section 12 of their protocol).
//!
//! An edge sends the requests of its clients as calls, and the coordinator sends answers and
//! notices. The lines of these objects stand between the frames.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::Kind;
use agenc_relay_conversations::service::{Notice, Notify};
use agenc_relay_types::FederationRole;

use crate::admission::overload::GUEST_STOP_PERCENT;
use crate::budget::BackingReservationPort;
use crate::connection::objects::{Joining, Lane, Leaving, NoticeLimits};
use crate::sync::{Arc, Mutex, lock};

/// How many notices may wait for one edge.
const NOTICE_LIMITS: NoticeLimits = NoticeLimits {
    count: 1_024,
    bytes: 4 * 1_024 * 1_024,
};

/// Where the memory comes from of objects that no client's connection has. A relay that is short of
/// memory closes connections, which does not free these objects. So they leave a share to others.
pub(crate) fn link_memory(memory: BackingReservationPort) -> BackingReservationPort {
    memory.up_to(GUEST_STOP_PERCENT)
}

/// Takes the objects that the other relay may send to one with this role.
pub(crate) fn objects_for(role: FederationRole, memory: BackingReservationPort) -> Joining {
    match role {
        FederationRole::Coordinator => Joining::new(&[Kind::Call], link_memory(memory)),
        // They go on to clients, whose connections can be closed.
        FederationRole::Edge => Joining::new(&[Kind::Return, Kind::Notify], memory),
    }
}

/// The notice for an edge that has missed others: something has changed for all its clients.
fn all_changed() -> Arc<[u8]> {
    let notice = Notice::Changed.encode().unwrap_or_default();
    let users = Vec::new();
    // The encoding of so little cannot fail.
    let notify = Notify { users, notice }.encode();
    notify.unwrap_or_default().into()
}

/// The objects that a link has yet to write. The state owner adds to them.
pub(super) struct Outbox {
    /// `None` when the link has ended.
    lane: Mutex<Option<Lane>>,
    added: tokio::sync::Notify,
}

impl Outbox {
    pub(super) fn new() -> Self {
        let lane = Lane::new(Kind::Notify, NOTICE_LIMITS, all_changed);
        Self {
            lane: Mutex::new(Some(lane)),
            added: tokio::sync::Notify::new(),
        }
    }

    /// Adds something, unless the link has ended.
    pub(super) fn add<T>(&self, add: impl FnOnce(&mut Lane) -> T) -> Option<T> {
        let added = lock(&self.lane).as_mut().map(add);
        self.added.notify_one();
        added
    }
}

/// Cuts the objects of an [`Outbox`] into lines. When it is dropped, the link has ended.
pub(super) struct ObjectLines {
    outbox: Arc<Outbox>,
    leaving: Option<Leaving>,
}

impl ObjectLines {
    pub(super) const fn new(outbox: Arc<Outbox>) -> Self {
        Self {
            outbox,
            leaving: None,
        }
    }

    /// The text of the next line, without the command word, if an object waits.
    pub(super) fn take(&mut self) -> Option<String> {
        loop {
            let line = self.leaving.as_mut().and_then(Leaving::next_line);
            if line.is_some() {
                return line;
            }
            self.leaving = lock(&self.outbox.lane).as_mut().and_then(Lane::pop);
            self.leaving.as_ref()?;
        }
    }

    /// Waits for the next line.
    pub(super) async fn next(&mut self) -> String {
        loop {
            if let Some(line) = self.take() {
                return line;
            }
            self.outbox.added.notified().await;
        }
    }
}

impl Drop for ObjectLines {
    fn drop(&mut self) {
        *lock(&self.outbox.lane) = None;
    }
}
