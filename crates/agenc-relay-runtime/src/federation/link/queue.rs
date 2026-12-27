//! The queue of the lines that a link has yet to write.
//!
//! An answer never waits for room: the queue holds one for everything that a
//! peer can have asked. All else, which can be any amount, is only queued while
//! the link has room, so it leaves the answers theirs.
//!
//! The objects of the encrypted chats wait beside these lines and need no room
//! among them. Each has memory of its own.

use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use agenc_relay_conversations::framing::Kind;
#[cfg(test)]
use agenc_relay_conversations::{
    framing::{FramingError, Incoming, Line},
    limits::MAX_LINK_OBJECT_BYTES,
};
use agenc_relay_federation_wire::{
    FederationFragment, FederationFrame, FederationLineText, federation_object_id, split_fragments,
};
use tokio::sync::{Notify, mpsc, watch};
use zeroize::Zeroizing;

use super::objects::{ObjectLines, Outbox};
use crate::connection::ServiceObject;
use crate::federation::{LinkCloseReason, Violation};

/// The most lines that wait for the writer.
pub const OUTBOUND_QUEUE_ITEMS: usize = 65_536;
/// A link with fewer lines than this has room.
const FULL_LINES: usize = 512;
/// A link that had no room has it again when no more than this are left.
const DRAINED_LINES: usize = 256;

/// Why something could not be sent over a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendFailure {
    /// The link has to end for this.
    Violation(Violation),
    /// The link has ended already. The state owner hears of that next.
    Closed,
}

struct Load {
    bytes: AtomicU64,
    capacity_bytes: u64,
    drained: Notify,
}

impl Load {
    fn release(&self, line: &FederationLineText) {
        self.bytes.fetch_sub(bytes_of(line), Ordering::AcqRel);
    }

    fn has_free_bytes(&self) -> bool {
        self.bytes.load(Ordering::Acquire) <= self.capacity_bytes / 2
    }
}

fn bytes_of(line: &FederationLineText) -> u64 {
    u64::try_from(line.as_str().len()).unwrap_or(u64::MAX)
}

/// The state owner's handle to one link's writer queue.
#[derive(Clone)]
pub struct LinkHandle {
    lines: mpsc::Sender<FederationLineText>,
    objects: Arc<Outbox>,
    is_up: watch::Sender<bool>,
    end: watch::Sender<Option<LinkCloseReason>>,
    load: Arc<Load>,
}

impl LinkHandle {
    /// Queues a frame from the relay with this name, unless too much waits already or the link has
    /// ended.
    pub fn send(&self, server_name: &str, frame: &FederationFrame) -> Result<(), SendFailure> {
        let line = frame.render(server_name);
        self.try_send(line.map_err(|_| SendFailure::Violation(Violation::Codec))?)
    }

    /// Queues an object in as many lines as it needs. `frame` makes the frame around each part.
    pub fn send_in_parts(
        &self,
        server_name: &str,
        object: &[u8],
        frame: impl Fn(FederationFragment) -> FederationFrame,
    ) -> Result<(), SendFailure> {
        let parts = split_fragments(federation_object_id(object), object);
        for part in parts.map_err(|_| SendFailure::Violation(Violation::Codec))? {
            self.send(server_name, &frame(part))?;
        }
        Ok(())
    }

    pub(in crate::federation) fn try_send(
        &self,
        line: FederationLineText,
    ) -> Result<(), SendFailure> {
        const FULL: SendFailure = SendFailure::Violation(Violation::SlowConsumer);
        let bytes = bytes_of(&line);
        self.load
            .bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued
                    .checked_add(bytes)
                    .filter(|total| *total <= self.load.capacity_bytes)
            })
            .map_err(|_| FULL)?;
        self.lines.try_send(line).map_err(|error| {
            self.load.bytes.fetch_sub(bytes, Ordering::AcqRel);
            match error {
                mpsc::error::TrySendError::Full(_) => FULL,
                mpsc::error::TrySendError::Closed(_) => SendFailure::Closed,
            }
        })
    }

    /// Sends a call or the answer to one, if the link has not ended.
    pub(crate) fn send_object(&self, kind: Kind, number: u32, object: ServiceObject) {
        let sent = self.objects.add(|lane| lane.push(kind, number, object));
        if let Some(Err(_)) = sent {
            // Somebody would wait for ever for an object that cannot be sent.
            self.close(LinkCloseReason::Violation(Violation::Ceiling));
        }
    }

    /// Sends a notice, if the link has not ended. If there was no memory for it, or if too many
    /// wait, one that says that something has changed replaces them all.
    pub(crate) fn notify(&self, notice: Option<ServiceObject>) {
        self.objects.add(|lane| match notice {
            Some(notice) => lane.notice(notice),
            None => lane.lose_notices(),
        });
    }

    /// Whether something that can wait may be queued now.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.queued_lines() < FULL_LINES && self.load.has_free_bytes()
    }

    /// Waits until the link has written most of what was queued.
    pub async fn room(&self) {
        while self.queued_lines() > DRAINED_LINES || !self.load.has_free_bytes() {
            self.load.drained.notified().await;
        }
    }

    /// Says that the two relays work together from now on.
    pub fn mark_up(&self) {
        self.is_up.send_replace(true);
    }

    /// Ends the link now. What is still queued is dropped, because a peer that does not read would
    /// hold up the end.
    pub fn close(&self, reason: LinkCloseReason) {
        self.end.send_replace(Some(reason));
    }

    fn queued_lines(&self) -> usize {
        self.lines.max_capacity() - self.lines.capacity()
    }

    /// Returns the bytes currently queued.
    #[must_use]
    pub fn queued_bytes(&self) -> u64 {
        self.load.bytes.load(Ordering::Acquire)
    }

    /// The most bytes that may be queued.
    #[must_use]
    pub fn capacity_bytes(&self) -> u64 {
        self.load.capacity_bytes
    }
}

/// The frames in a link queue.
struct Frames {
    lines: mpsc::Receiver<FederationLineText>,
    load: Arc<Load>,
}

impl Frames {
    async fn recv(&mut self) -> Option<FederationLineText> {
        let line = self.lines.recv().await?;
        self.load.release(&line);
        if self.lines.len() <= DRAINED_LINES {
            // Only the state owner waits, and it looks again before it waits.
            self.load.drained.notify_one();
        }
        Some(line)
    }
}

/// The writer's end of one link queue.
pub struct LinkQueue {
    frames: Frames,
    objects: ObjectLines,
    is_objects_turn: bool,
    is_up: watch::Receiver<bool>,
    end: watch::Receiver<Option<LinkCloseReason>>,
}

impl LinkQueue {
    /// Waits until the state owner says that the two relays work together.
    pub(crate) fn up(&self) -> impl Future<Output = ()> + use<> {
        let mut is_up = self.is_up.clone();
        async move {
            if is_up.wait_for(|is_up| *is_up).await.is_err() {
                // The state owner has gone without a word. The end of the link is next.
                std::future::pending::<()>().await;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_up(&self) -> bool {
        *self.is_up.borrow()
    }

    /// Waits until the state owner ends the link. The state owner goes only if the relay stops.
    pub(crate) fn ended(&self) -> impl Future<Output = LinkCloseReason> + use<> {
        let mut end = self.end.clone();
        async move {
            let reason = end.wait_for(Option::is_some).await;
            reason
                .ok()
                .and_then(|reason| *reason)
                .unwrap_or(LinkCloseReason::Cancelled)
        }
    }

    /// Takes the next line, or `None` if the state owner has gone. Frames and the lines of objects
    /// take turns. `local_name` is the name of this relay.
    pub(super) async fn next_line(&mut self, local_name: &str) -> Option<Zeroizing<String>> {
        let object_line = |text| Zeroizing::new(format!(":{local_name} CONV {text}\r\n"));
        if std::mem::take(&mut self.is_objects_turn)
            && let Some(text) = self.objects.take()
        {
            return Some(object_line(text));
        }
        tokio::select! {
            biased;
            frame = self.frames.recv() => {
                self.is_objects_turn = true;
                frame.map(FederationLineText::into_text)
            }
            text = self.objects.next() => Some(object_line(text)),
        }
    }
}

#[cfg(test)]
impl LinkQueue {
    /// Takes the next frame, or `None` if the state owner has gone.
    pub(crate) async fn recv(&mut self) -> Option<FederationLineText> {
        self.frames.recv().await
    }

    /// Puts the objects that wait together again from their lines.
    pub(crate) fn take_objects(&mut self) -> Result<Vec<(Kind, u32, Vec<u8>)>, FramingError> {
        let mut incoming = Incoming::new(&[Kind::Call, Kind::Return, Kind::Notify]);
        let mut objects = Vec::new();
        while let Some(text) = self.objects.take() {
            let line = Line::parse(&text)?;
            if let Some(object) = incoming.push(&line, MAX_LINK_OBJECT_BYTES, |_| true)? {
                let bytes = object.bytes.unwrap_or_default();
                objects.push((object.kind, object.id, bytes));
            }
        }
        Ok(objects)
    }
}

/// Creates the queue of a link. It holds at most this many bytes.
#[must_use]
pub fn link_queue(capacity_bytes: u64) -> (LinkHandle, LinkQueue) {
    let (sender, lines) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (is_up, up) = watch::channel(false);
    let (end, ended) = watch::channel(None);
    let load = Arc::new(Load {
        bytes: AtomicU64::new(0),
        capacity_bytes,
        drained: Notify::new(),
    });
    let objects = Arc::new(Outbox::new());
    let handle = LinkHandle {
        lines: sender,
        objects: Arc::clone(&objects),
        is_up,
        end,
        load: Arc::clone(&load),
    };
    let queue = LinkQueue {
        frames: Frames { lines, load },
        objects: ObjectLines::new(objects),
        is_objects_turn: false,
        is_up: up,
        end: ended,
    };
    (handle, queue)
}

/// Waits until one of the links has room.
pub(crate) async fn room_on_any(links: &[LinkHandle]) {
    let mut waiting: Vec<_> = links.iter().map(|link| Box::pin(link.room())).collect();
    poll_fn(|context| {
        let mut rooms = waiting.iter_mut().map(|room| room.as_mut().poll(context));
        match rooms.any(|room| room.is_ready()) {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use agenc_relay_types::ServerId;

    use super::*;
    use crate::test_support::TestResult;

    const NAME: &str = "edge.example";
    const LINE: FederationFrame = FederationFrame::Pong {
        peer_server_id: ServerId::from_bytes([1; 16]),
        nonce: [2; 32],
    };

    fn notice(length: usize) -> Option<ServiceObject> {
        Some(ServiceObject::new(vec![0; length], None))
    }

    fn fill(handle: &LinkHandle) {
        while handle.has_room() {
            assert_eq!(handle.send(NAME, &LINE), Ok(()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_without_room_has_it_again_when_most_lines_are_written() -> TestResult {
        let (handle, mut queue) = link_queue(1 << 20);
        fill(&handle);
        let without_room = [handle.clone()];
        let mut room = std::pin::pin!(room_on_any(&without_room));
        let mut written = 0;
        while tokio::time::timeout(Duration::from_millis(1), &mut room)
            .await
            .is_err()
        {
            let _line = queue.recv().await.ok_or("a line")?;
            written += 1;
        }
        assert_eq!(written, FULL_LINES - DRAINED_LINES);
        assert!(handle.has_room());
        Ok(())
    }

    #[tokio::test]
    async fn an_answer_is_queued_without_room() -> TestResult {
        let (handle, mut queue) = link_queue(1 << 20);
        fill(&handle);
        for _ in 0..FULL_LINES {
            assert_eq!(handle.send(NAME, &LINE), Ok(()));
        }
        for _ in 0..2 * FULL_LINES {
            let _line = queue.recv().await.ok_or("a line")?;
        }
        assert_eq!(handle.queued_bytes(), 0);
        Ok(())
    }

    #[test]
    fn a_line_beyond_the_bytes_of_the_queue_is_refused() -> TestResult {
        let bytes = bytes_of(&LINE.render(NAME)?);
        let (handle, _queue) = link_queue(4 * bytes);
        for _ in 0..4 {
            assert_eq!(handle.send(NAME, &LINE), Ok(()));
        }
        assert!(!handle.has_room());
        let refused = SendFailure::Violation(Violation::SlowConsumer);
        assert_eq!(handle.send(NAME, &LINE), Err(refused));
        assert_eq!(handle.queued_bytes(), 4 * bytes);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_object_does_not_wait_for_anything_else() -> TestResult {
        let (handle, mut queue) = link_queue(1 << 20);
        let writer = tokio::spawn(async move { queue.next_line("hub").await });
        tokio::task::yield_now().await;
        handle.notify(notice(1));
        let line = tokio::time::timeout(Duration::from_millis(1), writer).await??;
        assert_eq!(*line.ok_or("a line")?, ":hub CONV NOTIFY 0 1 0 :AA\r\n");
        Ok(())
    }

    #[test]
    fn a_thousand_notices_or_four_mebibytes_of_them_wait() -> TestResult {
        for (count, length) in [(1_024, 1), (8, 512 * 1_024)] {
            let (handle, mut queue) = link_queue(1 << 20);
            let fill = || (0..count).for_each(|_| handle.notify(notice(length)));
            fill();
            assert_eq!(queue.take_objects()?.len(), count);
            fill();
            handle.notify(notice(1));
            assert_eq!(queue.take_objects()?.len(), 1);
        }
        Ok(())
    }
}
