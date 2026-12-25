//! Reads the requests of one client.

use std::io;

use agenc_relay_client_wire::{FramedLine, RefusedLine};
use agenc_relay_conversations::framing::{FramingError, Kind, Line};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::time::Instant;

use super::pacing::Pacing;
use super::{Joining, Objects};
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// Puts the requests of one client together, and says when the relay may read from it.
pub(in crate::connection) struct ObjectReader {
    objects: Arc<Objects>,
    joining: Joining,
    /// The most bytes that the unfinished request may have.
    limit: usize,
    pacing: Pacing,
    /// When the last read ended.
    read_at: Instant,
}

impl ObjectReader {
    /// Returns `None` if the client is not connected with the state owner for requests.
    pub(in crate::connection) fn new(objects: Arc<Objects>) -> Option<Self> {
        let budget = objects.port.get()?.budget.clone();
        Some(Self {
            objects,
            joining: Joining::new(&[Kind::Client], budget),
            limit: 0,
            pacing: Pacing::new(),
            read_at: Instant::now(),
        })
    }

    /// Reads from the client once it is time to: not while it has sent too fast, and not while too
    /// many of its requests wait.
    pub(in crate::connection) async fn read<R: AsyncRead + Unpin>(
        &mut self,
        transport: &mut R,
        buffer: &mut [u8],
    ) -> Result<io::Result<usize>, CloseReason> {
        self.objects.has_room().await;
        // A client can do nothing about the time in which other work kept the relay from reading.
        // But it can send less.
        self.joining.postpone(self.read_at.elapsed());
        self.pacing.ready().await;
        let read = transport.read(buffer);
        let read = match self.joining.deadline() {
            // Without this a client could go on for ever, as long as each read finds something.
            Some(deadline) if deadline <= Instant::now() => return Err(CloseReason::Deadline),
            Some(deadline) => tokio::time::timeout_at(deadline, read)
                .await
                .map_err(|_| CloseReason::Deadline)?,
            None => read.await,
        };
        self.read_at = Instant::now();
        if let Ok(bytes) = read
            && self.objects.allowance() != 0
        {
            self.pacing.charge(bytes);
        }
        Ok(read)
    }

    /// How many bytes the request of this line may have. `None` if the line goes the way of all
    /// others: because it has another command, or because the client may not send any requests.
    pub(in crate::connection) fn limit_for(&self, line: &[u8]) -> Option<usize> {
        let _text = object_text(line.utf8_chunks().next()?.valid())?;
        // What has begun may be finished.
        if self.joining.is_unfinished() {
            return Some(self.limit);
        }
        Some(self.objects.allowance()).filter(|limit| *limit != 0)
    }

    /// Takes a line of a request that may have `limit` bytes.
    pub(in crate::connection) fn accept(
        &mut self,
        line: Result<FramedLine<'_>, RefusedLine<'_>>,
        limit: usize,
    ) -> Result<(), FramingError> {
        if self.objects.is_over() {
            return Ok(());
        }
        let line = line.map_err(|_| FramingError::Malformed)?;
        let text = object_text(line.as_str()).ok_or(FramingError::Malformed)??;
        let line = Line::parse(text)?;
        if !self.joining.is_unfinished() {
            self.objects.begin_request(line.id())?;
            self.limit = limit;
        }
        let complete = self.joining.push(&line, limit)?;
        let unfinished = self.joining.memory_bytes();
        self.objects.line_arrived(unfinished, complete);
        Ok(())
    }
}

/// The text after the command `CONV`. `None` if the line has another command.
///
/// As in every line, spaces before the command and its case do not matter. The line of an object
/// has no tags.
fn object_text(line: &str) -> Option<Result<&str, FramingError>> {
    let line = line.trim_start_matches(' ');
    let (is_tagged, line) = match line.strip_prefix('@') {
        Some(tagged) => (true, tagged.split_once(' ')?.1.trim_start_matches(' ')),
        None => (false, line),
    };
    let (command, text) = line.split_once(' ').unwrap_or((line, ""));
    if !command.eq_ignore_ascii_case("CONV") {
        return None;
    }
    Some(if is_tagged {
        Err(FramingError::Malformed)
    } else {
        Ok(text)
    })
}
