//! The reader task of one admitted connection.
//!
//! The reader frames the transport bytes with the client-wire
//! `StreamFramer`, parses each complete line, and forwards it to StateCore.
//! At most `requests_per_connection` lines with `parsed_arena_bytes` of wire
//! bytes are under way. Until one of them is answered the reader does not read
//! the socket, so a client that sends more is slowed down and nobody else
//! notices. If StateCore has no memory to take a line for 30 seconds, the
//! reader closes the connection.
//!
//! Lines of the encrypted chats take another way. They are put together to
//! requests, which the state owner gets one after the other. They do not count
//! as lines of the chat and use no arena.

mod admission;

use admission::Admission;
pub use admission::ClientLinePermit;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_client_wire::{
    FramingError, MAX_PHYSICAL_LINE_BYTES, ParsedMessage, StreamFramer, is_last_line, read_line,
};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::mpsc;

use super::objects::ObjectReader;
use super::sink::ConnectionGeneration;
use crate::RuntimeError;
use crate::cancel::CancellationToken;
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::inbox::{
    CloseReason, MAX_PARSED_ARENA_BYTES, MAX_REQUESTS_PER_CONNECTION, StateCoreMessage,
};
use crate::sync::Arc;

/// Default lines of a connection that are not answered yet.
pub const DEFAULT_REQUESTS_PER_CONNECTION: usize = 32;
/// Default parsed command arena per connection, 32 KiB.
pub const DEFAULT_PARSED_ARENA_BYTES: usize = 32_768;
/// How long the reader tries to hand over a line before it closes the connection.
pub const READ_STALL_BUDGET: Duration = Duration::from_secs(30);
/// Bytes read from the transport per call: one complete physical line.
pub const READ_CHUNK_BYTES: usize = MAX_PHYSICAL_LINE_BYTES;
/// Validated per-connection reader ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReaderLimits {
    requests: usize,
    arena_bytes: usize,
}

impl ReaderLimits {
    /// The default reader shape.
    pub const DEFAULT: Self = Self {
        requests: DEFAULT_REQUESTS_PER_CONNECTION,
        arena_bytes: DEFAULT_PARSED_ARENA_BYTES,
    };

    /// Validates `1..=128` requests and an arena of at least one physical
    /// line and at most 128 KiB.
    pub const fn new(requests: usize, arena_bytes: usize) -> Result<Self, RuntimeError> {
        if requests == 0
            || requests > MAX_REQUESTS_PER_CONNECTION
            || arena_bytes < MAX_PHYSICAL_LINE_BYTES
            || arena_bytes > MAX_PARSED_ARENA_BYTES
        {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self {
            requests,
            arena_bytes,
        })
    }

    /// Returns the outstanding-request ceiling.
    #[must_use]
    pub const fn requests(self) -> usize {
        self.requests
    }

    /// Returns the parsed arena ceiling in bytes.
    #[must_use]
    pub const fn arena_bytes(self) -> usize {
        self.arena_bytes
    }
}

/// Runs the reader until the transport, the inbox, or the token ends it.
pub async fn run_reader<R: AsyncRead + Unpin>(
    transport: R,
    generation: ConnectionGeneration,
    limits: ReaderLimits,
    inbox: mpsc::Sender<StateCoreMessage>,
    token: CancellationToken,
) -> CloseReason {
    run_reader_sequenced(
        transport,
        generation,
        limits,
        None,
        inbox,
        token,
        Arc::new(AtomicU64::new(0)),
    )
    .await
}

pub(crate) mod inbox;
use inbox::ReaderInbox;

pub(crate) async fn run_reader_sequenced<R: AsyncRead + Unpin>(
    transport: R,
    generation: ConnectionGeneration,
    limits: ReaderLimits,
    runtime_config: Option<RuntimeConfigHandle>,
    inbox: impl Into<ReaderInbox>,
    token: CancellationToken,
    accepted_lines: Arc<AtomicU64>,
) -> CloseReason {
    let inbox = inbox.into();
    let objects = inbox.objects();
    let Ok(framer) = StreamFramer::new() else {
        return CloseReason::Overload;
    };
    let reader = Reader {
        generation,
        framer,
        admission: Arc::new(Admission::default()),
        accepted_lines,
        objects: objects.clone().and_then(ObjectReader::new),
        inbox,
        token,
    };
    let reading = reader.run(transport, limits, runtime_config);
    let Some(objects) = objects else {
        return reading.await;
    };
    tokio::select! {
        reason = reading => reason,
        reason = objects.hand_over(generation) => reason,
    }
}

/// Why nothing more is taken from a client.
#[derive(Debug, Eq, PartialEq)]
enum End {
    /// The client has said `QUIT`, as StateCore knows.
    Quit,
    /// The client has closed its side, or the connection broke.
    Silence,
    /// What the client sends no longer consists of lines.
    Broken(FramingError),
    Closed(CloseReason),
}

impl From<FramingError> for End {
    fn from(error: FramingError) -> Self {
        Self::Broken(error)
    }
}

impl From<CloseReason> for End {
    fn from(reason: CloseReason) -> Self {
        Self::Closed(reason)
    }
}

/// Makes lines from the bytes of one connection and hands them on.
struct Reader {
    generation: ConnectionGeneration,
    framer: StreamFramer,
    admission: Arc<Admission>,
    accepted_lines: Arc<AtomicU64>,
    objects: Option<ObjectReader>,
    inbox: ReaderInbox,
    token: CancellationToken,
}

impl Reader {
    async fn run<R: AsyncRead + Unpin>(
        mut self,
        mut transport: R,
        limits: ReaderLimits,
        runtime_config: Option<RuntimeConfigHandle>,
    ) -> CloseReason {
        let token = self.token.clone();
        let mut buffer = vec![0_u8; READ_CHUNK_BYTES];
        loop {
            let read = tokio::select! {
                () = token.cancelled() => return CloseReason::Shutdown,
                read = self.read(&mut transport, &mut buffer) => read,
            };
            let limits = runtime_config
                .as_ref()
                .map_or(limits, |handle| handle.load().connection_limits().reader);
            let taken = match read {
                Ok(filled) => {
                    let bytes = buffer.get(..filled).unwrap_or_default();
                    self.take(bytes, limits).await
                }
                Err(end) => Err(end),
            };
            if let Err(end) = taken {
                return self.finish(end, limits, transport, &mut buffer).await;
            }
        }
    }

    async fn read<R: AsyncRead + Unpin>(
        &mut self,
        transport: &mut R,
        buffer: &mut [u8],
    ) -> Result<usize, End> {
        let read = match &mut self.objects {
            Some(objects) => objects.read(transport, buffer).await?,
            None => transport.read(buffer).await,
        };
        read.ok().filter(|filled| *filled > 0).ok_or(End::Silence)
    }

    /// Passes on the lines that end in `bytes`, each one before the next is read.
    async fn take(&mut self, bytes: &[u8], limits: ReaderLimits) -> Result<(), End> {
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            let line = piece.strip_suffix(b"\n");
            // The framer has nothing to say before the end of the line.
            self.framer.feed(line.unwrap_or(piece), |_| {})?;
            if line.is_some() {
                self.end_line(limits).await?;
            }
        }
        Ok(())
    }

    /// Takes the line that is complete except for its line feed. One that is no message is passed
    /// on too, so that StateCore refuses it in its turn.
    async fn end_line(&mut self, limits: ReaderLimits) -> Result<(), End> {
        let line = self.framer.buffered();
        if let Some(objects) = &mut self.objects
            && let Some(limit) = objects.limit_for(line)
        {
            let mut taken = Ok(());
            self.framer
                .feed(b"\n", |line| taken = objects.accept(line, limit))?;
            return taken.map_err(|_| FramingError::BrokenObject.into());
        }

        let permit = self.reserve(line.len(), limits).await?;
        let mut message = None;
        self.framer.feed(b"\n", |line| message = read_line(line))?;
        let Some(message) = message else {
            return Ok(());
        };
        let is_last = is_last_line(&message);
        self.pass_on(message, permit).await?;
        if is_last { Err(End::Quit) } else { Ok(()) }
    }

    /// Waits until enough lines are answered to take one more. That is up to StateCore and not to
    /// the client, so it may take as long as it takes.
    async fn reserve(
        &self,
        bytes: usize,
        limits: ReaderLimits,
    ) -> Result<ClientLinePermit, CloseReason> {
        tokio::select! {
            () = self.token.cancelled() => Err(CloseReason::Shutdown),
            () = self.inbox.closed() => Err(CloseReason::Shutdown),
            permit = self.admission.reserve(bytes, limits) => Ok(permit),
        }
    }

    /// Passes one line on. The socket is not read meanwhile, which slows a fast client down.
    async fn pass_on(
        &self,
        message: ParsedMessage,
        place: ClientLinePermit,
    ) -> Result<(), CloseReason> {
        let sequence = self
            .accepted_lines
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(CloseReason::Internal)?;
        let line = StateCoreMessage::Line {
            generation: self.generation,
            sequence,
            message: Box::new(message),
            place: Some(place),
        };
        let sent = tokio::select! {
            () = self.token.cancelled() => return Err(CloseReason::Shutdown),
            sent = tokio::time::timeout(READ_STALL_BUDGET, self.inbox.send(line)) => sent,
        };
        match sent {
            Ok(Ok(())) => self.accepted_lines.store(sequence, Ordering::Release),
            Ok(Err(_)) => return Err(CloseReason::Shutdown),
            Err(_) => return Err(CloseReason::ReadStall),
        }
        Ok(())
    }

    /// Tells StateCore something about the client in the place of a line.
    async fn tell(&self, line: ParsedMessage, limits: ReaderLimits) -> Result<(), CloseReason> {
        let permit = self.reserve(0, limits).await?;
        self.pass_on(line, permit).await
    }

    /// Waits until StateCore closes the connection, which it does when it has answered everything.
    /// What still comes is dropped: a socket that is closed with something unread can lose the
    /// last lines that were sent to the client.
    async fn finish<R: AsyncRead + Unpin>(
        &self,
        end: End,
        limits: ReaderLimits,
        mut transport: R,
        buffer: &mut [u8],
    ) -> CloseReason {
        let (reason, last_line) = match end {
            End::Closed(reason) => return reason,
            End::Quit => (CloseReason::SessionEnded, None),
            End::Silence => (
                CloseReason::TransportLoss,
                Some(ParsedMessage::end_of_stream()),
            ),
            End::Broken(error) => (
                CloseReason::ProtocolError,
                Some(ParsedMessage::broken_stream(error)),
            ),
        };
        if let Some(line) = last_line
            && let Err(reason) = self.tell(line, limits).await
        {
            return reason;
        }
        let drop_the_rest =
            async { while transport.read(buffer).await.is_ok_and(|read| read > 0) {} };
        tokio::select! {
            () = self.token.cancelled() => {}
            () = drop_the_rest => self.token.cancelled().await,
        }
        reason
    }
}

#[cfg(test)]
mod tests;
