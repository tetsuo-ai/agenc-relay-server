//! One connection of an operator.
//!
//! It reads a line, passes it to the owner and writes the answer before it reads the next line.
//! So an operator never has more than one command under way, and nothing piles up.

use std::time::Duration;

use agenc_relay_admin::{AdminPeer, MAX_ADMIN_LINE_BYTES, RelayIdentity};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::budget::MemoryPermitBatch;
use crate::cancel::CancellationToken;
use crate::connection::{ConnectionExit, ConnectionGeneration, ConnectionResources};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;
use crate::tls::{WRITE_STALL_BUDGET, close_with_notice};

/// Lines of all operators that can wait for the owner.
const INBOX_CAPACITY: usize = 64;
/// One answer and the goodbye.
const OUTPUT_CAPACITY: usize = 2;
/// How long an operator has to log in.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an operator can stay without a command.
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// What a connection tells the owner.
pub(crate) enum AdminMessage {
    /// The connection is there and waits for its first line.
    Opened {
        peer: AdminPeer,
        purpose: ListenerPurpose,
        output: mpsc::Sender<AdminOutput>,
    },
    /// The operator sent a line. The next one is read after the answer.
    Line(Vec<u8>),
    /// The connection is over.
    Closed,
}

/// Lines for one connection.
pub(crate) struct AdminOutput {
    pub(super) lines: Vec<String>,
    /// Memory that is reserved for the lines until they are written.
    pub(super) memory: Option<MemoryPermitBatch>,
    /// Why the connection ends after these lines, if it does.
    pub(super) close: Option<CloseReason>,
}

/// The messages of all connections.
pub(crate) type AdminInbox = mpsc::Receiver<(ConnectionGeneration, AdminMessage)>;

/// How the connections of operators reach the owner.
///
/// Only this crate can make one. A listener set without administration has none.
#[derive(Clone)]
pub struct AdminTransportPort {
    relay: RelayIdentity,
    sender: mpsc::Sender<(ConnectionGeneration, AdminMessage)>,
}

impl AdminTransportPort {
    /// The relay that operators log in to.
    pub(crate) const fn relay(&self) -> RelayIdentity {
        self.relay
    }

    /// Fails if the owner is gone.
    pub(super) async fn tell(
        &self,
        generation: ConnectionGeneration,
        message: AdminMessage,
    ) -> Result<(), CloseReason> {
        self.sender
            .send((generation, message))
            .await
            .map_err(|_| CloseReason::Shutdown)
    }
}

pub(crate) fn admin_transport_channel(relay: RelayIdentity) -> (AdminTransportPort, AdminInbox) {
    let (sender, inbox) = mpsc::channel(INBOX_CAPACITY);
    (AdminTransportPort { relay, sender }, inbox)
}

/// What a connection starts with.
pub(crate) struct AdminConnectionStart {
    pub(crate) generation: ConnectionGeneration,
    pub(crate) purpose: ListenerPurpose,
    pub(crate) resources: ConnectionResources,
    pub(crate) peer: AdminPeer,
    pub(crate) port: AdminTransportPort,
    pub(crate) token: CancellationToken,
}

/// Runs a connection until one of the two sides ends it.
pub(crate) async fn run_admin_connection<T>(
    transport: T,
    start: AdminConnectionStart,
) -> ConnectionExit
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let AdminConnectionStart {
        generation,
        purpose,
        resources,
        peer,
        port,
        token,
    } = start;
    let (sender, output) = mpsc::channel(OUTPUT_CAPACITY);
    let opened = AdminMessage::Opened {
        peer,
        purpose,
        output: sender,
    };
    let mut stream = BufReader::new(transport);
    let reason = tokio::select! {
        () = token.cancelled() => CloseReason::Shutdown,
        reason = async {
            match port.tell(generation, opened).await {
                Ok(()) => serve(&mut stream, output, generation, &port).await,
                Err(reason) => reason,
            }
        } => reason,
    };
    let _told = port.tell(generation, AdminMessage::Closed).await;
    close_with_notice(&mut stream).await;
    drop(resources);
    ConnectionExit {
        generation,
        purpose,
        reason,
    }
}

async fn serve<T>(
    stream: &mut BufReader<T>,
    mut output: mpsc::Receiver<AdminOutput>,
    generation: ConnectionGeneration,
    port: &AdminTransportPort,
) -> CloseReason
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    // The owner speaks first.
    let mut answered = false;
    let mut patience = LOGIN_TIMEOUT;
    let mut deadline = Instant::now();
    loop {
        tokio::select! {
            biased;
            batch = output.recv() => {
                // The owner lets go of a connection only when it ends itself.
                let Some(batch) = batch else {
                    return CloseReason::Shutdown;
                };
                let AdminOutput { lines, memory, close } = batch;
                if let Err(reason) = write_lines(stream, &lines).await {
                    return reason;
                }
                drop((lines, memory));
                if let Some(reason) = close {
                    return reason;
                }
                answered = true;
                deadline = Instant::now() + patience;
                patience = IDLE_TIMEOUT;
            }
            read = read_line(stream, &mut line), if answered => {
                if let Err(reason) = read {
                    return reason;
                }
                answered = false;
                let line = AdminMessage::Line(std::mem::take(&mut line));
                if let Err(reason) = port.tell(generation, line).await {
                    return reason;
                }
            }
            () = sleep_until(deadline), if answered => return CloseReason::Deadline,
        }
    }
}

/// Reads up to the end of a line. If this is given up halfway, what is read already stays in
/// `line` and the next call goes on from there.
async fn read_line(
    stream: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> Result<(), CloseReason> {
    let room = MAX_ADMIN_LINE_BYTES.saturating_sub(line.len());
    stream
        .take(u64::try_from(room).unwrap_or(u64::MAX))
        .read_until(b'\n', line)
        .await
        .map_err(|_| CloseReason::TransportLoss)?;
    if line.ends_with(b"\r\n") {
        Ok(())
    } else if line.is_empty() {
        Err(CloseReason::SessionEnded)
    } else {
        // Too long, cut off or without the carriage return.
        Err(CloseReason::ProtocolError)
    }
}

async fn write_lines(
    stream: &mut (impl AsyncWrite + Unpin),
    lines: &[String],
) -> Result<(), CloseReason> {
    for line in lines {
        write_in_time(stream.write_all(line.as_bytes())).await?;
    }
    write_in_time(stream.flush()).await
}

async fn write_in_time(
    write: impl Future<Output = std::io::Result<()>>,
) -> Result<(), CloseReason> {
    match timeout(WRITE_STALL_BUDGET, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(CloseReason::TransportLoss),
        Err(_) => Err(CloseReason::WriteStall),
    }
}
