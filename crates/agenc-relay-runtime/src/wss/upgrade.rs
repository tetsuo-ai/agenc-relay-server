//! The request of a client for a WebSocket.

use std::io;
use std::time::Duration;

use agenc_relay_client_wire::WebSocketSubprotocol;
use agenc_relay_client_wire::websocket_transport::{
    HTTP_UPGRADE_BYTES, UpgradeError, parse_upgrade, upgrade_response,
};
use agenc_relay_crypto::websocket_accept_digest;
use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{WssBuffers, WssStream};
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::listener::RefusalReason;
use crate::tls::close_and_drop_the_rest;

const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

/// Turns a TLS stream into one with the lines of a WebSocket. The client has five seconds for its
/// request, counted from the end of the TLS handshake.
pub(crate) async fn upgrade<T, F>(
    mut stream: T,
    tls_completed: std::time::Instant,
    budget: &MemoryBudget,
    origin_allowed: F,
    token: &CancellationToken,
) -> Result<WssStream<T>, RefusalReason>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Option<&str>) -> bool,
{
    let deadline = Instant::from_std(tls_completed) + UPGRADE_TIMEOUT;
    let agreed = tokio::select! {
        () = token.cancelled() => Err(RefusalReason::Admission),
        agreed = agree(&mut stream, deadline, budget, origin_allowed) => agreed,
    };
    match agreed {
        Ok(buffers) => Ok(WssStream::new(stream, buffers)),
        Err(reason) => {
            close_and_drop_the_rest(&mut stream, token).await;
            Err(reason)
        }
    }
}

/// Reads the client's request and answers it. The relay has the memory for the stream before it
/// agrees.
async fn agree<T, F>(
    stream: &mut T,
    deadline: Instant,
    budget: &MemoryBudget,
    origin_allowed: F,
) -> Result<WssBuffers, RefusalReason>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Option<&str>) -> bool,
{
    let request = tokio::time::timeout_at(deadline, read_request(stream, origin_allowed)).await;
    let (protocol, response) = match request.unwrap_or(Err(UpgradeError::Timeout)) {
        Ok(request) => request,
        Err(error) => {
            let answer = send(stream, error.response());
            let _ = tokio::time::timeout(CLOSE_NOTIFY_GRACE, answer).await;
            return Err(RefusalReason::Admission);
        }
    };
    let buffers =
        WssBuffers::reserve(protocol, budget).map_err(|_| RefusalReason::MemoryExhausted)?;
    let sent = tokio::time::timeout_at(deadline, send(stream, response.as_bytes())).await;
    match sent {
        Ok(Ok(())) => Ok(buffers),
        Ok(Err(_)) | Err(_) => Err(RefusalReason::Admission),
    }
}

async fn send<T: AsyncWrite + Unpin>(stream: &mut T, answer: &[u8]) -> io::Result<()> {
    stream.write_all(answer).await?;
    stream.flush().await
}

async fn read_request<T, F>(
    stream: &mut T,
    origin_allowed: F,
) -> Result<(WebSocketSubprotocol, String), UpgradeError>
where
    T: AsyncRead + Unpin,
    F: Fn(Option<&str>) -> bool,
{
    let mut buffer = Zeroizing::new(vec![0; HTTP_UPGRADE_BYTES]);
    let mut filled = 0_usize;
    loop {
        let room = buffer.get_mut(filled..).ok_or(UpgradeError::Headers)?;
        let count = stream
            .read(room)
            .await
            .map_err(|_| UpgradeError::Malformed)?;
        if count == 0 {
            return Err(UpgradeError::Malformed);
        }
        let is_line_end = room.iter().take(count).any(|byte| *byte == b'\n');
        filled = filled.checked_add(count).ok_or(UpgradeError::Headers)?;
        if !is_line_end && filled < HTTP_UPGRADE_BYTES {
            // The parser begins at the first byte each time, and a client can send single bytes.
            continue;
        }
        if let Some(request) = parse_upgrade(buffer.get(..filled).ok_or(UpgradeError::Headers)?)? {
            // The configuration counts that is in force when the request is complete.
            if !origin_allowed(request.origin()) {
                return Err(UpgradeError::Origin);
            }
            let protocol = request.subprotocol();
            let digest = websocket_accept_digest(request.key());
            return Ok((protocol, upgrade_response(&digest, protocol)));
        }
    }
}

#[cfg(test)]
mod tests;
