use std::io;
use std::time::Duration;

use agenc_relay_client_wire::WebSocketSubprotocol;
use agenc_relay_client_wire::websocket_transport::{
    HTTP_UPGRADE_BYTES, UpgradeError, UpgradeResponse, parse_upgrade, upgrade_response,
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
use crate::tls::close_with_notice;

const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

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
            close_with_notice(&mut stream).await;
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
) -> Result<(WebSocketSubprotocol, UpgradeResponse), UpgradeError>
where
    T: AsyncRead + Unpin,
    F: Fn(Option<&str>) -> bool,
{
    let mut allocation = Vec::new();
    allocation
        .try_reserve_exact(HTTP_UPGRADE_BYTES)
        .map_err(|_| UpgradeError::Headers)?;
    allocation.resize(HTTP_UPGRADE_BYTES, 0);
    let mut buffer = Zeroizing::new(allocation);
    let mut filled = 0_usize;
    loop {
        if let Some(request) = parse_upgrade(buffer.get(..filled).ok_or(UpgradeError::Headers)?)? {
            // This load is the admission boundary for live Origin policy.
            if !origin_allowed(request.origin()) {
                return Err(UpgradeError::Origin);
            }
            let protocol = request.subprotocol();
            return Ok((
                protocol,
                upgrade_response(&websocket_accept_digest(request.key()), protocol)?,
            ));
        }
        if filled == HTTP_UPGRADE_BYTES {
            return Err(UpgradeError::Headers);
        }
        let count = stream
            .read(buffer.get_mut(filled..).ok_or(UpgradeError::Headers)?)
            .await
            .map_err(|_| UpgradeError::Malformed)?;
        if count == 0 {
            return Err(UpgradeError::Malformed);
        }
        filled = filled.checked_add(count).ok_or(UpgradeError::Headers)?;
    }
}

#[cfg(test)]
mod tests;
