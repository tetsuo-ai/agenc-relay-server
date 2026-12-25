//! The server side of TLS over a Tokio transport. The profile, the identities and the
//! configurations of both sides are in `agenc-relay-transport`.

mod stream;

use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

pub use stream::{
    ACCEPT_TO_TLS_DEADLINE, DEFAULT_HANDSHAKES_IN_PROGRESS, HandshakeLimiter,
    MAX_HANDSHAKES_IN_PROGRESS, TlsHandshakeError, TlsStream, WRITE_STALL_BUDGET,
};

/// Ends a stream and says so, for which the other side has a short time. The TLS library of a
/// client takes an end without a word for an attack.
pub(crate) async fn close_with_notice<S: AsyncWrite + Unpin>(stream: &mut S) {
    let close = async {
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    };
    let _ = tokio::time::timeout(CLOSE_NOTIFY_GRACE, close).await;
}
