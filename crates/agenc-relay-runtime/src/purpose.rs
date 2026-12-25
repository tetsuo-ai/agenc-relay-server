//! What a listener speaks.

pub use agenc_relay_config::ListenerPurpose;
use agenc_relay_transport::{ADMIN_ALPN, CLIENT_ALPN, FEDERATION_ALPN};

/// Returns the one ALPN identifier that a listener accepts, or `None` for the one without TLS.
#[must_use]
pub const fn alpn(purpose: ListenerPurpose) -> Option<&'static [u8]> {
    match purpose {
        ListenerPurpose::ClientTls | ListenerPurpose::ClientOnion => Some(CLIENT_ALPN),
        ListenerPurpose::ClientWss => Some(b"http/1.1"),
        ListenerPurpose::Federation => Some(FEDERATION_ALPN),
        ListenerPurpose::AdminTls => Some(ADMIN_ALPN),
        ListenerPurpose::AdminLocal => None,
    }
}
