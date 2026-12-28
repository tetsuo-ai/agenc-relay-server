#![forbid(unsafe_code)]

//! TLS 1.3 as every AgenC Relay endpoint speaks it: relays, their links and clients. And the way
//! through Tor to a relay.
//!
//! The key exchange is always X25519 combined with ML-KEM-768, so a recording made today stays
//! closed to a later quantum computer. There is no session resumption and no early data. A server
//! is known either by a certificate of a public authority or by its key alone; servers that are
//! known by their key use ML-DSA-65.
//!
//! The cryptography below it comes from the C library AWS-LC. A client in a browser, where that
//! does not build, has the same profile from libraries in pure Rust. It is only ever a client, and
//! it knows a server by its key.

mod identity;
#[cfg(any(test, target_family = "wasm"))]
mod portable;
mod stream;
mod tls;
mod tor;

pub use identity::{TLS_SEED_BYTES, TlsIdentity, certificate_key_sha256};
pub use stream::{CLOSE_NOTIFY_GRACE, CertificateFault, TlsHandshakeError, TlsStream};
#[cfg(not(target_family = "wasm"))]
pub use tls::server_config;
pub use tls::{
    ADMIN_ALPN, CLIENT_ALPN, FEDERATION_ALPN, ServerTrust, TLS_PLAINTEXT_BUFFER_LIMIT_BYTES,
    TlsConfigError, client_config, provider,
};
pub use tor::{Carrier, TorError, connect_through_tor};
