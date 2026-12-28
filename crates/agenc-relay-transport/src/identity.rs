//! What an endpoint presents in a handshake: its private key and its certificates.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ParsedCertificate;
use sha2::{Digest as _, Sha256};

/// Reading an identity from documents and making one. A client in a browser has none.
#[cfg(not(target_family = "wasm"))]
mod documents;

#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) use documents::tests;

/// Bytes of the seed of a self-signed identity.
pub const TLS_SEED_BYTES: usize = 32;

/// The private key of a TLS endpoint with its certificates, leaf first.
pub struct TlsIdentity {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    key_sha256: [u8; 32],
}

impl TlsIdentity {
    /// SHA-256 of the public key as the certificate carries it (its SubjectPublicKeyInfo): what a
    /// peer has to know to recognise this endpoint.
    #[must_use]
    pub const fn key_sha256(&self) -> &[u8; 32] {
        &self.key_sha256
    }
}

/// Returns SHA-256 of the SubjectPublicKeyInfo of a certificate.
#[must_use]
pub fn certificate_key_sha256(certificate: &CertificateDer<'_>) -> Option<[u8; 32]> {
    let parsed = ParsedCertificate::try_from(certificate).ok()?;
    Some(sha256(parsed.subject_public_key_info().as_ref()))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
