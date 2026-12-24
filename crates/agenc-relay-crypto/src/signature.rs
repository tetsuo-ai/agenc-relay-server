//! Strict Ed25519 signing under closed protocol domains.

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

use crate::secret::SecretBytes;
use crate::{CryptoError, OsEntropy};

const MAX_SIGNATURE_CONTENT_BYTES: usize = 16_777_215;

/// Exhaustive set of protocol domains that use Ed25519.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureDomain {
    /// Account-creation invitation authority.
    AccountCreationInvite,
    /// Federation hello identity proof.
    FederationHello,
    /// Administrator session proof over the challenge and transport binding.
    AdminSession,
    /// Post-authentication administrator command.
    AdminCommand,
    /// Server audit-event signature over an event hash.
    AdminAuditEvent,
    /// Server maintenance-event signature over the dedicated event hash.
    MaintenanceAuditEvent,
    /// Server audit-checkpoint signature over a checkpoint hash.
    AdminAuditCheckpoint,
    /// Offline database-backup signature over the stream digest.
    BackupSignature,
}

impl SignatureDomain {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::AccountCreationInvite => b"agenc-chat account creation invite v1",
            Self::FederationHello => b"agenc-chat federation hello v1",
            Self::AdminSession => b"agenc-chat admin session v1",
            Self::AdminCommand => b"agenc-chat admin command v1",
            Self::AdminAuditEvent => b"agenc-chat admin audit signature v1",
            Self::MaintenanceAuditEvent => b"agenc-chat maintenance audit signature v1",
            Self::AdminAuditCheckpoint => b"agenc-chat admin audit checkpoint signature v1",
            Self::BackupSignature => b"agenc-chat backup signature v1",
        }
    }
}

/// A move-only Ed25519 signing key.
///
/// The type intentionally provides no formatting, cloning, serialization, or
/// unrestricted byte-exposure operation.
///
/// ```compile_fail
/// use agenc_relay_crypto::Ed25519SecretKey;
/// fn require_clone<T: Clone>() {}
/// require_clone::<Ed25519SecretKey>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::Ed25519SecretKey;
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<Ed25519SecretKey>();
/// ```
pub struct Ed25519SecretKey(SecretBytes<32>);

impl Ed25519SecretKey {
    /// Takes ownership of an externally provisioned key seed.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Generates a signing key seed from the production OS authority.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self(SecretBytes::new([0_u8; 32]));
        OsEntropy::fill(key.0.as_mut_bytes())?;
        Ok(key)
    }

    /// Derives the corresponding public verification key.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        let signing_key = SigningKey::from_bytes(self.0.as_bytes());
        Ed25519PublicKey(signing_key.verifying_key().to_bytes())
    }
}

/// A canonical Ed25519 public key encoding.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// Validates a canonical compressed Edwards point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self(bytes))
    }

    /// Returns the complete public encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A fixed-width Ed25519 signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ed25519Signature([u8; 64]);

impl Ed25519Signature {
    /// Constructs a signature for strict verification.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Returns the complete signature encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Signs the canonical content under exactly one registered domain.
pub fn sign_canonical(
    key: &Ed25519SecretKey,
    domain: SignatureDomain,
    canonical_content: &[u8],
) -> Result<Ed25519Signature, CryptoError> {
    let input = signature_input(domain, canonical_content)?;
    let signing_key = SigningKey::from_bytes(key.0.as_bytes());
    Ok(Ed25519Signature(signing_key.sign(&input).to_bytes()))
}

/// Applies strict RFC 8032 verification to one registered domain.
pub fn verify_canonical(
    key: Ed25519PublicKey,
    domain: SignatureDomain,
    canonical_content: &[u8],
    signature: Ed25519Signature,
) -> Result<(), CryptoError> {
    let input = signature_input(domain, canonical_content)?;
    let verifying_key =
        VerifyingKey::from_bytes(&key.0).map_err(|_| CryptoError::InvalidEncoding)?;
    let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
    verifying_key
        .verify_strict(&input, &signature)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn signature_input(domain: SignatureDomain, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if content.len() > MAX_SIGNATURE_CONTENT_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    let label = domain.label();
    let capacity = label
        .len()
        .checked_add(content.len())
        .ok_or(CryptoError::Overflow)?;
    let mut input = Vec::new();
    input
        .try_reserve_exact(capacity)
        .map_err(|_| CryptoError::AllocationFailed)?;
    input.extend_from_slice(label);
    input.extend_from_slice(content);
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::{Ed25519SecretKey, SignatureDomain, sign_canonical, verify_canonical};

    #[test]
    fn strict_verification_rejects_domain_substitution() -> Result<(), Box<dyn core::error::Error>>
    {
        let key = Ed25519SecretKey::from_bytes([11_u8; 32]);
        let signature = sign_canonical(&key, SignatureDomain::AdminSession, b"canonical")?;
        verify_canonical(
            key.public_key(),
            SignatureDomain::AdminSession,
            b"canonical",
            signature,
        )?;
        assert!(
            verify_canonical(
                key.public_key(),
                SignatureDomain::AdminCommand,
                b"canonical",
                signature,
            )
            .is_err()
        );
        Ok(())
    }

    #[path = "domains.rs"]
    mod domains;
}
