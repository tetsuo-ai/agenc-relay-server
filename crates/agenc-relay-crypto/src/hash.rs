//! Hashes, and codes that only the holder of a key can compute.

use agenc_relay_types::{NetworkId, NormalizedLogin, OpaqueCredentialId};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::secret::SecretBytes;

const LOGIN_INDEX_LABEL: &[u8] = b"agenc-chat login index v1";
const LOGIN_INDEX_KEY_ID_LABEL: &[u8] = b"agenc-chat login index key id v1";
const FAKE_CREDENTIAL_LABEL: &[u8] = b"agenc-chat fake opaque credential id v1";
const INVITATION_LABEL: &[u8] = b"agenc-chat account creation invite v1";

/// A SHA-256 hash.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// SHA-256 over bytes that come in parts. It tells whether files have changed.
pub struct Sha256Stream {
    hasher: Sha256,
}

impl Sha256Stream {
    /// Starts without any bytes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    /// Adds the next bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    /// The hash of all bytes.
    #[must_use]
    pub fn finish(self) -> Digest32 {
        Digest32(self.hasher.finalize().into())
    }
}

impl Default for Sha256Stream {
    fn default() -> Self {
        Self::new()
    }
}

/// The key of the login index. Without it nobody can tell which login a row belongs to.
pub struct LoginIndexKey(SecretBytes<32>);

impl LoginIndexKey {
    /// Takes the bytes of a key file.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// The name of this key in a network, which tells nothing about the key.
    #[must_use]
    pub fn key_id(&self, network_id: NetworkId) -> LoginIndexKeyId {
        let mut hasher = Sha256::new();
        hasher.update(LOGIN_INDEX_KEY_ID_LABEL);
        hasher.update(network_id.as_bytes());
        hasher.update(self.0.as_bytes());
        LoginIndexKeyId(hasher.finalize().into())
    }
}

/// The name of a [`LoginIndexKey`]. It is stored, so that a start with another key is noticed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LoginIndexKeyId([u8; 32]);

impl LoginIndexKeyId {
    /// Takes the bytes from a stored row.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The key for the made-up credential IDs of logins that do not exist.
pub struct OpaqueFakeCredentialKey(SecretBytes<32>);

impl OpaqueFakeCredentialKey {
    /// Takes the bytes of a key file.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }
}

/// The secret with which a coordinator issues account invitations and recognizes its own.
pub struct InvitationKey(SecretBytes<32>);

impl InvitationKey {
    /// Takes the bytes of a key file.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Computes the code that proves that this key issued an invitation.
    pub fn authenticate(&self, invitation: &[u8]) -> Result<[u8; 32], CryptoError> {
        Ok(self.mac(invitation)?.finalize().into_bytes().into())
    }

    /// Checks such a code in constant time.
    pub fn verify(&self, invitation: &[u8], code: &[u8; 32]) -> Result<(), CryptoError> {
        self.mac(invitation)?
            .verify(code.into())
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn mac(&self, invitation: &[u8]) -> Result<Hmac<Sha256>, CryptoError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0.as_bytes())
            .map_err(|_| CryptoError::InvalidEncoding)?;
        mac.update(INVITATION_LABEL);
        mac.update(invitation);
        Ok(mac)
    }
}

/// What the login index stores in the place of a login.
///
/// It cannot be cloned or formatted, so that it never gets into a log.
///
/// ```compile_fail
/// use agenc_relay_crypto::LoginIndexDigest;
/// fn require_clone<T: Clone>() {}
/// require_clone::<LoginIndexDigest>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::LoginIndexDigest;
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<LoginIndexDigest>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::LoginIndexDigest;
/// fn require_hash<T: core::hash::Hash>() {}
/// require_hash::<LoginIndexDigest>();
/// ```
pub struct LoginIndexDigest(Zeroizing<[u8; 32]>);

impl LoginIndexDigest {
    /// Its bytes, for the key of a row in the login index.
    #[must_use]
    pub fn expose_for_storage_key(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Computes what the login index of a network stores in the place of a login.
pub fn derive_login_index(
    key: &LoginIndexKey,
    network_id: NetworkId,
    login: &NormalizedLogin,
) -> Result<LoginIndexDigest, CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.0.as_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    mac.update(LOGIN_INDEX_LABEL);
    mac.update(network_id.as_bytes());
    mac.update(login.as_str().as_bytes());
    Ok(LoginIndexDigest(Zeroizing::new(
        mac.finalize().into_bytes().into(),
    )))
}

/// Computes the credential ID for a login that does not exist. It is the same every time, like the
/// one of a real account.
pub fn derive_fake_credential_id(
    key: &OpaqueFakeCredentialKey,
    network_id: NetworkId,
    login: &NormalizedLogin,
) -> Result<OpaqueCredentialId, CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.0.as_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    mac.update(FAKE_CREDENTIAL_LABEL);
    mac.update(network_id.as_bytes());
    mac.update(login.as_str().as_bytes());
    Ok(OpaqueCredentialId::from_bytes(
        mac.finalize().into_bytes().into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::InvitationKey;
    use crate::CryptoError;

    #[test]
    fn only_the_issuing_key_accepts_an_invitation() -> Result<(), CryptoError> {
        let key = InvitationKey::from_bytes([1; 32]);
        let code = key.authenticate(b"invitation")?;
        key.verify(b"invitation", &code)?;
        assert!(key.verify(b"changed", &code).is_err());
        assert!(key.verify(b"invitation", &[0; 32]).is_err());
        let other = InvitationKey::from_bytes([2; 32]);
        assert!(other.verify(b"invitation", &code).is_err());
        Ok(())
    }
}
