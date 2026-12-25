//! Hash and HMAC domains.

use agenc_relay_types::{NetworkId, NormalizedLogin, OpaqueCredentialId};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::secret::SecretBytes;

const LOGIN_INDEX_LABEL: &[u8] = b"agenc-chat login index v1";
const LOGIN_INDEX_KEY_ID_LABEL: &[u8] = b"agenc-chat login index key id v1";
const FAKE_CREDENTIAL_LABEL: &[u8] = b"agenc-chat fake opaque credential id v1";
const INVITATION_LABEL: &[u8] = b"agenc-chat account creation invite v1";

/// A full SHA-256 result with no truncation operation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    /// Returns the complete digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// An unkeyed streaming SHA-256 over bytes the caller bounds, used for
/// artifact identities such as the running executable.
pub struct Sha256Stream {
    hasher: Sha256,
}

impl Sha256Stream {
    /// Starts an empty digest.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    /// Absorbs the next chunk.
    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    /// Finishes the digest.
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

/// An independent keyed-login lookup secret.
pub struct LoginIndexKey(SecretBytes<32>);

impl LoginIndexKey {
    /// Takes ownership of an externally provisioned key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    pub(crate) fn secret_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Computes the network-bound public identifier of this secret key.
    #[must_use]
    pub fn key_id(&self, network_id: NetworkId) -> LoginIndexKeyId {
        let mut hasher = Sha256::new();
        hasher.update(LOGIN_INDEX_KEY_ID_LABEL);
        hasher.update(network_id.as_bytes());
        hasher.update(self.secret_bytes());
        LoginIndexKeyId(hasher.finalize().into())
    }
}

/// A network-bound identifier for one login-index key generation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LoginIndexKeyId([u8; 32]);

impl LoginIndexKeyId {
    /// Constructs an identifier decoded from authenticated storage.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The independent secret used for stable unknown-account credential IDs.
pub struct OpaqueFakeCredentialKey(SecretBytes<32>);

impl OpaqueFakeCredentialKey {
    /// Takes ownership of an externally provisioned key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    pub(crate) fn secret_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// The secret with which a coordinator issues account invitations and recognizes its own.
pub struct InvitationKey(SecretBytes<32>);

impl InvitationKey {
    /// Takes ownership of an externally provisioned key.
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

/// A complete keyed login digest.
///
/// The lookup value deliberately has no formatting or cloning surface because
/// logs must never contain keyed login hashes.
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
    /// Restores one digest from an authenticated private storage record.
    #[must_use]
    pub fn from_storage_key(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the complete digest only for the private storage lookup key.
    #[must_use]
    pub fn expose_for_storage_key(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compares two private lookup digests without data-dependent early exit.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        bool::from(self.0.as_ref().ct_eq(other.0.as_ref()))
    }
}

impl PartialEq for LoginIndexDigest {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other)
    }
}

impl Eq for LoginIndexDigest {}

/// Computes the protocol login-index HMAC.
pub fn derive_login_index(
    key: &LoginIndexKey,
    network_id: NetworkId,
    login: &NormalizedLogin,
) -> Result<LoginIndexDigest, CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.secret_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    mac.update(LOGIN_INDEX_LABEL);
    mac.update(network_id.as_bytes());
    mac.update(login.as_str().as_bytes());
    Ok(LoginIndexDigest(Zeroizing::new(
        mac.finalize().into_bytes().into(),
    )))
}

/// Computes the stable private credential ID for an unknown login.
pub fn derive_fake_credential_id(
    key: &OpaqueFakeCredentialKey,
    network_id: NetworkId,
    login: &NormalizedLogin,
) -> Result<OpaqueCredentialId, CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.secret_bytes())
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
    use agenc_relay_types::{NetworkId, NormalizedLogin};

    use super::{
        InvitationKey, LoginIndexKey, OpaqueFakeCredentialKey, derive_fake_credential_id,
        derive_login_index,
    };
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

    #[test]
    fn keyed_login_domains_cannot_be_substituted() -> Result<(), Box<dyn core::error::Error>> {
        let login = NormalizedLogin::prepare("alice")?;
        let network = NetworkId::from_bytes([3_u8; 32]);
        let login_digest =
            derive_login_index(&LoginIndexKey::from_bytes([7_u8; 32]), network, &login)?;
        let fake = derive_fake_credential_id(
            &OpaqueFakeCredentialKey::from_bytes([7_u8; 32]),
            network,
            &login,
        )?;
        assert_ne!(
            login_digest.expose_for_storage_key(),
            fake.expose_for_account_service()
        );
        Ok(())
    }
}
