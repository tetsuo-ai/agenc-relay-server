//! Signatures under closed protocol domains.
//!
//! The algorithm is `id-MLDSA65-Ed25519-SHA512` of RFC 10073: one ML-DSA-65 signature and one
//! Ed25519 signature over the same message, and both have to verify. A signature therefore holds as
//! long as either algorithm does. The domain is the application context of the RFC, so a signature
//! made for one purpose never verifies for another.
//!
//! Signing is randomised: two signatures over the same content differ. Never derive an identity or
//! a replay key from the bytes of a signature.

use std::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65};
use sha2::{Digest as _, Sha256, Sha512};

use crate::secret::SecretBytes;
use crate::{CryptoError, OsEntropy};

/// Length of the stored form of a signing key: the ML-DSA seed, then the Ed25519 seed.
pub const SIGNING_SEED_BYTES: usize = 64;
/// Length of a public key: the ML-DSA-65 key, then the Ed25519 key.
pub const PUBLIC_KEY_BYTES: usize = ML_DSA_KEY_BYTES + 32;
/// Length of a signature: the ML-DSA-65 signature, then the Ed25519 signature.
pub const SIGNATURE_BYTES: usize = ML_DSA_SIGNATURE_BYTES + 64;

const ML_DSA_KEY_BYTES: usize = 1_952;
const ML_DSA_SIGNATURE_BYTES: usize = 3_309;
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const FINGERPRINT_LABEL: &[u8] = b"agenc-chat signing key v1";

/// Every purpose for which a signature is made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureDomain {
    /// Identity proof of a relay in a federation hello.
    FederationHello,
    /// Administrator login over the challenge and the transport binding.
    AdminSession,
    /// Administrator command after the login.
    AdminCommand,
    /// Audit event of a relay, over the event hash.
    AdminAuditEvent,
    /// Audit event of offline maintenance, over the event hash.
    MaintenanceAuditEvent,
    /// Checkpoint of the audit log, over the checkpoint hash.
    AdminAuditCheckpoint,
    /// Database backup, over the digest of the stream.
    BackupSignature,
    /// List of an account's devices, signed by the root key of the account.
    AccountRoster,
    /// Proof that a device belongs to an account, signed by the root key of the account.
    DeviceCredential,
    /// Login of a device, signed by its login key.
    DeviceLogin,
}

impl SignatureDomain {
    /// Every domain.
    pub const ALL: [Self; 10] = [
        Self::FederationHello,
        Self::AdminSession,
        Self::AdminCommand,
        Self::AdminAuditEvent,
        Self::MaintenanceAuditEvent,
        Self::AdminAuditCheckpoint,
        Self::BackupSignature,
        Self::AccountRoster,
        Self::DeviceCredential,
        Self::DeviceLogin,
    ];

    const fn context(self) -> &'static [u8] {
        match self {
            Self::FederationHello => b"agenc-chat federation hello",
            Self::AdminSession => b"agenc-chat admin session",
            Self::AdminCommand => b"agenc-chat admin command",
            Self::AdminAuditEvent => b"agenc-chat admin audit event",
            Self::MaintenanceAuditEvent => b"agenc-chat maintenance audit event",
            Self::AdminAuditCheckpoint => b"agenc-chat admin audit checkpoint",
            Self::BackupSignature => b"agenc-chat backup",
            Self::AccountRoster => b"agenc-chat account roster",
            Self::DeviceCredential => b"agenc-chat device credential",
            Self::DeviceLogin => b"agenc-chat device login",
        }
    }
}

/// A signing key. It cannot be cloned or formatted.
///
/// ```compile_fail
/// fn require_clone<T: Clone>() {}
/// require_clone::<agenc_relay_crypto::SigningKey>();
/// ```
///
/// ```compile_fail
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<agenc_relay_crypto::SigningKey>();
/// ```
pub struct SigningKey {
    ml_dsa: SecretBytes<32>,
    ed25519: SecretBytes<32>,
}

impl SigningKey {
    /// Generates a key from operating-system entropy.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self::from_seed(&[0; SIGNING_SEED_BYTES]);
        OsEntropy::fill(key.ml_dsa.as_mut_bytes())?;
        OsEntropy::fill(key.ed25519.as_mut_bytes())?;
        Ok(key)
    }

    /// Restores a key from its stored form.
    #[must_use]
    pub fn from_seed(seed: &[u8; SIGNING_SEED_BYTES]) -> Self {
        let (ml_dsa, ed25519) = seed.split_at(32);
        let mut key = Self {
            ml_dsa: SecretBytes::new([0; 32]),
            ed25519: SecretBytes::new([0; 32]),
        };
        key.ml_dsa.as_mut_bytes().copy_from_slice(ml_dsa);
        key.ed25519.as_mut_bytes().copy_from_slice(ed25519);
        key
    }

    /// The stored form, for the one caller that writes it to a protected file.
    #[must_use]
    pub fn expose_seed(&self) -> zeroize::Zeroizing<[u8; SIGNING_SEED_BYTES]> {
        let mut seed = zeroize::Zeroizing::new([0; SIGNING_SEED_BYTES]);
        let (ml_dsa, ed25519) = seed.split_at_mut(32);
        ml_dsa.copy_from_slice(self.ml_dsa.as_bytes());
        ed25519.copy_from_slice(self.ed25519.as_bytes());
        seed
    }

    /// Derives the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let mut bytes = [0; PUBLIC_KEY_BYTES];
        let (ml_dsa, ed25519) = bytes.split_at_mut(ML_DSA_KEY_BYTES);
        ml_dsa.copy_from_slice(&self.ml_dsa_key().verifying_key().encode());
        ed25519.copy_from_slice(self.ed25519_key().verifying_key().as_bytes());
        PublicKey(Arc::new(bytes))
    }

    fn ml_dsa_key(&self) -> ExpandedSigningKey<MlDsa65> {
        ExpandedSigningKey::from_seed(self.ml_dsa.as_bytes().into())
    }

    fn ed25519_key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(self.ed25519.as_bytes())
    }
}

/// A public key.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct PublicKey(Arc<[u8; PUBLIC_KEY_BYTES]>);

impl PublicKey {
    /// Reads a key and checks its Ed25519 half. Every encoding of the ML-DSA half is valid.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; PUBLIC_KEY_BYTES] =
            bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let key = Self(Arc::new(bytes));
        key.ed25519()?;
        Ok(key)
    }

    /// The complete encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// The short name of this key: 32 bytes that no other key has.
    ///
    /// Configuration and stored records name keys this way, and whoever signs sends the key along.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(FINGERPRINT_LABEL)
            .chain_update(self.0.as_slice())
            .finalize()
            .into()
    }

    fn ml_dsa(&self) -> Result<ml_dsa::VerifyingKey<MlDsa65>, CryptoError> {
        let (bytes, _) = self.0.split_at(ML_DSA_KEY_BYTES);
        let bytes: &EncodedVerifyingKey<MlDsa65> =
            bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(ml_dsa::VerifyingKey::decode(bytes))
    }

    fn ed25519(&self) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
        let (_, bytes) = self.0.split_at(ML_DSA_KEY_BYTES);
        let key = ed25519_dalek::VerifyingKey::try_from(bytes)
            .map_err(|_| CryptoError::InvalidEncoding)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(key)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicKey(..)")
    }
}

/// A signature.
#[derive(Clone, Eq, PartialEq)]
pub struct Signature(Box<[u8; SIGNATURE_BYTES]>);

impl Signature {
    /// Takes an encoding of the right length. Only [`verify`] tells whether it is a signature.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self(Box::new(bytes)))
    }

    /// The complete encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Signature(..)")
    }
}

/// Signs the canonical content for exactly one purpose.
pub fn sign(
    key: &SigningKey,
    domain: SignatureDomain,
    content: &[u8],
) -> Result<Signature, CryptoError> {
    sign_in_context(key, domain.context(), content)
}

/// Verifies a signature that was made for exactly this purpose.
pub fn verify(
    key: &PublicKey,
    domain: SignatureDomain,
    content: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_in_context(key, domain.context(), content, signature)
}

fn sign_in_context(
    key: &SigningKey,
    context: &[u8],
    content: &[u8],
) -> Result<Signature, CryptoError> {
    let input = message_representative(context, content)?;
    let mut bytes = [0; SIGNATURE_BYTES];
    let (ml_dsa, ed25519) = bytes.split_at_mut(ML_DSA_SIGNATURE_BYTES);
    let signature = key
        .ml_dsa_key()
        .sign_randomized(&input, LABEL, &mut SigningEntropy)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    ml_dsa.copy_from_slice(&signature.encode());
    ed25519.copy_from_slice(&key.ed25519_key().sign(&input).to_bytes());
    Ok(Signature(Box::new(bytes)))
}

fn verify_in_context(
    key: &PublicKey,
    context: &[u8],
    content: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    let input = message_representative(context, content)?;
    let (ml_dsa, ed25519) = signature.0.split_at(ML_DSA_SIGNATURE_BYTES);
    let ml_dsa = ml_dsa::Signature::<MlDsa65>::try_from(ml_dsa)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    if !key.ml_dsa()?.verify_with_context(&input, LABEL, &ml_dsa) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let ed25519 = ed25519_dalek::Signature::from_slice(ed25519)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    key.ed25519()?
        .verify_strict(&input, &ed25519)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// What both algorithms sign: `M'` of RFC 10073, section 3.2.
fn message_representative(context: &[u8], content: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let context_length = u8::try_from(context.len()).map_err(|_| CryptoError::LimitExceeded)?;
    let digest = Sha512::digest(content);
    Ok([PREFIX, LABEL, &[context_length], context, &digest].concat())
}

/// Operating-system entropy for the randomised half of a signature.
struct SigningEntropy;

impl ml_dsa::common::rand_core::TryRng for SigningEntropy {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, CryptoError> {
        let mut bytes = [0; 4];
        OsEntropy::fill(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, CryptoError> {
        let mut bytes = [0; 8];
        OsEntropy::fill(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), CryptoError> {
        OsEntropy::fill(destination)
    }
}

impl ml_dsa::common::rand_core::TryCryptoRng for SigningEntropy {}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    type Test = Result<(), Box<dyn core::error::Error>>;

    /// The composite example of RFC 10073, one `name = hexadecimal` line per value.
    fn published() -> HashMap<&'static str, Vec<u8>> {
        include_str!("../../../test-data/vectors/rfc10073-mldsa65-ed25519-sha512.vectors")
            .lines()
            .filter_map(|line| line.split_once(" = "))
            .map(|(name, digits)| {
                let bytes = (0..digits.len() / 2)
                    .filter_map(|index| digits.get(2 * index..2 * index + 2))
                    .filter_map(|pair| u8::from_str_radix(pair, 16).ok());
                (name, bytes.collect())
            })
            .collect()
    }

    #[test]
    fn the_published_signatures_verify() -> Test {
        let values = published();
        let value = |name| values.get(name).map(Vec::as_slice).ok_or("missing value");
        let key = PublicKey::from_slice(value("public-key")?)?;
        let plain = Signature::from_slice(value("signature")?)?;
        let with_context = Signature::from_slice(value("signature-with-context")?)?;
        let (message, context) = (value("message")?, value("context")?);
        verify_in_context(&key, b"", message, &plain)?;
        verify_in_context(&key, context, message, &with_context)?;
        assert!(verify_in_context(&key, b"", message, &with_context).is_err());
        assert!(verify_in_context(&key, context, message, &plain).is_err());
        Ok(())
    }

    #[test]
    fn the_published_seed_gives_the_published_public_key() -> Test {
        let values = published();
        let value = |name| values.get(name).map(Vec::as_slice).ok_or("missing value");
        let key = SigningKey::from_seed(value("seed")?.try_into()?);
        assert_eq!(key.public_key().as_bytes().as_slice(), value("public-key")?);
        assert_eq!(key.expose_seed().as_slice(), value("seed")?);
        let named = [FINGERPRINT_LABEL, value("public-key")?].concat();
        assert_eq!(
            key.public_key().fingerprint().as_slice(),
            Sha256::digest(named).as_slice()
        );
        Ok(())
    }

    #[test]
    fn a_signature_is_good_for_one_purpose_and_one_content() -> Test {
        let key = SigningKey::generate()?;
        let public = key.public_key();
        for domain in SignatureDomain::ALL {
            let signature = sign(&key, domain, b"content")?;
            verify(&public, domain, b"content", &signature)?;
            assert!(verify(&public, domain, b"contents", &signature).is_err());
            for other in SignatureDomain::ALL {
                let accepted = verify(&public, other, b"content", &signature).is_ok();
                assert_eq!(accepted, other == domain);
            }
        }
        Ok(())
    }

    #[test]
    fn domains_do_not_share_a_context() {
        let contexts: HashSet<_> = SignatureDomain::ALL.map(SignatureDomain::context).into();
        assert_eq!(contexts.len(), SignatureDomain::ALL.len());
    }

    #[test]
    fn both_halves_have_to_verify() -> Test {
        let (key, other) = (SigningKey::generate()?, SigningKey::generate()?);
        let public = key.public_key();
        let good = sign(&key, SignatureDomain::DeviceLogin, b"content")?;
        let foreign = sign(&other, SignatureDomain::DeviceLogin, b"content")?;
        for (first, second) in [(&good, &foreign), (&foreign, &good)] {
            let (first, _) = first.as_bytes().split_at(ML_DSA_SIGNATURE_BYTES);
            let (_, second) = second.as_bytes().split_at(ML_DSA_SIGNATURE_BYTES);
            let mixed = Signature::from_slice(&[first, second].concat())?;
            assert!(verify(&public, SignatureDomain::DeviceLogin, b"content", &mixed).is_err());
        }
        for index in [
            0,
            100,
            ML_DSA_SIGNATURE_BYTES - 1,
            ML_DSA_SIGNATURE_BYTES,
            SIGNATURE_BYTES - 1,
        ] {
            let mut changed = good.as_bytes().to_vec();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            let changed = Signature::from_slice(&changed)?;
            assert!(verify(&public, SignatureDomain::DeviceLogin, b"content", &changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_key_with_a_useless_classical_half_is_refused() -> Test {
        let mut bytes = SigningKey::generate()?.public_key().as_bytes().to_vec();
        for low_order in [[0; 32], {
            let mut one = [0; 32];
            one[0] = 1;
            one
        }] {
            bytes.truncate(ML_DSA_KEY_BYTES);
            bytes.extend_from_slice(&low_order);
            assert_eq!(
                PublicKey::from_slice(&bytes).err(),
                Some(CryptoError::InvalidEncoding)
            );
        }
        assert!(PublicKey::from_slice(bytes.get(1..).unwrap_or_default()).is_err());
        assert!(Signature::from_slice(&[0; SIGNATURE_BYTES + 1]).is_err());
        Ok(())
    }
}
