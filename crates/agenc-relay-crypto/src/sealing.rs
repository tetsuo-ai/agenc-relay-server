//! Messages that only the owner of a key can read.
//!
//! This is HPKE (RFC 9180) in base mode with X-Wing, HKDF-SHA256 and ChaCha20-Poly1305. X-Wing
//! combines ML-KEM-768 with X25519, so a message stays secret as long as either of them holds. The
//! recipient learns nothing about who sealed a message.
//!
//! Both ends of an exchange also get a [`Reply`]: a key that nobody else knows, for the answer.

use std::fmt;
use std::sync::Arc;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hpke::kem::XWingRejectNonContrib as XWing;
use hpke::{Deserializable as _, Kem, OpModeR, OpModeS, Serializable as _};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::secret::SecretBytes;
use crate::{CryptoError, OsEntropy};

/// Length of the stored form of a private key.
pub const SEALING_KEY_BYTES: usize = 32;
/// Length of a public key.
pub const SEALING_PUBLIC_KEY_BYTES: usize = 1_216;
/// How much longer a sealed message is than its content.
pub const SEALED_OVERHEAD_BYTES: usize = ENCAPSULATED_KEY_BYTES + TAG_BYTES;
/// How much longer a sealed reply is than its content.
pub const REPLY_OVERHEAD_BYTES: usize = SALT_BYTES + TAG_BYTES;

const ENCAPSULATED_KEY_BYTES: usize = 1_120;
const SALT_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const REPLY_LABEL: &[u8] = b"agenc-chat sealed reply";

type Aead = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;

/// The private key of a recipient. It cannot be cloned or formatted.
///
/// ```compile_fail
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<agenc_relay_crypto::SealingKey>();
/// ```
pub struct SealingKey(SecretBytes<SEALING_KEY_BYTES>);

impl SealingKey {
    /// Generates a key from operating-system entropy.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self(SecretBytes::new([0; SEALING_KEY_BYTES]));
        OsEntropy::fill(key.0.as_mut_bytes())?;
        Ok(key)
    }

    /// Restores a key from its stored form. Every value is a valid key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; SEALING_KEY_BYTES]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// The stored form, for the one caller that writes it to a protected place.
    #[must_use]
    pub fn expose(&self) -> &[u8; SEALING_KEY_BYTES] {
        self.0.as_bytes()
    }

    /// Derives the public key.
    pub fn public_key(&self) -> Result<SealingPublicKey, CryptoError> {
        SealingPublicKey::from_slice(&XWing::sk_to_pk(&self.kem_key()?).to_bytes())
    }

    fn kem_key(&self) -> Result<<XWing as Kem>::PrivateKey, CryptoError> {
        <XWing as Kem>::PrivateKey::from_bytes(self.0.as_bytes())
            .map_err(|_| CryptoError::InvalidEncoding)
    }
}

/// The public key of a recipient.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct SealingPublicKey(Arc<[u8; SEALING_PUBLIC_KEY_BYTES]>);

impl SealingPublicKey {
    /// Reads and checks a key.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let key = Self(Arc::new(bytes));
        key.kem_key()?;
        Ok(key)
    }

    /// The complete encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SEALING_PUBLIC_KEY_BYTES] {
        &self.0
    }

    fn kem_key(&self) -> Result<<XWing as Kem>::PublicKey, CryptoError> {
        <XWing as Kem>::PublicKey::from_bytes(self.0.as_slice())
            .map_err(|_| CryptoError::InvalidEncoding)
    }
}

impl fmt::Debug for SealingPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SealingPublicKey(..)")
    }
}

/// Seals `content` for the owner of `recipient`. It opens only with the same `context`.
pub fn seal(
    recipient: &SealingPublicKey,
    context: &[u8],
    content: &[u8],
) -> Result<(Vec<u8>, Reply), CryptoError> {
    let mut entropy = OneDraw::new()?;
    let (encapsulated, mut hpke) = hpke::setup_sender_with_rng::<Aead, Kdf, XWing>(
        &OpModeS::Base,
        &recipient.kem_key()?,
        context,
        &mut entropy,
    )
    .map_err(|_| CryptoError::InvalidEncoding)?;
    if !entropy.was_used_once() {
        return Err(CryptoError::EntropyUnavailable);
    }
    let ciphertext = hpke
        .seal(content, b"")
        .map_err(|_| CryptoError::LimitExceeded)?;
    let mut reply = Reply(SecretBytes::new([0; 32]));
    hpke.export(REPLY_LABEL, reply.0.as_mut_bytes())
        .map_err(|_| CryptoError::LimitExceeded)?;
    Ok((
        [encapsulated.to_bytes().as_slice(), &ciphertext].concat(),
        reply,
    ))
}

/// Opens a message that was sealed for `key` with the same `context`.
pub fn open(
    key: &SealingKey,
    context: &[u8],
    sealed: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Reply), CryptoError> {
    let (encapsulated, ciphertext) = sealed
        .split_at_checked(ENCAPSULATED_KEY_BYTES)
        .ok_or(CryptoError::InvalidEncoding)?;
    let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(encapsulated)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let mut hpke = hpke::setup_receiver::<Aead, Kdf, XWing>(
        &OpModeR::Base,
        &key.kem_key()?,
        &encapsulated,
        context,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    let content = hpke
        .open(ciphertext, b"")
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut reply = Reply(SecretBytes::new([0; 32]));
    hpke.export(REPLY_LABEL, reply.0.as_mut_bytes())
        .map_err(|_| CryptoError::LimitExceeded)?;
    Ok((Zeroizing::new(content), reply))
}

/// The key for the answer to one sealed message, known only to its two ends.
///
/// Every answer uses a fresh random salt, as in Oblivious HTTP (RFC 9458, section 4.4), so a
/// repeated answer never repeats a key.
pub struct Reply(SecretBytes<32>);

impl Reply {
    /// Seals an answer. It opens only with the same `context`.
    pub fn seal(&self, context: &[u8], content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut salt = [0; SALT_BYTES];
        OsEntropy::fill(&mut salt)?;
        let (cipher, nonce) = self.cipher(&salt)?;
        let payload = Payload {
            msg: content,
            aad: context,
        };
        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|_| CryptoError::LimitExceeded)?;
        Ok([salt.as_slice(), &ciphertext].concat())
    }

    /// Opens an answer.
    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (salt, ciphertext) = sealed
            .split_first_chunk()
            .ok_or(CryptoError::InvalidEncoding)?;
        let (cipher, nonce) = self.cipher(salt)?;
        let payload = Payload {
            msg: ciphertext,
            aad: context,
        };
        cipher
            .decrypt(&nonce, payload)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn cipher(&self, salt: &[u8; SALT_BYTES]) -> Result<(ChaCha20Poly1305, Nonce), CryptoError> {
        let keys = Hkdf::<Sha256>::new(Some(salt), self.0.as_bytes());
        let mut key = Zeroizing::new([0; 32]);
        let mut nonce = [0; 12];
        keys.expand(b"key", key.as_mut_slice())
            .and_then(|()| keys.expand(b"nonce", &mut nonce))
            .map_err(|_| CryptoError::LimitExceeded)?;
        let key: &Key = key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        Ok((ChaCha20Poly1305::new(key), nonce.into()))
    }
}

/// The 64 random bytes of one encapsulation.
///
/// The HPKE crate takes an infallible generator. Entropy is therefore drawn, and may fail, before
/// it is called. Anything but one draw of exactly this size makes the seal operation fail.
struct OneDraw {
    entropy: Zeroizing<[u8; 64]>,
    draws: usize,
}

impl OneDraw {
    fn new() -> Result<Self, CryptoError> {
        let mut entropy = Zeroizing::new([0; 64]);
        OsEntropy::fill(entropy.as_mut_slice())?;
        Ok(Self { entropy, draws: 0 })
    }

    const fn was_used_once(&self) -> bool {
        self.draws == 1
    }
}

impl hpke::rand_core::TryRng for OneDraw {
    type Error = hpke::rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.draws = usize::MAX;
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.draws = usize::MAX;
        Ok(0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        if self.draws == 0 && destination.len() == self.entropy.len() {
            destination.copy_from_slice(self.entropy.as_slice());
            self.draws = 1;
        } else {
            destination.fill(0);
            self.draws = usize::MAX;
        }
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for OneDraw {}

#[cfg(test)]
mod tests {
    use hpke::rand_core::TryRng as _;

    use super::*;

    type Test = Result<(), Box<dyn core::error::Error>>;

    #[test]
    fn a_message_and_its_answer_arrive() -> Test {
        let key = SealingKey::generate()?;
        let public = key.public_key()?;
        let (sealed, client) = seal(&public, b"purpose", b"question")?;
        assert_eq!(sealed.len(), b"question".len() + SEALED_OVERHEAD_BYTES);
        let (content, server) = open(&key, b"purpose", &sealed)?;
        assert_eq!(content.as_slice(), b"question");

        let answer = server.seal(b"kind", b"answer")?;
        assert_eq!(answer.len(), b"answer".len() + REPLY_OVERHEAD_BYTES);
        assert_eq!(client.open(b"kind", &answer)?.as_slice(), b"answer");
        assert_ne!(server.seal(b"kind", b"answer")?, answer);
        assert!(client.open(b"other", &answer).is_err());
        Ok(())
    }

    #[test]
    fn nothing_else_opens() -> Test {
        let key = SealingKey::generate()?;
        let public = key.public_key()?;
        let (sealed, _) = seal(&public, b"purpose", b"question")?;
        assert!(open(&key, b"other", &sealed).is_err());
        assert!(open(&SealingKey::generate()?, b"purpose", &sealed).is_err());
        for index in [
            0,
            500,
            ENCAPSULATED_KEY_BYTES - 1,
            ENCAPSULATED_KEY_BYTES,
            sealed.len() - 1,
        ] {
            let mut changed = sealed.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            assert!(open(&key, b"purpose", &changed).is_err(), "{index}");
        }
        for length in [0, ENCAPSULATED_KEY_BYTES, sealed.len() - 1] {
            assert!(open(&key, b"purpose", sealed.get(..length).ok_or("length")?).is_err());
        }

        let (_, first) = seal(&public, b"purpose", b"question")?;
        let (sealed, _) = seal(&public, b"purpose", b"question")?;
        let (_, second) = open(&key, b"purpose", &sealed)?;
        assert!(first.open(b"", &second.seal(b"", b"answer")?).is_err());
        assert!(first.open(b"", &[0; SALT_BYTES - 1]).is_err());
        Ok(())
    }

    #[test]
    fn a_key_survives_storage() -> Test {
        let key = SealingKey::generate()?;
        let public = key.public_key()?;
        assert_eq!(SealingKey::from_bytes(*key.expose()).public_key()?, public);
        assert_eq!(SealingPublicKey::from_slice(public.as_bytes())?, public);
        assert!(SealingPublicKey::from_slice(&[1; SEALING_PUBLIC_KEY_BYTES - 1]).is_err());
        let invalid = [0xff; SEALING_PUBLIC_KEY_BYTES];
        assert!(SealingPublicKey::from_slice(&invalid).is_err());
        Ok(())
    }

    #[test]
    fn unexpected_use_of_the_entropy_is_noticed() -> Test {
        let mut draw = OneDraw::new()?;
        let mut bytes = [0; 64];
        draw.try_fill_bytes(&mut bytes)?;
        assert!(draw.was_used_once() && bytes != [0; 64]);
        draw.try_fill_bytes(&mut bytes)?;
        assert!(!draw.was_used_once() && bytes == [0; 64]);
        let mut draw = OneDraw::new()?;
        draw.try_fill_bytes(&mut [0; 32])?;
        assert!(!draw.was_used_once());
        Ok(())
    }
}
