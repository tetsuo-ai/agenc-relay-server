//! The cipher suite of the conversations, for mls-rs.
//!
//! The suite 0x0020 of draft-ietf-mls-pq-ciphersuites-09 has HPKE with X-Wing, HKDF-SHA384 and
//! ChaCha20-Poly1305, the hash SHA-384, and signatures of ML-DSA-44 with an empty context. This
//! module puts it together from the parts of RustCrypto; OpenMLS has it from libcrux. Every private
//! key is its seed of 32 bytes.

use std::error::Error;
use std::fmt;

use agenc_relay_crypto::{CryptoError, OsEntropy};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::MontgomeryPoint;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use hpke::kem::XWingRejectNonContrib as XWing;
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable as _, Kem, OpModeR, OpModeS, PskBundle, Serializable as _};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, VerifyingKey};
use mls_rs::crypto::{
    HpkeCiphertext, HpkeContextR, HpkeContextS, HpkePsk, HpkePublicKey, HpkeSecretKey,
    SignaturePublicKey, SignatureSecretKey,
};
use mls_rs::error::IntoAnyError;
use mls_rs::{CipherSuite, CipherSuiteProvider, CryptoProvider};
use sha2::{Digest as _, Sha384};
use zeroize::Zeroizing;

/// `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`.
pub const SUITE: CipherSuite = CipherSuite::new(0x0020);

const HASH_BYTES: usize = 48;
const SEED_BYTES: usize = 32;
const AEAD_KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// The ciphertext of a message has a multiple of this many bytes.
const PADDING_BYTES: usize = 256;
/// The context of every signature.
const NO_CONTEXT: &[u8] = b"";

type Aead = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha384;

/// The suite. It is the only one that a device knows.
#[derive(Clone, Copy, Debug)]
pub struct Suite;

impl CryptoProvider for Suite {
    type CipherSuiteProvider = Self;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![SUITE]
    }

    fn cipher_suite_provider(&self, suite: CipherSuite) -> Option<Self> {
        (suite == SUITE).then_some(*self)
    }
}

impl CipherSuiteProvider for Suite {
    type Error = Failure;
    type HpkeContextS = Sender;
    type HpkeContextR = Receiver;

    fn cipher_suite(&self) -> CipherSuite {
        SUITE
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Failure> {
        Ok(Sha384::digest(data).to_vec())
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut mac = Hmac::<Sha384>::new_from_slice(key).map_err(malformed)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let (cipher, nonce) = cipher(key, nonce)?;
        let aad = aad.unwrap_or_default();
        let mut plaintext = Zeroizing::new(data.to_vec());
        if belongs_to_message(aad) {
            plaintext.resize(padded_length(data.len()), 0);
        }
        let payload = Payload {
            msg: &plaintext,
            aad,
        };
        cipher
            .encrypt(&nonce, payload)
            .map_err(|_| Failure(CryptoError::LimitExceeded))
    }

    fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let (cipher, nonce) = cipher(key, nonce)?;
        let payload = Payload {
            msg: ciphertext,
            aad: aad.unwrap_or_default(),
        };
        cipher
            .decrypt(&nonce, payload)
            .map(Zeroizing::new)
            .map_err(rejected)
    }

    fn aead_key_size(&self) -> usize {
        AEAD_KEY_BYTES
    }

    fn aead_nonce_size(&self) -> usize {
        NONCE_BYTES
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let (secret, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        Ok(Zeroizing::new(secret.to_vec()))
    }

    fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut output = Zeroizing::new(vec![0; len]);
        Hkdf::<Sha384>::from_prk(prk)
            .map_err(malformed)?
            .expand(info, &mut output)
            .map_err(|_| Failure(CryptoError::LimitExceeded))?;
        Ok(output)
    }

    fn kdf_extract_size(&self) -> usize {
        HASH_BYTES
    }

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Failure> {
        seal(&OpModeS::Base, remote_key, info, aad, pt)
    }

    fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Failure> {
        let psk = PskBundle::new(psk.value, psk.id).map_err(malformed)?;
        seal(&OpModeS::Psk(psk), remote_key, info, aad, pt)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        _: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        setup_receiver(&OpModeR::Base, &ciphertext.kem_output, local_secret, info)?
            .open(aad, &ciphertext.ciphertext)
    }

    fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        _: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mode = OpModeR::Psk(PskBundle::new(psk.value, psk.id).map_err(malformed)?);
        setup_receiver(&mode, &ciphertext.kem_output, local_secret, info)?
            .open(aad, &ciphertext.ciphertext)
    }

    fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Sender), Failure> {
        setup_sender(&OpModeS::Base, remote_key, info)
    }

    fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        _: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Receiver, Failure> {
        setup_receiver(&OpModeR::Base, kem_output, local_secret, info)
    }

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Failure> {
        let (secret, public) = XWing::derive_keypair(ikm);
        Ok((
            secret.to_bytes().to_vec().into(),
            public.to_bytes().to_vec().into(),
        ))
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Failure> {
        let mut ikm = Zeroizing::new([0; SEED_BYTES]);
        OsEntropy::fill(ikm.as_mut_slice())?;
        self.kem_derive(ikm.as_slice())
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Failure> {
        public_key(key).map(drop)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Failure> {
        Ok(OsEntropy::fill(out)?)
    }

    fn signature_key_generate(&self) -> Result<(SignatureSecretKey, SignaturePublicKey), Failure> {
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        OsEntropy::fill(seed.as_mut_slice())?;
        let secret = SignatureSecretKey::new_slice(seed.as_slice());
        let public = self.signature_key_derive_public(&secret)?;
        Ok((secret, public))
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Failure> {
        let public = signing_key(secret_key)?.verifying_key().encode();
        Ok(SignaturePublicKey::new_slice(&public))
    }

    fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut random = Random::default();
        let signature = signing_key(secret_key)?
            .sign_randomized(data, NO_CONTEXT, &mut random)
            .map_err(malformed)?;
        random.check()?;
        Ok(signature.encode().to_vec())
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Failure> {
        let key = EncodedVerifyingKey::<MlDsa44>::try_from(public_key.as_bytes());
        let key = VerifyingKey::<MlDsa44>::decode(&key.map_err(malformed)?);
        let signature = ml_dsa::Signature::<MlDsa44>::try_from(signature).map_err(malformed)?;
        key.verify_with_context(data, NO_CONTEXT, &signature)
            .then_some(())
            .ok_or(Failure(CryptoError::AuthenticationFailed))
    }
}

fn cipher(key: &[u8], nonce: &[u8]) -> Result<(ChaCha20Poly1305, Nonce), Failure> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(malformed)?;
    Ok((cipher, Nonce::try_from(nonce).map_err(malformed)?))
}

/// Whether the additional data is that of an encrypted message (`PrivateContentAAD` of RFC 9420,
/// section 6.3.1): a group ID of 32 bytes, the epoch, the content type `application`, and
/// authenticated data, which is empty.
fn belongs_to_message(aad: &[u8]) -> bool {
    matches!(aad, [32, rest @ .., 1, 0] if rest.len() == 32 + 8)
}

/// mls-rs pads messages to steps of its own only, so the zeros of section 6.1 come from here.
fn padded_length(length: usize) -> usize {
    length
        .saturating_add(TAG_BYTES)
        .next_multiple_of(PADDING_BYTES)
        .saturating_sub(TAG_BYTES)
}

fn signing_key(secret: &SignatureSecretKey) -> Result<ExpandedSigningKey<MlDsa44>, Failure> {
    let seed = secret.as_bytes().try_into().map_err(malformed)?;
    Ok(ExpandedSigningKey::from_seed(seed))
}

/// Reads a public key. RustCrypto notices an X25519 result of zero only when it decrypts. To some
/// keys the result is zero whatever the other key is, and nothing is encrypted to those.
fn public_key(key: &HpkePublicKey) -> Result<<XWing as Kem>::PublicKey, Failure> {
    let x25519 = key.last_chunk().ok_or_else(|| malformed(()))?;
    if MontgomeryPoint(*x25519).mul_clamped([1; 32]).0 == [0; 32] {
        return Err(malformed(()));
    }
    <XWing as Kem>::PublicKey::from_bytes(key).map_err(malformed)
}

fn seal(
    mode: &OpModeS<'_, XWing>,
    key: &HpkePublicKey,
    info: &[u8],
    aad: Option<&[u8]>,
    plaintext: &[u8],
) -> Result<HpkeCiphertext, Failure> {
    let (kem_output, mut sender) = setup_sender(mode, key, info)?;
    Ok(HpkeCiphertext {
        kem_output,
        ciphertext: sender.seal(aad, plaintext)?,
    })
}

fn setup_sender(
    mode: &OpModeS<'_, XWing>,
    key: &HpkePublicKey,
    info: &[u8],
) -> Result<(Vec<u8>, Sender), Failure> {
    let mut random = Random::default();
    let (kem_output, context) =
        hpke::setup_sender_with_rng(mode, &public_key(key)?, info, &mut random)
            .map_err(malformed)?;
    random.check()?;
    Ok((kem_output.to_bytes().to_vec(), Sender(context)))
}

fn setup_receiver(
    mode: &OpModeR<'_, XWing>,
    kem_output: &[u8],
    key: &HpkeSecretKey,
    info: &[u8],
) -> Result<Receiver, Failure> {
    let key = <XWing as Kem>::PrivateKey::from_bytes(key).map_err(malformed)?;
    let kem_output = <XWing as Kem>::EncappedKey::from_bytes(kem_output).map_err(malformed)?;
    hpke::setup_receiver(mode, &key, &kem_output, info)
        .map(Receiver)
        .map_err(rejected)
}

/// The sender's end of an HPKE context.
pub struct Sender(hpke::aead::AeadCtxS<Aead, Kdf, XWing>);

impl HpkeContextS for Sender {
    type Error = Failure;

    fn seal(&mut self, aad: Option<&[u8]>, data: &[u8]) -> Result<Vec<u8>, Failure> {
        self.0
            .seal(data, aad.unwrap_or_default())
            .map_err(|_| Failure(CryptoError::LimitExceeded))
    }

    fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut secret = Zeroizing::new(vec![0; len]);
        self.0
            .export(exporter_context, &mut secret)
            .map_err(|_| Failure(CryptoError::LimitExceeded))?;
        Ok(secret)
    }
}

/// The receiver's end of an HPKE context.
pub struct Receiver(hpke::aead::AeadCtxR<Aead, Kdf, XWing>);

impl HpkeContextR for Receiver {
    type Error = Failure;

    fn open(
        &mut self,
        aad: Option<&[u8]>,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.0
            .open(ciphertext, aad.unwrap_or_default())
            .map(Zeroizing::new)
            .map_err(rejected)
    }

    fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut secret = Zeroizing::new(vec![0; len]);
        self.0
            .export(exporter_context, &mut secret)
            .map_err(|_| Failure(CryptoError::LimitExceeded))?;
        Ok(secret)
    }
}

/// The random numbers of the operating system, for parts that take a generator which cannot fail.
/// The caller asks afterwards whether it did.
#[derive(Default)]
struct Random {
    failed: bool,
}

impl Random {
    fn check(&self) -> Result<(), Failure> {
        if self.failed {
            return Err(Failure(CryptoError::EntropyUnavailable));
        }
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        self.failed |= OsEntropy::fill(&mut bytes).is_err();
        bytes
    }
}

impl TryRng for Random {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.array()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.array()))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        self.failed |= OsEntropy::fill(destination).is_err();
        Ok(())
    }
}

impl TryCryptoRng for Random {}

/// Why an operation of the suite failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure(pub CryptoError);

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Error for Failure {}

impl From<CryptoError> for Failure {
    fn from(error: CryptoError) -> Self {
        Self(error)
    }
}

impl IntoAnyError for Failure {
    fn into_dyn_error(self) -> Result<Box<dyn Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

/// A key, a nonce or a signature does not have the right form.
fn malformed<E>(_: E) -> Failure {
    Failure(CryptoError::InvalidEncoding)
}

/// Something does not open.
fn rejected<E>(_: E) -> Failure {
    Failure(CryptoError::AuthenticationFailed)
}
