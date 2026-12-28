//! The same profile from cryptography in pure Rust, for a client where the C library does not
//! build: in a browser.
//!
//! Such a client has no certificate of its own and knows a server by its key alone, so the only
//! signature it checks is ML-DSA-65.

use std::sync::Arc;

use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{self, AeadInOut, KeyInit};
use hmac::{Hmac, Mac as _};
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use ml_kem::DecapsulationKey768;
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SharedSecret,
    SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac as tls_hmac,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::sign::SigningKey;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, NamedGroup,
    PeerMisbehaved, ProtocolVersion, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest as _, Sha256, Sha384};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize as _, Zeroizing};

/// The three TLS 1.3 suites and the one key exchange, X25519 with ML-KEM-768.
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&CHACHA20_POLY1305_SHA256),
            SupportedCipherSuite::Tls13(&AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls13(&AES_128_GCM_SHA256),
        ],
        kx_groups: vec![&X25519MlKem768],
        signature_verification_algorithms: SIGNATURES,
        secure_random: &Random,
        key_provider: &NoKeys,
    }
}

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(bytes).map_err(|_| GetRandomFailed)
    }
}

/// There is no key to sign with: this side never shows a certificate.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(&self, _key: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        Err(Error::General(
            "this cryptography has no client certificates".into(),
        ))
    }
}

/// A hash for rustls, and HMAC with it.
macro_rules! hash {
    ($hash:ident, $context:ident, $hmac:ident, $key:ident, $digest:ty, $algorithm:ident) => {
        #[derive(Debug)]
        struct $hash;

        impl hash::Hash for $hash {
            fn start(&self) -> Box<dyn hash::Context> {
                Box::new($context(<$digest>::new()))
            }

            fn hash(&self, data: &[u8]) -> hash::Output {
                hash::Output::new(&<$digest>::digest(data))
            }

            fn output_len(&self) -> usize {
                <$digest>::output_size()
            }

            fn algorithm(&self) -> hash::HashAlgorithm {
                hash::HashAlgorithm::$algorithm
            }
        }

        struct $context($digest);

        impl hash::Context for $context {
            fn fork_finish(&self) -> hash::Output {
                hash::Output::new(&self.0.clone().finalize())
            }

            fn fork(&self) -> Box<dyn hash::Context> {
                Box::new(Self(self.0.clone()))
            }

            fn finish(self: Box<Self>) -> hash::Output {
                hash::Output::new(&self.0.finalize())
            }

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }

        #[derive(Debug)]
        struct $hmac;

        impl tls_hmac::Hmac for $hmac {
            /// HMAC takes a key of every length: a shorter one is filled up with zeros, and a
            /// longer one is hashed first (RFC 2104).
            fn with_key(&self, key: &[u8]) -> Box<dyn tls_hmac::Key> {
                let mut block = hmac::digest::Key::<Hmac<$digest>>::default();
                if key.len() > block.len() {
                    block
                        .iter_mut()
                        .zip(<$digest>::digest(key))
                        .for_each(|(to, from)| *to = from);
                } else {
                    block.iter_mut().zip(key).for_each(|(to, from)| *to = *from);
                }
                let key = $key(<Hmac<$digest> as KeyInit>::new(&block));
                block.as_mut_slice().zeroize();
                Box::new(key)
            }

            fn hash_output_len(&self) -> usize {
                <$digest>::output_size()
            }
        }

        struct $key(Hmac<$digest>);

        impl tls_hmac::Key for $key {
            fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> tls_hmac::Tag {
                let mut mac = self.0.clone();
                mac.update(first);
                for part in middle {
                    mac.update(part);
                }
                mac.update(last);
                tls_hmac::Tag::new(&mac.finalize().into_bytes())
            }

            fn tag_len(&self) -> usize {
                <$digest>::output_size()
            }
        }
    };
}

hash!(
    HashSha256,
    ContextSha256,
    HmacSha256,
    KeySha256,
    Sha256,
    SHA256
);
hash!(
    HashSha384,
    ContextSha384,
    HmacSha384,
    KeySha384,
    Sha384,
    SHA384
);

/// The tag that every one of the three ciphers puts behind a record.
const TAG_BYTES: usize = 16;
/// After so many records under one key a connection with AES-GCM has to end (RFC 8446, section
/// 5.5).
const AES_GCM_RECORDS: u64 = 1 << 24;

/// The cipher of a suite.
macro_rules! cipher {
    ($name:ident, $cipher:ty, $key_bytes:expr, $secrets:ident) => {
        #[derive(Debug)]
        struct $name;

        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                Box::new(Records::<$cipher>::new(&key, iv))
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                Box::new(Records::<$cipher>::new(&key, iv))
            }

            fn key_len(&self) -> usize {
                $key_bytes
            }

            fn extract_keys(
                &self,
                key: AeadKey,
                iv: Iv,
            ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                Ok(ConnectionTrafficSecrets::$secrets { key, iv })
            }
        }
    };
}

cipher!(ChaCha20, ChaCha20Poly1305, 32, Chacha20Poly1305);
cipher!(Aes256, Aes256Gcm, 32, Aes256Gcm);
cipher!(Aes128, Aes128Gcm, 16, Aes128Gcm);

/// The records of one direction of a connection.
struct Records<C> {
    /// Missing if rustls gave a key of another length than the suite names. Then every record is
    /// refused.
    cipher: Option<C>,
    iv: Iv,
}

impl<C: AeadInOut + KeyInit> Records<C> {
    fn new(key: &AeadKey, iv: Iv) -> Self {
        Self {
            cipher: C::new_from_slice(key.as_ref()).ok(),
            iv,
        }
    }

    /// The number of the record over the fixed part (RFC 8446, section 5.3).
    fn nonce(&self, sequence: u64) -> Option<aead::Nonce<C>> {
        aead::Nonce::<C>::try_from(Nonce::new(&self.iv, sequence).0.as_slice()).ok()
    }
}

impl<C: AeadInOut + KeyInit + Send + Sync> MessageEncrypter for Records<C> {
    fn encrypt(
        &mut self,
        message: OutboundPlainMessage<'_>,
        sequence: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::EncryptError)?;
        let nonce = self.nonce(sequence).ok_or(Error::EncryptError)?;
        let total = self.encrypted_payload_len(message.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&message.payload);
        payload.extend_from_slice(&message.typ.to_array());
        let tag = cipher
            .encrypt_inout_detached(&nonce, &make_tls13_aad(total), payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        // Every record of TLS 1.3 names version 1.2 (RFC 8446, section 5.1).
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_BYTES
    }
}

impl<C: AeadInOut + KeyInit + Send + Sync> MessageDecrypter for Records<C> {
    fn decrypt<'a>(
        &mut self,
        mut message: InboundOpaqueMessage<'a>,
        sequence: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::DecryptError)?;
        let nonce = self.nonce(sequence).ok_or(Error::DecryptError)?;
        let payload = &mut message.payload;
        let aad = make_tls13_aad(payload.len());
        let text_bytes = payload
            .len()
            .checked_sub(TAG_BYTES)
            .ok_or(Error::DecryptError)?;
        let (text, tag) = payload
            .split_at_mut_checked(text_bytes)
            .ok_or(Error::DecryptError)?;
        let tag = aead::Tag::<C>::try_from(&*tag).map_err(|_| Error::DecryptError)?;
        cipher
            .decrypt_inout_detached(&nonce, &aad, text.into(), &tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(text_bytes);
        message.into_tls13_unpadded_message()
    }
}

static CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &HashSha256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &ChaCha20,
    quic: None,
};

static AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &HashSha384,
        confidentiality_limit: AES_GCM_RECORDS,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha384),
    aead_alg: &Aes256,
    quic: None,
};

static AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &HashSha256,
        confidentiality_limit: AES_GCM_RECORDS,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &Aes128,
    quic: None,
};

/// What the server answers: the ML-KEM ciphertext and then its X25519 key
/// (draft-ietf-tls-ecdhe-mlkem). The client has sent its ML-KEM key and then its X25519 key.
const ML_KEM_CIPHERTEXT_BYTES: usize = 1088;
const X25519_BYTES: usize = 32;

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    /// Both keys are made from bytes that are drawn here, so that a failure of the random numbers
    /// is an error and never a panic inside of a library.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0_u8; 64]);
        let mut scalar = Zeroizing::new([0_u8; X25519_BYTES]);
        Random.fill(seed.as_mut_slice())?;
        Random.fill(scalar.as_mut_slice())?;
        let ml_kem = DecapsulationKey768::from_seed((*seed).into());
        let x25519 = StaticSecret::from(*scalar);
        let mut share = ml_kem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(Box::new(Exchange {
            ml_kem,
            x25519,
            share,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// The client's half of an exchange that waits for the answer. Both keys are used once.
struct Exchange {
    ml_kem: DecapsulationKey768,
    x25519: StaticSecret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Exchange {
    /// The secret is the one of ML-KEM and then the one of X25519.
    fn complete(self: Box<Self>, answer: &[u8]) -> Result<SharedSecret, Error> {
        let wrong = || Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        if answer.len() != ML_KEM_CIPHERTEXT_BYTES + X25519_BYTES {
            return Err(wrong());
        }
        let (ciphertext, their_key) = answer
            .split_at_checked(ML_KEM_CIPHERTEXT_BYTES)
            .ok_or_else(wrong)?;
        let ciphertext = ciphertext.try_into().map_err(|_| wrong())?;
        let their_key: [u8; X25519_BYTES] = their_key.try_into().map_err(|_| wrong())?;
        let mut first = self.ml_kem.decapsulate(ciphertext);
        let second = self.x25519.diffie_hellman(&PublicKey::from(their_key));
        let mut secret = Zeroizing::new(Vec::with_capacity(2 * X25519_BYTES));
        secret.extend_from_slice(&first);
        secret.extend_from_slice(second.as_bytes());
        first.as_mut_slice().zeroize();
        // A key of small order gives a secret that the other side chose alone.
        if !second.was_contributory() {
            return Err(wrong());
        }
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&MlDsa65Signature],
    mapping: &[(SignatureScheme::ML_DSA_65, &[&MlDsa65Signature])],
};

#[derive(Debug)]
struct MlDsa65Signature;

impl SignatureVerificationAlgorithm for MlDsa65Signature {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key: &EncodedVerifyingKey<MlDsa65> =
            public_key.try_into().map_err(|_| InvalidSignature)?;
        let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(key);
        let signature =
            ml_dsa::Signature::<MlDsa65>::try_from(signature).map_err(|_| InvalidSignature)?;
        // TLS signs with the empty context (draft-ietf-tls-mldsa).
        if key.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::hmac::Hmac as _;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    /// The cases 1, 2 and 6 of RFC 4231: a short key, a key of text, and one longer than a block.
    #[test]
    fn hmac_gives_the_tags_of_the_rfc_for_keys_of_every_length() {
        let cases: [(Vec<u8>, &[u8], &str, &str); 3] = [
            (
                vec![0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6\
                 0c2ef6ab4030fe8296248df163f44952",
            ),
        ];
        for (key, data, sha256, sha384) in cases {
            let tag = HmacSha256.with_key(&key).sign(&[data]);
            assert_eq!(tag.as_ref(), hex(sha256));
            let tag = HmacSha384.with_key(&key).sign(&[data]);
            assert_eq!(tag.as_ref(), hex(sha384));
        }
    }

    #[test]
    fn an_answer_of_another_length_is_no_key_share() {
        for length in [0, 32, 1119, 1121, 1184 + 32] {
            let exchange = X25519MlKem768.start().expect("exchange");
            assert_eq!(
                exchange.complete(&vec![9; length]).err(),
                Some(PeerMisbehaved::InvalidKeyShare.into()),
                "{length} bytes"
            );
        }
    }

    /// The point of order one makes every secret zero, whatever the client's key is.
    #[test]
    fn an_x25519_key_of_small_order_is_refused() {
        let exchange = X25519MlKem768.start().expect("exchange");
        let mut answer = vec![9; ML_KEM_CIPHERTEXT_BYTES];
        answer.extend_from_slice(&[0; X25519_BYTES]);
        assert_eq!(
            exchange.complete(&answer).err(),
            Some(PeerMisbehaved::InvalidKeyShare.into())
        );
    }

    #[test]
    fn the_share_is_the_ml_kem_key_and_then_the_x25519_key() {
        let exchange = X25519MlKem768.start().expect("exchange");
        assert_eq!(exchange.pub_key().len(), 1184 + X25519_BYTES);
        assert_eq!(exchange.group(), NamedGroup::X25519MLKEM768);
        let other = X25519MlKem768.start().expect("exchange");
        assert_ne!(exchange.pub_key(), other.pub_key());
    }
}
