//! An OpenMLS provider for tests: either of two crypto libraries, a storage that can be inspected
//! and rolled back, and ways to cheat.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use agenc_relay_conversations::rules::SUITE;
use openmls_libcrux_crypto::CryptoProvider as Libcrux;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig,
    HpkeKeyPair, KemOutput, SignatureScheme,
};
use tls_codec::SecretVLBytes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Libcrux,
    Rust,
}

enum Engine {
    Libcrux(Libcrux),
    Rust(Box<RustCrypto>),
}

/// How the next operations cheat.
#[derive(Default)]
pub struct Attack {
    /// Every HPKE ciphertext is garbage of the right length.
    pub garble_ciphertexts: AtomicBool,
    /// Every confirmation tag is wrong. The membership tag and the group information that contain
    /// it are consistent with the wrong tag.
    pub garble_tags: AtomicBool,
    /// Every new HPKE public key is outside of the range that ML-KEM allows.
    pub garble_keys: AtomicBool,
    /// The HPKE ciphertexts for this public key are garbage. It may be a key to which nobody can
    /// encrypt.
    pub victim: Mutex<Option<Vec<u8>>>,
    /// The next new HPKE key pairs, in this order: `None` is an honest one, `Some` an honest
    /// private key with this public key.
    pub keys: Mutex<Vec<Option<Vec<u8>>>>,
}

pub struct Crypto {
    engine: Engine,
    pub attack: Attack,
}

impl Crypto {
    pub fn new(backend: Backend) -> Self {
        Self {
            engine: match backend {
                Backend::Libcrux => Engine::Libcrux(Libcrux::new().unwrap()),
                Backend::Rust => Engine::Rust(Box::default()),
            },
            attack: Attack::default(),
        }
    }
}

/// Makes the ML-KEM part of an X-Wing key invalid: its first two coefficients become 4095, and the
/// modulus is 3329.
pub fn break_key(key: &mut [u8]) {
    key[..3].fill(0xFF);
}

macro_rules! engine {
    ($self:ident, $engine:ident => $call:expr) => {
        match &$self.engine {
            Engine::Libcrux($engine) => $call,
            Engine::Rust($engine) => $call,
        }
    };
}

impl OpenMlsCrypto for Crypto {
    fn supports(&self, suite: Ciphersuite) -> Result<(), CryptoError> {
        engine!(self, e => e.supports(suite))
    }
    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        engine!(self, e => e.supported_ciphersuites())
    }
    fn hkdf_extract(
        &self,
        hash: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        engine!(self, e => e.hkdf_extract(hash, salt, ikm))
    }
    fn hmac(&self, hash: HashType, key: &[u8], data: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        let tag = engine!(self, e => e.hmac(hash, key, data))?;
        // Only a confirmation tag authenticates a bare hash.
        if self.attack.garble_tags.load(Ordering::Relaxed) && data.len() == hash.size() {
            let mut wrong = tag.as_slice().to_vec();
            wrong[0] ^= 1;
            return Ok(wrong.into());
        }
        Ok(tag)
    }
    fn hkdf_expand(
        &self,
        hash: HashType,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        engine!(self, e => e.hkdf_expand(hash, prk, info, len))
    }
    fn hash(&self, hash: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        engine!(self, e => e.hash(hash, data))
    }
    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        engine!(self, e => e.aead_encrypt(alg, key, data, nonce, aad))
    }
    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        engine!(self, e => e.aead_decrypt(alg, key, data, nonce, aad))
    }
    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        engine!(self, e => e.signature_key_gen(alg))
    }
    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        key: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        engine!(self, e => e.verify_signature(alg, data, key, signature))
    }
    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        engine!(self, e => e.sign(alg, data, key))
    }
    fn hpke_seal(
        &self,
        config: HpkeConfig,
        key: &[u8],
        info: &[u8],
        aad: &[u8],
        data: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        if self.attack.victim.lock().unwrap().as_deref() == Some(key) {
            let other = engine!(self, e => e.derive_hpke_keypair(SUITE.hpke_config(), &[7; 48]))?;
            return engine!(self, e => e.hpke_seal(config, &other.public, info, aad, data));
        }
        let mut sealed = engine!(self, e => e.hpke_seal(config, key, info, aad, data))?;
        if self.attack.garble_ciphertexts.load(Ordering::Relaxed) {
            let mut wrong = sealed.ciphertext.as_slice().to_vec();
            wrong[0] ^= 1;
            sealed.ciphertext = wrong.into();
        }
        Ok(sealed)
    }
    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        key: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        engine!(self, e => e.hpke_open(config, input, key, info, aad))
    }
    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        key: &[u8],
        info: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        engine!(self, e => e.hpke_setup_sender_and_export(config, key, info, context, len))
    }
    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        key: &[u8],
        info: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        engine!(self, e => e.hpke_setup_receiver_and_export(config, enc, key, info, context, len))
    }
    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        let mut pair = engine!(self, e => e.derive_hpke_keypair(config, ikm))?;
        if self.attack.garble_keys.load(Ordering::Relaxed) {
            break_key(&mut pair.public);
        }
        let mut keys = self.attack.keys.lock().unwrap();
        if !keys.is_empty()
            && let Some(key) = keys.remove(0)
        {
            pair.public = key;
        }
        Ok(pair)
    }
}

impl OpenMlsRand for Crypto {
    type Error = std::io::Error;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        engine!(self, e => e.random_array().map_err(|_| std::io::Error::other("random")))
    }
    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        engine!(self, e => e.random_vec(len).map_err(|_| std::io::Error::other("random")))
    }
}

pub type Rows = HashMap<Vec<u8>, Vec<u8>>;

/// The provider of one device.
pub struct Kit {
    pub crypto: Crypto,
    pub storage: MemoryStorage,
}

impl Kit {
    pub fn new(backend: Backend) -> Self {
        Self {
            crypto: Crypto::new(backend),
            storage: MemoryStorage::default(),
        }
    }

    pub fn snapshot(&self) -> Rows {
        self.storage.values.read().unwrap().clone()
    }

    pub fn restore(&self, rows: Rows) {
        *self.storage.values.write().unwrap() = rows;
    }

    /// Runs `step` with one of the attacks switched on.
    pub fn cheat<T>(&self, attack: fn(&Attack) -> &AtomicBool, step: impl FnOnce() -> T) -> T {
        attack(&self.crypto.attack).store(true, Ordering::Relaxed);
        let result = step();
        attack(&self.crypto.attack).store(false, Ordering::Relaxed);
        result
    }
}

impl OpenMlsProvider for Kit {
    type CryptoProvider = Crypto;
    type RandProvider = Crypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &Crypto {
        &self.crypto
    }
    fn rand(&self) -> &Crypto {
        &self.crypto
    }
}
