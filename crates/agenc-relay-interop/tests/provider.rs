#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

//! The cipher suite against published examples and against libcrux, which the relay and the usual
//! client use.

use std::collections::HashMap;

use agenc_relay_conversations::rules::SUITE as LIBCRUX_SUITE;
use agenc_relay_interop::provider::{SUITE, Suite};
use hpke::kem::XWing;
use hpke::{Deserializable as _, Kem};
use mls_rs::crypto::{
    HpkeCiphertext, HpkeContextR as _, HpkeContextS as _, HpkePsk, SignaturePublicKey,
    SignatureSecretKey,
};
use mls_rs::{CipherSuiteProvider as _, CryptoProvider as _};
use openmls_libcrux_crypto::CryptoProvider as Libcrux;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::{AeadType, HashType, SignatureScheme};

const NONCE: [u8; 12] = [7; 12];
/// The HPKE suite: X-Wing, HKDF-SHA384 and ChaCha20-Poly1305.
const HPKE_SUITE: &[u8] = b"HPKE\x64\x7a\x00\x02\x00\x03";
/// A point of the X25519 curve that gives zero with every private key.
const LOW_ORDER: [u8; 32] = [
    0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
    0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
];

/// The published examples, one `name = hexadecimal` line per value.
fn published(name: &str) -> Vec<u8> {
    let values: HashMap<_, _> = include_str!("../../../test-data/vectors/mls-suite-0x0020.vectors")
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .collect();
    let digits = values[name];
    assert!(digits.len().is_multiple_of(2), "{name}");
    (0..digits.len() / 2)
        .map(|index| u8::from_str_radix(&digits[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

/// The keys and secrets of an HPKE context, calculated as RFC 9180 says, section 5.1.
struct Schedule {
    suite: Vec<u8>,
    key: Vec<u8>,
    nonce: Vec<u8>,
    exporter_secret: Vec<u8>,
}

impl Schedule {
    fn new(suite: &[u8], shared_secret: &[u8], info: &[u8]) -> Self {
        let suite = suite.to_vec();
        let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
            let ikm = [b"HPKE-v1", suite.as_slice(), label, ikm].concat();
            Suite.kdf_extract(salt, &ikm).unwrap()
        };
        let context = [
            &[0],
            extract(b"", b"psk_id_hash", b"").as_slice(),
            extract(b"", b"info_hash", info).as_slice(),
        ]
        .concat();
        let secret = extract(shared_secret, b"secret", b"");
        Self {
            key: expand(&suite, &secret, b"key", &context, 32),
            nonce: expand(&suite, &secret, b"base_nonce", &context, 12),
            exporter_secret: expand(&suite, &secret, b"exp", &context, 48),
            suite,
        }
    }

    fn export(&self, context: &[u8], length: usize) -> Vec<u8> {
        expand(&self.suite, &self.exporter_secret, b"sec", context, length)
    }
}

fn expand(suite: &[u8], secret: &[u8], label: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let bytes = u16::try_from(length).unwrap().to_be_bytes();
    let info = [bytes.as_slice(), b"HPKE-v1", suite, label, info].concat();
    Suite.kdf_expand(secret, &info, length).unwrap().to_vec()
}

#[test]
fn there_is_one_suite() {
    assert_eq!(Suite.supported_cipher_suites(), [SUITE]);
    assert!(Suite.cipher_suite_provider(SUITE).is_some());
    assert!(Suite.cipher_suite_provider(1.into()).is_none());
    assert_eq!(Suite.cipher_suite(), SUITE);
    assert_eq!(u16::from(LIBCRUX_SUITE), u16::from(SUITE));
}

#[test]
fn hashes_and_authentication_codes_are_the_published_ones() {
    assert_eq!(
        Suite.hash(&published("hash-data")).unwrap(),
        published("hash")
    );
    for name in ["mac", "mac-long"] {
        let (key, data) = (format!("{name}-key"), format!("{name}-data"));
        assert_eq!(
            Suite.mac(&published(&key), &published(&data)).unwrap(),
            published(name)
        );
    }
}

#[test]
fn authenticated_encryption_gives_the_published_ciphertext() {
    let (key, nonce) = (published("aead-key"), published("aead-nonce"));
    let (aad, plaintext) = (published("aead-aad"), published("aead-plaintext"));
    let ciphertext = published("aead-ciphertext");
    assert_eq!(Suite.aead_key_size(), key.len());
    assert_eq!(Suite.aead_nonce_size(), nonce.len());
    assert_eq!(
        Suite
            .aead_seal(&key, &plaintext, Some(&aad), &nonce)
            .unwrap(),
        ciphertext
    );
    let opened = Suite.aead_open(&key, &ciphertext, Some(&aad), &nonce);
    assert_eq!(*opened.unwrap(), plaintext);
}

#[test]
fn a_derived_key_pair_is_the_published_one() {
    let (secret, public) = Suite.kem_derive(&published("kem-ikm")).unwrap();
    assert_eq!(secret.as_ref(), published("kem-private-key"));
    assert_eq!(public.as_ref(), published("kem-public-key"));
}

#[test]
fn the_key_schedule_of_this_test_is_the_published_one() {
    let schedule = Schedule::new(
        &published("schedule-suite"),
        &published("schedule-shared-secret"),
        &published("schedule-info"),
    );
    assert_eq!(schedule.key, published("schedule-key"));
    assert_eq!(schedule.nonce, published("schedule-nonce"));
    assert_eq!(
        schedule.exporter_secret,
        published("schedule-exporter-secret")
    );
    assert_eq!(
        schedule.export(&published("schedule-exporter-context"), 32),
        published("schedule-exported")
    );
}

/// The encapsulation is a published one. The rest of the message is made here, step by step.
#[test]
fn a_message_that_is_sealed_by_hand_opens() {
    let schedule = Schedule::new(HPKE_SUITE, &published("kem-shared-secret"), b"info");
    let ciphertext = Suite
        .aead_seal(&schedule.key, b"secret", Some(b"aad"), &schedule.nonce)
        .unwrap();
    let kem_output = published("kem-output");
    let secret = published("kem-private-key").into();
    let public = published("kem-public-key").into();

    let mut receiver = Suite
        .hpke_setup_r(&kem_output, &secret, &public, b"info")
        .unwrap();
    assert_eq!(
        *receiver.open(Some(b"aad"), &ciphertext).unwrap(),
        b"secret"
    );
    assert_eq!(
        *receiver.export(b"context", 48).unwrap(),
        schedule.export(b"context", 48)
    );
    let sealed = HpkeCiphertext {
        kem_output,
        ciphertext,
    };
    let opened = Suite.hpke_open(&sealed, &secret, &public, b"info", Some(b"aad"));
    assert_eq!(*opened.unwrap(), b"secret");
}

#[test]
fn the_published_seed_gives_the_published_public_key() {
    let secret = SignatureSecretKey::new(published("signature-seed"));
    let public = Suite.signature_key_derive_public(&secret).unwrap();
    assert_eq!(public.as_bytes(), published("signature-public-key"));
}

#[test]
fn a_published_signature_verifies() {
    let key = SignaturePublicKey::new(published("signature-public-key"));
    let (signature, data) = (published("signature"), published("signature-data"));
    Suite.verify(&key, &signature, &data).unwrap();
    for index in [0, 31, 32, 2_300, 2_419] {
        let mut changed = signature.clone();
        changed[index] ^= 1;
        assert!(Suite.verify(&key, &changed, &data).is_err(), "{index}");
    }
    assert!(Suite.verify(&key, &signature, &data[1..]).is_err());
}

#[test]
fn both_libraries_calculate_the_same() {
    let libcrux = Libcrux::new().unwrap();
    let (key, data) = ([1; 48], [2; 200]);
    let (hash, aead) = (HashType::Sha2_384, AeadType::ChaCha20Poly1305);

    assert_eq!(
        Suite.hash(&data).unwrap(),
        libcrux.hash(hash, &data).unwrap()
    );
    let mac = libcrux.hmac(hash, &key, &data).unwrap();
    assert_eq!(Suite.mac(&key, &data).unwrap(), mac.as_slice());
    let extracted = libcrux.hkdf_extract(hash, &key, &data).unwrap();
    assert_eq!(
        *Suite.kdf_extract(&key, &data).unwrap(),
        extracted.as_slice()
    );
    for length in [1, 48, 49, 200] {
        let expanded = libcrux.hkdf_expand(hash, &key, &data, length).unwrap();
        assert_eq!(
            *Suite.kdf_expand(&key, &data, length).unwrap(),
            expanded.as_slice()
        );
    }

    let ours = Suite
        .aead_seal(&key[..32], &data, Some(b"aad"), &NONCE)
        .unwrap();
    let theirs = libcrux
        .aead_encrypt(aead, &key[..32], &data, &NONCE, b"aad")
        .unwrap();
    assert_eq!(ours, theirs);
}

#[test]
fn both_libraries_derive_the_same_key_pairs() {
    let libcrux = Libcrux::new().unwrap();
    for length in [32, 48, 64] {
        let ikm = vec![3; length];
        let theirs = libcrux
            .derive_hpke_keypair(LIBCRUX_SUITE.hpke_config(), &ikm)
            .unwrap();
        let (secret, public) = Suite.kem_derive(&ikm).unwrap();
        assert_eq!(secret.as_ref(), theirs.private.as_ref());
        assert_eq!(public.as_ref(), theirs.public);
    }
}

#[test]
fn what_one_library_seals_the_other_opens() {
    let libcrux = Libcrux::new().unwrap();
    let config = || LIBCRUX_SUITE.hpke_config();
    let (secret, public) = Suite.kem_generate().unwrap();

    let ours = Suite
        .hpke_seal(&public, b"info", Some(b"aad"), b"to libcrux")
        .unwrap();
    let ciphertext = openmls_traits::types::HpkeCiphertext {
        kem_output: ours.kem_output.into(),
        ciphertext: ours.ciphertext.into(),
    };
    let opened = libcrux.hpke_open(config(), &ciphertext, &secret, b"info", b"aad");
    assert_eq!(opened.unwrap(), b"to libcrux");

    let theirs = libcrux
        .hpke_seal(config(), &public, b"info", b"aad", b"to RustCrypto")
        .unwrap();
    let ciphertext = HpkeCiphertext {
        kem_output: theirs.kem_output.into(),
        ciphertext: theirs.ciphertext.into(),
    };
    let opened = Suite.hpke_open(&ciphertext, &secret, &public, b"info", Some(b"aad"));
    assert_eq!(*opened.unwrap(), b"to RustCrypto");
}

/// An external commit exports its secret like this.
#[test]
fn both_ends_of_a_context_export_the_same() {
    let libcrux = Libcrux::new().unwrap();
    let config = || LIBCRUX_SUITE.hpke_config();
    let (secret, public) = Suite.kem_generate().unwrap();

    let (kem_output, mut sender) = Suite.hpke_setup_s(&public, b"info").unwrap();
    let exported = sender.export(b"context", 48).unwrap();
    let theirs = libcrux
        .hpke_setup_receiver_and_export(config(), &kem_output, &secret, b"info", b"context", 48)
        .unwrap();
    assert_eq!(*exported, theirs.as_ref());
    let mut receiver = Suite
        .hpke_setup_r(&kem_output, &secret, &public, b"info")
        .unwrap();
    assert_eq!(receiver.export(b"context", 48).unwrap(), exported);
    for content in [b"first", b"other"] {
        let ciphertext = sender.seal(None, content).unwrap();
        assert_eq!(*receiver.open(None, &ciphertext).unwrap(), content);
    }

    let (kem_output, exported) = libcrux
        .hpke_setup_sender_and_export(config(), &public, b"info", b"context", 48)
        .unwrap();
    let receiver = Suite
        .hpke_setup_r(&kem_output, &secret, &public, b"info")
        .unwrap();
    assert_eq!(*receiver.export(b"context", 48).unwrap(), exported.as_ref());
}

#[test]
fn what_one_library_signs_the_other_verifies() {
    let libcrux = Libcrux::new().unwrap();
    let scheme = SignatureScheme::MLDSA44;

    let (secret, public) = Suite.signature_key_generate().unwrap();
    let signature = Suite.sign(&secret, b"data").unwrap();
    libcrux
        .verify_signature(scheme, b"data", public.as_bytes(), &signature)
        .unwrap();
    let signature = libcrux.sign(scheme, b"data", secret.as_bytes()).unwrap();
    Suite.verify(&public, &signature, b"data").unwrap();

    let (secret, public) = libcrux.signature_key_gen(scheme).unwrap();
    let (secret, public) = (
        SignatureSecretKey::new(secret),
        SignaturePublicKey::new(public),
    );
    assert_eq!(Suite.signature_key_derive_public(&secret).unwrap(), public);
}

/// The other tests would not notice a generator that always gives the same.
#[test]
fn nothing_random_comes_twice() {
    let random = || Suite.random_bytes_vec(32).unwrap();
    assert_ne!(random(), random());
    let signature_key = || Suite.signature_key_generate().unwrap().0;
    let secret = signature_key();
    assert_ne!(signature_key(), secret);
    let sign = || Suite.sign(&secret, b"data").unwrap();
    assert_ne!(sign(), sign());
    let public_key = || Suite.kem_generate().unwrap().1;
    let public = public_key();
    assert_ne!(public_key(), public);
    let encapsulate = || Suite.hpke_setup_s(&public, b"info").unwrap().0;
    assert_ne!(encapsulate(), encapsulate());
}

#[test]
fn a_shared_key_opens_only_what_was_sealed_with_it() {
    let (secret, public) = Suite.kem_generate().unwrap();
    let psk = |value| HpkePsk::new(b"id", value);
    let sealed = Suite
        .hpke_seal_psk(&public, b"info", None, b"secret", psk(&[4; 48]))
        .unwrap();
    let open = |value| Suite.hpke_open_psk(&sealed, &secret, &public, b"info", None, psk(value));
    assert_eq!(*open(&[4; 48]).unwrap(), b"secret");
    assert!(open(&[5; 48]).is_err());
    assert!(
        Suite
            .hpke_open(&sealed, &secret, &public, b"info", None)
            .is_err()
    );
}

#[test]
fn nothing_that_was_changed_opens() {
    let sealed = Suite
        .aead_seal(&[1; 32], b"secret", Some(b"aad"), &NONCE)
        .unwrap();
    let open = |key: &[u8], sealed: &[u8], aad: &[u8], nonce: &[u8]| {
        Suite.aead_open(key, sealed, Some(aad), nonce).is_ok()
    };
    assert!(open(&[1; 32], &sealed, b"aad", &NONCE));
    assert!(!open(&[2; 32], &sealed, b"aad", &NONCE));
    assert!(!open(&[1; 32], &sealed[1..], b"aad", &NONCE));
    assert!(!open(&[1; 32], &sealed, b"other", &NONCE));
    assert!(!open(&[1; 32], &sealed, b"aad", &[8; 12]));
    assert!(!open(&[1; 31], &sealed, b"aad", &NONCE));
    assert!(!open(&[1; 32], &sealed, b"aad", &NONCE[1..]));

    let (secret, public) = Suite.kem_generate().unwrap();
    let sealed = Suite.hpke_seal(&public, b"info", None, b"secret").unwrap();
    let open = |sealed: &HpkeCiphertext, info: &[u8]| {
        Suite
            .hpke_open(sealed, &secret, &public, info, None)
            .is_ok()
    };
    assert!(open(&sealed, b"info"));
    assert!(!open(&sealed, b"other"));
    let mut changed = sealed.clone();
    changed.kem_output[0] ^= 1;
    assert!(!open(&changed, b"info"));
    changed = sealed.clone();
    changed.ciphertext[0] ^= 1;
    assert!(!open(&changed, b"info"));
    changed = sealed;
    changed.kem_output.pop();
    assert!(!open(&changed, b"info"));
}

#[test]
fn neither_library_encrypts_to_an_unusable_key() {
    let libcrux = Libcrux::new().unwrap();
    let (_, public) = Suite.kem_generate().unwrap();
    let good = public.to_vec();
    let mut too_large = good.clone();
    too_large[..3].fill(0xFF);
    let mut zero_point = good.clone();
    zero_point[1_184..].fill(0);
    let mut low_order = good.clone();
    low_order[1_184..].copy_from_slice(&LOW_ORDER);
    for (name, key, usable) in [
        ("good", good.clone(), true),
        ("a coefficient is too large", too_large, false),
        ("the X25519 part is zero", zero_point, false),
        ("the X25519 part is of low order", low_order, false),
        ("one byte is missing", good[1..].to_vec(), false),
        ("empty", Vec::new(), false),
    ] {
        let config = LIBCRUX_SUITE.hpke_config();
        let theirs = libcrux.hpke_seal(config, &key, b"", b"", b"");
        assert_eq!(theirs.is_ok(), usable, "{name}");
        let key = key.into();
        assert_eq!(
            Suite.kem_public_key_validate(&key).is_ok(),
            usable,
            "{name}"
        );
        assert_eq!(
            Suite.hpke_seal(&key, b"", None, b"").is_ok(),
            usable,
            "{name}"
        );
    }
}

/// RustCrypto also has a form of X-Wing that accepts a result of zero. It shows what such a sender
/// would have to encrypt.
#[test]
fn neither_library_decrypts_with_an_x25519_result_of_zero() {
    let libcrux = Libcrux::new().unwrap();
    let (secret, public) = Suite.kem_generate().unwrap();
    let key = <XWing as Kem>::PrivateKey::from_bytes(&secret).unwrap();
    for (point, opens) in [([9; 32], true), ([0; 32], false), (LOW_ORDER, false)] {
        let mut kem_output = Suite.hpke_setup_s(&public, b"info").unwrap().0;
        kem_output[1_088..].copy_from_slice(&point);
        let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(&kem_output).unwrap();
        let shared = XWing::decap(&key, None, &encapsulated).unwrap();
        let schedule = Schedule::new(HPKE_SUITE, &shared.0, b"info");
        let ciphertext = Suite
            .aead_seal(&schedule.key, b"secret", None, &schedule.nonce)
            .unwrap();

        let sealed = HpkeCiphertext {
            kem_output: kem_output.clone(),
            ciphertext: ciphertext.clone(),
        };
        let ours = Suite.hpke_open(&sealed, &secret, &public, b"info", None);
        assert_eq!(ours.is_ok(), opens, "{point:?}");
        let sealed = openmls_traits::types::HpkeCiphertext {
            kem_output: kem_output.into(),
            ciphertext: ciphertext.into(),
        };
        let config = LIBCRUX_SUITE.hpke_config();
        let theirs = libcrux.hpke_open(config, &sealed, &secret, b"info", b"");
        assert_eq!(theirs.is_ok(), opens, "{point:?}");
    }
}

/// The additional data of a message, as mls-rs gives it to the suite.
fn message_aad(content_type: u8) -> Vec<u8> {
    [&[32], [9; 32].as_slice(), &[0; 8], &[content_type], &[0]].concat()
}

#[test]
fn only_messages_are_padded() {
    let seal = |length, aad: &[u8]| {
        let sealed = Suite
            .aead_seal(&[1; 32], &vec![5; length], Some(aad), &NONCE)
            .unwrap();
        let opened = Suite.aead_open(&[1; 32], &sealed, Some(aad), &NONCE);
        let opened = opened.unwrap();
        assert!(opened[..length].iter().all(|byte| *byte == 5));
        assert!(opened[length..].iter().all(|byte| *byte == 0));
        sealed.len()
    };
    let application = message_aad(1);
    for (length, padded) in [(0, 256), (1, 256), (240, 256), (241, 512), (496, 512)] {
        assert_eq!(seal(length, &application), padded, "{length}");
    }
    // A commit, and the sender of a message.
    for aad in [message_aad(3), application[..42].to_vec(), Vec::new()] {
        assert_eq!(seal(10, &aad), 26);
    }
}
