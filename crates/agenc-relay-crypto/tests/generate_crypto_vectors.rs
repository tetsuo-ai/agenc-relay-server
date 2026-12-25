#![forbid(unsafe_code)]

//! Manual reference generator for the checked-in crypto vectors.
//!
//! This target calls the pinned primitive crates directly. It does not call an
//! `agenc-relay-crypto` adapter when it computes an expected value. The test is
//! ignored so ordinary test runs only consume the checked-in output.

use std::fmt::Write as _;
use std::io;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use hpke::aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib as XWing;
use hpke::{Deserializable as _, Kem, OpModeS, Serializable as _, setup_sender_with_rng};
use sha2::{Digest as _, Sha256};

const LOGIN_INDEX_LABEL: &[u8] = b"agenc-chat login index v1";
const FAKE_CREDENTIAL_LABEL: &[u8] = b"agenc-chat fake opaque credential id v1";
const STORAGE_SALT_LABEL: &[u8] = b"agenc-chat storage salt v1";
const STORAGE_RECORD_KEY_LABEL: &[u8] = b"agenc-chat storage record key v1";
const STORAGE_INDEX_KEY_LABEL: &[u8] = b"agenc-chat storage table index key v1";
const SEALED_RECORD_LABEL: &[u8] = b"agenc-chat sealed record v1";
const REPLY_LABEL: &[u8] = b"agenc-chat sealed reply";

const DATABASE_MAGIC: &[u8; 16] = b"AGENC-ARCD-DB\0\0\0";
const DATABASE_FORMAT: u16 = 1;

/// Entropy for one encapsulation. It refuses every other use.
struct FixedEntropy(Option<[u8; 64]>);

impl hpke::rand_core::TryRng for FixedEntropy {
    type Error = hpke::rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = None;
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = None;
        Ok(0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        if let Some(entropy) = self.0.take()
            && destination.len() == entropy.len()
        {
            destination.copy_from_slice(&entropy);
        } else {
            destination.fill(0);
        }
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for FixedEntropy {}

struct StorageVector {
    binding: Vec<u8>,
    record_key: [u8; 32],
    index_key: [u8; 32],
    index: [u8; 32],
    ciphertext: Vec<u8>,
}

fn reference_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

fn lowercase_hex(bytes: &[u8]) -> Result<String, io::Error> {
    let capacity = bytes
        .len()
        .checked_mul(2)
        .ok_or_else(|| reference_error("hex capacity overflow"))?;
    let mut encoded = String::new();
    encoded
        .try_reserve_exact(capacity)
        .map_err(|_| reference_error("hex allocation failed"))?;
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").map_err(|_| reference_error("hex formatting failed"))?;
    }
    Ok(encoded)
}

fn sha256_hex(bytes: &[u8]) -> Result<String, io::Error> {
    lowercase_hex(&Sha256::digest(bytes))
}

fn database_binding() -> Vec<u8> {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(DATABASE_MAGIC);
    encoded.extend_from_slice(&DATABASE_FORMAT.to_be_bytes());
    encoded.extend_from_slice(&[0x21; 32]);
    encoded.extend_from_slice(&[0x22; 16]);
    encoded.extend_from_slice(&[0x23; 16]);
    encoded.extend_from_slice(&[0x24; 16]);
    encoded
}

fn storage_subkey(
    master_key: &[u8; 32],
    binding: &[u8],
    label: &[u8],
) -> Result<[u8; 32], io::Error> {
    let mut salt_hash = Sha256::new();
    salt_hash.update(STORAGE_SALT_LABEL);
    salt_hash.update(binding);
    let salt = salt_hash.finalize();
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), master_key);
    let mut info = Vec::new();
    info.extend_from_slice(label);
    info.extend_from_slice(&3_u16.to_be_bytes());
    info.extend_from_slice(&7_u32.to_be_bytes());
    let mut output = [0_u8; 32];
    hkdf.expand(&info, &mut output)
        .map_err(|_| reference_error("storage HKDF expansion failed"))?;
    Ok(output)
}

fn storage_vector() -> Result<StorageVector, io::Error> {
    let master_key = [0x20; 32];
    let binding = database_binding();
    let record_key = storage_subkey(&master_key, &binding, STORAGE_RECORD_KEY_LABEL)?;
    let index_key = storage_subkey(&master_key, &binding, STORAGE_INDEX_KEY_LABEL)?;
    let semantic_key = b"storage/key";
    let mut index_mac = Hmac::<Sha256>::new_from_slice(&index_key)
        .map_err(|_| reference_error("storage index HMAC rejected its key"))?;
    index_mac.update(semantic_key);
    let index: [u8; 32] = index_mac.finalize().into_bytes().into();

    let stored_database_key = b"stored/database-key";
    let plaintext = b"fixed storage plaintext";
    let mut aad = Vec::new();
    aad.extend_from_slice(SEALED_RECORD_LABEL);
    aad.extend_from_slice(&binding);
    aad.extend_from_slice(&3_u16.to_be_bytes());
    aad.extend_from_slice(&9_u32.to_be_bytes());
    aad.extend_from_slice(&7_u32.to_be_bytes());
    aad.extend_from_slice(&Sha256::digest(stored_database_key));
    let cipher = XChaCha20Poly1305::new_from_slice(&record_key)
        .map_err(|_| reference_error("XChaCha20-Poly1305 rejected its key"))?;
    let nonce = XNonce::from([0x25; 24]);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| reference_error("XChaCha20-Poly1305 reference seal failed"))?;
    Ok(StorageVector {
        binding,
        record_key,
        index_key,
        index,
        ciphertext,
    })
}

/// Prints one sealed message with its answer.
fn print_sealed_message() -> Result<(), Box<dyn core::error::Error>> {
    let private_key = [0x40; 32];
    let private = <XWing as Kem>::PrivateKey::from_bytes(&private_key)
        .map_err(|_| reference_error("X-Wing rejected its private key"))?;
    let public = XWing::sk_to_pk(&private);
    let context = b"vector context";
    let content = b"question";
    let (encapsulated, mut sender) =
        setup_sender_with_rng::<HpkeChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            &public,
            context,
            &mut FixedEntropy(Some([0x41; 64])),
        )
        .map_err(|_| reference_error("HPKE sender setup failed"))?;
    let mut sealed = encapsulated.to_bytes().to_vec();
    sealed.extend(
        sender
            .seal(content, b"")
            .map_err(|_| reference_error("HPKE seal failed"))?,
    );

    let mut reply_secret = [0; 32];
    sender
        .export(REPLY_LABEL, &mut reply_secret)
        .map_err(|_| reference_error("HPKE export failed"))?;
    let salt = [0x42; 32];
    let keys = Hkdf::<Sha256>::new(Some(&salt), &reply_secret);
    let mut key = [0; 32];
    let mut nonce = [0; 12];
    keys.expand(b"key", &mut key)
        .and_then(|()| keys.expand(b"nonce", &mut nonce))
        .map_err(|_| reference_error("reply HKDF expansion failed"))?;
    let reply_context = b"reply context";
    let answer = b"answer";
    let payload = Payload {
        msg: answer,
        aad: reply_context,
    };
    let ciphertext = ChaCha20Poly1305::new(&key.into())
        .encrypt(&Nonce::from(nonce), payload)
        .map_err(|_| reference_error("reply seal failed"))?;
    let sealed_reply = [salt.as_slice(), &ciphertext].concat();
    println!(
        "sealed_message|private={}|public={}|context={}|content={}|sealed={}|reply_context={}|answer={}|sealed_reply={}",
        lowercase_hex(&private_key)?,
        lowercase_hex(&public.to_bytes())?,
        lowercase_hex(context)?,
        lowercase_hex(content)?,
        lowercase_hex(&sealed)?,
        lowercase_hex(reply_context)?,
        lowercase_hex(answer)?,
        lowercase_hex(&sealed_reply)?,
    );
    Ok(())
}

#[test]
#[ignore = "manual reviewed golden-vector generation"]
fn emit_crypto_vectors() -> Result<(), Box<dyn core::error::Error>> {
    println!("# cryptographic vectors");
    println!("# generated by crates/agenc-relay-crypto/tests/generate_crypto_vectors.rs");
    println!("# fields are lowercase hexadecimal");

    let login_key = [0x10; 32];
    let login_network = [0x11; 32];
    let login = b"vector-user";
    let mut login_mac = Hmac::<Sha256>::new_from_slice(&login_key)?;
    login_mac.update(LOGIN_INDEX_LABEL);
    login_mac.update(&login_network);
    login_mac.update(login);
    let login_expected = login_mac.finalize().into_bytes();
    println!(
        "login_hmac|key={}|network={}|login={}|expected={}|output_sha256={}",
        lowercase_hex(&login_key)?,
        lowercase_hex(&login_network)?,
        lowercase_hex(login)?,
        lowercase_hex(&login_expected)?,
        sha256_hex(&login_expected)?,
    );

    let fake_key = [0x12; 32];
    let mut fake_mac = Hmac::<Sha256>::new_from_slice(&fake_key)?;
    fake_mac.update(FAKE_CREDENTIAL_LABEL);
    fake_mac.update(&login_network);
    fake_mac.update(login);
    let fake_expected = fake_mac.finalize().into_bytes();
    println!(
        "fake_credential_hmac|key={}|network={}|login={}|expected={}|output_sha256={}",
        lowercase_hex(&fake_key)?,
        lowercase_hex(&login_network)?,
        lowercase_hex(login)?,
        lowercase_hex(&fake_expected)?,
        sha256_hex(&fake_expected)?,
    );

    let storage = storage_vector()?;
    let mut storage_outputs = Vec::new();
    storage_outputs.extend_from_slice(&storage.record_key);
    storage_outputs.extend_from_slice(&storage.index_key);
    storage_outputs.extend_from_slice(&storage.index);
    storage_outputs.extend_from_slice(&storage.ciphertext);
    println!(
        "storage_xchacha_hkdf_hmac|master={}|binding={}|table=0003|generation=00000007|schema=00000009|semantic_key={}|stored_key={}|nonce={}|plaintext={}|record_key={}|index_key={}|index={}|ciphertext={}|output_sha256={}",
        lowercase_hex(&[0x20; 32])?,
        lowercase_hex(&storage.binding)?,
        lowercase_hex(b"storage/key")?,
        lowercase_hex(b"stored/database-key")?,
        lowercase_hex(&[0x25; 24])?,
        lowercase_hex(b"fixed storage plaintext")?,
        lowercase_hex(&storage.record_key)?,
        lowercase_hex(&storage.index_key)?,
        lowercase_hex(&storage.index)?,
        lowercase_hex(&storage.ciphertext)?,
        sha256_hex(&storage_outputs)?,
    );

    print_sealed_message()
}
