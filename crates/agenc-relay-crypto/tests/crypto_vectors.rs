#![forbid(unsafe_code)]

//! Checks of the adapters against fixed vectors.

use std::io;

use agenc_relay_crypto::{
    CryptoError, DatabaseBinding, LoginIndexKey, OpaqueFakeCredentialKey, SealedStorageRecord,
    SealingKey, StorageMasterKey, StorageNonce, StorageTable, derive_fake_credential_id,
    derive_login_index, derive_storage_index, derive_storage_record_key, open, open_storage_record,
    seal_storage_record,
};
use agenc_relay_types::{DatabaseId, NetworkId, NormalizedLogin, ServerId, ServerIncarnation};
use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};

const VECTORS: &str = include_str!("../../../test-data/vectors/crypto.vectors");

const STORAGE_SALT_LABEL: &[u8] = b"agenc-chat storage salt v1";
const STORAGE_RECORD_KEY_LABEL: &[u8] = b"agenc-chat storage record key v1";
const STORAGE_INDEX_KEY_LABEL: &[u8] = b"agenc-chat storage table index key v1";
fn vector_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

fn record(name: &str) -> Result<&'static str, io::Error> {
    VECTORS
        .lines()
        .find(|line| line.split('|').next() == Some(name))
        .ok_or_else(|| vector_error("required vector record is absent"))
}

fn field<'a>(record: &'a str, name: &str) -> Result<&'a str, io::Error> {
    record
        .split('|')
        .skip(1)
        .find_map(|item| {
            item.split_once('=')
                .filter(|(candidate, _)| *candidate == name)
                .map(|(_, value)| value)
        })
        .ok_or_else(|| vector_error("required vector field is absent"))
}

fn hex_nibble(byte: u8) -> Result<u8, io::Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(vector_error("vector contains non-lowercase hexadecimal")),
    }
}

fn decode_hex(encoded: &str) -> Result<Vec<u8>, io::Error> {
    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(vector_error("vector hexadecimal length is odd"));
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(encoded.len() / 2)
        .map_err(|_| vector_error("vector allocation failed"))?;
    for [high, low] in pairs {
        decoded.push((hex_nibble(*high)? << 4) | hex_nibble(*low)?);
    }
    Ok(decoded)
}

fn fixed<const SIZE: usize>(record: &str, name: &str) -> Result<[u8; SIZE], io::Error> {
    decode_hex(field(record, name)?)?
        .try_into()
        .map_err(|_| vector_error("fixed vector field has the wrong length"))
}

fn storage_binding() -> DatabaseBinding {
    DatabaseBinding::new(
        NetworkId::from_bytes([0x21; 32]),
        ServerId::from_bytes([0x22; 16]),
        ServerIncarnation::from_bytes([0x23; 16]),
        DatabaseId::from_bytes([0x24; 16]),
    )
}

fn reference_storage_subkey(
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
        .map_err(|_| vector_error("reference HKDF expansion failed"))?;
    Ok(output)
}

#[test]
fn immutable_hmac_hkdf_and_storage_vectors_match_adapters()
-> Result<(), Box<dyn core::error::Error>> {
    let login_vector = record("login_hmac")?;
    let login = NormalizedLogin::prepare(std::str::from_utf8(&decode_hex(field(
        login_vector,
        "login",
    )?)?)?)?;
    let login_digest = derive_login_index(
        &LoginIndexKey::from_bytes(fixed(login_vector, "key")?),
        NetworkId::from_bytes(fixed(login_vector, "network")?),
        &login,
    )?;
    assert_eq!(
        login_digest.expose_for_storage_key(),
        &fixed::<32>(login_vector, "expected")?
    );

    let fake_vector = record("fake_credential_hmac")?;
    let fake_credential = derive_fake_credential_id(
        &OpaqueFakeCredentialKey::from_bytes(fixed(fake_vector, "key")?),
        NetworkId::from_bytes(fixed(fake_vector, "network")?),
        &login,
    )?;
    assert_eq!(
        fake_credential.expose_for_account_service(),
        &fixed::<32>(fake_vector, "expected")?
    );

    let storage = record("storage_xchacha_hkdf_hmac")?;
    let master_bytes = fixed(storage, "master")?;
    let binding_bytes = decode_hex(field(storage, "binding")?)?;
    assert_eq!(storage_binding().encode()?.as_slice(), binding_bytes);
    assert_eq!(
        reference_storage_subkey(&master_bytes, &binding_bytes, STORAGE_RECORD_KEY_LABEL)?,
        fixed::<32>(storage, "record_key")?
    );
    assert_eq!(
        reference_storage_subkey(&master_bytes, &binding_bytes, STORAGE_INDEX_KEY_LABEL)?,
        fixed::<32>(storage, "index_key")?
    );
    let master = StorageMasterKey::from_bytes(master_bytes);
    let table = StorageTable::new(3)?;
    let index = derive_storage_index(
        &master,
        storage_binding(),
        table,
        7,
        &decode_hex(field(storage, "semantic_key")?)?,
    )?;
    assert_eq!(
        index.expose_for_storage_key(),
        &fixed::<32>(storage, "index")?
    );
    let key = derive_storage_record_key(&master, storage_binding(), table, 7)?;
    let nonce = StorageNonce::from_reserved_bytes(fixed(storage, "nonce")?);
    let stored_key = decode_hex(field(storage, "stored_key")?)?;
    let plaintext = decode_hex(field(storage, "plaintext")?)?;
    let sealed = seal_storage_record(&key, nonce, 9, &stored_key, &plaintext)?;
    assert_eq!(
        sealed.as_bytes(),
        decode_hex(field(storage, "ciphertext")?)?
    );
    let opened = open_storage_record(
        &key,
        &StorageNonce::from_reserved_bytes(fixed(storage, "nonce")?),
        9,
        &stored_key,
        &sealed,
    )?;
    assert_eq!(opened.expose_for_storage_codec(), plaintext);
    Ok(())
}

#[test]
fn immutable_storage_vector_rejects_tamper_and_context_substitution()
-> Result<(), Box<dyn core::error::Error>> {
    let vector = record("storage_xchacha_hkdf_hmac")?;
    let master = StorageMasterKey::from_bytes(fixed(vector, "master")?);
    let table = StorageTable::new(3)?;
    let key = derive_storage_record_key(&master, storage_binding(), table, 7)?;
    let nonce_bytes = fixed(vector, "nonce")?;
    let stored_key = decode_hex(field(vector, "stored_key")?)?;
    let mut ciphertext = decode_hex(field(vector, "ciphertext")?)?;
    let first = ciphertext
        .first_mut()
        .ok_or_else(|| vector_error("storage ciphertext is empty"))?;
    *first ^= 1;
    let tampered = SealedStorageRecord::from_bytes(ciphertext)?;
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes(nonce_bytes),
            9,
            &stored_key,
            &tampered,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );

    let sealed = SealedStorageRecord::from_bytes(decode_hex(field(vector, "ciphertext")?)?)?;
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes([0x26; 24]),
            9,
            &stored_key,
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes(nonce_bytes),
            8,
            &stored_key,
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes(nonce_bytes),
            9,
            b"substituted database key",
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let wrong_generation = derive_storage_record_key(&master, storage_binding(), table, 8)?;
    assert_eq!(
        open_storage_record(
            &wrong_generation,
            &StorageNonce::from_reserved_bytes(nonce_bytes),
            9,
            &stored_key,
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn a_sealed_message_and_its_answer_open() -> Result<(), Box<dyn core::error::Error>> {
    let vector = record("sealed_message")?;
    let key = SealingKey::from_bytes(fixed(vector, "private")?);
    let public = decode_hex(field(vector, "public")?)?;
    assert_eq!(key.public_key()?.as_bytes().as_slice(), public);
    let context = decode_hex(field(vector, "context")?)?;
    let sealed = decode_hex(field(vector, "sealed")?)?;
    let (content, reply) = open(&key, &context, &sealed)?;
    assert_eq!(*content, decode_hex(field(vector, "content")?)?);
    let reply_context = decode_hex(field(vector, "reply_context")?)?;
    let sealed_reply = decode_hex(field(vector, "sealed_reply")?)?;
    let answer = reply.open(&reply_context, &sealed_reply)?;
    assert_eq!(*answer, decode_hex(field(vector, "answer")?)?);
    Ok(())
}
