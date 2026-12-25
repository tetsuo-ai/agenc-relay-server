#![forbid(unsafe_code)]
#![no_main]

//! Keys, signatures, sealed bytes and the messages that prove a password. The first byte selects
//! one of them. What is accepted is written again byte for byte, and nothing is signed or sealed
//! by chance.

use agenc_relay_auth::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse, OpaqueServer,
};
use agenc_relay_crypto::{
    DatabaseBinding, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SealedStorageRecord, SealingKey,
    SealingPublicKey, Signature, SignatureDomain, StorageMasterKey, StorageNonce, StorageTable,
    derive_storage_record_key, open, open_storage_record, seal, verify,
};
use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};
use libfuzzer_sys::fuzz_target;

/// Reads a message of a fixed length from the start of the input and writes it again.
macro_rules! check_message {
    ($message:ident, $input:expr) => {
        if let Some((bytes, _)) = $input.split_first_chunk()
            && let Ok(message) = $message::from_bytes(bytes)
        {
            assert_eq!(*message.to_bytes(), *bytes);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    match selector % 12 {
        0 => check_message!(OpaqueRegistrationRequest, input),
        1 => check_message!(OpaqueRegistrationResponse, input),
        2 => check_message!(OpaqueRecord, input),
        3 => check_message!(OpaqueKe1, input),
        4 => check_message!(OpaqueKe2, input),
        5 => check_message!(OpaqueKe3, input),
        6 => check_password_server(input),
        7 => check_public_key(input),
        8 => check_signature(input),
        9 => check_sealing_key(input),
        10 => check_sealed(input),
        _ => check_sealed_record(input),
    }
});

fn check_password_server(input: &[u8]) {
    if let Some((bytes, _)) = input.split_first_chunk()
        && let Ok(server) = OpaqueServer::from_bytes(bytes)
    {
        assert_eq!(*server.expose(), *bytes);
    }
}

fn check_public_key(input: &[u8]) {
    if let Ok(key) = PublicKey::from_slice(input) {
        assert_eq!(key.as_bytes().as_slice(), input);
    }
}

/// The input is a public key, a signature and a content.
fn check_signature(input: &[u8]) {
    let Some((key, rest)) = input.split_at_checked(PUBLIC_KEY_BYTES) else {
        return;
    };
    let Some((signature, content)) = rest.split_at_checked(SIGNATURE_BYTES) else {
        return;
    };
    let (Ok(key), Ok(signature)) = (PublicKey::from_slice(key), Signature::from_slice(signature))
    else {
        return;
    };
    assert!(verify(&key, SignatureDomain::AccountRoster, content, &signature).is_err());
}

/// Whatever key is accepted, sealing for it ends well or with an error.
fn check_sealing_key(input: &[u8]) {
    if let Ok(key) = SealingPublicKey::from_slice(input) {
        assert_eq!(key.as_bytes().as_slice(), input);
        let _ = seal(&key, b"context", b"content");
    }
}

fn check_sealed(input: &[u8]) {
    let key = SealingKey::from_bytes([7; 32]);
    assert!(open(&key, b"context", input).is_err());
    let recipient = key.public_key().expect("a public key");
    let (_, reply) = seal(&recipient, b"context", b"content").expect("a sealed message");
    assert!(reply.open(b"context", input).is_err());
}

fn check_sealed_record(input: &[u8]) {
    let Ok(record) = SealedStorageRecord::from_slice(input) else {
        return;
    };
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([2; 16]),
        ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    );
    let master = StorageMasterKey::from_bytes([5; 32]);
    let key = StorageTable::new(3)
        .and_then(|table| derive_storage_record_key(&master, binding, table, 1))
        .expect("a record key");
    let nonce = StorageNonce::from_reserved_bytes([6; 24]);
    assert!(open_storage_record(&key, &nonce, 1, b"key", &record).is_err());
}
