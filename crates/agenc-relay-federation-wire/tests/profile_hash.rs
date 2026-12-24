#![forbid(unsafe_code)]

//! The generated profile hash is the digest of the federation registry file.

use agenc_relay_federation_wire::{BASE_FEDERATION_PROFILE_SHA256, BASE_FEDERATION_PROFILE_TOKEN};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

const REGISTRY: &[u8] = include_bytes!("../../../protocol/federation.registry");
const PROTOCOL_TEXT: &str =
    include_str!("../../../docs/arc-architecture-and-implementation-spec.md");

fn profile_hash(registry: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"agenc-chat base federation profile registry v1\0");
    hasher.update(registry);
    hasher.finalize().into()
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn profile_hash_and_token_match_the_registry_file() {
    assert_eq!(profile_hash(REGISTRY), BASE_FEDERATION_PROFILE_SHA256);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(BASE_FEDERATION_PROFILE_SHA256),
        BASE_FEDERATION_PROFILE_TOKEN
    );
}

#[test]
fn the_protocol_text_names_the_hashes_of_the_registry_file() {
    for hash in [
        hexadecimal(&Sha256::digest(REGISTRY)),
        hexadecimal(&BASE_FEDERATION_PROFILE_SHA256),
        BASE_FEDERATION_PROFILE_TOKEN.to_owned(),
    ] {
        assert!(PROTOCOL_TEXT.contains(&hash), "{hash}");
    }
}

#[test]
fn one_changed_registry_byte_changes_the_profile_hash() {
    let mut registry = REGISTRY.to_vec();
    if let Some(first) = registry.first_mut() {
        *first ^= 1;
    }
    assert_ne!(profile_hash(&registry), BASE_FEDERATION_PROFILE_SHA256);
}
