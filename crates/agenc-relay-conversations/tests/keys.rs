#![forbid(unsafe_code)]

//! Which public keys the two crypto libraries accept for encryption.

mod common;

use agenc_relay_conversations::rules::SUITE;
use common::kit::{Backend, Crypto, break_key};
use openmls_traits::crypto::OpenMlsCrypto as _;

#[test]
fn libcrux_is_stricter_with_public_keys_than_rustcrypto() {
    let backends = [Backend::Libcrux, Backend::Rust].map(Crypto::new);
    let good = backends[0]
        .derive_hpke_keypair(SUITE.hpke_config(), &[1; 48])
        .unwrap()
        .public;
    assert_eq!(good.len(), 1_216);

    let mut first = good.clone();
    break_key(&mut first);
    // The last coefficient of the ML-KEM key, just above the modulus: 3329.
    let mut last = good.clone();
    last[1_150] = (last[1_150] & 0x0F) | (((3_329 & 0x0F) as u8) << 4);
    last[1_151] = (3_329 >> 4) as u8;
    let mut highest_allowed = good.clone();
    highest_allowed[1_150] = (highest_allowed[1_150] & 0x0F) | (((3_328 & 0x0F) as u8) << 4);
    highest_allowed[1_151] = (3_328 >> 4) as u8;
    let mut zero_point = good.clone();
    zero_point[1_184..].fill(0);
    let mut low_order = good.clone();
    low_order[1_184..].copy_from_slice(&[
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ]);
    let short = good[..1_215].to_vec();
    let long = [good.as_slice(), &[0]].concat();

    // What libcrux and RustCrypto accept. They do not agree on the X25519 part: a relay that
    // checks with RustCrypto lets keys in that libcrux clients cannot use.
    for (name, key, expected) in [
        ("good", &good, [true, true]),
        ("first coefficients too large", &first, [false, false]),
        ("last coefficient 3329", &last, [false, false]),
        ("last coefficient 3328", &highest_allowed, [true, true]),
        ("X25519 part zero", &zero_point, [false, true]),
        ("X25519 part of low order", &low_order, [false, true]),
        ("one byte short", &short, [false, false]),
        ("one byte long", &long, [false, false]),
        ("empty", &Vec::new(), [false, false]),
    ] {
        let results = backends.each_ref().map(|crypto| {
            crypto
                .hpke_seal(SUITE.hpke_config(), key, b"", b"", b"")
                .is_ok()
        });
        assert_eq!(results, expected, "{name}");
    }
}
