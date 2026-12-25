//! The smallest object of every schema, written by `scripts/generate-registry.py`.

use sha2::{Digest as _, Sha256};

const FILE: &str = include_str!("../../../../test-data/vectors/base-federation-v1.vectors");

/// One line of the file.
pub(crate) struct Vector {
    pub(crate) schema: &'static str,
    pub(crate) bytes: Vec<u8>,
}

/// Reads the file and checks every object against its hash.
pub(crate) fn read() -> Vec<Vector> {
    FILE.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let [schema, object, hash]: [&'static str; 3] = line
                .split('|')
                .collect::<Vec<_>>()
                .try_into()
                .expect("a schema, an object and its hash");
            let bytes = from_hex(object);
            assert_eq!(
                Sha256::digest(&bytes).as_slice(),
                from_hex(hash),
                "{schema}"
            );
            Vector { schema, bytes }
        })
        .collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty(), "half a byte in {text}");
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ASCII");
            u8::from_str_radix(digits, 16).expect("hexadecimal")
        })
        .collect()
}
