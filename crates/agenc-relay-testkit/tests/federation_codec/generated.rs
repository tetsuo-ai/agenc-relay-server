//! Changed and made-up bytes in every schema. Whatever the decoder accepts has one encoding.

use agenc_relay_federation_wire::{CanonicalEncode, DecodeBudget, SCHEMA_REGISTRY, SchemaObject};
use agenc_relay_types::BASE_OBJECT_BYTES;

use crate::vectors;

const VALUES: usize = 1_000_000;
/// Lengths around the widths of the length prefixes and the fixed fields.
const LENGTHS: [usize; 24] = [
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 95, 96, 255, 256, 257, 4_095, 4_096, 4_097,
    65_535, 65_536, 65_537,
];

fn largest() -> usize {
    usize::try_from(BASE_OBJECT_BYTES).unwrap()
}

fn check(schema: &str, input: &[u8]) {
    let mut budget = DecodeBudget::new(2 * largest(), VALUES);
    let Ok(object) = SchemaObject::decode_exact(schema, input, &mut budget) else {
        return;
    };
    let encoded = object.encode_canonical().unwrap();
    assert_eq!(encoded.as_slice(), input, "{schema}");
}

#[test]
fn a_changed_object_that_is_accepted_has_one_encoding() {
    for vector in vectors::read() {
        let mut bytes = vector.bytes;
        for position in 0..bytes.len() {
            let byte = bytes[position];
            for changed in [0, 1, byte ^ 1, byte ^ 0x80, 0xff] {
                bytes[position] = changed;
                check(vector.schema, &bytes);
            }
            bytes[position] = byte;
        }
    }
}

#[test]
fn made_up_bytes_that_are_accepted_have_one_encoding() {
    let largest = largest();
    let lengths: Vec<usize> = LENGTHS
        .into_iter()
        .chain([largest - 1, largest, largest + 1])
        .collect();
    for (index, schema) in SCHEMA_REGISTRY.iter().enumerate() {
        for (position, length) in lengths.iter().enumerate() {
            check(schema.name, &noise(index, position, *length));
        }
    }
}

/// Bytes that differ with the schema and the length and are the same in every run.
fn noise(schema: usize, position: usize, length: usize) -> Vec<u8> {
    let mut state = 0x6a09_e667_f3bc_c909_u64
        ^ (schema as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (position as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}
