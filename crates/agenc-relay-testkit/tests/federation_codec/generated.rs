//! Pseudo-random bytes in every schema: the decoder keeps to its budget, and
//! whatever it accepts has one encoding.

use agenc_relay_federation_wire::{CanonicalEncode, DecodeBudget, SCHEMA_REGISTRY, SchemaObject};
use agenc_relay_types::BASE_OBJECT_BYTES;

use crate::vectors;

const VALUES: usize = 1_000_000;
/// Lengths around the widths of the length prefixes and the fixed fields.
const LENGTHS: [usize; 24] = [
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 95, 96, 255, 256, 257, 4_095, 4_096, 4_097,
    65_535, 65_536, 65_537,
];

#[test]
fn what_a_schema_accepts_has_one_encoding() {
    let largest = usize::try_from(BASE_OBJECT_BYTES).unwrap();
    let lengths: Vec<usize> = LENGTHS
        .into_iter()
        .chain([largest - 1, largest, largest + 1])
        .collect();
    for vector in vectors::read() {
        check(vector.schema, &vector.bytes, largest);
    }
    for (index, schema) in SCHEMA_REGISTRY.iter().enumerate() {
        for (position, length) in lengths.iter().enumerate() {
            check(schema.name, &noise(index, position, *length), largest);
        }
    }
}

fn check(schema: &str, input: &[u8], largest: usize) {
    let Some(first) = decode(schema, input, largest) else {
        return;
    };
    let encoded = first.encode_canonical().unwrap();
    assert!(encoded.len() <= largest, "{schema}");
    let second = decode(schema, encoded.as_slice(), largest).expect(schema);
    assert_eq!(
        second.encode_canonical().unwrap().as_slice(),
        encoded.as_slice(),
        "{schema}"
    );
}

fn decode(schema: &str, input: &[u8], largest: usize) -> Option<SchemaObject> {
    let mut budget = DecodeBudget::new(2 * largest, VALUES);
    let decoded = SchemaObject::decode_exact(schema, input, &mut budget).ok();
    assert!(budget.remaining_bytes() <= 2 * largest, "{schema}");
    assert!(budget.remaining_values() <= VALUES, "{schema}");
    decoded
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
