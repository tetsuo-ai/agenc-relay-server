//! Every schema has a vector, and every vector survives decoding and encoding.

use agenc_relay_federation_wire::{CanonicalEncode, DecodeBudget, SCHEMA_REGISTRY, SchemaObject};

use crate::vectors;

#[test]
fn every_schema_decodes_and_encodes_its_vector() {
    let vectors = vectors::read();
    for vector in &vectors {
        let mut budget = DecodeBudget::new(64 * 1024 * 1024, 1_000_000);
        let decoded = SchemaObject::decode_exact(vector.schema, &vector.bytes, &mut budget)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.schema));
        assert_eq!(decoded.schema().name, vector.schema);
        assert_eq!(decoded.encoded_len(), Ok(vector.bytes.len()));
        assert_eq!(decoded.encode_canonical().unwrap().as_slice(), vector.bytes);
    }
    let mut in_file: Vec<_> = vectors.iter().map(|vector| vector.schema).collect();
    let mut registered: Vec<_> = SCHEMA_REGISTRY.iter().map(|schema| schema.name).collect();
    in_file.sort_unstable();
    registered.sort_unstable();
    assert_eq!(in_file, registered);
}
