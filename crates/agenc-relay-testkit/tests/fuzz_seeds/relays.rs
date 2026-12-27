//! Seeds of what relays send each other.

use agenc_relay_federation_wire::{
    DecodeBudget, FederationFragment, FederationFrame, FederationLine, SCHEMA_REGISTRY,
    SchemaObject,
};

use crate::check;

fn is_object(schema: &str, content: &[u8]) -> bool {
    let mut budget = DecodeBudget::new(1 << 20, 1 << 16);
    SchemaObject::decode_exact(schema, content, &mut budget).is_ok()
}

/// The first byte is the place of the schema in the registry. It moves when a schema is added or
/// removed before it.
#[test]
fn objects_have_the_schema_of_their_name() {
    check("federation_object", &[], |name, seed| {
        let schema = &SCHEMA_REGISTRY[usize::from(seed[0])];
        assert_eq!(schema.name, name, "the first byte names another schema");
        is_object(name, &seed[1..])
    });
}

#[test]
fn lines_and_fragments_can_be_read() {
    check("federation_fragment", &[], |name, seed| {
        let content = &seed[1..];
        match (name, seed[0]) {
            ("origin-object-bytes", 1) => is_object("FederationOrigin", content),
            (_, 0) => is_line(std::str::from_utf8(content).unwrap()),
            _ => FederationFragment::parse(std::str::from_utf8(content).unwrap()).is_ok(),
        }
    });
}

fn is_line(text: &str) -> bool {
    let mut words = text.split(' ');
    let sender = words.next().unwrap().strip_prefix(':').unwrap();
    let command = words.next().unwrap();
    let parameters: Vec<&str> = words.collect();
    let line = FederationLine {
        sender,
        fragment: None,
        command,
        parameters: &parameters,
    };
    FederationFrame::parse(line, "core.example").is_ok()
}
