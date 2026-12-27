//! What is wrong with the bytes of an object, wherever it stands.

use agenc_relay_federation_wire::{CodecError, DecodeBudget, SchemaObject, WireValue};

use crate::vectors;

/// A structure, one of its fields, and the structure that stands in this field as bytes.
const HOLDERS: [(&str, &str, &str); 8] = [
    ("FederationActorView", "source", "FederationSourceView"),
    ("FederationEvent", "event", "event.session_visible"),
    (
        "FederationInviteEventView",
        "local_invite_projection",
        "FederationInviteProjection",
    ),
    (
        "FederationProjectedModeChange",
        "argument",
        "FederationTypedMask",
    ),
    (
        "FederationProjectionValue",
        "value",
        "FederationSessionProjection",
    ),
    ("FederationRequest", "operation", "operation.session_open"),
    ("FederationResult", "result", "result.failed"),
    (
        "FederationSessionEventView",
        "home_session_projection",
        "FederationSessionProjection",
    ),
];

fn decode(schema: &str, bytes: &[u8]) -> Result<SchemaObject, CodecError> {
    let mut budget = DecodeBudget::new(64 * 1024 * 1024, 1_000_000);
    SchemaObject::decode_exact(schema, bytes, &mut budget)
}

/// The smallest object of a structure.
fn example(schema: &str) -> Vec<u8> {
    let vectors = vectors::read();
    let vector = vectors.into_iter().find(|vector| vector.schema == schema);
    vector.expect(schema).bytes
}

#[test]
fn a_cut_or_extended_object_is_refused() {
    for vector in vectors::read() {
        for length in 0..vector.bytes.len() {
            let cut = &vector.bytes[..length];
            assert!(
                decode(vector.schema, cut).is_err(),
                "{} accepts {length} bytes",
                vector.schema
            );
        }
        let mut extended = vector.bytes;
        extended.push(0);
        assert_eq!(
            decode(vector.schema, &extended).err(),
            Some(CodecError::TrailingBytes),
            "{}",
            vector.schema
        );
    }
}

#[test]
fn an_object_as_bytes_in_a_field_is_checked_like_one_by_itself() {
    for (holder, field, inner) in HOLDERS {
        let inner = example(inner);
        let hold = |bytes: &[u8]| hold(holder, field, bytes).err();
        assert_eq!(hold(&inner), None, "{holder}");
        let cut = &inner[..inner.len() - 1];
        assert_eq!(hold(cut), Some(CodecError::UnexpectedEof), "{holder}");
        let extended = hold(&[&inner[..], &[0]].concat());
        // The largest invitation takes up all of its field.
        let too_long = Some(CodecError::LengthAboveMaximum);
        assert!(
            extended == Some(CodecError::TrailingBytes) || extended == too_long,
            "{holder}"
        );
    }
}

/// The smallest object of a structure, with these bytes in one of its fields.
fn hold(schema: &str, field: &str, bytes: &[u8]) -> Result<SchemaObject, CodecError> {
    let object = decode(schema, &example(schema))?;
    let fields = object.schema().fields.iter().zip(object.fields());
    let fields = fields.map(|(descriptor, value)| match descriptor.name {
        "user_present" => Ok(WireValue::Unsigned(1)),
        name if name == field => Ok(WireValue::Opaque(bytes.to_vec())),
        _ => value.try_clone(),
    });
    SchemaObject::new(schema, fields.collect::<Result<_, _>>()?)
}
