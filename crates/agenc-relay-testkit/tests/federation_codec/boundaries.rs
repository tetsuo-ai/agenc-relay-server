//! What the codec refuses: cut or extended objects, values outside their
//! bounds, and vectors that are not sorted or name something twice.

use agenc_relay_federation_wire::{
    CanonicalEncode, CodecError, DecodeBudget, SCHEMA_REGISTRY, SchemaObject, WireValue,
};
use agenc_relay_types::BASE_OBJECT_BYTES;

use crate::vectors;

fn decode(schema: &str, bytes: &[u8]) -> Result<SchemaObject, CodecError> {
    let mut budget = DecodeBudget::new(64 * 1024 * 1024, 1_000_000);
    SchemaObject::decode_exact(schema, bytes, &mut budget)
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
fn values_outside_their_schema_are_refused() -> Result<(), CodecError> {
    assert_eq!(
        SchemaObject::new("missing", Vec::new()).err(),
        Some(CodecError::UnknownSchema)
    );
    assert_eq!(
        SchemaObject::new("result.answered", vec![WireValue::Unsigned(0)]).err(),
        Some(CodecError::FieldCount)
    );
    assert_eq!(
        SchemaObject::new("FederationParameter", vec![WireValue::Unsigned(0)]).err(),
        Some(CodecError::TypeMismatch)
    );
    let mask = |kind| {
        SchemaObject::new(
            "FederationTypedMask",
            vec![
                WireValue::Unsigned(kind),
                WireValue::Unsigned(0),
                WireValue::Opaque(b"nick*".to_vec()),
            ],
        )
    };
    assert_eq!(mask(u64::MAX).err(), Some(CodecError::IntegerOutOfRange));
    assert_eq!(mask(99).err(), Some(CodecError::UnknownDiscriminant));
    assert_eq!(
        SchemaObject::new("FederationChannelName", vec![WireValue::Opaque(Vec::new())]).err(),
        Some(CodecError::LengthBelowMinimum)
    );
    assert_eq!(
        SchemaObject::new(
            "FederationChannelName",
            vec![WireValue::Opaque(vec![0; 65])]
        )
        .err(),
        Some(CodecError::LengthAboveMaximum)
    );

    let wrong_nested = SchemaObject::new(
        "FederationChannelName",
        vec![WireValue::Opaque(b"#x".to_vec())],
    )?;
    assert_eq!(
        reply(vec![wrong_nested]).err(),
        Some(CodecError::SchemaMismatch)
    );
    Ok(())
}

fn reply(parameters: Vec<SchemaObject>) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationReply",
        vec![
            WireValue::Opaque(Vec::new()),
            WireValue::Opaque(b"331".to_vec()),
            WireValue::Vector(parameters),
            WireValue::Unsigned(0),
            WireValue::Opaque(Vec::new()),
        ],
    )
}

#[test]
fn the_channels_of_an_ended_session_are_sorted_and_named_once() -> Result<(), CodecError> {
    let sorted = session_hidden([0xa1, 0xa2])?.encode_canonical()?;
    assert!(decode("event.session_hidden", sorted.as_slice()).is_ok());
    assert_eq!(
        session_hidden([0xa1, 0xa1]).err(),
        Some(CodecError::DuplicateValue)
    );
    assert_eq!(
        session_hidden([0xa2, 0xa1]).err(),
        Some(CodecError::NonCanonicalOrder)
    );

    let mut swapped = sorted.as_slice().to_vec();
    let first = swapped
        .windows(16)
        .position(|bytes| bytes == [0xa1; 16])
        .unwrap();
    swapped[first..first + 48].rotate_left(24);
    assert_eq!(
        decode("event.session_hidden", &swapped).err(),
        Some(CodecError::NonCanonicalOrder)
    );
    Ok(())
}

/// The end of a session that was in these channels.
fn session_hidden(channels: [u8; 2]) -> Result<SchemaObject, CodecError> {
    let example = vectors::read()
        .into_iter()
        .find(|vector| vector.schema == "event.session_hidden")
        .unwrap();
    let example = decode(example.schema, &example.bytes)?;
    let mut fields = Vec::with_capacity(example.fields().len());
    for field in example.fields() {
        fields.push(field.try_clone()?);
    }
    let channels = channels
        .map(|channel| {
            SchemaObject::new(
                "FederationDepartedChannel",
                vec![WireValue::Opaque(vec![channel; 16]), WireValue::Unsigned(1)],
            )
        })
        .into_iter()
        .collect::<Result<_, _>>()?;
    fields[3] = WireValue::Vector(channels);
    SchemaObject::new("event.session_hidden", fields)
}

#[test]
fn the_name_of_a_client_tag_cannot_end_its_line_or_field() -> Result<(), CodecError> {
    let valid_keys: [&[u8]; 4] = [b"+", b"++tag", b"+future?name", b"+vendor.example/name"];
    for key in valid_keys {
        client_tag(key, b"")?;
    }

    let invalid_keys: [&[u8]; 7] = [
        b"tag",
        b"+bad tag",
        b"+bad;tag",
        b"+bad=tag",
        b"+bad\0tag",
        b"+bad\rtag",
        b"+bad\ntag",
    ];
    for key in invalid_keys {
        assert_eq!(client_tag(key, b"").err(), Some(CodecError::CrossReference));
    }
    Ok(())
}

fn client_tag(key: &[u8], value: &[u8]) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationClientTag",
        vec![
            WireValue::Opaque(key.to_vec()),
            WireValue::Opaque(value.to_vec()),
        ],
    )
}

#[test]
fn an_object_larger_than_the_budget_or_the_limit_is_refused() {
    let mut nothing = DecodeBudget::new(0, 0);
    assert_eq!(
        SchemaObject::decode_exact("FederationChannelName", &[2, b'#', b'x'], &mut nothing).err(),
        Some(CodecError::AllocationBudgetExceeded)
    );
    assert_eq!(
        (nothing.remaining_bytes(), nothing.remaining_values()),
        (0, 0)
    );
    let too_large = vec![0; usize::try_from(BASE_OBJECT_BYTES).unwrap() + 1];
    assert_eq!(
        decode("result.answered", &too_large).err(),
        Some(CodecError::LengthAboveMaximum)
    );
}

#[test]
fn the_argument_of_a_mode_has_the_form_of_that_mode() -> Result<(), CodecError> {
    let key = |argument: &[u8]| {
        SchemaObject::new(
            "FederationProjectedModeChange",
            vec![
                WireValue::Unsigned(1),
                WireValue::Unsigned(4),
                WireValue::Opaque(argument.to_vec()),
            ],
        )
    };
    key(&[0, 1])?;
    assert_eq!(key(&[0]).err(), Some(CodecError::CrossReference));
    Ok(())
}

#[test]
fn every_schema_answers_plain_byte_patterns_within_its_budget() {
    for schema in SCHEMA_REGISTRY {
        for length in 0..=96 {
            let zeros = vec![0_u8; length];
            let ones = vec![0xff_u8; length];
            let ascending: Vec<u8> = (0_u8..=u8::MAX).cycle().take(length).collect();
            for input in [&zeros, &ones, &ascending] {
                let mut budget = DecodeBudget::new(1_048_576, 65_536);
                let _result = SchemaObject::decode_exact(schema.name, input, &mut budget);
                assert!(budget.remaining_bytes() <= 1_048_576);
                assert!(budget.remaining_values() <= 65_536);
            }
        }
    }
}
