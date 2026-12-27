#![forbid(unsafe_code)]

//! What the codec itself checks, before the rules of a structure.

use agenc_relay_types::FederationResultKind;

use super::*;

const NOTHING: DecodeBudget = DecodeBudget::new(0, 0);

fn object(schema_name: &str, fields: Vec<WireValue>) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(schema_name, fields)
}

fn parameter(value: &[u8]) -> Result<SchemaObject, CodecError> {
    object("FederationParameter", vec![opaque(value)?])
}

/// A reply with a trailing text and without a source.
fn reply(parameters: Vec<SchemaObject>, trailing: &[u8]) -> Result<SchemaObject, CodecError> {
    object(
        "FederationReply",
        vec![
            opaque(b"")?,
            opaque(b"331")?,
            WireValue::Vector(parameters),
            WireValue::Unsigned(1),
            opaque(trailing)?,
        ],
    )
}

/// A list or text of one to two elements.
fn text(width: LengthWidth) -> FieldKind {
    FieldKind::VariableOpaque {
        minimum: 1,
        maximum: 2,
        width,
    }
}

fn parameters() -> FieldKind {
    FieldKind::Vector {
        schema: "FederationParameter",
        minimum: 1,
        maximum: 2,
        width: LengthWidth::U8,
    }
}

fn direction() -> FieldKind {
    FieldKind::Enumeration {
        registry: "ModeDirection",
    }
}

fn decode(kind: FieldKind, input: &[u8]) -> Result<WireValue, CodecError> {
    decode_value(kind, &mut Decoder { input }, &mut DecodeBudget::new(64, 64))
}

#[test]
fn an_object_has_the_fields_of_a_registered_structure() {
    let unknown = object("missing", Vec::new()).err();
    assert_eq!(unknown, Some(CodecError::UnknownSchema));
    let too_many = object("result.answered", vec![WireValue::Unsigned(0)]).err();
    assert_eq!(too_many, Some(CodecError::FieldCount));
    let too_few = object("FederationParameter", Vec::new()).err();
    assert_eq!(too_few, Some(CodecError::FieldCount));
}

#[test]
fn a_value_has_the_type_and_the_size_of_its_field() {
    let number = WireValue::Unsigned;
    let bytes = |length| WireValue::Opaque(vec![0; length]);
    let two_bytes = FieldKind::FixedOpaque { length: 2 };
    let text = text(LengthWidth::U8);
    for (kind, value, expected) in [
        (FieldKind::Uint16, number(0xffff), None),
        (
            FieldKind::Uint16,
            number(0x1_0000),
            Some(CodecError::IntegerOutOfRange),
        ),
        (FieldKind::Uint32, number(0xffff_ffff), None),
        (
            FieldKind::Uint32,
            number(0x1_0000_0000),
            Some(CodecError::IntegerOutOfRange),
        ),
        (FieldKind::Uint64, number(u64::MAX), None),
        (FieldKind::Uint64, bytes(8), Some(CodecError::TypeMismatch)),
        (two_bytes, bytes(2), None),
        (two_bytes, bytes(1), Some(CodecError::TypeMismatch)),
        (two_bytes, bytes(3), Some(CodecError::TypeMismatch)),
        (text, bytes(0), Some(CodecError::LengthBelowMinimum)),
        (text, bytes(1), None),
        (text, bytes(2), None),
        (text, bytes(3), Some(CodecError::LengthAboveMaximum)),
        (text, number(1), Some(CodecError::TypeMismatch)),
        (direction(), number(1), None),
        (
            direction(),
            number(99),
            Some(CodecError::UnknownDiscriminant),
        ),
        (
            direction(),
            number(0x1_0001),
            Some(CodecError::IntegerOutOfRange),
        ),
    ] {
        assert_eq!(validate_value(kind, &value).err(), expected, "{kind:?}");
    }
}

#[test]
fn a_nested_structure_is_the_one_of_its_field() -> Result<(), CodecError> {
    let structure = FieldKind::Structure {
        schema: "FederationParameter",
    };
    let nickname = || object("FederationNickname", vec![opaque(b"alice")?]);
    let wrong = Err(CodecError::SchemaMismatch);
    let right = WireValue::Structure(parameter(b"a")?);
    assert_eq!(validate_value(structure, &right), Ok(()));
    let value = WireValue::Structure(nickname()?);
    assert_eq!(validate_value(structure, &value), wrong);

    let list = |values| validate_value(parameters(), &WireValue::Vector(values));
    assert_eq!(list(vec![]), Err(CodecError::LengthBelowMinimum));
    assert_eq!(list(vec![parameter(b"a")?]), Ok(()));
    assert_eq!(list(vec![parameter(b"a")?, parameter(b"b")?]), Ok(()));
    assert_eq!(list(vec![parameter(b"a")?, nickname()?]), wrong);
    let three = vec![parameter(b"a")?, parameter(b"b")?, parameter(b"c")?];
    assert_eq!(list(three), Err(CodecError::LengthAboveMaximum));
    Ok(())
}

#[test]
fn the_highest_byte_of_a_number_or_length_comes_first() -> Result<(), CodecError> {
    let number = WireValue::Unsigned;
    let two = || WireValue::Opaque(b"ab".to_vec());
    for (kind, value, expected) in [
        (FieldKind::Uint16, number(0x0102), &[1, 2][..]),
        (FieldKind::Uint32, number(0x0102_0304), &[1, 2, 3, 4]),
        (
            FieldKind::Uint64,
            number(0x0102_0304_0506_0708),
            &[1, 2, 3, 4, 5, 6, 7, 8],
        ),
        (direction(), number(1), &[0, 1]),
        (FieldKind::FixedOpaque { length: 2 }, two(), b"ab"),
        (text(LengthWidth::U8), two(), b"\x02ab"),
        (text(LengthWidth::U16), two(), b"\0\x02ab"),
        (text(LengthWidth::U24), two(), b"\0\0\x02ab"),
        (text(LengthWidth::U32), two(), b"\0\0\0\x02ab"),
        (
            parameters(),
            WireValue::Vector(vec![parameter(b"a")?]),
            b"\x01\0\x01a",
        ),
    ] {
        let mut encoded = Vec::new();
        encode_value(kind, &value, &mut encoded)?;
        assert_eq!(encoded, expected, "{kind:?}");
        assert_eq!(encoded_value_len(kind, &value)?, expected.len(), "{kind:?}");
        assert!(decode(kind, expected)? == value, "{kind:?}");
        for length in 0..expected.len() {
            let cut = expected.get(..length).unwrap_or_default();
            let error = decode(kind, cut).err();
            assert_eq!(error, Some(CodecError::UnexpectedEof), "{kind:?} {length}");
        }
    }
    Ok(())
}

#[test]
fn a_length_is_checked_before_memory_is_taken() {
    let short = Some(CodecError::LengthBelowMinimum);
    let long = Some(CodecError::LengthAboveMaximum);
    for kind in [text(LengthWidth::U8), parameters()] {
        let decode = |input| decode_value(kind, &mut Decoder { input }, &mut NOTHING.clone());
        assert_eq!(decode(&[0]).err(), short, "{kind:?}");
        assert_eq!(decode(&[3]).err(), long, "{kind:?}");
    }
}

#[test]
fn the_budget_counts_fields_elements_and_the_bytes_of_texts() -> Result<(), CodecError> {
    let count = |object: &SchemaObject, bytes, values| {
        let decode = |bytes, values| {
            let encoded = object.encode_canonical()?;
            let mut budget = DecodeBudget::new(bytes, values);
            let name = object.schema().name;
            SchemaObject::decode_exact(name, encoded.as_slice(), &mut budget)?;
            Ok(budget)
        };
        let refused = Err(CodecError::AllocationBudgetExceeded);
        assert_eq!(decode(bytes, values), Ok(NOTHING));
        assert_eq!(decode(bytes - 1, values), refused);
        assert_eq!(decode(bytes, values - 1), refused);
    };
    // Five fields and one element with one field.
    count(&reply(vec![parameter(b"#room")?], b"hello")?, 13, 7);

    // An actor as bytes in a field is decoded as well, with seven fields and 47 bytes of texts.
    let nickname = object("FederationNickname", vec![opaque(b"alice")?])?;
    let cloak = object(
        "FederationPublicCloak",
        vec![opaque(b"abcdefghij")?, opaque(b"abcdefghijklmnop")?],
    )?;
    let source = object(
        "FederationSourceView",
        vec![
            opaque(&[1; 16])?,
            WireValue::Structure(nickname),
            WireValue::Structure(cloak),
            opaque(b"")?,
        ],
    )?;
    let source = source.encode_canonical()?;
    let actor = vec![WireValue::Unsigned(1), opaque(source.as_slice())?];
    let actor = object("FederationActorView", actor)?;
    count(&actor, source.as_slice().len() + 47, 9);
    Ok(())
}

#[test]
fn an_object_has_at_most_262144_bytes() -> Result<(), CodecError> {
    /// The bytes of a result with an empty answer and without replies.
    const EMPTY_RESULT: usize = 153;
    /// The bytes of a reply without its texts.
    const EMPTY_REPLY: usize = 10;
    let result = |last: usize| {
        let mut replies = Vec::new();
        for length in [4_096; 63].into_iter().chain([last]) {
            replies.push(reply(Vec::new(), &vec![b'a'; length])?);
        }
        let sixteen = || opaque(&[0; 16]);
        object(
            "FederationResult",
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(&[0; 32])?,
                sixteen()?,
                sixteen()?,
                sixteen()?,
                WireValue::Unsigned(1),
                WireValue::Unsigned(0),
                sixteen()?,
                opaque(&[0; 32])?,
                WireValue::Unsigned(FederationResultKind::Answered.wire_value().into()),
                opaque(b"")?,
                WireValue::Vector(replies),
            ],
        )
    };
    let limit = object_limit()?;
    assert_eq!(limit, 262_144);
    let last = limit - EMPTY_RESULT - 64 * EMPTY_REPLY - 63 * 4_096;
    let largest = result(last)?.encode_canonical()?;
    assert_eq!(largest.as_slice().len(), limit);
    let mut budget = DecodeBudget::new(limit, 1_024);
    assert!(
        SchemaObject::decode_exact("FederationResult", largest.as_slice(), &mut budget).is_ok()
    );

    let too_large = Some(CodecError::LengthAboveMaximum);
    assert_eq!(result(last + 1).err(), too_large);
    let input = vec![0; limit + 1];
    let decoded = SchemaObject::decode_exact("result.answered", &input, &mut NOTHING.clone());
    assert_eq!(decoded.err(), too_large);
    Ok(())
}

#[test]
fn a_copy_is_equal() -> Result<(), CodecError> {
    let original = reply(vec![parameter(b"#room")?], b"hello")?;
    assert!(original.try_clone()? == original);
    assert!(reply(vec![parameter(b"#other")?], b"hello")? != original);
    Ok(())
}

#[test]
fn the_bytes_of_a_value_are_erased() {
    let mut value = WireValue::Opaque(b"secret".to_vec());
    value.erase();
    assert!(matches!(&value, WireValue::Opaque(bytes) if bytes.is_empty()));
}
