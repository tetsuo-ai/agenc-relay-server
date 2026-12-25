#![forbid(unsafe_code)]

//! Direct tests for private codec guards that public schemas cannot bypass.

use super::*;
use crate::schema::SchemaDescriptor;

const MISSING_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "missing-test-schema",
    fields: &[],
};

fn schema(name: &str) -> &'static SchemaDescriptor {
    schema_by_name(name).unwrap_or(&MISSING_SCHEMA)
}

#[test]
fn primitive_validation_rejects_each_width_and_shape_mismatch() {
    let cases = [
        (FieldKind::Uint8, WireValue::Unsigned(256)),
        (FieldKind::Uint16, WireValue::Unsigned(65_536)),
        (FieldKind::Uint24, WireValue::Unsigned(0x0100_0000)),
        (
            FieldKind::Uint32,
            WireValue::Unsigned(u64::from(u32::MAX) + 1),
        ),
        (
            FieldKind::FixedOpaque { length: 2 },
            WireValue::Opaque(vec![0]),
        ),
    ];
    for (kind, value) in cases {
        assert_eq!(validate_value(kind, &value), Err(CodecError::TypeMismatch));
    }
    assert_eq!(
        validate_value(FieldKind::Uint64, &WireValue::Opaque(Vec::new())),
        Err(CodecError::TypeMismatch)
    );
    assert_eq!(
        validate_bounds(0, 1, 2),
        Err(CodecError::LengthBelowMinimum)
    );
    assert_eq!(
        validate_bounds(3, 1, 2),
        Err(CodecError::LengthAboveMaximum)
    );
    assert_eq!(validate_bounds(1, 1, 2), Ok(()));
}

#[test]
fn enum_nested_and_optional_fixed_guards_fail_closed() -> Result<(), CodecError> {
    assert_eq!(validate_enum("missing", 1), Err(CodecError::UnknownSchema));
    assert_eq!(
        validate_enum("ModeDirection", u64::from(u16::MAX) + 1),
        Err(CodecError::IntegerOutOfRange)
    );
    assert_eq!(
        validate_enum("ModeDirection", 99),
        Err(CodecError::UnknownDiscriminant)
    );

    let nested = SchemaObject::raw_for_test(schema("result.answered"), Vec::new());
    assert_eq!(
        validate_nested_schema("result.failed", &nested),
        Err(CodecError::SchemaMismatch)
    );

    assert_eq!(
        validate_optional_fixed_field("missing", "field", &WireValue::Opaque(Vec::new())),
        Err(CodecError::UnknownSchema)
    );
    assert_eq!(
        validate_optional_fixed_field(
            "FederationOrigin",
            "missing",
            &WireValue::Opaque(Vec::new())
        ),
        Err(CodecError::SchemaMismatch)
    );
    assert_eq!(
        validate_optional_fixed_field(
            "FederationOrigin",
            "session_id",
            &WireValue::Opaque(vec![0])
        ),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_optional_fixed_field(
            "FederationOrigin",
            "session_id",
            &WireValue::Opaque(Vec::new())
        ),
        Ok(())
    );
    assert_eq!(
        validate_optional_fixed_field(
            "FederationOrigin",
            "session_id",
            &WireValue::Opaque(vec![0; 16])
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn explicit_depth_limit_rejects_before_input_or_allocation() {
    let mut budget = DecodeBudget::new(0, 0);
    assert_eq!(
        new_schema_frame(
            schema("result.answered"),
            MAX_STATIC_SCHEMA_DEPTH + 1,
            SchemaCompletion::Root,
            &mut budget
        )
        .err(),
        Some(CodecError::SchemaDepth)
    );
    assert_eq!(budget.remaining_bytes(), 0);
    assert_eq!(budget.remaining_values(), 0);
}

#[test]
fn iterative_machines_reject_impossible_or_overdeep_states() -> Result<(), CodecError> {
    let empty_schema = schema("result.answered");
    let spare_frame = SchemaFrame {
        schema: empty_schema,
        fields: Vec::new(),
        next_field: 0,
        depth: 0,
        completion: SchemaCompletion::Structure,
    };
    let root_frame = SchemaFrame {
        schema: empty_schema,
        fields: Vec::new(),
        next_field: 0,
        depth: 0,
        completion: SchemaCompletion::Root,
    };
    assert_eq!(
        complete_schema_frame(root_frame, &[DecodeFrame::Schema(spare_frame)]).err(),
        Some(CodecError::Overflow)
    );

    assert_eq!(
        deliver_completed_value(
            &mut Vec::new(),
            CompletedValue::Wire(WireValue::Unsigned(0))
        ),
        Err(CodecError::Overflow)
    );
    let vector = VectorFrame {
        schema: empty_schema,
        values: Vec::new(),
        remaining: 0,
        element_depth: 0,
    };
    assert_eq!(
        deliver_completed_value(
            &mut vec![DecodeFrame::Vector(vector)],
            CompletedValue::Wire(WireValue::Unsigned(0))
        ),
        Err(CodecError::TypeMismatch)
    );

    let object = SchemaObject::raw_for_test(empty_schema, Vec::new());
    assert_eq!(
        push_object_for_walk(&mut Vec::new(), &object, MAX_STATIC_SCHEMA_DEPTH + 1),
        Err(CodecError::SchemaDepth)
    );

    let mut decoder = Decoder {
        input: &[],
        cursor: usize::MAX,
    };
    assert_eq!(decoder.read(1).err(), Some(CodecError::Overflow));
    Ok(())
}

#[test]
fn iterative_decode_rejects_unknown_schema_and_exhausted_value_budget() {
    let mut budget = DecodeBudget::new(0, 0);
    assert_eq!(
        decode_one_without_embedded("missing", &[], &mut budget, 0).err(),
        Some(CodecError::UnknownSchema)
    );
    assert_eq!(
        new_schema_frame(
            schema("FederationNickname"),
            0,
            SchemaCompletion::Root,
            &mut budget
        )
        .err(),
        Some(CodecError::AllocationBudgetExceeded)
    );
}

fn parameter(value: Vec<u8>) -> Result<SchemaObject, CodecError> {
    SchemaObject::new("FederationParameter", vec![WireValue::Opaque(value)])
}

/// A reply without a source or a trailing text.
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
fn decoded_nested_values_are_directly_owned_and_canonical() -> Result<(), CodecError> {
    let reply = reply(vec![parameter(b"#room".to_vec())?])?;
    let encoded_reply = reply.encode_canonical()?;
    let mut budget = DecodeBudget::new(4_096, 64);
    let decoded_reply =
        SchemaObject::decode_exact("FederationReply", encoded_reply.as_slice(), &mut budget)?;
    assert_eq!(
        decoded_reply.encode_canonical()?.as_slice(),
        encoded_reply.as_slice()
    );
    let Some(WireValue::Vector(parameters)) = decoded_reply.fields().get(2) else {
        return Err(CodecError::TypeMismatch);
    };
    assert_eq!(
        parameters.first().map(|parameter| parameter.schema().name),
        Some("FederationParameter")
    );

    let account_projection = SchemaObject::new(
        "FederationAccountProjection",
        vec![
            WireValue::Opaque(b"a_AAECAwQFBgcICQoLDA0ODw".to_vec()),
            WireValue::Unsigned(1),
            WireValue::Unsigned(1),
        ],
    )?;
    let account_event = SchemaObject::new(
        "event.account_state_changed",
        vec![WireValue::Structure(account_projection)],
    )?;
    let encoded_account_event = account_event.encode_canonical()?;
    let mut budget = DecodeBudget::new(4_096, 64);
    let decoded_account_event = SchemaObject::decode_exact(
        "event.account_state_changed",
        encoded_account_event.as_slice(),
        &mut budget,
    )?;
    assert_eq!(
        decoded_account_event.encode_canonical()?.as_slice(),
        encoded_account_event.as_slice()
    );
    let Some(WireValue::Structure(account)) = decoded_account_event.fields().first() else {
        return Err(CodecError::TypeMismatch);
    };
    assert_eq!(account.schema().name, "FederationAccountProjection");
    Ok(())
}

#[test]
fn secret_storage_zeroization_covers_complete_vector_capacity() -> Result<(), CodecError> {
    let mut opaque = Vec::with_capacity(8);
    opaque.extend_from_slice(b"secret");
    let mut value = WireValue::Opaque(opaque);
    value.zeroize_opaque_storage();
    let WireValue::Opaque(bytes) = &value else {
        return Err(CodecError::TypeMismatch);
    };
    assert_eq!(bytes.len(), 8);
    assert!(bytes.iter().all(|byte| *byte == 0));

    let mut encoded = Vec::with_capacity(8);
    encoded.extend_from_slice(b"secret");
    let mut canonical = CanonicalBytes { bytes: encoded };
    canonical.zeroize_storage();
    assert_eq!(canonical.bytes.len(), 8);
    assert!(canonical.bytes.iter().all(|byte| *byte == 0));
    Ok(())
}

#[test]
fn object_storage_capacity_is_bounded_and_exactly_accounted() -> Result<(), CodecError> {
    let mut value = Vec::with_capacity(8);
    value.extend_from_slice(b"#room");
    let parameter_backing = std::mem::size_of::<WireValue>() + 8;
    let room = parameter(value)?;
    assert_eq!(room.backing_capacity_bytes(), parameter_backing);

    let mut parameters = Vec::with_capacity(3);
    parameters.push(room);
    let reply_backing = 5 * std::mem::size_of::<WireValue>()
        + 3
        + 3 * std::mem::size_of::<SchemaObject>()
        + parameter_backing;
    assert_eq!(reply(parameters)?.backing_capacity_bytes(), reply_backing);

    let fields_with_spare_capacity = Vec::<WireValue>::with_capacity(1);
    assert_eq!(
        SchemaObject::new("result.answered", fields_with_spare_capacity).err(),
        Some(CodecError::LengthAboveMaximum)
    );

    let mut fixed_with_spare_capacity = Vec::with_capacity(17);
    fixed_with_spare_capacity.resize(16, 0);
    assert_eq!(
        SchemaObject::new(
            "FederationChannelId",
            vec![WireValue::Opaque(fixed_with_spare_capacity)]
        )
        .err(),
        Some(CodecError::LengthAboveMaximum)
    );

    let mut opaque_over_maximum = Vec::with_capacity(65);
    opaque_over_maximum.extend_from_slice(b"#x");
    assert_eq!(
        SchemaObject::new(
            "FederationChannelName",
            vec![WireValue::Opaque(opaque_over_maximum)]
        )
        .err(),
        Some(CodecError::LengthAboveMaximum)
    );

    let mut over_capacity = Vec::with_capacity(16);
    over_capacity.push(parameter(b"#x".to_vec())?);
    assert_eq!(
        reply(over_capacity).err(),
        Some(CodecError::LengthAboveMaximum)
    );
    Ok(())
}

#[test]
fn codec_errors_render_closed_messages() {
    let cases = [
        (CodecError::UnknownSchema, "unknown federation schema"),
        (CodecError::FieldCount, "federation field count mismatch"),
        (CodecError::TypeMismatch, "federation field type mismatch"),
        (CodecError::UnexpectedEof, "truncated federation object"),
        (
            CodecError::TrailingBytes,
            "trailing federation object bytes",
        ),
        (
            CodecError::LengthBelowMinimum,
            "federation vector is below its minimum",
        ),
        (
            CodecError::LengthAboveMaximum,
            "federation vector exceeds its maximum",
        ),
        (
            CodecError::IntegerOutOfRange,
            "federation integer is outside its wire width",
        ),
        (
            CodecError::UnknownDiscriminant,
            "unknown federation enum discriminant",
        ),
        (
            CodecError::AllocationBudgetExceeded,
            "federation decode allocation budget exhausted",
        ),
        (
            CodecError::Overflow,
            "federation codec calculation overflowed",
        ),
        (
            CodecError::AllocationFailed,
            "federation codec allocation failed",
        ),
        (
            CodecError::SchemaMismatch,
            "nested federation schema mismatch",
        ),
        (
            CodecError::SchemaDepth,
            "federation schema nesting limit exceeded",
        ),
        (
            CodecError::DuplicateValue,
            "duplicate canonical federation value",
        ),
        (
            CodecError::NonCanonicalOrder,
            "federation values are not canonically ordered",
        ),
        (
            CodecError::CrossReference,
            "federation field presence or cross-reference mismatch",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn decoded_and_measured_shape_guards_reject_extra_fields() -> Result<(), CodecError> {
    let empty_schema = schema("result.answered");
    let extra_field = [WireValue::Unsigned(0)];

    assert_eq!(
        validate_fields(empty_schema, &extra_field),
        Err(CodecError::FieldCount)
    );
    assert_eq!(
        validate_decoded_fields(empty_schema, &extra_field),
        Err(CodecError::FieldCount)
    );
    assert_eq!(
        measured_fields_len(empty_schema, &extra_field),
        Err(CodecError::FieldCount)
    );

    assert_eq!(
        validate_value(FieldKind::Uint8, &WireValue::Unsigned(u64::from(u8::MAX))),
        Ok(())
    );

    Ok(())
}

#[test]
fn decode_entry_points_reject_oversize_and_trailing_bytes() -> Result<(), CodecError> {
    let object_limit = base_object_limit()?;
    let oversized = vec![0_u8; object_limit + 1];
    let mut oversized_budget = DecodeBudget::new(object_limit * 2, 64);
    assert_eq!(
        decode_one_without_embedded("result.answered", &oversized, &mut oversized_budget, 0,).err(),
        Some(CodecError::LengthAboveMaximum)
    );

    let mut trailing_budget = DecodeBudget::new(64, 64);
    assert_eq!(
        decode_one_without_embedded("result.answered", &[0], &mut trailing_budget, 0,).err(),
        Some(CodecError::TrailingBytes)
    );

    Ok(())
}

#[test]
fn field_kind_decode_covers_missing_widths_and_nested_failures() -> Result<(), CodecError> {
    let primitive_cases: &[(FieldKind, &[u8], u64)] = &[
        (FieldKind::Uint8, &[0x7f], 0x7f),
        (FieldKind::Uint24, &[0x01, 0x02, 0x03], 0x01_02_03),
    ];
    for (kind, input, expected) in primitive_cases {
        let mut decoder = Decoder::new(input);
        let mut budget = DecodeBudget::new(0, 0);
        let DecodeStep::Value(WireValue::Unsigned(actual)) =
            begin_decode_value(*kind, &mut decoder, &mut budget, 0)?
        else {
            return Err(CodecError::TypeMismatch);
        };
        assert_eq!(actual, *expected);
    }
    for (kind, input) in [
        (FieldKind::Uint8, &[][..]),
        (FieldKind::Uint24, &[0_u8, 0][..]),
    ] {
        let mut decoder = Decoder::new(input);
        let mut budget = DecodeBudget::new(0, 0);
        assert_eq!(
            begin_decode_value(kind, &mut decoder, &mut budget, 0).err(),
            Some(CodecError::UnexpectedEof)
        );
    }

    let mut decoder = Decoder::new(&[]);
    let mut budget = DecodeBudget::new(0, 0);
    assert_eq!(
        begin_decode_value(
            FieldKind::Structure {
                schema: MISSING_SCHEMA.name,
            },
            &mut decoder,
            &mut budget,
            0,
        )
        .err(),
        Some(CodecError::UnknownSchema)
    );

    let mut decoder = Decoder::new(&[1]);
    let mut budget = DecodeBudget::new(0, 0);
    assert_eq!(
        begin_decode_value(
            FieldKind::Vector {
                schema: "result.answered",
                minimum: 1,
                maximum: 1,
                width: LengthWidth::U8,
            },
            &mut decoder,
            &mut budget,
            0,
        )
        .err(),
        Some(CodecError::AllocationBudgetExceeded)
    );

    let mut decoder = Decoder::new(&[0]);
    let mut budget = DecodeBudget::new(0, 0);
    assert_eq!(
        begin_decode_value(
            FieldKind::Vector {
                schema: MISSING_SCHEMA.name,
                minimum: 0,
                maximum: 0,
                width: LengthWidth::U8,
            },
            &mut decoder,
            &mut budget,
            0,
        )
        .err(),
        Some(CodecError::UnknownSchema)
    );

    assert!(allocate_vector_values(1)?.is_empty());
    Ok(())
}

#[test]
fn remaining_integer_widths_decode_and_reject_truncation() -> Result<(), CodecError> {
    let cases: &[(FieldKind, &[u8], u64, &[u8])] = &[
        (FieldKind::Uint16, &[0x01, 0x02], 0x01_02, &[0]),
        (
            FieldKind::Uint32,
            &[0x01, 0x02, 0x03, 0x04],
            0x01_02_03_04,
            &[0, 0, 0],
        ),
        (
            FieldKind::Uint64,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            0x01_02_03_04_05_06_07_08,
            &[0, 0, 0, 0, 0, 0, 0],
        ),
    ];
    for (kind, input, expected, truncated) in cases {
        let mut decoder = Decoder::new(input);
        let mut budget = DecodeBudget::new(0, 0);
        let DecodeStep::Value(WireValue::Unsigned(actual)) =
            begin_decode_value(*kind, &mut decoder, &mut budget, 0)?
        else {
            return Err(CodecError::TypeMismatch);
        };
        assert_eq!(actual, *expected);
        assert_decode_error(*kind, truncated, 0, 0, CodecError::UnexpectedEof);
    }
    Ok(())
}

#[test]
fn opaque_enum_and_projection_decode_propagate_each_failure_phase() {
    assert_decode_error(
        FieldKind::FixedOpaque { length: 1 },
        &[],
        1,
        0,
        CodecError::UnexpectedEof,
    );
    assert_decode_error(
        FieldKind::VariableOpaque {
            minimum: 0,
            maximum: 1,
            width: LengthWidth::U8,
        },
        &[],
        1,
        0,
        CodecError::UnexpectedEof,
    );
    assert_decode_error(
        FieldKind::VariableOpaque {
            minimum: 1,
            maximum: 1,
            width: LengthWidth::U8,
        },
        &[0],
        1,
        0,
        CodecError::LengthBelowMinimum,
    );
    assert_decode_error(
        FieldKind::VariableOpaque {
            minimum: 1,
            maximum: 1,
            width: LengthWidth::U8,
        },
        &[1],
        1,
        0,
        CodecError::UnexpectedEof,
    );
    assert_decode_error(
        FieldKind::Enumeration {
            registry: "ModeDirection",
        },
        &[0],
        0,
        0,
        CodecError::UnexpectedEof,
    );
    assert_decode_error(
        FieldKind::Enumeration {
            registry: "ModeDirection",
        },
        &[0, 99],
        0,
        0,
        CodecError::UnknownDiscriminant,
    );
}

fn assert_decode_error(
    kind: FieldKind,
    input: &[u8],
    byte_limit: usize,
    value_limit: usize,
    expected: CodecError,
) {
    let mut decoder = Decoder::new(input);
    let mut budget = DecodeBudget::new(byte_limit, value_limit);
    assert_eq!(
        begin_decode_value(kind, &mut decoder, &mut budget, 0).err(),
        Some(expected)
    );
}

#[test]
fn empty_vectors_complete_without_descending() -> Result<(), CodecError> {
    let mut decode_budget = DecodeBudget::new(0, 0);
    let mut decode_frames = Vec::new();
    let progress = process_vector_frame(
        VectorFrame {
            schema: schema("result.answered"),
            values: Vec::new(),
            remaining: 0,
            element_depth: 0,
        },
        &mut decode_budget,
        &mut decode_frames,
    )?;
    let DecodeProgress::Value(CompletedValue::Wire(WireValue::Vector(ref values))) = progress
    else {
        return Err(CodecError::TypeMismatch);
    };
    assert!(values.is_empty());
    assert!(decode_frames.is_empty());

    let empty_vector = WireValue::Vector(Vec::new());
    let mut walk_frames = Vec::new();
    push_nested_value_for_walk(&mut walk_frames, &empty_vector, 0)?;
    assert!(walk_frames.is_empty());

    Ok(())
}
