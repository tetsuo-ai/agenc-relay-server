//! Encodes and decodes the structures of the registry.
//!
//! An object is always complete and valid: it is checked when it is built or decoded, and never
//! changes afterwards. Whoever decodes sets how much memory the object may take.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{BASE_OBJECT_BYTES, ENUM_REGISTRY, PROFILE_VERSION};
use zeroize::{Zeroize as _, Zeroizing};

use crate::schema::{FieldKind, LengthWidth, SchemaDescriptor, schema_by_name};
use crate::semantics::{validate_embedded, validate_rules};

/// Why an object cannot be built or decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    /// The registry has no structure or enumeration with this name.
    UnknownSchema,
    /// The structure has another number of fields.
    FieldCount,
    /// The value is not of the type of its field.
    TypeMismatch,
    /// The bytes end before the object does.
    UnexpectedEof,
    /// There are more bytes behind the object.
    TrailingBytes,
    /// A list or text is shorter than its field allows.
    LengthBelowMinimum,
    /// A list or text is longer than its field allows, or an object is too large.
    LengthAboveMaximum,
    /// A number does not fit into its field.
    IntegerOutOfRange,
    /// The enumeration has no value with this number.
    UnknownDiscriminant,
    /// The object takes more memory than the caller allows.
    AllocationBudgetExceeded,
    /// A size cannot be calculated.
    Overflow,
    /// There is no memory.
    AllocationFailed,
    /// The object is another structure than the one that belongs here.
    SchemaMismatch,
    /// A value breaks a rule of the document, or does not fit the other fields.
    CrossReference,
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownSchema => "unknown federation schema",
            Self::FieldCount => "federation field count mismatch",
            Self::TypeMismatch => "federation field type mismatch",
            Self::UnexpectedEof => "truncated federation object",
            Self::TrailingBytes => "trailing federation object bytes",
            Self::LengthBelowMinimum => "federation vector is below its minimum",
            Self::LengthAboveMaximum => "federation vector exceeds its maximum",
            Self::IntegerOutOfRange => "federation integer is outside its wire width",
            Self::UnknownDiscriminant => "unknown federation enum discriminant",
            Self::AllocationBudgetExceeded => "federation decode allocation budget exhausted",
            Self::Overflow => "federation codec calculation overflowed",
            Self::AllocationFailed => "federation codec allocation failed",
            Self::SchemaMismatch => "nested federation schema mismatch",
            Self::CrossReference => "federation field presence or cross-reference mismatch",
        };
        formatter.write_str(message)
    }
}

impl Error for CodecError {}

/// How much memory the decoding of one object, with everything in it, may take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeBudget {
    remaining_bytes: usize,
    remaining_values: usize,
}

impl DecodeBudget {
    /// Allows this many bytes in texts, and this many fields and elements of lists.
    #[must_use]
    pub const fn new(byte_limit: usize, value_limit: usize) -> Self {
        Self {
            remaining_bytes: byte_limit,
            remaining_values: value_limit,
        }
    }

    pub(crate) fn claim_bytes(&mut self, amount: usize) -> Result<(), CodecError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(amount)
            .ok_or(CodecError::AllocationBudgetExceeded)?;
        Ok(())
    }

    fn claim_values(&mut self, amount: usize) -> Result<(), CodecError> {
        self.remaining_values = self
            .remaining_values
            .checked_sub(amount)
            .ok_or(CodecError::AllocationBudgetExceeded)?;
        Ok(())
    }
}

/// An encoded object. It can contain secrets, for example the key of a channel, so its memory is
/// erased, and it can be neither copied nor shown:
///
/// ```compile_fail
/// use agenc_relay_federation_wire::CanonicalBytes;
///
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<CanonicalBytes>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_federation_wire::CanonicalBytes;
///
/// fn requires_debug<T: core::fmt::Debug>() {}
/// requires_debug::<CanonicalBytes>();
/// ```
#[must_use]
pub struct CanonicalBytes(Zeroizing<Vec<u8>>);

impl CanonicalBytes {
    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// The value of a field. [`SchemaObject::new`] checks whether it fits the field.
#[derive(Eq, PartialEq)]
pub enum WireValue {
    /// A number, or a value of an enumeration.
    Unsigned(u64),
    /// Bytes.
    Opaque(Vec<u8>),
    /// Another structure.
    Structure(SchemaObject),
    /// A list of structures.
    Vector(Vec<SchemaObject>),
}

impl Drop for WireValue {
    fn drop(&mut self) {
        self.erase();
    }
}

impl WireValue {
    fn erase(&mut self) {
        if let Self::Opaque(bytes) = self {
            bytes.zeroize();
        }
    }

    /// A copy of the value, if there is memory for it.
    pub fn try_clone(&self) -> Result<Self, CodecError> {
        Ok(match self {
            Self::Unsigned(value) => Self::Unsigned(*value),
            Self::Opaque(bytes) => return opaque(bytes),
            Self::Structure(object) => Self::Structure(object.try_clone()?),
            Self::Vector(objects) => {
                let mut copies = empty_list(objects.len())?;
                for object in objects {
                    copies.push(object.try_clone()?);
                }
                Self::Vector(copies)
            }
        })
    }
}

/// A structure of the registry with valid fields.
#[derive(Eq, PartialEq)]
pub struct SchemaObject {
    pub(crate) schema: &'static SchemaDescriptor,
    pub(crate) fields: Vec<WireValue>,
}

impl SchemaObject {
    /// A copy of the object, if there is memory for it.
    pub fn try_clone(&self) -> Result<Self, CodecError> {
        let mut fields = empty_list(self.fields.len())?;
        for field in &self.fields {
            fields.push(field.try_clone()?);
        }
        Ok(Self {
            schema: self.schema,
            fields,
        })
    }

    /// Checks the fields, which stand in the order of the registry, and makes an object of them.
    pub fn new(schema_name: &str, fields: Vec<WireValue>) -> Result<Self, CodecError> {
        let object = Self {
            schema: schema_by_name(schema_name).ok_or(CodecError::UnknownSchema)?,
            fields,
        };
        validate_fields(&object)?;
        let limit = object_limit()?;
        if object.encoded_len()? > limit {
            return Err(CodecError::LengthAboveMaximum);
        }
        // More than the objects in its fields ever take.
        let mut budget = DecodeBudget::new(limit.saturating_mul(2), 1_000_000);
        validate_embedded(&object, &mut budget)?;
        Ok(object)
    }

    /// Decodes an object that takes up all of the bytes.
    pub fn decode_exact(
        schema_name: &str,
        input: &[u8],
        budget: &mut DecodeBudget,
    ) -> Result<Self, CodecError> {
        if input.len() > object_limit()? {
            return Err(CodecError::LengthAboveMaximum);
        }
        let mut decoder = Decoder { input };
        let object = decode_object(schema_name, &mut decoder, budget)?;
        if !decoder.input.is_empty() {
            return Err(CodecError::TrailingBytes);
        }
        Ok(object)
    }

    /// Which structure it is.
    #[must_use]
    pub const fn schema(&self) -> &'static SchemaDescriptor {
        self.schema
    }

    /// The fields in the order of the registry.
    #[must_use]
    pub fn fields(&self) -> &[WireValue] {
        &self.fields
    }

    /// How many bytes the encoded object has.
    pub fn encoded_len(&self) -> Result<usize, CodecError> {
        let mut total = 0_usize;
        for (descriptor, value) in self.schema.fields.iter().zip(&self.fields) {
            total = total
                .checked_add(encoded_value_len(descriptor.kind, value)?)
                .ok_or(CodecError::Overflow)?;
        }
        Ok(total)
    }
}

mod private {
    pub trait Sealed {}
}

/// Something that can be encoded, and in only one way.
pub trait CanonicalEncode: private::Sealed {
    /// The encoded object.
    fn encode_canonical(&self) -> Result<CanonicalBytes, CodecError>;
}

impl private::Sealed for SchemaObject {}

impl CanonicalEncode for SchemaObject {
    fn encode_canonical(&self) -> Result<CanonicalBytes, CodecError> {
        // With all of the room from the start, no copy of a secret is left behind in memory.
        let mut output = Zeroizing::new(empty_list(self.encoded_len()?)?);
        encode_object(self, &mut output)?;
        Ok(CanonicalBytes(output))
    }
}

/// A list with room for this many elements, if there is memory for them.
fn empty_list<T>(length: usize) -> Result<Vec<T>, CodecError> {
    let mut list = Vec::new();
    list.try_reserve_exact(length)
        .map_err(|_| CodecError::AllocationFailed)?;
    Ok(list)
}

/// Copies bytes into the value of a field.
pub fn opaque(bytes: &[u8]) -> Result<WireValue, CodecError> {
    let mut copy = empty_list(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(WireValue::Opaque(copy))
}

/// The most bytes of an object.
fn object_limit() -> Result<usize, CodecError> {
    usize::try_from(BASE_OBJECT_BYTES).map_err(|_| CodecError::Overflow)
}

/// Checks each field and how they go together. The structures in the fields are valid already.
fn validate_fields(object: &SchemaObject) -> Result<(), CodecError> {
    if object.fields.len() != object.schema.fields.len() {
        return Err(CodecError::FieldCount);
    }
    for (descriptor, value) in object.schema.fields.iter().zip(&object.fields) {
        validate_value(descriptor.kind, value)?;
        if descriptor.name == "profile_version" && *value != WireValue::Unsigned(PROFILE_VERSION) {
            return Err(CodecError::CrossReference);
        }
    }
    validate_rules(object)
}

fn validate_value(kind: FieldKind, value: &WireValue) -> Result<(), CodecError> {
    match (kind, value) {
        (FieldKind::Uint16, WireValue::Unsigned(value)) => validate_number(*value, u16::MAX.into()),
        (FieldKind::Uint32, WireValue::Unsigned(value)) => validate_number(*value, u32::MAX.into()),
        (FieldKind::Uint64, WireValue::Unsigned(_)) => Ok(()),
        (FieldKind::FixedOpaque { length }, WireValue::Opaque(bytes)) if bytes.len() == length => {
            Ok(())
        }
        (
            FieldKind::VariableOpaque {
                minimum, maximum, ..
            },
            WireValue::Opaque(bytes),
        ) => validate_bounds(bytes.len(), minimum, maximum),
        (FieldKind::Enumeration { registry }, WireValue::Unsigned(value)) => {
            validate_enum(registry, *value)
        }
        (FieldKind::Structure { schema }, WireValue::Structure(value)) => {
            validate_nested(schema, value)
        }
        (
            FieldKind::Vector {
                schema,
                minimum,
                maximum,
                ..
            },
            WireValue::Vector(values),
        ) => {
            validate_bounds(values.len(), minimum, maximum)?;
            for value in values {
                validate_nested(schema, value)?;
            }
            Ok(())
        }
        _ => Err(CodecError::TypeMismatch),
    }
}

fn validate_number(value: u64, maximum: u64) -> Result<(), CodecError> {
    if value > maximum {
        return Err(CodecError::IntegerOutOfRange);
    }
    Ok(())
}

fn validate_bounds(length: usize, minimum: usize, maximum: usize) -> Result<(), CodecError> {
    if length < minimum {
        return Err(CodecError::LengthBelowMinimum);
    }
    if length > maximum {
        return Err(CodecError::LengthAboveMaximum);
    }
    Ok(())
}

fn validate_enum(registry: &str, value: u64) -> Result<(), CodecError> {
    let descriptor = ENUM_REGISTRY
        .iter()
        .find(|descriptor| descriptor.name == registry)
        .ok_or(CodecError::UnknownSchema)?;
    let value = u16::try_from(value).map_err(|_| CodecError::IntegerOutOfRange)?;
    if descriptor.entries.iter().any(|entry| entry.value == value) {
        return Ok(());
    }
    Err(CodecError::UnknownDiscriminant)
}

fn validate_nested(expected: &str, value: &SchemaObject) -> Result<(), CodecError> {
    if value.schema.name == expected {
        return Ok(());
    }
    Err(CodecError::SchemaMismatch)
}

fn encoded_value_len(kind: FieldKind, value: &WireValue) -> Result<usize, CodecError> {
    match (kind, value) {
        (FieldKind::Uint16 | FieldKind::Enumeration { .. }, _) => Ok(2),
        (FieldKind::Uint32, _) => Ok(4),
        (FieldKind::Uint64, _) => Ok(8),
        (FieldKind::FixedOpaque { .. }, WireValue::Opaque(bytes)) => Ok(bytes.len()),
        (FieldKind::VariableOpaque { width, .. }, WireValue::Opaque(bytes)) => width
            .bytes()
            .checked_add(bytes.len())
            .ok_or(CodecError::Overflow),
        (FieldKind::Structure { .. }, WireValue::Structure(value)) => value.encoded_len(),
        (FieldKind::Vector { width, .. }, WireValue::Vector(values)) => {
            let mut total = width.bytes();
            for value in values {
                total = total
                    .checked_add(value.encoded_len()?)
                    .ok_or(CodecError::Overflow)?;
            }
            Ok(total)
        }
        _ => Err(CodecError::TypeMismatch),
    }
}

fn encode_object(object: &SchemaObject, output: &mut Vec<u8>) -> Result<(), CodecError> {
    for (descriptor, value) in object.schema.fields.iter().zip(&object.fields) {
        encode_value(descriptor.kind, value, output)?;
    }
    Ok(())
}

fn encode_value(
    kind: FieldKind,
    value: &WireValue,
    output: &mut Vec<u8>,
) -> Result<(), CodecError> {
    match (kind, value) {
        (FieldKind::Uint16 | FieldKind::Enumeration { .. }, WireValue::Unsigned(value)) => {
            encode_unsigned(*value, 2, output)
        }
        (FieldKind::Uint32, WireValue::Unsigned(value)) => encode_unsigned(*value, 4, output),
        (FieldKind::Uint64, WireValue::Unsigned(value)) => encode_unsigned(*value, 8, output),
        (FieldKind::FixedOpaque { .. }, WireValue::Opaque(bytes)) => {
            output.extend_from_slice(bytes);
            Ok(())
        }
        (FieldKind::VariableOpaque { width, .. }, WireValue::Opaque(bytes)) => {
            encode_length(width, bytes.len(), output)?;
            output.extend_from_slice(bytes);
            Ok(())
        }
        (FieldKind::Structure { .. }, WireValue::Structure(value)) => encode_object(value, output),
        (FieldKind::Vector { width, .. }, WireValue::Vector(values)) => {
            encode_length(width, values.len(), output)?;
            for value in values {
                encode_object(value, output)?;
            }
            Ok(())
        }
        _ => Err(CodecError::TypeMismatch),
    }
}

/// Writes the last bytes of the number, which fits into them.
fn encode_unsigned(value: u64, width: usize, output: &mut Vec<u8>) -> Result<(), CodecError> {
    let bytes = value.to_be_bytes();
    let first = bytes.len().checked_sub(width).ok_or(CodecError::Overflow)?;
    output.extend_from_slice(bytes.get(first..).ok_or(CodecError::Overflow)?);
    Ok(())
}

fn encode_length(
    width: LengthWidth,
    length: usize,
    output: &mut Vec<u8>,
) -> Result<(), CodecError> {
    let length = u64::try_from(length).map_err(|_| CodecError::Overflow)?;
    encode_unsigned(length, width.bytes(), output)
}

/// The bytes that are still to be decoded.
struct Decoder<'a> {
    input: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn read(&mut self, length: usize) -> Result<&'a [u8], CodecError> {
        let (bytes, rest) = self
            .input
            .split_at_checked(length)
            .ok_or(CodecError::UnexpectedEof)?;
        self.input = rest;
        Ok(bytes)
    }

    fn read_unsigned(&mut self, width: usize) -> Result<u64, CodecError> {
        let bytes = self.read(width)?;
        Ok(bytes
            .iter()
            .fold(0, |value, byte| value << 8 | u64::from(*byte)))
    }

    fn read_length(&mut self, width: LengthWidth) -> Result<usize, CodecError> {
        usize::try_from(self.read_unsigned(width.bytes())?).map_err(|_| CodecError::Overflow)
    }
}

/// Decodes and checks a structure with everything in it. No structure of the registry contains
/// itself, so this goes only a few levels down.
fn decode_object(
    schema_name: &str,
    decoder: &mut Decoder<'_>,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    let schema = schema_by_name(schema_name).ok_or(CodecError::UnknownSchema)?;
    budget.claim_values(schema.fields.len())?;
    let mut fields = empty_list(schema.fields.len())?;
    for descriptor in schema.fields {
        fields.push(decode_value(descriptor.kind, decoder, budget)?);
    }
    let object = SchemaObject { schema, fields };
    validate_fields(&object)?;
    validate_embedded(&object, budget)?;
    Ok(object)
}

fn decode_value(
    kind: FieldKind,
    decoder: &mut Decoder<'_>,
    budget: &mut DecodeBudget,
) -> Result<WireValue, CodecError> {
    Ok(match kind {
        FieldKind::Uint16 | FieldKind::Enumeration { .. } => {
            WireValue::Unsigned(decoder.read_unsigned(2)?)
        }
        FieldKind::Uint32 => WireValue::Unsigned(decoder.read_unsigned(4)?),
        FieldKind::Uint64 => WireValue::Unsigned(decoder.read_unsigned(8)?),
        FieldKind::FixedOpaque { length } => decode_opaque(length, decoder, budget)?,
        FieldKind::VariableOpaque {
            minimum,
            maximum,
            width,
        } => {
            let length = decoder.read_length(width)?;
            validate_bounds(length, minimum, maximum)?;
            decode_opaque(length, decoder, budget)?
        }
        FieldKind::Structure { schema } => {
            WireValue::Structure(decode_object(schema, decoder, budget)?)
        }
        FieldKind::Vector {
            schema,
            minimum,
            maximum,
            width,
        } => {
            let count = decoder.read_length(width)?;
            validate_bounds(count, minimum, maximum)?;
            budget.claim_values(count)?;
            let mut values = empty_list(count)?;
            for _ in 0..count {
                values.push(decode_object(schema, decoder, budget)?);
            }
            WireValue::Vector(values)
        }
    })
}

fn decode_opaque(
    length: usize,
    decoder: &mut Decoder<'_>,
    budget: &mut DecodeBudget,
) -> Result<WireValue, CodecError> {
    let bytes = decoder.read(length)?;
    budget.claim_bytes(length)?;
    opaque(bytes)
}

#[cfg(test)]
#[path = "tests/codec.rs"]
mod tests;
