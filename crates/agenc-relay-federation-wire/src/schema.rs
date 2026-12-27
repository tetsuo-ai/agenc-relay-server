//! How the structures of the registry are described.

/// How many bytes the length in front of a value takes: as few as the longest value needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthWidth {
    /// One byte.
    U8,
    /// Two bytes.
    U16,
    /// Three bytes.
    U24,
    /// Four bytes.
    U32,
}

impl LengthWidth {
    /// The number of bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U24 => 3,
            Self::U32 => 4,
        }
    }
}

/// The type of a field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldKind {
    /// A number of 16 bits.
    Uint16,
    /// A number of 32 bits.
    Uint32,
    /// A number of 64 bits.
    Uint64,
    /// Always the same number of bytes, without a length in front.
    FixedOpaque {
        /// How many bytes.
        length: usize,
    },
    /// Bytes with their length in front.
    VariableOpaque {
        /// The fewest bytes.
        minimum: usize,
        /// The most bytes.
        maximum: usize,
        /// How long the length in front is.
        width: LengthWidth,
    },
    /// A number of 16 bits that the registry has a name for.
    Enumeration {
        /// The name of the enumeration.
        registry: &'static str,
    },
    /// Another structure.
    Structure {
        /// Its name.
        schema: &'static str,
    },
    /// A list of structures with their number in front.
    Vector {
        /// The name of the structure.
        schema: &'static str,
        /// The fewest elements.
        minimum: usize,
        /// The most elements.
        maximum: usize,
        /// How long the length in front is.
        width: LengthWidth,
    },
}

/// A field of a structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FieldDescriptor {
    /// Its name in the registry.
    pub name: &'static str,
    /// Its type.
    pub kind: FieldKind,
}

/// A structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaDescriptor {
    /// Its name in the registry.
    pub name: &'static str,
    /// Its fields in the order in which they are encoded.
    pub fields: &'static [FieldDescriptor],
}

include!("generated_schema.rs");

/// The structure with this name in the registry.
#[must_use]
pub fn schema_by_name(name: &str) -> Option<&'static SchemaDescriptor> {
    SCHEMA_REGISTRY.iter().find(|schema| schema.name == name)
}
