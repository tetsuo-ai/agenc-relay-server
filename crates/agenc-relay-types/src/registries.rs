//! The names and numbers of the protocols, made from the files in `protocol/`.

use std::error::Error;
use std::fmt;

/// A value of an enumeration between relays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnumEntry {
    /// Its name in the registry.
    pub name: &'static str,
    /// Its number on the wire.
    pub value: u16,
}

/// An enumeration between relays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnumDescriptor {
    /// Its name in the registry.
    pub name: &'static str,
    /// All its values.
    pub entries: &'static [EnumEntry],
}

/// A line of the registry that says in a text what belongs together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextDescriptor {
    /// Its name.
    pub name: &'static str,
    /// The text after the name.
    pub value: &'static str,
}

/// A value that no registry has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryValueError {
    /// No value of the enumeration has this number.
    UnknownDiscriminant,
    /// No code has this name.
    UnknownToken,
}

impl fmt::Display for RegistryValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDiscriminant => formatter.write_str("unknown registry discriminant"),
            Self::UnknownToken => formatter.write_str("unknown registry token"),
        }
    }
}

impl Error for RegistryValueError {}

include!("generated_registry.rs");
