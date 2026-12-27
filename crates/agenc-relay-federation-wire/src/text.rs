//! The words of the lines between relays: hashes, numbers, parts of objects, and all commands.

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use agenc_relay_types::{BASE_FRAGMENT_BYTES, BASE_FRAGMENT_COUNT, BASE_OBJECT_BYTES};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

/// The only tag between relays. Its value is one part of an object.
pub const FEDERATION_FRAGMENT_TAG_NAME: &str = "agenc.ag/fed";
const FRAGMENT_VERSION: &str = "v1";

/// What is wrong with the words of a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederationTextError {
    /// A number, an ID or a hash is not written in the only way that is allowed.
    NonCanonical,
    /// There is no such command.
    UnknownCommandForm,
    /// The command has more or fewer parameters.
    WrongArity,
    /// The line has no part of an object and needs one, or the other way round.
    WrongTagPolicy,
    /// The value of the tag has other fields, or another version.
    InvalidFragment,
    /// There is no such part, or it does not have this length.
    FragmentRange,
}

impl fmt::Display for FederationTextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NonCanonical => "a number or an ID of a federation line is not canonical",
            Self::UnknownCommandForm => "federation command form is not registered",
            Self::WrongArity => "federation command form has the wrong arity",
            Self::WrongTagPolicy => "federation fragment-tag policy is violated",
            Self::InvalidFragment => "federation fragment grammar is invalid",
            Self::FragmentRange => "federation fragment fields are inconsistent",
        })
    }
}

impl Error for FederationTextError {}

/// A hash, or another value of 32 bytes.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FederationHash32([u8; 32]);

impl fmt::Debug for FederationHash32 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FederationHash32([redacted])")
    }
}

impl FederationHash32 {
    /// Reads the text that [`Self::to_text`] writes, and no other.
    pub fn parse(text: &str) -> Result<Self, FederationTextError> {
        parse_fixed(text).map(Self)
    }

    /// The hash with these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Its text in URL-safe base64 without padding.
    #[must_use]
    pub fn to_text(self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

const fn encoded_length(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// Reads a value of this many bytes. The decoder refuses bits at the end that mean nothing, so a
/// value has only one text.
pub(crate) fn parse_fixed<const SIZE: usize>(
    text: &str,
) -> Result<[u8; SIZE], FederationTextError> {
    let mut bytes = [0; SIZE];
    if text.len() != encoded_length(SIZE) || URL_SAFE_NO_PAD.decode_slice(text, &mut bytes).is_err()
    {
        return Err(FederationTextError::NonCanonical);
    }
    Ok(bytes)
}

/// Reads a decimal number without a sign and without zeros in front.
pub(crate) fn parse_number<T: FromStr>(text: &str) -> Result<T, FederationTextError> {
    let is_plain =
        text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    text.parse()
        .ok()
        .filter(|_| is_plain)
        .ok_or(FederationTextError::NonCanonical)
}

/// One part of an object. It can contain secrets, for example the key of a channel, so its memory is
/// erased.
pub struct FederationFragment {
    object_id: FederationHash32,
    part: u32,
    count: u32,
    total: u32,
    segment: Zeroizing<Vec<u8>>,
}

impl FederationFragment {
    /// Reads the value of the tag. All its numbers are checked before the segment takes memory.
    pub fn parse(value: &str) -> Result<Self, FederationTextError> {
        let mut fields = value.splitn(6, '.');
        let mut field = || fields.next().ok_or(FederationTextError::InvalidFragment);
        if field()? != FRAGMENT_VERSION {
            return Err(FederationTextError::InvalidFragment);
        }
        let object_id = FederationHash32::parse(field()?)?;
        let part = parse_number(field()?)?;
        let count = parse_number(field()?)?;
        let total = parse_number(field()?)?;
        let text = field()?;
        let length = segment_length(part, count, total)?;
        if text.len() != encoded_length(length) {
            return Err(FederationTextError::FragmentRange);
        }
        let mut segment = Zeroizing::new(vec![0; length]);
        URL_SAFE_NO_PAD
            .decode_slice(text, &mut segment)
            .map_err(|_| FederationTextError::NonCanonical)?;
        Ok(Self {
            object_id,
            part,
            count,
            total,
            segment,
        })
    }

    pub(crate) fn new(
        object_id: FederationHash32,
        part: u32,
        count: u32,
        total: u32,
        segment: &[u8],
    ) -> Result<Self, FederationTextError> {
        if segment.len() != segment_length(part, count, total)? {
            return Err(FederationTextError::FragmentRange);
        }
        Ok(Self {
            object_id,
            part,
            count,
            total,
            segment: Zeroizing::new(segment.to_vec()),
        })
    }

    /// The hash of the whole object.
    #[must_use]
    pub const fn object_id(&self) -> FederationHash32 {
        self.object_id
    }

    /// Which part this is. The first one is 0.
    #[must_use]
    pub const fn part(&self) -> u32 {
        self.part
    }

    /// How many parts the object has.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// How many bytes the object has.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.total
    }

    /// The bytes of this part.
    #[must_use]
    pub fn segment(&self) -> &[u8] {
        &self.segment
    }

    /// The value of the tag.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let numbers = format!("{}.{}.{}", self.part, self.count, self.total);
        let object_id = self.object_id.to_text();
        let segment = Zeroizing::new(URL_SAFE_NO_PAD.encode(&self.segment));
        // The text is written once and never moves, or a copy of it would stay in the memory.
        Zeroizing::new([FRAGMENT_VERSION, &object_id, &numbers, &segment].join("."))
    }
}

/// An object of the greatest length has as many parts as the protocol allows.
const _: () = assert!(BASE_OBJECT_BYTES.div_ceil(BASE_FRAGMENT_BYTES) == BASE_FRAGMENT_COUNT);

/// How many bytes a part has. All but the last one are full.
fn segment_length(part: u32, count: u32, total: u32) -> Result<usize, FederationTextError> {
    let (part, count, total) = (u64::from(part), u64::from(count), u64::from(total));
    if total > BASE_OBJECT_BYTES || count != total.div_ceil(BASE_FRAGMENT_BYTES) || part >= count {
        return Err(FederationTextError::FragmentRange);
    }
    Ok(BASE_FRAGMENT_BYTES.min(total - part * BASE_FRAGMENT_BYTES) as usize)
}

/// Whether a line carries a part of an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentTagPolicy {
    /// It always does.
    Required,
    /// It never does.
    Forbidden,
}

/// The form of a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FederationCommandDescriptor {
    /// Its name in the registry, such as `FSNAPSHOT_ENTRY`.
    pub form: &'static str,
    /// The command.
    pub command: &'static str,
    /// The first parameter, if it says what the command means.
    pub subcommand: Option<&'static str>,
    /// How many parameters follow.
    pub parameter_count: usize,
    /// Whether it carries a part of an object.
    pub fragment_tag: FragmentTagPolicy,
}

include!("generated_text_registry.rs");

/// Finds the form of a line, and checks that it has all its parameters and its part of an object.
pub(crate) fn command_form(
    command: &str,
    parameters: &[&str],
    has_fragment: bool,
) -> Result<&'static FederationCommandDescriptor, FederationTextError> {
    let first = parameters.first().copied();
    let form = FEDERATION_COMMAND_FORMS
        .iter()
        .find(|form| {
            form.command == command && (form.subcommand.is_none() || form.subcommand == first)
        })
        .ok_or(FederationTextError::UnknownCommandForm)?;
    if parameters.len() != form.parameter_count + usize::from(form.subcommand.is_some()) {
        return Err(FederationTextError::WrongArity);
    }
    if has_fragment != (form.fragment_tag == FragmentTagPolicy::Required) {
        return Err(FederationTextError::WrongTagPolicy);
    }
    Ok(form)
}

#[cfg(test)]
#[path = "tests/text.rs"]
mod tests;
