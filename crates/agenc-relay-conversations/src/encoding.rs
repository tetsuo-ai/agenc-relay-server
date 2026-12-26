//! How the structures of this crate become bytes.
//!
//! Every structure has exactly one encoding: the TLS presentation language with the
//! variable-length vectors of RFC 9420. The structures derive it. The helpers of this module add
//! what a derive cannot know: how long a vector may be, that a text is UTF-8, and how to write the
//! types of other crates. A limit is checked before anything is read or allocated for it.

use std::error::Error;
use std::fmt;
use std::io::{Read, Write};

use agenc_relay_crypto::{
    PUBLIC_KEY_BYTES, PublicKey, SEALING_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SealingPublicKey,
    Signature,
};
use agenc_relay_types::{
    AccountId, AccountRandomId, DeviceId, NetworkId, RecoveryEpoch, ServerId, UserId,
};
use tls_codec::{Deserialize, Error as CodecError, Serialize, Size, VLByteSlice, vlen};

/// Why bytes are not a structure, or why a value has no encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodingError {
    /// The bytes are not the encoding of a valid value.
    Malformed,
    /// A text, a list or the whole structure is longer than permitted.
    Limit,
}

impl fmt::Display for EncodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "malformed encoding",
            Self::Limit => "a size or count limit is exceeded",
        })
    }
}

impl Error for EncodingError {}

impl From<CodecError> for EncodingError {
    fn from(error: CodecError) -> Self {
        match error {
            LIMIT => Self::Limit,
            _ => Self::Malformed,
        }
    }
}

/// How the helpers of this module report an exceeded limit. They report nothing else this way.
const LIMIT: CodecError = CodecError::InvalidVectorLength;
const MALFORMED: CodecError = CodecError::InvalidInput;

/// A structure that is sent or stored on its own.
pub trait Encoded: Serialize + Deserialize + Sized {
    /// Length that no encoding exceeds.
    const MAX_BYTES: usize;

    /// Writes the encoding.
    fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        let bytes = self.tls_serialize_detached()?;
        if bytes.len() > Self::MAX_BYTES {
            return Err(EncodingError::Limit);
        }
        Ok(bytes)
    }

    /// Reads an encoding, which has to be all of `bytes`.
    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(EncodingError::Limit);
        }
        Ok(Self::tls_deserialize_exact(bytes)?)
    }
}

/// Whether the keys of a list are sorted and each occurs once.
pub(crate) fn ascending<T, K: Ord>(list: &[T], key: impl Fn(&T) -> K) -> bool {
    list.is_sorted_by(|one, next| key(one) < key(next))
}

fn read_length<R: Read>(reader: &mut R) -> Result<usize, CodecError> {
    let (length, _) = vlen::read_length(reader).map_err(|_| MALFORMED)?;
    Ok(length)
}

fn check_count<const MIN: usize, const MAX: usize>(count: usize) -> Result<(), CodecError> {
    match count {
        count if count > MAX => Err(LIMIT),
        count if count < MIN => Err(MALFORMED),
        _ => Ok(()),
    }
}

/// `opaque value<V>` of `MIN` to `MAX` bytes.
pub(crate) struct Bytes<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Bytes<MIN, MAX> {
    pub(crate) fn tls_serialized_len(value: &[u8]) -> usize {
        VLByteSlice(value).tls_serialized_len()
    }

    pub(crate) fn tls_serialize<W: Write>(
        value: &[u8],
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        check_count::<MIN, MAX>(value.len())?;
        VLByteSlice(value).tls_serialize(writer)
    }

    pub(crate) fn tls_deserialize<R: Read>(reader: &mut R) -> Result<Vec<u8>, CodecError> {
        let length = read_length(reader)?;
        check_count::<MIN, MAX>(length)?;
        let mut value = vec![0; length];
        reader.read_exact(&mut value)?;
        Ok(value)
    }
}

/// UTF-8 text of `MIN` to `MAX` bytes, as `opaque value<V>`.
pub(crate) struct Text<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Text<MIN, MAX> {
    pub(crate) fn tls_serialized_len(value: &str) -> usize {
        Bytes::<MIN, MAX>::tls_serialized_len(value.as_bytes())
    }

    pub(crate) fn tls_serialize<W: Write>(
        value: &str,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        Bytes::<MIN, MAX>::tls_serialize(value.as_bytes(), writer)
    }

    pub(crate) fn tls_deserialize<T: From<String>, R: Read>(
        reader: &mut R,
    ) -> Result<T, CodecError> {
        String::from_utf8(Bytes::<MIN, MAX>::tls_deserialize(reader)?)
            .map(T::from)
            .map_err(|_| MALFORMED)
    }
}

/// Printable ASCII of `MIN` to `MAX` bytes, as `opaque value<V>`.
pub(crate) struct Ascii<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Ascii<MIN, MAX> {
    pub(crate) fn tls_serialized_len(value: &str) -> usize {
        Text::<MIN, MAX>::tls_serialized_len(value)
    }

    pub(crate) fn tls_serialize<W: Write>(
        value: &str,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        Self::check(value)?;
        Text::<MIN, MAX>::tls_serialize(value, writer)
    }

    pub(crate) fn tls_deserialize<R: Read>(reader: &mut R) -> Result<String, CodecError> {
        let value: String = Text::<MIN, MAX>::tls_deserialize(reader)?;
        Self::check(&value)?;
        Ok(value)
    }

    fn check(value: &str) -> Result<(), CodecError> {
        if value.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
            Ok(())
        } else {
            Err(MALFORMED)
        }
    }
}

/// `T value<V>` of `MIN` to `MAX` elements.
pub(crate) struct List<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> List<MIN, MAX> {
    pub(crate) fn tls_serialized_len<T: Size>(list: &[T]) -> usize {
        list.tls_serialized_len()
    }

    pub(crate) fn tls_serialize<T: Serialize + fmt::Debug, W: Write>(
        list: &[T],
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        check_count::<MIN, MAX>(list.len())?;
        list.tls_serialize(writer)
    }

    pub(crate) fn tls_deserialize<T: Deserialize, R: Read>(
        reader: &mut R,
    ) -> Result<Vec<T>, CodecError> {
        let length = u64::try_from(read_length(reader)?).map_err(|_| MALFORMED)?;
        let mut content = reader.take(length);
        let mut list = Vec::new();
        while content.limit() > 0 {
            check_count::<0, MAX>(list.len() + 1)?;
            list.push(T::tls_deserialize(&mut content)?);
        }
        check_count::<MIN, MAX>(list.len())?;
        Ok(list)
    }
}

/// An element of a list in which the order counts.
pub(crate) trait Follows {
    /// Whether the element may stand directly behind `previous`.
    fn follows(&self, previous: &Self) -> bool;
}

/// `T value<V>` of at most `MAX` elements, each of which [follows](Follows) the one before it.
pub(crate) struct OrderedList<const MAX: usize>;

impl<const MAX: usize> OrderedList<MAX> {
    pub(crate) fn tls_serialized_len<T: Size>(list: &[T]) -> usize {
        list.tls_serialized_len()
    }

    pub(crate) fn tls_serialize<T: Follows + Serialize + fmt::Debug, W: Write>(
        list: &[T],
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        check_count::<0, MAX>(list.len())?;
        Self::check(list)?;
        list.tls_serialize(writer)
    }

    pub(crate) fn tls_deserialize<T: Follows + Deserialize, R: Read>(
        reader: &mut R,
    ) -> Result<Vec<T>, CodecError> {
        let list = List::<0, MAX>::tls_deserialize(reader)?;
        Self::check(&list)?;
        Ok(list)
    }

    fn check<T: Follows>(list: &[T]) -> Result<(), CodecError> {
        let mut pairs = list.iter().zip(list.iter().skip(1));
        if pairs.all(|(previous, next)| next.follows(previous)) {
            Ok(())
        } else {
            Err(MALFORMED)
        }
    }
}

/// No or one value, as `T value<V>`.
pub(crate) mod at_most_one {
    use super::*;

    pub(crate) fn tls_serialized_len<T: Size>(value: &Option<T>) -> usize {
        List::<0, 1>::tls_serialized_len(value.as_slice())
    }

    pub(crate) fn tls_serialize<T: Serialize + fmt::Debug, W: Write>(
        value: &Option<T>,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        List::<0, 1>::tls_serialize(value.as_slice(), writer)
    }

    pub(crate) fn tls_deserialize<T: Deserialize, R: Read>(
        reader: &mut R,
    ) -> Result<Option<T>, CodecError> {
        Ok(List::<0, 1>::tls_deserialize(reader)?.pop())
    }
}

/// A `uint8` that is 0 or 1.
pub(crate) mod flag {
    use super::*;

    pub(crate) fn tls_serialized_len(_: &bool) -> usize {
        1
    }

    pub(crate) fn tls_serialize<W: Write>(
        value: &bool,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        u8::from(*value).tls_serialize(writer)
    }

    pub(crate) fn tls_deserialize<R: Read>(reader: &mut R) -> Result<bool, CodecError> {
        match u8::tls_deserialize(reader)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(MALFORMED),
        }
    }
}

/// The version field at the start of a structure: a number of `BYTES` bytes that is always 1.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Version<const BYTES: usize>;

impl<const BYTES: usize> Version<BYTES> {
    fn number() -> [u8; BYTES] {
        let mut number = [0; BYTES];
        if let Some(last) = number.last_mut() {
            *last = 1;
        }
        number
    }
}

impl<const BYTES: usize> Size for Version<BYTES> {
    fn tls_serialized_len(&self) -> usize {
        BYTES
    }
}

impl<const BYTES: usize> Serialize for Version<BYTES> {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, CodecError> {
        Self::number().tls_serialize(writer)
    }
}

impl<const BYTES: usize> Deserialize for Version<BYTES> {
    fn tls_deserialize<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        if <[u8; BYTES]>::tls_deserialize(reader)? == Self::number() {
            Ok(Self)
        } else {
            Err(MALFORMED)
        }
    }
}

/// A type of another crate that stands for a fixed number of bytes.
pub(crate) trait Opaque: Sized {
    /// An array of that length.
    type Bytes: Serialize + Deserialize + fmt::Debug;

    fn from_bytes(bytes: Self::Bytes) -> Option<Self>;
    fn to_bytes(&self) -> Self::Bytes;
}

macro_rules! opaque_identifiers {
    ($($name:ident: $bytes:literal),*) => {$(
        impl Opaque for $name {
            type Bytes = [u8; $bytes];

            fn from_bytes(bytes: Self::Bytes) -> Option<Self> {
                Some(Self::from_bytes(bytes))
            }

            fn to_bytes(&self) -> Self::Bytes {
                *self.as_bytes()
            }
        }
    )*};
}

opaque_identifiers!(NetworkId: 32, ServerId: 16, RecoveryEpoch: 16, UserId: 16, DeviceId: 16);

impl Opaque for AccountId {
    type Bytes = [u8; 16];

    fn from_bytes(bytes: Self::Bytes) -> Option<Self> {
        Some(AccountRandomId::from_bytes(bytes).to_account_id())
    }

    fn to_bytes(&self) -> Self::Bytes {
        *self.random().as_bytes()
    }
}

macro_rules! opaque_crypto {
    ($($name:ident: $bytes:ident),*) => {$(
        impl Opaque for $name {
            type Bytes = [u8; $bytes];

            fn from_bytes(bytes: Self::Bytes) -> Option<Self> {
                Self::from_slice(&bytes).ok()
            }

            fn to_bytes(&self) -> Self::Bytes {
                *self.as_bytes()
            }
        }
    )*};
}

opaque_crypto!(
    PublicKey: PUBLIC_KEY_BYTES,
    Signature: SIGNATURE_BYTES,
    SealingPublicKey: SEALING_PUBLIC_KEY_BYTES
);

/// One [`Opaque`] value.
pub(crate) mod opaque {
    use super::*;

    pub(crate) fn tls_serialized_len<T: Opaque>(_: &T) -> usize {
        size_of::<T::Bytes>()
    }

    pub(crate) fn tls_serialize<T: Opaque, W: Write>(
        value: &T,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        value.to_bytes().tls_serialize(writer)
    }

    pub(crate) fn tls_deserialize<T: Opaque, R: Read>(reader: &mut R) -> Result<T, CodecError> {
        T::from_bytes(Deserialize::tls_deserialize(reader)?).ok_or(MALFORMED)
    }
}

/// A list of `MIN` to `MAX` [`Opaque`] values.
pub(crate) struct OpaqueList<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> OpaqueList<MIN, MAX> {
    pub(crate) fn tls_serialized_len<T: Opaque>(list: &[T]) -> usize {
        Self::to_bytes(list).tls_serialized_len()
    }

    pub(crate) fn tls_serialize<T: Opaque, W: Write>(
        list: &[T],
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        List::<MIN, MAX>::tls_serialize(&Self::to_bytes(list), writer)
    }

    pub(crate) fn tls_deserialize<T: Opaque, R: Read>(
        reader: &mut R,
    ) -> Result<Vec<T>, CodecError> {
        List::<MIN, MAX>::tls_deserialize(reader)?
            .into_iter()
            .map(|bytes| T::from_bytes(bytes).ok_or(MALFORMED))
            .collect()
    }

    fn to_bytes<T: Opaque>(list: &[T]) -> Vec<T::Bytes> {
        list.iter().map(Opaque::to_bytes).collect()
    }
}
