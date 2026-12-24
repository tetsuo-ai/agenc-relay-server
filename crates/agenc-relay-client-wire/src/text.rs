//! Canonical text-carrier primitives shared by bounded client commands.

use std::error::Error;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::{Zeroize as _, Zeroizing};

/// Closed failures from canonical text-carrier validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextCarrierError {
    /// A required token was empty.
    Empty,
    /// A token exceeded its closed encoded or decoded bound.
    TooLong,
    /// A token used bytes outside its closed alphabet.
    InvalidCharacter,
    /// A valid value used a noncanonical representation.
    NonCanonical,
    /// A decoded token had the wrong fixed width.
    WrongLength,
    /// A canonical decimal exceeded its selected integer range.
    OutOfRange,
    /// A checked carrier calculation overflowed.
    Overflow,
    /// A bounded allocation failed.
    AllocationFailed,
}

impl fmt::Display for TextCarrierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "text carrier token is empty",
            Self::TooLong => "text carrier token exceeds its bound",
            Self::InvalidCharacter => "text carrier token contains an invalid character",
            Self::NonCanonical => "text carrier token is not canonical",
            Self::WrongLength => "text carrier token has the wrong decoded length",
            Self::OutOfRange => "text carrier decimal is outside its range",
            Self::Overflow => "text carrier calculation overflowed",
            Self::AllocationFailed => "text carrier allocation failed",
        };
        formatter.write_str(message)
    }
}

impl Error for TextCarrierError {}

/// Canonical unpadded URL-safe Base64 with explicit decoded bounds.
///
/// The decoded bytes are deliberately not printable through `Debug` or
/// `Display`.
pub struct CanonicalBase64Url {
    bytes: Vec<u8>,
}

impl CanonicalBase64Url {
    /// Parses after validating encoded length and alphabet, then proves exact
    /// decode/re-encode equality.
    pub fn parse(
        token: &str,
        minimum_decoded: usize,
        maximum_decoded: usize,
    ) -> Result<Self, TextCarrierError> {
        let expected_decoded_length =
            validate_base64_shape(token, minimum_decoded, maximum_decoded)?;
        let mut bytes = zeroed_buffer(expected_decoded_length)?;
        let decoded_length = URL_SAFE_NO_PAD
            .decode_slice(token.as_bytes(), &mut bytes)
            .map_err(|_| TextCarrierError::NonCanonical)?;
        if decoded_length != expected_decoded_length {
            return Err(TextCarrierError::NonCanonical);
        }

        let encoded_length = encoded_base64_length(bytes.len())?;
        let mut canonical = zeroed_buffer(encoded_length)?;
        let canonical_length = URL_SAFE_NO_PAD
            .encode_slice(&bytes, &mut canonical)
            .map_err(|_| TextCarrierError::Overflow)?;
        if canonical_length != token.len() || canonical.as_slice() != token.as_bytes() {
            return Err(TextCarrierError::NonCanonical);
        }
        Ok(Self {
            bytes: std::mem::take(&mut *bytes),
        })
    }

    /// Borrows the exact decoded bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn zeroed_buffer(length: usize) -> Result<Zeroizing<Vec<u8>>, TextCarrierError> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(length)
        .map_err(|_| TextCarrierError::AllocationFailed)?;
    buffer.resize(length, 0);
    Ok(buffer)
}

impl Drop for CanonicalBase64Url {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

fn validate_base64_shape(
    token: &str,
    minimum_decoded: usize,
    maximum_decoded: usize,
) -> Result<usize, TextCarrierError> {
    if minimum_decoded > maximum_decoded {
        return Err(TextCarrierError::OutOfRange);
    }
    if token.is_empty() && minimum_decoded != 0 {
        return Err(TextCarrierError::Empty);
    }
    let maximum_encoded = encoded_base64_length(maximum_decoded)?;
    if token.len() > maximum_encoded {
        return Err(TextCarrierError::TooLong);
    }
    if !token.bytes().all(is_base64url_character) {
        return Err(TextCarrierError::InvalidCharacter);
    }
    let complete = token
        .len()
        .checked_div(4)
        .and_then(|length| length.checked_mul(3))
        .ok_or(TextCarrierError::Overflow)?;
    let remainder = match token.len() % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        1 => return Err(TextCarrierError::NonCanonical),
        _ => return Err(TextCarrierError::Overflow),
    };
    let decoded_length = complete
        .checked_add(remainder)
        .ok_or(TextCarrierError::Overflow)?;
    validate_decoded_length(decoded_length, minimum_decoded, maximum_decoded)?;
    Ok(decoded_length)
}

fn encoded_base64_length(decoded: usize) -> Result<usize, TextCarrierError> {
    let complete = decoded
        .checked_div(3)
        .and_then(|value| value.checked_mul(4))
        .ok_or(TextCarrierError::Overflow)?;
    let remainder = match decoded % 3 {
        0 => 0,
        1 => 2,
        2 => 3,
        _ => return Err(TextCarrierError::Overflow),
    };
    complete
        .checked_add(remainder)
        .ok_or(TextCarrierError::Overflow)
}

fn validate_decoded_length(
    length: usize,
    minimum: usize,
    maximum: usize,
) -> Result<(), TextCarrierError> {
    if length < minimum {
        return Err(TextCarrierError::WrongLength);
    }
    if length > maximum {
        return Err(TextCarrierError::TooLong);
    }
    Ok(())
}

const fn is_base64url_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

/// Parses a canonical unsigned 64-bit decimal.
pub fn parse_u64_decimal(token: &str) -> Result<u64, TextCarrierError> {
    if token.is_empty() {
        return Err(TextCarrierError::Empty);
    }
    if token.len() > 20 {
        return Err(TextCarrierError::TooLong);
    }
    if token.len() > 1 && token.starts_with('0') {
        return Err(TextCarrierError::NonCanonical);
    }
    if !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(TextCarrierError::InvalidCharacter);
    }
    token
        .parse::<u64>()
        .map_err(|_| TextCarrierError::OutOfRange)
}
