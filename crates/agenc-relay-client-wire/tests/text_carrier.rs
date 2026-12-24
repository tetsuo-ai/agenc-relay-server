#![forbid(unsafe_code)]

//! Canonical text carriers: unpadded base64url tokens and decimals.

use std::error::Error;

use agenc_relay_client_wire::{CanonicalBase64Url, TextCarrierError, parse_u64_decimal};

#[test]
fn canonical_base64url_rejects_padding_alphabets_and_unused_bits() -> Result<(), Box<dyn Error>> {
    assert_eq!(CanonicalBase64Url::parse("AA", 1, 1)?.as_bytes(), &[0]);
    assert_eq!(CanonicalBase64Url::parse("", 0, 0)?.as_bytes(), b"");
    assert!(matches!(
        CanonicalBase64Url::parse("AA==", 1, 1),
        Err(TextCarrierError::TooLong | TextCarrierError::InvalidCharacter)
    ));
    for (token, minimum, maximum, expected) in [
        ("+/", 1, 2, TextCarrierError::InvalidCharacter),
        ("AB", 1, 1, TextCarrierError::NonCanonical),
        ("", 1, 1, TextCarrierError::Empty),
        ("", 2, 1, TextCarrierError::OutOfRange),
        ("A", 0, 3, TextCarrierError::NonCanonical),
        ("AA", 2, 3, TextCarrierError::WrongLength),
    ] {
        assert_eq!(
            CanonicalBase64Url::parse(token, minimum, maximum).err(),
            Some(expected),
            "{token:?}"
        );
    }
    Ok(())
}

#[test]
fn canonical_decimals_cover_zero_maximum_and_invalid_forms() -> Result<(), TextCarrierError> {
    assert_eq!(parse_u64_decimal("0")?, 0);
    assert_eq!(parse_u64_decimal("18446744073709551615")?, u64::MAX);
    for (token, expected) in [
        ("", TextCarrierError::Empty),
        ("00", TextCarrierError::NonCanonical),
        ("+1", TextCarrierError::InvalidCharacter),
        ("-1", TextCarrierError::InvalidCharacter),
        ("18446744073709551616", TextCarrierError::OutOfRange),
        ("123456789012345678901", TextCarrierError::TooLong),
    ] {
        assert_eq!(parse_u64_decimal(token), Err(expected), "{token:?}");
    }
    Ok(())
}

#[test]
fn carrier_errors_have_closed_context_free_messages() {
    let cases = [
        (TextCarrierError::Empty, "text carrier token is empty"),
        (
            TextCarrierError::TooLong,
            "text carrier token exceeds its bound",
        ),
        (
            TextCarrierError::InvalidCharacter,
            "text carrier token contains an invalid character",
        ),
        (
            TextCarrierError::NonCanonical,
            "text carrier token is not canonical",
        ),
        (
            TextCarrierError::WrongLength,
            "text carrier token has the wrong decoded length",
        ),
        (
            TextCarrierError::OutOfRange,
            "text carrier decimal is outside its range",
        ),
        (
            TextCarrierError::Overflow,
            "text carrier calculation overflowed",
        ),
        (
            TextCarrierError::AllocationFailed,
            "text carrier allocation failed",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}
