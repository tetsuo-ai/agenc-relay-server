//! The two encodings of this crate: base64url inside lines, plain fields inside signed contents.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::AdminError;

/// Encodes bytes in base64url without padding.
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes the one base64url form of exactly `N` bytes.
///
/// Padding, other alphabets and unused bits that are not zero are refused.
pub fn decode_fixed_base64url<const N: usize>(text: &[u8]) -> Result<[u8; N], AdminError> {
    let mut bytes = [0; N];
    match URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) {
        Ok(length) if length == N => Ok(bytes),
        _ => Err(AdminError::Line),
    }
}

/// Decodes the one base64url form of an audit record.
pub(crate) fn decode_base64url(text: &str) -> Result<Vec<u8>, AdminError> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| AdminError::Line)
}

/// How many characters so many bytes take in base64url.
pub(crate) const fn text_length(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// Takes the fields of a signed content one after the other.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> Result<[u8; N], AdminError> {
        let (head, rest) = self.0.split_first_chunk().ok_or(AdminError::Audit)?;
        self.0 = rest;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, AdminError> {
        self.bytes().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, AdminError> {
        self.bytes().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, AdminError> {
        self.bytes().map(u32::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, AdminError> {
        self.bytes().map(u64::from_be_bytes)
    }

    /// Everything that is left.
    pub(crate) const fn rest(self) -> &'a [u8] {
        self.0
    }

    /// Refuses bytes behind the last field.
    pub(crate) const fn finish(self) -> Result<(), AdminError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(AdminError::Audit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fixed_value_has_one_base64url_form() {
        let text = encode_base64url(&[7; 16]);
        assert_eq!(text.len(), text_length(16));
        assert_eq!(decode_fixed_base64url(text.as_bytes()), Ok([7; 16]));
        for refused in [
            "",
            "AAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAB",
            "AAAAAAAAAAAAAAAAAAAA==",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            "AAAAAAAAAAAAAAAAAAAA+A",
            "AAAAAAAAAAAAAAAAAAAA/A",
            "AAAAAAAAAAA AAAAAAAAAA",
        ] {
            assert_eq!(
                decode_fixed_base64url::<16>(refused.as_bytes()),
                Err(AdminError::Line),
                "{refused}"
            );
        }
        assert_eq!(decode_base64url("AAAA"), Ok(vec![0; 3]));
        assert_eq!(decode_base64url("AAAB="), Err(AdminError::Line));
    }

    #[test]
    fn lengths_match_the_encoder() {
        for length in 0..70 {
            assert_eq!(
                encode_base64url(&vec![0; length]).len(),
                text_length(length)
            );
        }
    }

    #[test]
    fn the_reader_never_reads_past_the_end() -> Result<(), AdminError> {
        let bytes = [1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 9];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u8()?, 1);
        assert_eq!(reader.u16()?, 2);
        assert_eq!(reader.u32()?, 3);
        assert_eq!(reader.u64()?, 4);
        assert_eq!(reader.bytes::<2>(), Err(AdminError::Audit));
        assert_eq!(Reader::new(&bytes).finish(), Err(AdminError::Audit));
        assert_eq!(reader.rest(), [9]);
        assert_eq!(Reader::new(&[]).finish(), Ok(()));
        Ok(())
    }
}
