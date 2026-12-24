//! The structural DER walk shared by the certificate readers.
//!
//! Certificate validation itself happens in rustls-webpki during the TLS
//! handshake; these helpers only reach elements inside a certificate.

/// Largest certificate the readers accept; matches the TLS document ceiling
/// of the configuration loader.
pub(crate) const MAX_CERTIFICATE_BYTES: usize = 65_536;
/// The DER tag of a SEQUENCE.
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
const TAG_EXPLICIT_0: u8 = 0xA0;

/// Splits one DER element into its tag, contents, and the bytes after it.
pub(crate) fn read_tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) = bytes.split_first()?;
    let (&first, after_first) = after_tag.split_first()?;
    let (length, contents_start) = if first < 0x80 {
        (usize::from(first), after_first)
    } else {
        let length_bytes = usize::from(first & 0x7F);
        if length_bytes == 0 || length_bytes > 3 {
            return None;
        }
        let (encoded, rest) = after_first.split_at_checked(length_bytes)?;
        let length = encoded
            .iter()
            .fold(0_usize, |total, byte| (total << 8) | usize::from(*byte));
        (length, rest)
    };
    let (contents, rest) = contents_start.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// Returns the elements of `tbsCertificate` after its optional version.
pub(crate) fn tbs_after_version(certificate: &[u8]) -> Option<&[u8]> {
    if certificate.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    let (tag, body, _) = read_tlv(certificate)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = read_tlv(body)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    if tbs.first() == Some(&TAG_EXPLICIT_0) {
        return Some(read_tlv(tbs)?.2);
    }
    Some(tbs)
}
