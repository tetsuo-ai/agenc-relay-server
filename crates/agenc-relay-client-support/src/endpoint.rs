//! The public endpoints of a relay: where clients connect and which TLS key they find there.

use agenc_relay_types::{ServerName, validate_dns_name};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::ClientSupportError;

/// A lowercase DNS name.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct DnsName(String);

impl DnsName {
    /// Accepts names of at most 253 characters that have a dot.
    pub fn parse(text: &str) -> Result<Self, ClientSupportError> {
        validate_dns_name(text).map_err(|_| ClientSupportError::InvalidValue)?;
        Ok(Self(text.to_owned()))
    }

    /// Borrows the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&ServerName> for DnsName {
    fn from(name: &ServerName) -> Self {
        Self(name.as_str().to_owned())
    }
}

/// A version-3 onion address: 56 lowercase base32 characters and `.onion`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct OnionAddress(String);

const ONION_LABEL_BYTES: usize = 56;

impl OnionAddress {
    /// Accepts the lowercase form only.
    pub fn parse(text: &str) -> Result<Self, ClientSupportError> {
        let label = text
            .strip_suffix(".onion")
            .ok_or(ClientSupportError::InvalidValue)?;
        if label.len() != ONION_LABEL_BYTES
            || !label
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(ClientSupportError::InvalidValue);
        }
        Ok(Self(text.to_owned()))
    }

    /// Borrows the address including `.onion`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where clients reach the relay by a DNS name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsEndpoint {
    /// The name to connect to.
    pub name: DnsName,
    /// TCP port.
    pub port: u16,
    /// SHA-256 of the TLS key that the relay presents, as its certificate carries it
    /// (SubjectPublicKeyInfo).
    ///
    /// Without it clients rely on the certificate authorities of their system.
    pub tls_spki_sha256: Option<[u8; 32]>,
}

/// Where clients reach the relay through Tor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnionEndpoint {
    /// The address of the onion service.
    pub address: OnionAddress,
    /// Port of the onion service.
    pub port: u16,
    /// SHA-256 of the TLS key that the relay presents. No authority vouches for an onion address,
    /// so clients always need it.
    pub tls_spki_sha256: [u8; 32],
}

/// Reads `N` bytes from unpadded base64url. Every value has exactly one accepted text.
pub fn base64url<const N: usize>(text: &str) -> Result<[u8; N], ClientSupportError> {
    let mut bytes = [0_u8; N];
    match URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) {
        Ok(decoded) if decoded == N => Ok(bytes),
        _ => Err(ClientSupportError::InvalidValue),
    }
}

/// Writes bytes as unpadded base64url.
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads_back<const N: usize>() {
        let bytes = [0xa5_u8; N];
        let text = encode_base64url(&bytes);
        assert_eq!(base64url::<N>(&text), Ok(bytes));
        // One byte less or more, padding, another alphabet and stray characters.
        for wrong in [
            encode_base64url(&bytes[1..]),
            encode_base64url(&[&bytes[..], &[1]].concat()),
            format!("{text}="),
            format!("{text}\n"),
            format!(" {text}"),
            text.replacen('p', "+", 1),
            String::new(),
        ] {
            assert_eq!(
                base64url::<N>(&wrong),
                Err(ClientSupportError::InvalidValue),
                "{N} bytes from {wrong:?}"
            );
        }
    }

    #[test]
    fn base64url_reads_exactly_the_wanted_number_of_bytes() {
        reads_back::<16>();
        reads_back::<32>();
        reads_back::<{ agenc_relay_crypto::SEALING_PUBLIC_KEY_BYTES }>();
        reads_back::<{ agenc_relay_crypto::PUBLIC_KEY_BYTES }>();
    }

    #[test]
    fn base64url_refuses_a_second_text_for_the_same_bytes() {
        // The last character of 32 bytes carries two bits that must be zero.
        let text = encode_base64url(&[0; 32]);
        assert_eq!(text, "A".repeat(43));
        for last in ["B", "C", "D"] {
            let other = format!("{}{last}", "A".repeat(42));
            assert_eq!(
                base64url::<32>(&other),
                Err(ClientSupportError::InvalidValue),
                "{other}"
            );
        }
    }

    #[test]
    fn an_onion_address_is_56_lowercase_base32_characters() {
        let label = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
        let address = format!("{label}.onion");
        assert_eq!(
            OnionAddress::parse(&address).map(|parsed| parsed.as_str().to_owned()),
            Ok(address.clone())
        );
        for wrong in [
            label.to_owned(),
            format!("{}.onion", &label[1..]),
            format!("a{label}.onion"),
            address.to_uppercase(),
            address.replacen('a', "1", 1),
            address.replacen('a', "8", 1),
            format!("{address}."),
            format!("www.{address}"),
        ] {
            assert_eq!(
                OnionAddress::parse(&wrong),
                Err(ClientSupportError::InvalidValue),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_dns_name_is_lowercase() {
        assert_eq!(
            DnsName::parse("chat.example").map(|name| name.as_str().to_owned()),
            Ok("chat.example".to_owned())
        );
        for wrong in ["", "Chat.example", "chat.example:6697", "chat example"] {
            assert_eq!(
                DnsName::parse(wrong),
                Err(ClientSupportError::InvalidValue),
                "{wrong:?}"
            );
        }
    }
}
