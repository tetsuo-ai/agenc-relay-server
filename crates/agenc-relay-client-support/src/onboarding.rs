//! The relay descriptor: the file that an operator hands to users.
//!
//! ```text
//! AGENC-CHAT-CONNECT/1
//! network-id=<43 characters>
//! server-name=chat.example
//! dns-endpoint=chat.example:6697
//! dns-tls-spki-sha256=<43 characters>
//! onion-endpoint=<56 characters>.onion:6697
//! onion-tls-spki-sha256=<43 characters>
//! account-service-public-key=<1,622 characters>
//! ```
//!
//! The order is fixed and a line feed ends every line. The two onion lines come together or not at
//! all. The DNS lines may be missing, or only the second of them. At least one endpoint is there.
//! Binary values are unpadded base64url. Two descriptors with the same content have the same text.

use std::iter::Peekable;
use std::str::Split;

use agenc_relay_crypto::{SEALING_PUBLIC_KEY_BYTES, SealingPublicKey};
use agenc_relay_types::{NetworkId, ServerName};

use crate::ClientSupportError;
use crate::endpoint::{
    DnsEndpoint, DnsName, OnionAddress, OnionEndpoint, base64url, encode_base64url,
};

/// Longest descriptor that is read.
pub const MAX_ONBOARDING_DESCRIPTOR_BYTES: usize = 4_096;

const FIRST_LINE: &str = "AGENC-CHAT-CONNECT/1";
const NETWORK_ID: &str = "network-id";
const SERVER_NAME: &str = "server-name";
const DNS_ENDPOINT: &str = "dns-endpoint";
const DNS_PIN: &str = "dns-tls-spki-sha256";
const ONION_ENDPOINT: &str = "onion-endpoint";
const ONION_PIN: &str = "onion-tls-spki-sha256";
const ACCOUNT_SERVICE_KEY: &str = "account-service-public-key";

/// Everything a client has to know to reach a relay and to recognise it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnboardingDescriptor {
    /// The network. It never changes.
    pub network_id: NetworkId,
    /// The name of the relay, for people. Its lines begin with it.
    pub server_name: ServerName,
    /// The endpoint with a DNS name.
    pub dns: Option<DnsEndpoint>,
    /// The onion endpoint.
    pub onion: Option<OnionEndpoint>,
    /// Clients seal their account messages to this key. Only the account service of the network
    /// opens them, whichever relay carries them.
    pub account_service_public_key: SealingPublicKey,
}

impl OnboardingDescriptor {
    /// Reads a descriptor. Every line has to be at its place and in its one form.
    pub fn parse(text: &str) -> Result<Self, ClientSupportError> {
        if text.len() > MAX_ONBOARDING_DESCRIPTOR_BYTES {
            return Err(ClientSupportError::InvalidDocument);
        }
        let mut lines = text
            .strip_suffix('\n')
            .ok_or(ClientSupportError::InvalidDocument)?
            .split('\n')
            .peekable();
        if lines.next() != Some(FIRST_LINE) {
            return Err(ClientSupportError::InvalidDocument);
        }
        let network_id = NetworkId::parse(required(&mut lines, NETWORK_ID)?)
            .map_err(|_| ClientSupportError::InvalidValue)?;
        let server_name = ServerName::parse(required(&mut lines, SERVER_NAME)?)
            .map_err(|_| ClientSupportError::InvalidValue)?;
        let dns = match optional(&mut lines, DNS_ENDPOINT) {
            Some(value) => {
                let (name, port) = parse_endpoint(value)?;
                Some(DnsEndpoint {
                    name: DnsName::parse(name)?,
                    port,
                    tls_spki_sha256: optional(&mut lines, DNS_PIN).map(base64url).transpose()?,
                })
            }
            None => None,
        };
        let onion = match optional(&mut lines, ONION_ENDPOINT) {
            Some(value) => {
                let (address, port) = parse_endpoint(value)?;
                Some(OnionEndpoint {
                    address: OnionAddress::parse(address)?,
                    port,
                    tls_spki_sha256: base64url(required(&mut lines, ONION_PIN)?)?,
                })
            }
            None => None,
        };
        if dns.is_none() && onion.is_none() {
            return Err(ClientSupportError::MissingValue);
        }
        let key =
            base64url::<SEALING_PUBLIC_KEY_BYTES>(required(&mut lines, ACCOUNT_SERVICE_KEY)?)?;
        let account_service_public_key =
            SealingPublicKey::from_slice(&key).map_err(|_| ClientSupportError::InvalidValue)?;
        if lines.next().is_some() {
            return Err(ClientSupportError::InvalidDocument);
        }
        Ok(Self {
            network_id,
            server_name,
            dns,
            onion,
            account_service_public_key,
        })
    }

    /// Writes the text that [`OnboardingDescriptor::parse`] reads back as the same descriptor.
    ///
    /// Fails if there is no endpoint or if a port is 0.
    pub fn render(&self) -> Result<String, ClientSupportError> {
        if self.dns.is_none() && self.onion.is_none() {
            return Err(ClientSupportError::MissingValue);
        }
        let mut text = format!("{FIRST_LINE}\n");
        let mut line = |key: &str, value: &str| {
            for part in [key, "=", value, "\n"] {
                text.push_str(part);
            }
        };
        line(NETWORK_ID, &self.network_id.to_base64url());
        line(SERVER_NAME, self.server_name.as_str());
        if let Some(dns) = &self.dns {
            line(DNS_ENDPOINT, &render_endpoint(dns.name.as_str(), dns.port)?);
            if let Some(pin) = &dns.tls_spki_sha256 {
                line(DNS_PIN, &encode_base64url(pin));
            }
        }
        if let Some(onion) = &self.onion {
            line(
                ONION_ENDPOINT,
                &render_endpoint(onion.address.as_str(), onion.port)?,
            );
            line(ONION_PIN, &encode_base64url(&onion.tls_spki_sha256));
        }
        line(
            ACCOUNT_SERVICE_KEY,
            &encode_base64url(self.account_service_public_key.as_bytes()),
        );
        Ok(text)
    }
}

/// Takes the value of the next line if that line has this key.
fn optional<'a>(lines: &mut Peekable<Split<'a, char>>, key: &str) -> Option<&'a str> {
    let value = lines.peek()?.strip_prefix(key)?.strip_prefix('=')?;
    let _taken = lines.next();
    Some(value)
}

/// Takes the value of the next line, which must have this key.
fn required<'a>(
    lines: &mut Peekable<Split<'a, char>>,
    key: &str,
) -> Result<&'a str, ClientSupportError> {
    optional(lines, key).ok_or(ClientSupportError::MissingValue)
}

fn parse_endpoint(text: &str) -> Result<(&str, u16), ClientSupportError> {
    let (host, digits) = text
        .rsplit_once(':')
        .ok_or(ClientSupportError::InvalidValue)?;
    match digits.parse::<u16>() {
        // The second condition refuses "+6697" and "06697".
        Ok(port) if port != 0 && port.to_string() == digits => Ok((host, port)),
        _ => Err(ClientSupportError::InvalidValue),
    }
}

fn render_endpoint(host: &str, port: u16) -> Result<String, ClientSupportError> {
    if port == 0 {
        return Err(ClientSupportError::InvalidValue);
    }
    Ok(format!("{host}:{port}"))
}
