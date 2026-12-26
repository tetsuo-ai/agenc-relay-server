//! The `[network]` table.

use agenc_relay_client_support::endpoint::{DnsEndpoint, OnionEndpoint};
use agenc_relay_types::{NetworkId, ServerId};
use toml::Table;

use crate::bounds::{DISPLAY_NAME_BYTES, ENDPOINT_PORT};
use crate::document::{check_keys, optional_string, optional_unsigned, string};
use crate::error::{ConfigError, IssueSink, SchemaKey};
use crate::scalar::{ascii_identifier, base64url, closed_enum, dns_name, onion_address, port};

pub(crate) const NETWORK_KEYS: &[&str] = &[
    "coordinator_server_id",
    "display_name",
    "dns_name",
    "dns_port",
    "dns_tls_spki_sha256",
    "network_id",
    "onion_address",
    "onion_port",
    "onion_tls_spki_sha256",
    "role",
];

/// What a node is in its network.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum NodeRole {
    /// The one node that keeps the accounts and channels.
    Coordinator,
    /// A node that serves clients and gets everything else from the coordinator.
    Edge,
}

impl NodeRole {
    /// Returns the configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Edge => "edge",
        }
    }
}

/// The name of a network for people.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DisplayLabel(String);

impl DisplayLabel {
    /// Accepts 1 to 32 ASCII letters, digits, `.`, `_` and `-`.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        ascii_identifier(text, DISPLAY_NAME_BYTES.0, DISPLAY_NAME_BYTES.1)?;
        Ok(Self(text.to_owned()))
    }

    /// Borrows the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The table `[network]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkConfig {
    /// The identity of the network.
    pub network_id: NetworkId,
    /// The name of the network for clients.
    pub display_name: DisplayLabel,
    /// What this node is.
    pub role: NodeRole,
    /// The identity of the coordinator. On a coordinator it is that of this node.
    pub coordinator_server_id: ServerId,
    /// Where clients reach the relay by a DNS name. The port is 6697 unless configured.
    pub dns: Option<DnsEndpoint>,
    /// Where clients reach the relay through Tor. The port is 6697 unless configured.
    pub onion: Option<OnionEndpoint>,
}

impl NetworkConfig {
    /// Returns whether clients reach the relay through Tor only.
    #[must_use]
    pub const fn is_onion_only(&self) -> bool {
        self.dns.is_none() && self.onion.is_some()
    }
}

const TABLE: &str = "network";

pub(crate) fn parse(table: &Table, sink: &mut IssueSink) -> Option<NetworkConfig> {
    let key = |field| SchemaKey::new(TABLE, field);
    sink.field(key(""), check_keys(table, NETWORK_KEYS))?;
    let network_id = sink.field(key("network_id"), parse_network_id(table));
    let display_name = sink.field(
        key("display_name"),
        string(table, "display_name").and_then(DisplayLabel::parse),
    );
    let role = sink.field(key("role"), parse_role(table));
    let coordinator_server_id = sink.field(
        key("coordinator_server_id"),
        string(table, "coordinator_server_id")
            .and_then(|text| ServerId::parse(text).map_err(|_| ConfigError::InvalidValue)),
    );
    let dns = parse_dns(table, sink);
    let onion = parse_onion(table, sink);
    Some(NetworkConfig {
        network_id: network_id?,
        display_name: display_name?,
        role: role?,
        coordinator_server_id: coordinator_server_id?,
        dns: dns?,
        onion: onion?,
    })
}

fn parse_network_id(table: &Table) -> Result<NetworkId, ConfigError> {
    NetworkId::parse(string(table, "network_id")?).map_err(|_| ConfigError::InvalidValue)
}

fn parse_role(table: &Table) -> Result<NodeRole, ConfigError> {
    closed_enum(
        string(table, "role")?,
        &[
            ("coordinator", NodeRole::Coordinator),
            ("edge", NodeRole::Edge),
        ],
    )
}

/// The pin is optional: clients trust a certificate from an authority without it.
fn parse_dns(table: &Table, sink: &mut IssueSink) -> Option<Option<DnsEndpoint>> {
    let name = sink.field(
        SchemaKey::new(TABLE, "dns_name"),
        optional_string(table, "dns_name").and_then(|text| text.map(dns_name).transpose()),
    );
    let port = parse_port(table, "dns_port", sink);
    let pin = parse_pin(table, "dns_tls_spki_sha256", sink);
    match (name?, port?, pin?) {
        (Some(name), port, tls_spki_sha256) => Some(Some(DnsEndpoint {
            name,
            port,
            tls_spki_sha256,
        })),
        (None, _, None) if !table.contains_key("dns_port") => Some(None),
        (None, _, _) => missing("dns_name", sink),
    }
}

/// No authority vouches for an onion address, so the pin belongs to it.
fn parse_onion(table: &Table, sink: &mut IssueSink) -> Option<Option<OnionEndpoint>> {
    let address = sink.field(
        SchemaKey::new(TABLE, "onion_address"),
        optional_string(table, "onion_address")
            .and_then(|text| text.map(onion_address).transpose()),
    );
    let port = parse_port(table, "onion_port", sink);
    let pin = parse_pin(table, "onion_tls_spki_sha256", sink);
    match (address?, port?, pin?) {
        (Some(address), port, Some(tls_spki_sha256)) => Some(Some(OnionEndpoint {
            address,
            port,
            tls_spki_sha256,
        })),
        (Some(_), _, None) => missing("onion_tls_spki_sha256", sink),
        (None, _, None) if !table.contains_key("onion_port") => Some(None),
        (None, _, _) => missing("onion_address", sink),
    }
}

fn parse_port(table: &Table, field: &'static str, sink: &mut IssueSink) -> Option<u16> {
    sink.field(
        SchemaKey::new(TABLE, field),
        optional_unsigned(table, field)
            .and_then(|value| ENDPOINT_PORT.resolve(value))
            .and_then(port),
    )
}

fn parse_pin(table: &Table, field: &'static str, sink: &mut IssueSink) -> Option<Option<[u8; 32]>> {
    sink.field(
        SchemaKey::new(TABLE, field),
        optional_string(table, field).and_then(|text| text.map(base64url).transpose()),
    )
}

fn missing<T>(field: &'static str, sink: &mut IssueSink) -> Option<T> {
    sink.field(SchemaKey::new(TABLE, field), Err(ConfigError::MissingValue))
}
