//! The `[federation]` table and its `[[federation.peer]]` records.

use std::path::PathBuf;

use agenc_relay_types::{ServerId, ServerName};
use toml::Table;

use crate::bounds::{CONNECT_TIMEOUT_SECONDS, MAX_PEER_ENDPOINTS, MAX_PEER_RECORDS};
use crate::document::{
    boolean, check_keys, optional_boolean, optional_string, optional_unsigned, string,
    string_array, table_array,
};
use crate::error::{ConfigError, IssueSink, SchemaKey};
use crate::network::NodeRole;
use crate::paths::{PathResolver, index_u16, optional_path};
use crate::scalar::{PeerEndpoint, SocksEndpoint, base64url, closed_enum, server_name};

pub(crate) const FEDERATION_KEYS: &[&str] = &[
    "connect_timeout_seconds",
    "enabled",
    "peer",
    "signing_private_key_file",
    "tls_private_key_file",
    "tor_socks_endpoint",
];
pub(crate) const FEDERATION_PEER_KEYS: &[&str] = &[
    "enabled",
    "endpoints",
    "role",
    "server_id",
    "server_name",
    "signing_key_fingerprint",
    "tls_spki_sha256",
];

/// One static federation peer record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerConfig {
    /// Unique peer identity, never the local identity.
    pub server_id: ServerId,
    /// Unique exact server name.
    pub server_name: ServerName,
    /// The peer's role, the inverse of the local role.
    pub role: NodeRole,
    /// Dial endpoints: 1..8 on an edge's coordinator record, empty otherwise.
    pub endpoints: Vec<PeerEndpoint>,
    /// SHA-256 of the TLS key that the peer presents.
    pub tls_spki_sha256: [u8; 32],
    /// Fingerprint of the key with which the peer signs.
    pub signing_key_fingerprint: [u8; 32],
    /// Explicit enable flag.
    pub enabled: bool,
}

/// The validated `[federation]` table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationConfig {
    /// Whether federation is active; false is core-only.
    pub enabled: bool,
    /// File with the 64-byte key with which this node signs, required when enabled.
    pub signing_private_key_file: Option<PathBuf>,
    /// File with the 32-byte seed of the TLS key that this node presents to its peers, whether
    /// it listens or dials. Required when enabled.
    pub tls_private_key_file: Option<PathBuf>,
    /// Local Tor SOCKS proxy, required when any peer endpoint is an onion endpoint.
    pub tor_socks_endpoint: Option<SocksEndpoint>,
    /// Connect timeout, 1..30 seconds.
    pub connect_timeout_seconds: u64,
    /// Static peer records.
    pub peers: Vec<PeerConfig>,
}

const TABLE: &str = "federation";
const PEER_TABLE: &str = "federation.peer";

pub(crate) fn parse(
    table: &Table,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<FederationConfig> {
    let key = |field| SchemaKey::new(TABLE, field);
    sink.field(key(""), check_keys(table, FEDERATION_KEYS))?;
    let enabled = sink.field(
        key("enabled"),
        optional_boolean(table, "enabled").map(|value| value.unwrap_or(true)),
    );
    let signing_private_key_file = sink.field(
        key("signing_private_key_file"),
        optional_path(table, "signing_private_key_file", resolver),
    );
    let tls_private_key_file = sink.field(
        key("tls_private_key_file"),
        optional_path(table, "tls_private_key_file", resolver),
    );
    let tor_socks_endpoint = sink.field(
        key("tor_socks_endpoint"),
        optional_string(table, "tor_socks_endpoint")
            .and_then(|text| text.map(SocksEndpoint::parse).transpose()),
    );
    let connect_timeout_seconds = sink.field(
        key("connect_timeout_seconds"),
        optional_unsigned(table, "connect_timeout_seconds")
            .and_then(|value| CONNECT_TIMEOUT_SECONDS.resolve(value)),
    );
    let peers = parse_peers(table, sink);
    Some(FederationConfig {
        enabled: enabled?,
        signing_private_key_file: signing_private_key_file?,
        tls_private_key_file: tls_private_key_file?,
        tor_socks_endpoint: tor_socks_endpoint?,
        connect_timeout_seconds: connect_timeout_seconds?,
        peers: peers?,
    })
}

fn parse_peers(table: &Table, sink: &mut IssueSink) -> Option<Vec<PeerConfig>> {
    let rows = sink.field(
        SchemaKey::new(TABLE, "peer"),
        table_array(table, "peer", 0, MAX_PEER_RECORDS),
    )?;
    let mut peers = Vec::new();
    let mut complete = true;
    for (index, row) in rows.iter().enumerate() {
        match parse_peer(row, index_u16(index), sink) {
            Some(peer) => peers.push(peer),
            None => complete = false,
        }
    }
    complete.then_some(peers)
}

fn parse_peer(row: &Table, index: u16, sink: &mut IssueSink) -> Option<PeerConfig> {
    let key = |field| SchemaKey::indexed(PEER_TABLE, index, field);
    sink.field(key(""), check_keys(row, FEDERATION_PEER_KEYS))?;
    let server_id = sink.field(
        key("server_id"),
        string(row, "server_id")
            .and_then(|text| ServerId::parse(text).map_err(|_| ConfigError::InvalidValue)),
    );
    let server_name = sink.field(
        key("server_name"),
        string(row, "server_name").and_then(server_name),
    );
    let role = sink.field(
        key("role"),
        string(row, "role").and_then(|text| {
            closed_enum(
                text,
                &[
                    ("coordinator", NodeRole::Coordinator),
                    ("edge", NodeRole::Edge),
                ],
            )
        }),
    );
    let endpoints = sink.field(key("endpoints"), parse_endpoints(row));
    let tls_spki_sha256 = sink.field(
        key("tls_spki_sha256"),
        string(row, "tls_spki_sha256").and_then(base64url),
    );
    let signing_key_fingerprint = sink.field(
        key("signing_key_fingerprint"),
        string(row, "signing_key_fingerprint").and_then(base64url),
    );
    let enabled = sink.field(key("enabled"), boolean(row, "enabled"));
    Some(PeerConfig {
        server_id: server_id?,
        server_name: server_name?,
        role: role?,
        endpoints: endpoints?,
        tls_spki_sha256: tls_spki_sha256?,
        signing_key_fingerprint: signing_key_fingerprint?,
        enabled: enabled?,
    })
}

fn parse_endpoints(row: &Table) -> Result<Vec<PeerEndpoint>, ConfigError> {
    let texts = string_array(row, "endpoints", MAX_PEER_ENDPOINTS)?;
    let mut endpoints = Vec::new();
    endpoints
        .try_reserve_exact(texts.len())
        .map_err(|_| ConfigError::InvalidValue)?;
    for text in texts {
        let endpoint = PeerEndpoint::parse(text)?;
        if endpoints.contains(&endpoint) {
            return Err(ConfigError::InvalidValue);
        }
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}
