//! The `[[listeners.endpoint]]` tables.

use std::net::SocketAddr;
use std::path::PathBuf;

use toml::Table;

use crate::bounds::{
    ALLOWED_UIDS, LISTENER_COUNT, LISTENER_NAME_BYTES, MAX_ALLOWED_GIDS, MAX_ALLOWED_ORIGINS,
};
use crate::document::{
    boolean, check_keys, optional_boolean, string, string_array, table_array, unsigned,
    unsigned_array,
};
use crate::error::{ConfigError, IssueSink, SchemaKey, ValidationStage};
use crate::paths::{PathResolver, index_u16, optional_path, path};
use crate::scalar::{
    HttpsOrigin, as_u32, ascii_identifier, closed_enum, socket_bind, unique_unsigned,
};

pub(crate) const LISTENERS_KEYS: &[&str] = &["endpoint"];
pub(crate) const LISTENER_KEYS: &[&str] = &[
    "allow_missing_origin",
    "allowed_gids",
    "allowed_origins",
    "allowed_uids",
    "bind",
    "enabled",
    "max_connections",
    "name",
    "purpose",
    "tls_certificate_file",
    "tls_private_key_file",
];

/// Who connects to a listener, and how.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum ListenerPurpose {
    /// Clients over TLS.
    ClientTls,
    /// Clients with WebSocket, such as browsers.
    ClientWss,
    /// Tor, which forwards the clients of an onion service to a Unix socket.
    ClientOnion,
    /// The edges of a network.
    Federation,
    /// Operators on this machine, through a Unix socket.
    AdminLocal,
    /// Operators on other machines, over TLS. Both sides know the TLS key of the other.
    AdminTls,
}

impl ListenerPurpose {
    /// All purposes.
    pub const ALL: [Self; 6] = [
        Self::ClientTls,
        Self::ClientWss,
        Self::ClientOnion,
        Self::Federation,
        Self::AdminLocal,
        Self::AdminTls,
    ];

    /// Returns the configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientTls => "client_tls",
            Self::ClientWss => "client_wss",
            Self::ClientOnion => "client_onion",
            Self::Federation => "federation",
            Self::AdminLocal => "admin_local",
            Self::AdminTls => "admin_tls",
        }
    }

    /// Whether clients connect here. They share the limit `client_connections`.
    #[must_use]
    pub const fn is_client(self) -> bool {
        matches!(self, Self::ClientTls | Self::ClientWss | Self::ClientOnion)
    }

    /// Returns whether the listener has TLS files of its own. The federation listener presents the
    /// TLS key of the node, and the local socket has no TLS.
    const fn has_tls_files(self) -> bool {
        self.is_client() || matches!(self, Self::AdminTls)
    }

    /// Returns whether the purpose binds a TCP socket rather than a Unix path.
    #[must_use]
    pub const fn uses_tcp(self) -> bool {
        matches!(
            self,
            Self::ClientTls | Self::ClientWss | Self::Federation | Self::AdminTls
        )
    }
}

/// The name of a listener.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct ListenerName(String);

impl ListenerName {
    /// Accepts 1 to 32 ASCII letters, digits, `.`, `_` and `-`.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        ascii_identifier(text, LISTENER_NAME_BYTES.0, LISTENER_NAME_BYTES.1)?;
        Ok(Self(text.to_owned()))
    }

    /// Borrows the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a relay listens.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ListenerBind {
    /// An address of this machine and a port.
    Socket(SocketAddr),
    /// The path of a Unix socket.
    Unix(PathBuf),
}

/// The files from which a listener gets its TLS identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsFiles {
    /// Certificate chain from an authority, PEM or DER. Without it the relay makes its own
    /// certificate from the private key.
    pub certificate_file: Option<PathBuf>,
    /// The private key: the authority's PEM or DER document that belongs to the certificate, or
    /// without a certificate a seed of 32 bytes.
    pub private_key_file: PathBuf,
}

/// Which web pages may connect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WssPolicy {
    /// The origins of the pages.
    pub allowed_origins: Vec<HttpsOrigin>,
    /// Whether a client may connect that names no origin. A browser always names one.
    pub allow_missing_origin: bool,
}

/// Which accounts of this machine may connect to the administration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalAdminPolicy {
    /// Their user IDs.
    pub allowed_uids: Vec<u32>,
    /// Or their group IDs.
    pub allowed_gids: Vec<u32>,
}

/// A `[[listeners.endpoint]]` table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerConfig {
    /// The name that the operator has chosen.
    pub name: ListenerName,
    /// Whether the relay opens it.
    pub enabled: bool,
    /// Who connects here.
    pub purpose: ListenerPurpose,
    /// Where the relay listens.
    pub bind: ListenerBind,
    /// Most connections at the same time.
    pub max_connections: u64,
    /// The TLS files, if it has any of its own.
    pub tls: Option<TlsFiles>,
    /// Which web pages may connect to a `client_wss` listener.
    pub wss: Option<WssPolicy>,
    /// Which accounts may connect to an `admin_local` listener.
    pub local_admin: Option<LocalAdminPolicy>,
}

impl ListenerConfig {
    /// Whether the relay makes the certificate of this listener itself, from the key in its file.
    pub(crate) fn makes_certificate(&self) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|files| files.certificate_file.is_none())
    }
}

const TABLE: &str = "listeners.endpoint";
/// Linux has no room for a longer name of a socket.
const MAX_SOCKET_PATH_BYTES: usize = 107;
const SOCKET_PATH_RULE: &str = "use a shorter path; the one of a socket has at most 107 bytes";

pub(crate) fn parse(
    table: &Table,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<Vec<ListenerConfig>> {
    sink.field(
        SchemaKey::new("listeners", ""),
        check_keys(table, LISTENERS_KEYS),
    )?;
    let rows = sink.field(
        SchemaKey::new("listeners", "endpoint"),
        table_array(table, "endpoint", LISTENER_COUNT.0, LISTENER_COUNT.1),
    )?;
    let mut listeners = Vec::new();
    let mut complete = true;
    for (index, row) in rows.iter().enumerate() {
        match parse_endpoint(row, index_u16(index), resolver, sink) {
            Some(listener) => listeners.push(listener),
            None => complete = false,
        }
    }
    complete.then_some(listeners)
}

fn parse_endpoint(
    row: &Table,
    index: u16,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<ListenerConfig> {
    let key = |field| SchemaKey::indexed(TABLE, index, field);
    sink.field(key(""), check_keys(row, LISTENER_KEYS))?;
    // The purpose decides which of the other keys belong to the row.
    let purpose = sink.field(key("purpose"), parse_purpose(row))?;
    refuse_unused_keys(row, purpose, index, sink);
    let name = sink.field(
        key("name"),
        string(row, "name").and_then(ListenerName::parse),
    );
    let enabled = sink.field(key("enabled"), boolean(row, "enabled"));
    let bind = sink.field(key("bind"), parse_bind(row, purpose, resolver));
    let max_connections = sink.field(key("max_connections"), parse_max_connections(row));
    let tls = if purpose.has_tls_files() {
        parse_tls(row, index, resolver, sink).map(Some)
    } else {
        Some(None)
    };
    let wss = match purpose {
        ListenerPurpose::ClientWss => parse_wss(row, index, sink).map(Some),
        _ => Some(None),
    };
    let local_admin = match purpose {
        ListenerPurpose::AdminLocal => sink
            .field(key("allowed_uids"), parse_local_admin(row))
            .map(Some),
        _ => Some(None),
    };
    Some(ListenerConfig {
        name: name?,
        enabled: enabled?,
        purpose,
        bind: bind?,
        max_connections: max_connections?,
        tls: tls?,
        wss: wss?,
        local_admin: local_admin?,
    })
}

/// A key that has no effect at this listener is a mistake, not something to skip.
fn refuse_unused_keys(row: &Table, purpose: ListenerPurpose, index: u16, sink: &mut IssueSink) {
    let mut refuse = |fields: [&'static str; 2], instruction: &'static str| {
        for field in fields {
            if row.contains_key(field) {
                sink.push(
                    ValidationStage::Scalars,
                    SchemaKey::indexed(TABLE, index, field),
                    ConfigError::Conflict(instruction),
                );
            }
        }
    };
    if !purpose.has_tls_files() {
        refuse(
            ["tls_certificate_file", "tls_private_key_file"],
            "remove this; federation uses federation.tls_private_key_file, admin_local has no TLS",
        );
    }
    if purpose != ListenerPurpose::ClientWss {
        refuse(
            ["allowed_origins", "allow_missing_origin"],
            "remove this; only a client_wss listener has it",
        );
    }
    if purpose != ListenerPurpose::AdminLocal {
        refuse(
            ["allowed_uids", "allowed_gids"],
            "remove this; only the admin_local listener has it",
        );
    }
}

fn parse_purpose(row: &Table) -> Result<ListenerPurpose, ConfigError> {
    closed_enum(
        string(row, "purpose")?,
        &ListenerPurpose::ALL.map(|purpose| (purpose.as_str(), purpose)),
    )
}

fn parse_max_connections(row: &Table) -> Result<u64, ConfigError> {
    match unsigned(row, "max_connections")? {
        0 => Err(ConfigError::InvalidValue),
        value => Ok(value),
    }
}

fn parse_bind(
    row: &Table,
    purpose: ListenerPurpose,
    resolver: &PathResolver,
) -> Result<ListenerBind, ConfigError> {
    if purpose.uses_tcp() {
        socket_bind(string(row, "bind")?).map(ListenerBind::Socket)
    } else {
        let path = path(row, "bind", resolver)?;
        if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
            return Err(ConfigError::Conflict(SOCKET_PATH_RULE));
        }
        Ok(ListenerBind::Unix(path))
    }
}

fn parse_tls(
    row: &Table,
    index: u16,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<TlsFiles> {
    let key = |field| SchemaKey::indexed(TABLE, index, field);
    let certificate_file = sink.field(
        key("tls_certificate_file"),
        optional_path(row, "tls_certificate_file", resolver),
    );
    let private_key_file = sink.field(
        key("tls_private_key_file"),
        path(row, "tls_private_key_file", resolver),
    );
    Some(TlsFiles {
        certificate_file: certificate_file?,
        private_key_file: private_key_file?,
    })
}

fn parse_wss(row: &Table, index: u16, sink: &mut IssueSink) -> Option<WssPolicy> {
    let key = |field| SchemaKey::indexed(TABLE, index, field);
    let allowed_origins = sink.field(key("allowed_origins"), parse_origins(row));
    let allow_missing_origin = sink.field(
        key("allow_missing_origin"),
        optional_boolean(row, "allow_missing_origin").map(Option::unwrap_or_default),
    );
    Some(WssPolicy {
        allowed_origins: allowed_origins?,
        allow_missing_origin: allow_missing_origin?,
    })
}

fn parse_origins(row: &Table) -> Result<Vec<HttpsOrigin>, ConfigError> {
    let mut origins = Vec::new();
    for text in string_array(row, "allowed_origins", MAX_ALLOWED_ORIGINS)? {
        let origin = HttpsOrigin::parse(text)?;
        if origins.contains(&origin) {
            return Err(ConfigError::InvalidValue);
        }
        origins.push(origin);
    }
    Ok(origins)
}

fn parse_local_admin(row: &Table) -> Result<LocalAdminPolicy, ConfigError> {
    let ids = |field, maximum| {
        let values = unsigned_array(row, field, maximum)?;
        unique_unsigned(&values)?;
        values
            .into_iter()
            .map(as_u32)
            .collect::<Result<Vec<_>, _>>()
    };
    let allowed_uids = ids("allowed_uids", ALLOWED_UIDS.1)?;
    if allowed_uids.len() < ALLOWED_UIDS.0 {
        return Err(ConfigError::MissingValue);
    }
    Ok(LocalAdminPolicy {
        allowed_uids,
        allowed_gids: ids("allowed_gids", MAX_ALLOWED_GIDS)?,
    })
}
