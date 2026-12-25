//! The commented configuration document that `arcd init` writes.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use agenc_relay_client_support::endpoint::{DnsName, encode_base64url};
use agenc_relay_crypto::SealingPublicKey;
use agenc_relay_types::{AdminPermission, NetworkId, OperatorId, ServerId, ServerName};

use crate::config::{Config, ValidationDepth};
use crate::error::{ConfigError, ConfigReport};
use crate::limits::LIMIT_ROWS;
use crate::network::{DisplayLabel, NodeRole};
use crate::paths::PathResolver;

/// How clients reach a new relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum InitProfile {
    /// Directly, by a DNS name.
    Public,
    /// Through Tor only.
    Onion,
    /// Both ways.
    Dual,
}

impl InitProfile {
    /// Parses the command-line spelling.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        match text {
            "public" => Ok(Self::Public),
            "onion" => Ok(Self::Onion),
            "dual" => Ok(Self::Dual),
            _ => Err(ConfigError::InvalidValue),
        }
    }

    /// Returns whether the relay has a listener with a DNS name.
    #[must_use]
    pub const fn has_public(self) -> bool {
        matches!(self, Self::Public | Self::Dual)
    }

    /// Returns whether the relay has an onion listener.
    #[must_use]
    pub const fn has_onion(self) -> bool {
        matches!(self, Self::Onion | Self::Dual)
    }
}

/// The first operator of a new relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorTemplate {
    /// User ID with which the operator connects to the local admin socket.
    pub local_uid: u32,
    /// Fresh operator identity.
    pub operator_id: OperatorId,
    /// Fingerprint of the operator's signing key.
    pub signing_key_fingerprint: [u8; 32],
}

/// The listener for clients that connect by a DNS name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicListener {
    /// The name.
    pub dns_name: DnsName,
    /// The address and port of this machine at which the relay listens. Clients are told the same
    /// port.
    pub bind: SocketAddr,
    /// SHA-256 of the TLS key whose seed is in `keys/client-tls.key`.
    pub tls_spki_sha256: [u8; 32],
}

/// What the document says about this one relay.
///
/// The document names these files below `data_dir`, and the caller creates them: in `keys`, every
/// one with mode 0600,
///
/// | File | Bytes |
/// | --- | --- |
/// | `storage-master.key`, `rollback-guard.key`, `login-index-g1.key`, `federation-tls.key` | 32 |
/// | `backup-signing.key`, `audit-signing.key`, `federation-signing.key` | 64 |
/// | `client-tls.key` with a public listener, `onion-tls.key` with an onion listener | 32 |
/// | `account-service.key`, `invitation.key`, `opaque-fake-credential.key` of a coordinator | 32 |
/// | `opaque-server-setup.key` of a coordinator | 128 |
///
/// and in `trust` the manifests `backup-trust.toml` and `audit-trust.toml`. It also creates the
/// directories `state` (mode 0700) and `backups` there and `runtime_dir` (mode 0750).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitValues {
    /// Fresh network identity, or on an edge the one of its coordinator.
    pub network_id: NetworkId,
    /// Fresh server identity.
    pub server_id: ServerId,
    /// Local role.
    pub role: NodeRole,
    /// Identity of the coordinator; on a coordinator the same as `server_id`.
    pub coordinator_server_id: ServerId,
    /// Name of the relay.
    pub server_name: ServerName,
    /// Name of the network.
    pub display_name: DisplayLabel,
    /// Directory for keys, trust manifests, state and backups.
    pub data_dir: PathBuf,
    /// Directory for sockets.
    pub runtime_dir: PathBuf,
    /// The listener for clients that connect by a DNS name.
    pub public: Option<PublicListener>,
    /// SHA-256 of the TLS key whose seed is in `keys/onion-tls.key`. Without it there is no onion
    /// listener.
    pub onion_tls_spki_sha256: Option<[u8; 32]>,
    /// Public key of the account service of the network.
    pub account_service_public_key: SealingPublicKey,
    /// The first operator.
    pub operator: OperatorTemplate,
}

/// Writes the document and proves that it loads as it is.
pub fn render_template(values: &InitValues) -> Result<String, ConfigReport> {
    let text = [
        HEAD.to_owned(),
        network(values),
        server(values),
        listeners(values),
        federation(values),
        storage(values),
        accounts(values),
        CONVERSATIONS.to_owned(),
        limits(),
        PRIVACY.to_owned(),
        moderation(values),
    ]
    .join("\n");
    Config::parse_text(&text, &PathResolver::none(), ValidationDepth::Document)?;
    Ok(text)
}

const HEAD: &str = "\
# Configuration of this relay, written by `arcd init`.
# Every table is required. The comments name the allowed values.
# The relay takes over reloadable values with the admin command REHASH or when it receives SIGHUP.
# It refuses to do so if any other value has changed; that takes a restart.
config_version = 1
";

fn network(values: &InitValues) -> String {
    let mut text = format!(
        r#"[network]
# The identity of the network. It never changes.
network_id = "{network_id}"
# 1..32 characters: letters, digits, ".", "_" and "-". Reloadable.
display_name = "{display_name}"
# coordinator or edge.
role = "{role}"
coordinator_server_id = "{coordinator}"
"#,
        network_id = values.network_id.to_base64url(),
        display_name = values.display_name.as_str(),
        role = values.role.as_str(),
        coordinator = values.coordinator_server_id.to_base64url(),
    );
    if let Some(public) = &values.public {
        let _ = write!(
            text,
            r#"# Where clients connect, and the SHA-256 of the TLS key by which they recognise the relay.
# This is the key in client-tls.key. With a certificate from an authority remove the hash; clients
# then trust the authority.
dns_name = "{name}"
dns_port = {port}
dns_tls_spki_sha256 = "{pin}"
"#,
            name = public.dns_name.as_str(),
            port = public.bind.port(),
            pin = encode_base64url(&public.tls_spki_sha256),
        );
    }
    if let Some(pin) = &values.onion_tls_spki_sha256 {
        let _ = write!(
            text,
            r#"# Let Tor forward port 6697 of an onion service to the socket of the onion listener. Then fill
# in the address and remove the comment signs. The hash is the one of the key in onion-tls.key.
# onion_address = "<56 characters>.onion"
# onion_port = 6697
# onion_tls_spki_sha256 = "{pin}"
"#,
            pin = encode_base64url(pin),
        );
    }
    text
}

fn server(values: &InitValues) -> String {
    format!(
        r#"[server]
server_id = "{server_id}"
# A lowercase name with a dot, at most 127 characters.
name = "{name}"
data_dir = {data_dir}
runtime_dir = {runtime_dir}
# 536870912..1099511627776 bytes.
memory_budget_bytes = 6442450944
# 2..128.
tokio_worker_threads = 4
# 1..128, at most channel_key_jobs + opaque_jobs.
crypto_worker_threads = 4
# The phases of a shutdown, together at most 120 seconds. Reloadable downwards.
quiesce_seconds = 5
drain_seconds = 20
flush_seconds = 10
stop_seconds = 5
# With true the relay does not start if it cannot lock its secrets in memory.
require_locked_secrets = false
"#,
        server_id = values.server_id.to_base64url(),
        name = values.server_name.as_str(),
        data_dir = quoted(&values.data_dir),
        runtime_dir = quoted(&values.runtime_dir),
    )
}

fn listeners(values: &InitValues) -> String {
    let mut text = "[listeners]\n".to_owned();
    if let Some(public) = &values.public {
        let _ = write!(
            text,
            r#"[[listeners.endpoint]]
name = "public-tls"
enabled = true
purpose = "client_tls"
# An address of this machine and a port. Wildcards such as 0.0.0.0 are not accepted.
bind = "{bind}"
max_connections = 50000
# 32 bytes from which the relay makes its TLS key and its certificate. For a certificate from an
# authority add tls_certificate_file, and name the private key that belongs to it here.
tls_private_key_file = {key}

"#,
            bind = public.bind,
            key = key_file(values, "client-tls.key"),
        );
    }
    if values.onion_tls_spki_sha256.is_some() {
        let _ = write!(
            text,
            r#"[[listeners.endpoint]]
name = "onion"
enabled = true
purpose = "client_onion"
bind = {bind}
max_connections = 50000
tls_private_key_file = {key}

"#,
            bind = quoted(&values.runtime_dir.join("onion.sock")),
            key = key_file(values, "onion-tls.key"),
        );
    }
    let _ = write!(
        text,
        r#"[[listeners.endpoint]]
name = "admin-local"
enabled = true
purpose = "admin_local"
bind = {bind}
max_connections = 4
# User IDs that may connect. An operator also has to prove the signing key.
allowed_uids = [{uid}]
"#,
        bind = quoted(&values.runtime_dir.join("admin.sock")),
        uid = values.operator.local_uid,
    );
    if values.role == NodeRole::Coordinator {
        text.push_str(FEDERATION_LISTENER);
    }
    text
}

const FEDERATION_LISTENER: &str = r#"
# Edges connect here. When federation is enabled, fill in an address of this machine and remove the
# comment signs.
# [[listeners.endpoint]]
# name = "federation"
# enabled = true
# purpose = "federation"
# bind = "<address>:7000"
# max_connections = 64
"#;

fn federation(values: &InitValues) -> String {
    format!(
        r#"[federation]
# Off until this relay and the other one have a record of each other. The command arcd identity
# prints the [[federation.peer]] record of a relay for the configuration of the other one. Add it
# at the end of the file.
enabled = false
signing_private_key_file = {signing_key}
tls_private_key_file = {tls_key}
# 1..30 seconds.
connect_timeout_seconds = 10
"#,
        signing_key = key_file(values, "federation-signing.key"),
        tls_key = key_file(values, "federation-tls.key"),
    )
}

fn storage(values: &InitValues) -> String {
    format!(
        r#"[storage]
state_dir = {state}
master_key_file = {master}
rollback_guard_key_file = {rollback_guard}
login_index_key_file = {login_index}
backup_dir = {backups}
backup_signing_private_key_file = {backup_signing}
backup_trust_manifest_file = {backup_trust}
# 1073741824..1099511627776 bytes, at most backup_max_bytes. Reloadable downwards.
database_max_bytes = 85899345920
# 1073741824..1099511627776 bytes. Reloadable.
backup_max_bytes = 107374182400
# The larger of the two stays free: 67108864..1099511627776 bytes and 1..25 percent.
disk_reserve_bytes = 1073741824
disk_reserve_percent = 5
# 10000..1000000. Reloadable.
integrity_checkpoint_manifests = 100000
"#,
        state = quoted(&values.data_dir.join("state")),
        master = key_file(values, "storage-master.key"),
        rollback_guard = key_file(values, "rollback-guard.key"),
        login_index = key_file(values, "login-index-g1.key"),
        backups = quoted(&values.data_dir.join("backups")),
        backup_signing = key_file(values, "backup-signing.key"),
        backup_trust = quoted(&values.data_dir.join("trust").join("backup-trust.toml")),
    )
}

fn accounts(values: &InitValues) -> String {
    let mut text = format!(
        r#"[accounts]
# open, invite or closed. An edge has the value of its coordinator. Reloadable.
registration = "invite"
# Clients seal their account messages to this key. Every relay of the network has the same one.
account_service_public_key = "{public_key}"
"#,
        public_key = encode_base64url(values.account_service_public_key.as_bytes()),
    );
    if values.role == NodeRole::Coordinator {
        let _ = write!(
            text,
            r#"account_service_private_key_file = {private_key}
invitation_key_file = {invitation}
opaque_server_setup_file = {opaque_server_setup}
opaque_fake_credential_key_file = {opaque_fake_credential}
"#,
            private_key = key_file(values, "account-service.key"),
            invitation = key_file(values, "invitation.key"),
            opaque_server_setup = key_file(values, "opaque-server-setup.key"),
            opaque_fake_credential = key_file(values, "opaque-fake-credential.key"),
        );
    }
    text.push_str(
        r#"# Reloadable, like the three defaults for new accounts.
allow_guests = true
default_public_presence = false
default_allow_guest_dm = false
# allow, contacts or deny.
default_direct_messages = "allow"
# 1..1000. Reloadable downwards.
max_contacts = 1000
"#,
    );
    text
}

const CONVERSATIONS: &str = "\
[conversations]
# What the relay keeps of encrypted conversations. All three values are reloadable.
# 1..365 days. Then a message is deleted even if a device has not fetched it.
retention_days = 30
# 1048576..549755813888 bytes for one conversation, at most total_max_bytes. Above it the oldest
# messages are deleted.
conversation_max_bytes = 268435456
# At most half of database_max_bytes. Above it the largest conversation loses its oldest messages.
total_max_bytes = 42949672960
";

fn limits() -> String {
    let mut text = "\
[limits]
# Every key is optional, and all are reloadable but federation_output_bytes and the two that begin
# with base_outbox. SIGHUP does not raise a limit, only REHASH does. These are the defaults and the
# ranges.
"
    .to_owned();
    for row in &LIMIT_ROWS {
        let _ = writeln!(
            text,
            "# {} = {} ({}..{})",
            row.name, row.bound.default, row.bound.minimum, row.bound.maximum
        );
    }
    text
}

const PRIVACY: &str = "\
[privacy]
# 1..720 hours. Reloadable downwards.
log_retention_hours = 24
history_enabled = false
# 1h, 24h or 7d.
history_default = \"24h\"
# 1..50 milliseconds.
secret_lookup_floor_milliseconds = 5
# 1..10000.
whowas_records = 10000
";

fn moderation(values: &InitValues) -> String {
    let all = AdminPermission::ALL.map(AdminPermission::as_str);
    format!(
        r#"[moderation]
audit_signing_private_key_file = {audit_signing}
audit_trust_manifest_file = {audit_trust}
# 30..365 days.
audit_retention_days = 30

# The permissions and enabled are reloadable.
[[moderation.operator]]
operator_id = "{operator_id}"
signing_key_fingerprint = "{signing_key_fingerprint}"
# User IDs that act as this operator at the local admin socket.
local_uids = [{uid}]
# These are all permissions.
permissions = ["{permissions}"]
enabled = true
"#,
        audit_signing = key_file(values, "audit-signing.key"),
        audit_trust = quoted(&values.data_dir.join("trust").join("audit-trust.toml")),
        operator_id = values.operator.operator_id.to_base64url(),
        signing_key_fingerprint = encode_base64url(&values.operator.signing_key_fingerprint),
        uid = values.operator.local_uid,
        permissions = all.join("\", \""),
    )
}

fn key_file(values: &InitValues, name: &str) -> String {
    quoted(&values.data_dir.join("keys").join(name))
}

/// Writes a path as a TOML string that reads back as the same path. A path that is not UTF-8
/// becomes an empty string, which no key accepts.
fn quoted(path: &Path) -> String {
    let mut text = "\"".to_owned();
    for character in path.to_str().unwrap_or_default().chars() {
        match character {
            '\\' => text.push_str("\\\\"),
            '"' => text.push_str("\\\""),
            control if control.is_control() => {
                let _ = write!(text, "\\u{:04X}", u32::from(control));
            }
            other => text.push(other),
        }
    }
    text.push('"');
    text
}
