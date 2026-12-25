//! The `[moderation]` table and its `[[moderation.operator]]` records.

use std::path::PathBuf;

use agenc_relay_types::{AdminPermissionSet, OperatorId};
use toml::Table;

use crate::bounds::{AUDIT_RETENTION_DAYS, MAX_OPERATOR_IDS, OPERATOR_COUNT};
use crate::document::{
    boolean, check_keys, optional_string, optional_unsigned, string, string_array, table_array,
    unsigned_array,
};
use crate::error::{ConfigError, IssueSink, SchemaKey};
use crate::paths::{PathResolver, index_u16, path};
use crate::scalar::{as_u32, base64url, unique_unsigned};

pub(crate) const MODERATION_KEYS: &[&str] = &[
    "audit_retention_days",
    "audit_signing_private_key_file",
    "audit_trust_manifest_file",
    "operator",
];
pub(crate) const OPERATOR_KEYS: &[&str] = &[
    "enabled",
    "local_gids",
    "local_uids",
    "operator_id",
    "permissions",
    "signing_key_fingerprint",
    "tls_spki_sha256",
];

/// One operator record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorConfig {
    /// Immutable unique operator identity.
    pub operator_id: OperatorId,
    /// Fingerprint of the key with which the operator signs.
    pub signing_key_fingerprint: [u8; 32],
    /// SHA-256 of the TLS key that the operator presents, needed for remote administration.
    pub tls_spki_sha256: Option<[u8; 32]>,
    /// Local admin UID mappings, 0..16 unique.
    pub local_uids: Vec<u32>,
    /// Local admin GID mappings, 0..16 unique.
    pub local_gids: Vec<u32>,
    /// Nonempty permission subset.
    pub permissions: AdminPermissionSet,
    /// Reloadable enable flag.
    pub enabled: bool,
}

/// The validated `[moderation]` table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModerationConfig {
    /// File with the 64-byte key that signs the audit log.
    pub audit_signing_private_key_file: PathBuf,
    /// The public keys that may have signed the audit log.
    pub audit_trust_manifest_file: PathBuf,
    /// Audit retention, 30..365 days.
    pub audit_retention_days: u64,
    /// Operator records, 1..64.
    pub operators: Vec<OperatorConfig>,
}

const TABLE: &str = "moderation";
const OPERATOR_TABLE: &str = "moderation.operator";

pub(crate) fn parse(
    table: &Table,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<ModerationConfig> {
    let key = |field| SchemaKey::new(TABLE, field);
    sink.field(key(""), check_keys(table, MODERATION_KEYS))?;
    let audit_signing_private_key_file = sink.field(
        key("audit_signing_private_key_file"),
        path(table, "audit_signing_private_key_file", resolver),
    );
    let audit_trust_manifest_file = sink.field(
        key("audit_trust_manifest_file"),
        path(table, "audit_trust_manifest_file", resolver),
    );
    let audit_retention_days = sink.field(
        key("audit_retention_days"),
        optional_unsigned(table, "audit_retention_days")
            .and_then(|value| AUDIT_RETENTION_DAYS.resolve(value)),
    );
    let operators = parse_operators(table, sink);
    Some(ModerationConfig {
        audit_signing_private_key_file: audit_signing_private_key_file?,
        audit_trust_manifest_file: audit_trust_manifest_file?,
        audit_retention_days: audit_retention_days?,
        operators: operators?,
    })
}

fn parse_operators(table: &Table, sink: &mut IssueSink) -> Option<Vec<OperatorConfig>> {
    let rows = sink.field(
        SchemaKey::new(TABLE, "operator"),
        table_array(table, "operator", OPERATOR_COUNT.0, OPERATOR_COUNT.1),
    )?;
    let mut operators = Vec::new();
    let mut complete = true;
    for (index, row) in rows.iter().enumerate() {
        match parse_operator(row, index_u16(index), sink) {
            Some(operator) => operators.push(operator),
            None => complete = false,
        }
    }
    complete.then_some(operators)
}

fn parse_operator(row: &Table, index: u16, sink: &mut IssueSink) -> Option<OperatorConfig> {
    let key = |field| SchemaKey::indexed(OPERATOR_TABLE, index, field);
    sink.field(key(""), check_keys(row, OPERATOR_KEYS))?;
    let operator_id = sink.field(
        key("operator_id"),
        string(row, "operator_id")
            .and_then(|text| OperatorId::parse(text).map_err(|_| ConfigError::InvalidValue)),
    );
    let signing_key_fingerprint = sink.field(
        key("signing_key_fingerprint"),
        string(row, "signing_key_fingerprint").and_then(base64url),
    );
    let tls_spki_sha256 = sink.field(
        key("tls_spki_sha256"),
        optional_string(row, "tls_spki_sha256").and_then(|text| text.map(base64url).transpose()),
    );
    let local_uids = sink.field(key("local_uids"), parse_ids(row, "local_uids"));
    let local_gids = sink.field(key("local_gids"), parse_ids(row, "local_gids"));
    let permissions = sink.field(key("permissions"), parse_permissions(row));
    let enabled = sink.field(key("enabled"), boolean(row, "enabled"));
    Some(OperatorConfig {
        operator_id: operator_id?,
        signing_key_fingerprint: signing_key_fingerprint?,
        tls_spki_sha256: tls_spki_sha256?,
        local_uids: local_uids?,
        local_gids: local_gids?,
        permissions: permissions?,
        enabled: enabled?,
    })
}

fn parse_ids(row: &Table, name: &str) -> Result<Vec<u32>, ConfigError> {
    let values = unsigned_array(row, name, MAX_OPERATOR_IDS)?;
    unique_unsigned(&values)?;
    values.into_iter().map(as_u32).collect()
}

fn parse_permissions(row: &Table) -> Result<AdminPermissionSet, ConfigError> {
    let names = string_array(
        row,
        "permissions",
        agenc_relay_types::AdminPermission::ALL.len(),
    )?;
    AdminPermissionSet::from_names(names.iter().copied()).map_err(|_| ConfigError::InvalidValue)
}
