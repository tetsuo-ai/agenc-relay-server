//! Trust manifests: the public keys that may have signed backups or the audit log.
//!
//! A manifest is a TOML document of its own, because verifying needs the whole public key:
//!
//! ```toml
//! backup_trust_version = 1      # audit_trust_version in the manifest for the audit log
//!
//! [[key]]
//! public_key = "<2,646 characters of base64url>"
//! not_before = 1767225600       # first second for which the key counts
//! not_after = 1830297600        # first second for which it does not count any more
//! ```

use std::collections::BTreeSet;
use std::path::Path;

use agenc_relay_crypto::{PUBLIC_KEY_BYTES, PublicKey};
use toml::Table;

use crate::bounds::{MAX_CONFIG_BYTES, MAX_TRUST_MANIFEST_KEYS};
use crate::document::{parse_document, require_exact_keys, string, table_array, unsigned};
use crate::error::ConfigError;
use crate::paths::read_protected_text;
use crate::scalar::base64url;

/// A public key and the time for which its signatures count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedKey {
    /// The key. Its fingerprint names it in signed records.
    pub public_key: PublicKey,
    /// First second for which the key counts.
    pub not_before: u64,
    /// First second for which it does not count any more.
    pub not_after: u64,
}

/// Reads the protected file with the keys that sign backups.
pub fn load_backup_trust_manifest(path: &Path) -> Result<Vec<TrustedKey>, ConfigError> {
    parse_backup_trust_manifest(&read_protected_text(path, MAX_CONFIG_BYTES)?)
}

/// Reads the text of a backup trust manifest.
pub fn parse_backup_trust_manifest(text: &str) -> Result<Vec<TrustedKey>, ConfigError> {
    parse_manifest(text, "backup_trust_version")
}

/// Reads the protected file with the keys that sign the audit log.
pub fn load_audit_trust_manifest(path: &Path) -> Result<Vec<TrustedKey>, ConfigError> {
    parse_audit_trust_manifest(&read_protected_text(path, MAX_CONFIG_BYTES)?)
}

/// Reads the text of an audit trust manifest.
pub fn parse_audit_trust_manifest(text: &str) -> Result<Vec<TrustedKey>, ConfigError> {
    parse_manifest(text, "audit_trust_version")
}

fn parse_manifest(text: &str, version_key: &str) -> Result<Vec<TrustedKey>, ConfigError> {
    let root = parse_document(text)?;
    require_exact_keys(&root, &[version_key, "key"])?;
    if unsigned(&root, version_key)? != 1 {
        return Err(ConfigError::InvalidValue);
    }
    let keys = table_array(&root, "key", 1, MAX_TRUST_MANIFEST_KEYS)?
        .into_iter()
        .map(parse_key)
        .collect::<Result<Vec<_>, _>>()?;
    let mut fingerprints = BTreeSet::new();
    if keys
        .iter()
        .any(|key| !fingerprints.insert(key.public_key.fingerprint()))
    {
        return Err(ConfigError::InvalidValue);
    }
    Ok(keys)
}

fn parse_key(row: &Table) -> Result<TrustedKey, ConfigError> {
    require_exact_keys(row, &["not_after", "not_before", "public_key"])?;
    let public_key = base64url::<PUBLIC_KEY_BYTES>(string(row, "public_key")?)?;
    let public_key = PublicKey::from_slice(&public_key).map_err(|_| ConfigError::InvalidValue)?;
    let not_before = unsigned(row, "not_before")?;
    let not_after = unsigned(row, "not_after")?;
    if not_before >= not_after {
        return Err(ConfigError::InvalidValue);
    }
    Ok(TrustedKey {
        public_key,
        not_before,
        not_after,
    })
}
