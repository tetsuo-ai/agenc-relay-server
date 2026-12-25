//! The trust manifests of a new relay: which keys may have signed its backups and its audit log.

use std::path::Path;

use agenc_relay_config::encode_base64url;
use agenc_relay_crypto::PublicKey;

use super::OfflineError;
use super::files::{SECRET_MODE, write_new};
use super::keys::NewKeys;

/// Writes both manifests. They trust the first keys of the relay without a time limit; whoever
/// replaces a key later ends its time.
pub(super) fn write_trust_manifests(directory: &Path, keys: &NewKeys) -> Result<(), OfflineError> {
    for (kind, key) in [
        ("backup", &keys.backup_signing),
        ("audit", &keys.audit_signing),
    ] {
        write_new(
            &directory.join(format!("{kind}-trust.toml")),
            manifest(kind, &key.public_key()).as_bytes(),
            SECRET_MODE,
        )?;
    }
    Ok(())
}

fn manifest(kind: &str, key: &PublicKey) -> String {
    format!(
        "{kind}_trust_version = 1\n\n\
         [[key]]\n\
         public_key = \"{}\"\n\
         # Seconds since 1970. The key counts from the first to just before the second.\n\
         not_before = 0\n\
         not_after = {}\n",
        encode_base64url(key.as_bytes()),
        i64::MAX,
    )
}
