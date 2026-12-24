//! Private files and directories, and edits of generated configurations.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_config::encode_base64url_32;
use agenc_relay_crypto::{audit_signing_key_id, backup_signing_key_id};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{TestResult, failure};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

/// The first directory that can hold a node: the daemon refuses secrets below
/// a directory its group or everyone can write, such as `/tmp`.
fn protected_base() -> TestResult<PathBuf> {
    let candidates = [
        Some(std::env::temp_dir()),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")),
    ];
    candidates
        .into_iter()
        .flatten()
        .filter_map(|base| base.canonicalize().ok())
        .find(|base| {
            base.ancestors().all(|directory| {
                fs::metadata(directory)
                    .is_ok_and(|metadata| metadata.permissions().mode() & 0o022 == 0)
            })
        })
        .ok_or_else(|| failure("no directory with protected ancestors is available"))
}

/// A private temporary directory, removed when it is dropped.
pub(crate) struct TestRoot(PathBuf);

impl TestRoot {
    pub(crate) fn create() -> TestResult<Self> {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = protected_base()?.join(format!("arcd-test-{}-{sequence}", std::process::id()));
        create_directory(&path, 0o700)?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn create_directory(path: &Path, mode: u32) -> TestResult {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> TestResult {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Replaces a private file atomically: write beside it, then rename.
pub(crate) fn write_replace(path: &Path, bytes: &[u8]) -> TestResult {
    let staged = path.with_extension("staged");
    let _stale = fs::remove_file(&staged);
    write_private(&staged, bytes)?;
    fs::rename(&staged, path)?;
    Ok(())
}

pub(crate) fn protected_path_text(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| failure("fixture path is not valid UTF-8"))
}

/// One DER certificate as a PEM block, so several anchors can share a file.
pub(crate) fn pem_certificate(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(chunk));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// Which signatures a trust manifest admits.
#[derive(Clone, Copy)]
pub(crate) enum TrustPurpose {
    Backup,
    Audit,
}

/// A trust manifest that admits every key in `public_keys` without an end.
pub(crate) fn trust_manifest(
    purpose: TrustPurpose,
    public_keys: &[[u8; 32]],
) -> TestResult<String> {
    let kind = match purpose {
        TrustPurpose::Backup => "backup",
        TrustPurpose::Audit => "audit",
    };
    let mut document = format!("{kind}_trust_version = 1\n");
    for public_key in public_keys {
        let key_id = match purpose {
            TrustPurpose::Backup => *backup_signing_key_id(public_key)?.as_bytes(),
            TrustPurpose::Audit => *audit_signing_key_id(public_key)?.as_bytes(),
        };
        document.push_str(&format!(
            "\n[[key]]\nkey_id = \"{}\"\ned25519_public_key = \"{}\"\nnot_before = 0\nnot_after = {}\n",
            encode_base64url_32(&key_id),
            encode_base64url_32(public_key),
            i64::MAX,
        ));
    }
    Ok(document)
}

/// Replaces the one occurrence of `old`; anything but one is an error.
pub(crate) fn replace_once(document: &mut String, old: &str, new: &str) -> TestResult {
    if document.matches(old).count() != 1 {
        return Err(failure(format!(
            "configuration occurrence mismatch for {old:?}"
        )));
    }
    *document = document.replacen(old, new, 1);
    Ok(())
}
