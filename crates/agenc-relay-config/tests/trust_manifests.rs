#![forbid(unsafe_code)]

//! Trust manifests, and relative paths in a configuration file.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use agenc_relay_config::{
    ConfigError, FileFault, MAX_CONFIG_BYTES, MAX_TRUST_MANIFEST_KEYS, TrustedKey, ValidationDepth,
    encode_base64url, load_audit_trust_manifest, load_backup_trust_manifest, load_config,
    parse_audit_trust_manifest, parse_backup_trust_manifest,
};
use agenc_relay_crypto::{PUBLIC_KEY_BYTES, SigningKey};
use support::{PUBLIC, Sandbox, mutate, trust_manifest, trust_row};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A signing key made of one byte, valid for all time that the manifests of the tests cover.
fn trusted(byte: u8) -> TrustedKey {
    TrustedKey {
        public_key: SigningKey::from_seed(&[byte; 64]).public_key(),
        not_before: 1,
        not_after: 4_102_444_800,
    }
}

fn row(public_key: &[u8]) -> String {
    format!(
        "\n[[key]]\npublic_key = \"{}\"\nnot_before = 1\nnot_after = 2\n",
        encode_base64url(public_key)
    )
}

#[test]
fn trust_manifests_parse_and_reject_every_malformed_shape() -> TestResult {
    let two = format!(
        "{}{}",
        trust_manifest("backup_trust_version", 7),
        trust_row(8)
    );
    assert_eq!(parse_backup_trust_manifest(&two)?, [trusted(7), trusted(8)]);
    let audit = trust_manifest("audit_trust_version", 7);
    assert_eq!(parse_audit_trust_manifest(&audit)?, [trusted(7)]);
    // Neither manifest passes for the other.
    assert!(parse_backup_trust_manifest(&audit).is_err());
    assert!(parse_audit_trust_manifest(&two).is_err());

    let key = trusted(7).public_key;
    let good = row(key.as_bytes());
    let mut weak = *key.as_bytes();
    weak[PUBLIC_KEY_BYTES - 32..].fill(0);
    let head = "backup_trust_version = 1\n";
    assert!(parse_backup_trust_manifest(&format!("{head}{good}")).is_ok());
    let bad = [
        ("no key", head.to_owned()),
        (
            "another version",
            format!("backup_trust_version = 2\n{good}"),
        ),
        ("the same key twice", format!("{head}{good}{good}")),
        (
            "an unknown key in a row",
            format!("{head}{good}unknown = 1\n"),
        ),
        ("an unknown key", format!("{head}extra = 1\n{good}")),
        ("an empty list", format!("{head}key = []\n")),
        ("a number", format!("{head}key = 5\n")),
        ("a list of numbers", format!("{head}key = [1]\n")),
        (
            "an empty interval",
            format!("{head}{}", mutate(&good, "not_after = 2", "not_after = 1")),
        ),
        (
            "no start",
            format!("{head}{}", mutate(&good, "not_before = 1\n", "")),
        ),
        (
            "no public key",
            format!("{head}[[key]]\nnot_before = 1\nnot_after = 2\n"),
        ),
        (
            "a fingerprint",
            format!("{head}{}", row(&key.fingerprint())),
        ),
        (
            "a key that is one byte short",
            format!("{head}{}", row(&key.as_bytes()[1..])),
        ),
        (
            "a key for which anyone can sign",
            format!("{head}{}", row(&weak)),
        ),
    ];
    for (label, text) in bad {
        assert!(parse_backup_trust_manifest(&text).is_err(), "{label}");
    }
    Ok(())
}

#[test]
fn a_manifest_file_has_room_for_all_keys_that_are_allowed() -> TestResult {
    let sandbox = Sandbox::create()?;
    let mut key = *trusted(7).public_key.as_bytes();
    let mut text = "backup_trust_version = 1\n".to_owned();
    for number in 0..MAX_TRUST_MANIFEST_KEYS {
        key[..8].copy_from_slice(&number.to_be_bytes());
        text.push_str(&row(&key));
    }
    let path = sandbox.file("trust/backup.toml", text.as_bytes(), 0o644)?;
    assert_eq!(
        load_backup_trust_manifest(&path)?.len(),
        MAX_TRUST_MANIFEST_KEYS
    );
    key[..8].copy_from_slice(&MAX_TRUST_MANIFEST_KEYS.to_be_bytes());
    text.push_str(&row(&key));
    assert_eq!(
        parse_backup_trust_manifest(&text).err(),
        Some(ConfigError::InvalidValue)
    );
    Ok(())
}

#[test]
fn trust_manifest_files_must_be_protected() -> TestResult {
    let sandbox = Sandbox::create()?;
    let backup = sandbox.file(
        "trust/backup.toml",
        trust_manifest("backup_trust_version", 7).as_bytes(),
        0o600,
    )?;
    assert_eq!(load_backup_trust_manifest(&backup)?.len(), 1);
    let audit = sandbox.file(
        "trust/audit.toml",
        trust_manifest("audit_trust_version", 7).as_bytes(),
        0o644,
    )?;
    assert_eq!(load_audit_trust_manifest(&audit)?.len(), 1);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o622))?;
    assert_eq!(
        load_backup_trust_manifest(&backup).err(),
        Some(ConfigError::File(FileFault::WritableByOthers))
    );
    assert_eq!(
        load_audit_trust_manifest(Path::new("relative.toml")).err(),
        Some(ConfigError::InvalidValue)
    );
    assert_eq!(
        load_audit_trust_manifest(Path::new("/tmp/../x.toml")).err(),
        Some(ConfigError::InvalidValue)
    );
    let big = sandbox.file("trust/big.toml", b"", 0o600)?;
    fs::File::create(&big)?.set_len(MAX_CONFIG_BYTES + 1)?;
    fs::set_permissions(&big, fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        load_backup_trust_manifest(&big).err(),
        Some(ConfigError::File(FileFault::TooLong(MAX_CONFIG_BYTES)))
    );
    assert_eq!(
        load_backup_trust_manifest(sandbox.root()).err(),
        Some(ConfigError::File(FileFault::WrongKind))
    );
    Ok(())
}

#[test]
fn load_config_resolves_relative_paths_against_the_file_parent() -> TestResult {
    let sandbox = Sandbox::create()?;
    let text = sandbox.localize(PUBLIC);
    let root = sandbox.root().display().to_string();
    let relative = text.replace(&format!("{root}/etc/keys/"), "keys/");
    let path = sandbox.config_file(&relative)?;
    let config = load_config(&path, ValidationDepth::Document)?;
    assert!(
        config
            .storage
            .master_key_file
            .starts_with(sandbox.root().join("etc/keys"))
    );
    let missing = sandbox.root().join("etc/missing.toml");
    assert!(load_config(&missing, ValidationDepth::Document).is_err());
    Ok(())
}
