#![forbid(unsafe_code)]

//! The secrets for a rotation of the login index: the configured ones and one new key.

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use agenc_relay_config::{
    Config, ConfigError, FileFault, PathResolver, SecretSet, ValidationDepth,
};
use agenc_relay_crypto::LoginIndexKey;
use agenc_relay_types::NetworkId;
use support::{DUAL, SECRET_FILES, Sandbox, mutate};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NEW_KEY: &str = "etc/keys/new-index.key";

/// A node with every secret that a configuration can name.
fn fixture() -> Result<(Sandbox, Config), Box<dyn std::error::Error>> {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    sandbox.file("etc/keys/access.key", &[0x20; 32], 0o600)?;
    sandbox.file("etc/keys/login-index-g0.key", &[0x21; 32], 0o600)?;
    let text = mutate(
        DUAL,
        "[accounts]\n",
        "[accounts]\ninvitation_key_file = \"/etc/arcd/keys/invitation.key\"\naccess_token_key_file = \"/etc/arcd/keys/access.key\"\n",
    );
    let text = mutate(
        &text,
        "[storage]\n",
        "[storage]\nlogin_index_previous_key_file = \"/etc/arcd/keys/login-index-g0.key\"\n",
    );
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let config = Config::parse_text(&sandbox.localize(&text), &resolver, ValidationDepth::Host)?;
    Ok((sandbox, config))
}

/// The refusal of the new key, if there is one.
fn refusal(config: &Config, new_key: &Path) -> Option<ConfigError> {
    let report = SecretSet::load_for_login_index_start(config, new_key).err()?;
    let issue = report
        .issues()
        .iter()
        .find(|issue| issue.key.to_string() == "--new-key-file")?;
    Some(issue.error.clone())
}

#[test]
fn the_configured_key_stays_and_the_new_one_comes_with_it() -> TestResult {
    let (sandbox, config) = fixture()?;
    let new_key = sandbox.file(NEW_KEY, &[0x91; 32], 0o600)?;
    let (secrets, next) = SecretSet::load_for_login_index_start(&config, &new_key)?;
    let network = NetworkId::from_bytes([1; 32]);
    let key_id = |byte| LoginIndexKey::from_bytes([byte; 32]).key_id(network);
    assert_eq!(secrets.login_index().key_id(network), key_id(3));
    assert_eq!(next.key_id(network), key_id(0x91));
    assert!(secrets.federation_signing().is_some());
    Ok(())
}

#[test]
fn the_new_key_differs_from_every_configured_secret() -> TestResult {
    let (sandbox, config) = fixture()?;
    let mut used = SECRET_FILES
        .into_iter()
        .filter(|(_, length, _)| *length == 32)
        .map(|(_, _, name)| name)
        .collect::<Vec<_>>();
    used.extend(["access.key", "login-index-g0.key"]);
    for name in used {
        let path = sandbox.root().join("etc/keys").join(name);
        let copy = sandbox.file(NEW_KEY, &fs::read(&path)?, 0o600)?;
        for file in [&path, &copy] {
            assert!(
                matches!(refusal(&config, file), Some(ConfigError::Conflict(text)) if text.contains("same secret")),
                "{name}"
            );
        }
    }
    Ok(())
}

#[test]
fn the_new_key_file_follows_the_rules_for_secrets() -> TestResult {
    let (sandbox, config) = fixture()?;
    for (size, mode, fault) in [
        (31, 0o600, FileFault::WrongLength(32)),
        (33, 0o600, FileFault::WrongLength(32)),
        (32, 0o640, FileFault::WrongMode(0o600)),
    ] {
        let path = sandbox.file(NEW_KEY, &vec![0x91; size], mode)?;
        assert_eq!(refusal(&config, &path), Some(ConfigError::File(fault)));
    }
    let path = sandbox.file(NEW_KEY, &[0x91; 32], 0o600)?;
    let link = sandbox.root().join("etc/keys/new-index-link.key");
    symlink(&path, &link)?;
    assert_eq!(
        refusal(&config, &link),
        Some(ConfigError::File(FileFault::WrongKind))
    );
    assert_eq!(
        refusal(&config, Path::new("relative.key")),
        Some(ConfigError::InvalidValue)
    );
    Ok(())
}

#[test]
fn a_mistake_in_a_configured_secret_is_reported_too() -> TestResult {
    let (sandbox, config) = fixture()?;
    let new_key = sandbox.file(NEW_KEY, &[0x91; 32], 0o600)?;
    sandbox.file("etc/keys/rollback-guard.key", &[1; 32], 0o600)?;
    let report = SecretSet::load_for_login_index_start(&config, &new_key).err();
    assert!(report.is_some_and(|report| {
        report
            .issues()
            .iter()
            .any(|issue| issue.key.to_string() == "storage.rollback_guard_key_file")
    }));
    Ok(())
}
