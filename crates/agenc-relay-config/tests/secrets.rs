#![forbid(unsafe_code)]

//! Secret-file rules, host-depth path checks, and the loaded secret set.

mod support;

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::UnixListener;

use agenc_relay_config::{
    Config, ConfigError, ConfigReport, FileFault, ListenerName, MAX_TLS_PRIVATE_KEY_BYTES,
    PathResolver, SecretLength, SecretSet, TlsPrivateKey, ValidationDepth, open_secret_file,
    open_secret_file_with_hook,
};
use agenc_relay_crypto::{
    DatabaseBinding, InvitationKey, LoginIndexKey, OpaqueFakeCredentialKey, RollbackGuardRootKey,
    SealingKey, SigningKey, StorageIntegrityContext, StorageMasterKey, StorageTable,
    authenticate_rollback_guard, derive_fake_credential_id, derive_storage_index,
    derive_storage_integrity_keys,
};
use agenc_relay_types::{DatabaseId, NetworkId, NormalizedLogin, ServerId, ServerIncarnation};
use support::{DUAL, PUBLIC, SECRET_FILES, Sandbox, mutate};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);

fn host_config(sandbox: &Sandbox, golden: &str) -> Result<Config, Box<dyn std::error::Error>> {
    let text = sandbox.localize(golden);
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    Ok(Config::parse_text(&text, &resolver, ValidationDepth::Host)?)
}

/// The dual document with an invitation key, so that it names every file of [`SECRET_FILES`].
fn with_every_secret() -> String {
    mutate(
        DUAL,
        "[accounts]\n",
        "[accounts]\ninvitation_key_file = \"/etc/arcd/keys/invitation.key\"\n",
    )
}

/// The keys at which the secrets are refused, each with the reason.
fn refusals(report: Option<ConfigReport>) -> Vec<(String, ConfigError)> {
    let report = report.iter().flat_map(|report| report.issues());
    report
        .map(|issue| (issue.key.to_string(), issue.error.clone()))
        .collect()
}

fn is_conflict(refusals: &[(String, ConfigError)], key: &str, instruction: &str) -> bool {
    matches!(refusals, [(refused, ConfigError::Conflict(text))]
        if refused == key && text.contains(instruction))
}

fn listener_key<'a>(secrets: &'a SecretSet, name: &str) -> Option<&'a TlsPrivateKey> {
    secrets.listener_tls(&ListenerName::parse(name).ok()?)
}

fn listener_seed(secrets: &SecretSet, name: &str) -> Option<[u8; 32]> {
    match listener_key(secrets, name)? {
        TlsPrivateKey::Seed(seed) => Some(**seed),
        TlsPrivateKey::Document(_) => None,
    }
}

#[test]
fn every_secret_comes_from_its_own_file() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let access_token = sandbox.file("etc/keys/access.key", &[0x20; 32], 0o600)?;
    let previous = sandbox.file("etc/keys/login-index-g0.key", &[0x21; 32], 0o600)?;
    let mut config = host_config(&sandbox, &with_every_secret())?;
    config.accounts.access_token_key_file = Some(access_token);
    config.storage.login_index_previous_key_file = Some(previous);
    let secrets = SecretSet::load(&config)?;

    // Keys that cannot be read back are recognised by what they compute.
    let server = ServerId::from_bytes([2; 16]);
    let database = DatabaseId::from_bytes([3; 16]);
    let binding = DatabaseBinding::new(
        NETWORK,
        server,
        ServerIncarnation::from_bytes([4; 16]),
        database,
    );
    let table = StorageTable::new(3)?;
    let index = |key: &StorageMasterKey| {
        derive_storage_index(key, binding, table, 1, b"record")
            .map(|index| *index.expose_for_storage_key())
    };
    assert_eq!(
        index(&secrets.storage_master())?,
        index(&StorageMasterKey::from_bytes([1; 32]))?
    );
    let context = StorageIntegrityContext::new(NETWORK, server, database);
    let guard = |key: &RollbackGuardRootKey| {
        let keys = derive_storage_integrity_keys(key, context)?;
        authenticate_rollback_guard(&keys, b"guard").map(|code| *code.expose_for_storage())
    };
    assert_eq!(
        guard(&secrets.rollback_guard_root())?,
        guard(&RollbackGuardRootKey::from_bytes([2; 32]))?
    );
    let login_key = |byte| LoginIndexKey::from_bytes([byte; 32]).key_id(NETWORK);
    assert_eq!(secrets.login_index().key_id(NETWORK), login_key(3));
    assert_eq!(
        secrets
            .login_index_previous()
            .map(|key| key.key_id(NETWORK)),
        Some(login_key(0x21))
    );
    let login = NormalizedLogin::prepare("alice")?;
    let credential = |key: &OpaqueFakeCredentialKey| {
        derive_fake_credential_id(key, NETWORK, &login).map(|id| *id.expose_for_account_service())
    };
    assert_eq!(
        secrets
            .opaque_fake_credential()
            .map(|key| credential(&key))
            .transpose()?,
        Some(credential(&OpaqueFakeCredentialKey::from_bytes([7; 32]))?)
    );
    assert_eq!(
        secrets
            .invitation()
            .map(|key| key.authenticate(b"invitation"))
            .transpose()?,
        Some(InvitationKey::from_bytes([13; 32]).authenticate(b"invitation")?)
    );

    let public = |byte| SigningKey::from_seed(&[byte; 64]).public_key();
    assert_eq!(secrets.backup_signing().public_key(), public(4));
    assert_eq!(secrets.audit_signing().public_key(), public(5));
    assert_eq!(
        secrets.federation_signing().map(|key| key.public_key()),
        Some(public(8))
    );
    assert_eq!(
        secrets
            .account_service()
            .map(|key| key.public_key())
            .transpose()?,
        Some(SealingKey::from_bytes([6; 32]).public_key()?)
    );
    assert_eq!(secrets.federation_tls(), Some(&[9; 32]));
    assert_eq!(secrets.access_token(), Some(&[0x20; 32]));
    assert_eq!(secrets.opaque_server_setup(), Some(&[14; 128]));
    assert_eq!(listener_seed(&secrets, "public"), Some([10; 32]));
    assert_eq!(listener_seed(&secrets, "onion"), Some([11; 32]));
    assert_eq!(listener_seed(&secrets, "admin-tls"), Some([12; 32]));
    for name in ["federation", "admin", "unknown"] {
        assert!(listener_key(&secrets, name).is_none(), "{name}");
    }
    Ok(())
}

#[test]
fn secrets_that_the_configuration_does_not_name_are_absent() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let secrets = SecretSet::load(&host_config(&sandbox, PUBLIC)?)?;
    assert!(secrets.login_index_previous().is_none());
    assert!(secrets.federation_signing().is_none());
    assert!(secrets.federation_tls().is_none());
    assert!(secrets.access_token().is_none());
    let secrets = SecretSet::load(&host_config(&sandbox, DUAL)?)?;
    assert!(secrets.invitation().is_none());
    let secrets = SecretSet::load(&host_config(&sandbox, &support::edge())?)?;
    assert!(secrets.account_service().is_none());
    assert!(secrets.opaque_server_setup().is_none());
    assert!(secrets.opaque_fake_credential().is_none());
    Ok(())
}

#[test]
fn every_secret_file_has_its_exact_length() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let config = host_config(&sandbox, &with_every_secret())?;
    assert!(SecretSet::load(&config).is_ok());
    for (byte, length, name) in SECRET_FILES {
        let file = format!("etc/keys/{name}");
        for wrong in [length - 1, length + 1] {
            sandbox.file(&file, &vec![byte; wrong], 0o600)?;
            let refusals = refusals(SecretSet::load(&config).err());
            let faults: Vec<_> = refusals.iter().map(|(_, error)| error.clone()).collect();
            assert_eq!(
                faults,
                [ConfigError::File(FileFault::WrongLength(length))],
                "{name} with {wrong} bytes: {refusals:?}"
            );
        }
        sandbox.file(&file, &vec![byte; length], 0o600)?;
    }
    Ok(())
}

#[test]
fn the_key_for_a_certificate_from_an_authority_is_a_document() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let config = host_config(&sandbox, PUBLIC)?;
    let secrets = SecretSet::load(&config)?;
    assert!(matches!(
        listener_key(&secrets, "public"),
        Some(TlsPrivateKey::Document(document)) if document.as_slice() == b"private key document"
    ));
    // It is renewed together with the certificate, so it does not count as a changed secret.
    let digest = secrets.digest();
    sandbox.file("etc/tls/server.key", b"renewed key document", 0o600)?;
    assert_eq!(SecretSet::load(&config)?.digest(), digest);
    for (length, accepted) in [
        (0, false),
        (1, true),
        (MAX_TLS_PRIVATE_KEY_BYTES, true),
        (MAX_TLS_PRIVATE_KEY_BYTES + 1, false),
    ] {
        sandbox.file("etc/tls/server.key", &vec![b'k'; length], 0o600)?;
        assert_eq!(SecretSet::load(&config).is_ok(), accepted, "{length}");
    }
    Ok(())
}

#[test]
fn the_private_key_of_the_account_service_belongs_to_the_public_key() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let config = host_config(&sandbox, PUBLIC)?;
    sandbox.file("etc/keys/account-service.key", &[0x66; 32], 0o600)?;
    let refusals = refusals(SecretSet::load(&config).err());
    assert!(
        is_conflict(
            &refusals,
            "accounts.account_service_private_key_file",
            "does not belong to account_service_public_key; `arcd identity --key-file` prints"
        ),
        "{refusals:?}"
    );
    Ok(())
}

#[test]
fn a_listener_that_is_off_needs_no_files() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = format!(
        "{PUBLIC}\n[[listeners.endpoint]]\nname = \"dormant\"\nenabled = false\npurpose = \"client_tls\"\nbind = \"127.0.0.1:6698\"\nmax_connections = 1\ntls_certificate_file = \"/etc/arcd/tls/dormant.crt\"\ntls_private_key_file = \"/etc/arcd/tls/dormant.key\"\n"
    );
    let config = host_config(&sandbox, &text)?;
    let secrets = SecretSet::load(&config)?;
    assert!(listener_key(&secrets, "dormant").is_none());
    let enabled = mutate(
        &text,
        "name = \"dormant\"\nenabled = false",
        "name = \"dormant\"\nenabled = true",
    );
    assert!(host_config(&sandbox, &enabled).is_err());
    Ok(())
}

/// Clients know the relay by its TLS key, so all their listeners may present the same one.
#[test]
fn only_client_listeners_may_share_a_key() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let shared_file = mutate(DUAL, "onion-tls.key", "client-tls.key");
    let secrets = SecretSet::load(&host_config(&sandbox, &shared_file)?)?;
    assert_eq!(listener_seed(&secrets, "onion"), Some([10; 32]));
    // A copy in another file is the same key.
    sandbox.file("etc/keys/onion-tls.key", &[10; 32], 0o600)?;
    let config = host_config(&sandbox, DUAL)?;
    assert!(SecretSet::load(&config).is_ok());

    let one_use = "every secret has one use";
    sandbox.file("etc/keys/admin-tls.key", &[10; 32], 0o600)?;
    let refused = refusals(SecretSet::load(&config).err());
    assert!(
        is_conflict(
            &refused,
            "listeners.endpoint[4].tls_private_key_file",
            one_use
        ),
        "{refused:?}"
    );
    sandbox.file("etc/keys/admin-tls.key", &[12; 32], 0o600)?;
    sandbox.file("etc/keys/federation-tls.key", &[11; 32], 0o600)?;
    sandbox.file("etc/keys/onion-tls.key", &[11; 32], 0o600)?;
    let refused = refusals(SecretSet::load(&config).err());
    assert!(
        is_conflict(
            &refused,
            "listeners.endpoint[1].tls_private_key_file",
            one_use
        ),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn no_two_files_hold_the_same_secret() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let config = host_config(&sandbox, PUBLIC)?;
    let file = "etc/keys/rollback-guard.key";
    sandbox.file(file, &[1; 32], 0o600)?;
    let refused = refusals(SecretSet::load(&config).err());
    assert!(
        is_conflict(
            &refused,
            "storage.rollback_guard_key_file",
            "another file holds the same secret"
        ),
        "{refused:?}"
    );
    sandbox.file(file, &[2; 32], 0o600)?;
    assert!(SecretSet::load(&config).is_ok());

    // One path for two purposes is the same mistake.
    let mut same_path = config.clone();
    same_path.storage.rollback_guard_key_file = config.storage.master_key_file.clone();
    let refused = refusals(SecretSet::load(&same_path).err());
    assert!(
        is_conflict(
            &refused,
            "storage.rollback_guard_key_file",
            "another file holds the same secret"
        ),
        "{refused:?}"
    );

    // Two names of one file are refused as such, and a missing file is named.
    let login_index = sandbox.root().join("etc/keys/login-index-g1.key");
    fs::remove_file(&login_index)?;
    let missing = [(
        "storage.login_index_key_file".to_owned(),
        ConfigError::File(FileFault::Missing),
    )];
    assert_eq!(refusals(SecretSet::load(&config).err()), missing);
    fs::hard_link(
        sandbox.root().join("etc/keys/storage-master.key"),
        &login_index,
    )?;
    let refused = refusals(SecretSet::load(&config).err());
    let second_name = (
        "storage.login_index_key_file".to_owned(),
        ConfigError::File(FileFault::SecondName),
    );
    assert!(refused.contains(&second_name), "{refused:?}");
    Ok(())
}

#[test]
fn the_digest_changes_with_every_secret_but_not_with_the_order_of_listeners() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let access_token = sandbox.file("etc/keys/access.key", &[0x20; 32], 0o600)?;
    let previous = sandbox.file("etc/keys/login-index-g0.key", &[0x21; 32], 0o600)?;
    let mut config = host_config(&sandbox, &with_every_secret())?;
    let digest = |config: &Config| SecretSet::load(config).map(|secrets| secrets.digest());
    let plain = digest(&config)?;
    assert_eq!(digest(&config)?, plain);
    let mut seen = vec![plain];
    let mut reordered = config.clone();
    reordered.listeners.reverse();
    assert_eq!(digest(&reordered)?, plain);

    // The same bytes in another place are another set.
    config.accounts.access_token_key_file = Some(access_token.clone());
    seen.push(digest(&config)?);
    config.accounts.access_token_key_file = None;
    config.storage.login_index_previous_key_file = Some(access_token);
    seen.push(digest(&config)?);
    config.storage.login_index_previous_key_file = Some(previous);
    seen.push(digest(&config)?);

    for (byte, length, name) in SECRET_FILES {
        let changed = byte | 0x80;
        let mut config = config.clone();
        if name == "account-service.key" {
            config.accounts.account_service_public_key =
                SealingKey::from_bytes([changed; 32]).public_key()?;
        }
        let file = format!("etc/keys/{name}");
        sandbox.file(&file, &vec![changed; length], 0o600)?;
        seen.push(digest(&config)?);
        sandbox.file(&file, &vec![byte; length], 0o600)?;
    }
    let count = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), count);
    Ok(())
}

#[test]
fn a_secret_file_is_private_and_has_its_length() -> TestResult {
    let sandbox = Sandbox::create()?;
    let good = sandbox.file("keys/good.key", &[7; 32], 0o600)?;
    assert_eq!(
        open_secret_file(&good, SecretLength::Exact(32))?.as_slice(),
        [7; 32]
    );
    let loose = sandbox.file("keys/loose.key", &[7; 32], 0o640)?;
    assert_eq!(
        open_secret_file(&loose, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::WrongMode(0o600)))
    );
    let short = sandbox.file("keys/short.key", &[7; 31], 0o600)?;
    assert_eq!(
        open_secret_file(&short, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::WrongLength(32)))
    );
    let long = sandbox.file("keys/long.key", &[7; 33], 0o600)?;
    assert_eq!(
        open_secret_file(&long, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::WrongLength(32)))
    );
    let link = sandbox.root().join("keys/link.key");
    symlink(&good, &link)?;
    assert_eq!(
        open_secret_file(&link, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::WrongKind))
    );
    let directory = sandbox.dir("keys/dir.key", 0o600)?;
    assert_eq!(
        open_secret_file(&directory, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::WrongKind))
    );
    assert_eq!(
        open_secret_file(
            std::path::Path::new("relative.key"),
            SecretLength::Exact(32)
        )
        .err(),
        Some(ConfigError::InvalidValue)
    );
    let empty = sandbox.file("keys/empty.blob", &[], 0o600)?;
    assert_eq!(
        open_secret_file(&empty, SecretLength::AtMost(64)).err(),
        Some(ConfigError::File(FileFault::Empty))
    );
    let blob = sandbox.file("keys/blob", &[1; 40], 0o600)?;
    assert_eq!(open_secret_file(&blob, SecretLength::AtMost(64))?.len(), 40);
    assert_eq!(
        open_secret_file(&blob, SecretLength::AtMost(39)).err(),
        Some(ConfigError::File(FileFault::TooLong(39)))
    );
    Ok(())
}

#[test]
fn a_file_swapped_between_stat_and_open_is_rejected() -> TestResult {
    let sandbox = Sandbox::create()?;
    let path = sandbox.file("keys/swap.key", &[7; 32], 0o600)?;
    let replacement = sandbox.file("keys/other.key", &[8; 32], 0o600)?;
    let swap = || {
        let _ = fs::rename(&replacement, &path);
    };
    assert_eq!(
        open_secret_file_with_hook(&path, SecretLength::Exact(32), swap).err(),
        Some(ConfigError::File(FileFault::Changed))
    );
    let stable = sandbox.file("keys/stable.key", &[9; 32], 0o600)?;
    assert!(open_secret_file_with_hook(&stable, SecretLength::Exact(32), || {}).is_ok());
    Ok(())
}

#[test]
fn a_wrong_directory_or_public_text_is_named() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = sandbox.localize(PUBLIC);
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let expect = |text: &str, field: &str, error: ConfigError| {
        let report = Config::parse_text(text, &resolver, ValidationDepth::Host).err();
        assert!(
            report.as_ref().is_some_and(|report| report
                .issues()
                .iter()
                .any(|issue| { issue.key.field() == field && issue.error == error })),
            "{field}: {report:?}"
        );
    };
    // The storage takes no other mode, neither for the database nor for a backup.
    for (directory, field) in [("data/state", "state_dir"), ("backups", "backup_dir")] {
        let directory = sandbox.root().join(directory);
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
        expect(&text, field, ConfigError::File(FileFault::WrongMode(0o700)));
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    fs::set_permissions(
        sandbox.root().join("etc/keys"),
        fs::Permissions::from_mode(0o770),
    )?;
    expect(
        &text,
        "master_key_file",
        ConfigError::File(FileFault::OpenParent),
    );
    fs::set_permissions(
        sandbox.root().join("etc/keys"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::remove_dir_all(sandbox.root().join("backups"))?;
    expect(&text, "backup_dir", ConfigError::File(FileFault::Missing));
    sandbox.dir("backups", 0o700)?;
    sandbox.file("etc/text.txt", b"one\ntwo\x07\n", 0o644)?;
    for field in ["motd_file", "public_info_file"] {
        let file = sandbox.root().join("etc/text.txt");
        let setting = format!("[privacy]\n{field} = \"{}\"\n", file.display());
        let with_text = text.replace("[privacy]\n", &setting);
        expect(&with_text, field, ConfigError::File(FileFault::BadLine(2)));
    }
    fs::set_permissions(
        sandbox.root().join("etc/trust/backup-trust.toml"),
        fs::Permissions::from_mode(0o666),
    )?;
    expect(
        &text,
        "backup_trust_manifest_file",
        ConfigError::File(FileFault::WritableByOthers),
    );
    fs::set_permissions(
        sandbox.root().join("etc/trust/backup-trust.toml"),
        fs::Permissions::from_mode(0o644),
    )?;
    fs::remove_dir_all(sandbox.root().join("run"))?;
    expect(
        &text,
        "bind",
        ConfigError::SocketDirectory(FileFault::Missing),
    );
    Ok(())
}

#[test]
fn the_directory_of_a_socket_and_a_certificate_are_checked() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let text = sandbox.localize(PUBLIC);

    fs::set_permissions(
        sandbox.root().join("run"),
        fs::Permissions::from_mode(0o755),
    )?;
    let report = Config::parse_text(&text, &resolver, ValidationDepth::Host).err();
    assert_eq!(
        report.map(|report| report.to_string()).as_deref(),
        Some(
            "listeners.endpoint[1].bind: the directory of the socket cannot be used: \
             its mode has to be 0750 (chmod 750)"
        )
    );

    fs::set_permissions(
        sandbox.root().join("run"),
        fs::Permissions::from_mode(0o750),
    )?;
    for (length, mode, fault) in [
        (65_536, 0o644, None),
        (65_537, 0o644, Some(FileFault::TooLong(65_536))),
        (100, 0o666, Some(FileFault::WritableByOthers)),
    ] {
        sandbox.file("etc/tls/server.crt", &vec![b'c'; length], mode)?;
        let report = Config::parse_text(&text, &resolver, ValidationDepth::Host).err();
        let refusals = report
            .iter()
            .flat_map(ConfigReport::issues)
            .map(|issue| (issue.key.field(), issue.error.clone()))
            .collect::<Vec<_>>();
        let expected = fault
            .map(|fault| ("tls_certificate_file", ConfigError::File(fault)))
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(refusals, expected, "{length} bytes, mode {mode:o}");
    }
    Ok(())
}

/// Nothing is opened for it.
#[test]
fn a_listener_that_is_off_needs_neither_its_key_nor_the_directory_of_its_socket() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let missing = sandbox.root().join("missing");
    let missing = missing.display();
    let listener = format!(
        "[[listeners.endpoint]]\nname = \"onion\"\nenabled = false\npurpose = \"client_onion\"\n\
         bind = \"{missing}/onion.sock\"\nmax_connections = 4\n\
         tls_private_key_file = \"{missing}/onion.key\"\n\n[federation]\n"
    );
    let text = mutate(&sandbox.localize(PUBLIC), "[federation]\n", &listener);
    let config = Config::parse_text(&text, &resolver, ValidationDepth::Host)?;
    SecretSet::load(&config)?;
    Ok(())
}

#[test]
fn a_start_replaces_an_old_socket_but_nothing_else_in_its_place() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = sandbox.localize(PUBLIC);
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let refusals = || {
        let report = Config::parse_text(&text, &resolver, ValidationDepth::Host).err();
        let issues = report.iter().flat_map(ConfigReport::issues);
        let refusals = issues.map(|issue| (issue.key.field(), issue.error.clone()));
        refusals.collect::<Vec<_>>()
    };
    let in_the_way = [("bind", ConfigError::File(FileFault::NoSocket))];

    let place = sandbox.root().join("run/admin.sock");
    drop(UnixListener::bind(&place)?);
    assert_eq!(refusals(), []);
    fs::remove_file(&place)?;
    symlink("elsewhere", &place)?;
    assert_eq!(refusals(), in_the_way);
    fs::remove_file(&place)?;
    sandbox.file("run/admin.sock", b"", 0o600)?;
    assert_eq!(refusals(), in_the_way);
    Ok(())
}

#[test]
fn others_cannot_write_to_a_directory_and_no_link_leads_to_one() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = sandbox.localize(PUBLIC);
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;

    fs::set_permissions(
        sandbox.root().join("data"),
        fs::Permissions::from_mode(0o770),
    )?;
    let report = Config::parse_text(&text, &resolver, ValidationDepth::Host).err();
    assert!(report.as_ref().is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key.field() == "data_dir"
                && issue.error == ConfigError::File(FileFault::WritableByOthers)
        })
    }));

    fs::set_permissions(
        sandbox.root().join("data"),
        fs::Permissions::from_mode(0o700),
    )?;
    let physical_backup = sandbox.dir("physical-backup/nested", 0o700)?;
    let backup_alias = sandbox.root().join("backup-alias");
    symlink(
        physical_backup
            .parent()
            .ok_or("physical backup has no parent")?,
        &backup_alias,
    )?;
    let aliased = mutate(
        &text,
        &format!("backup_dir = \"{}/backups\"", sandbox.root().display()),
        &format!(
            "backup_dir = \"{}/backup-alias/nested\"",
            sandbox.root().display()
        ),
    );
    let report = Config::parse_text(&aliased, &resolver, ValidationDepth::Host).err();
    assert!(report.as_ref().is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key.field() == "backup_dir"
                && issue.error == ConfigError::File(FileFault::OpenParent)
        })
    }));
    Ok(())
}

#[test]
fn a_key_has_one_name_and_lies_outside_the_directories_of_the_relay() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = sandbox.localize(PUBLIC);
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let refusal = |document: &str, field: &str| {
        let report = Config::parse_text(document, &resolver, ValidationDepth::Host).err()?;
        let issue = report
            .issues()
            .iter()
            .find(|issue| issue.key.field() == field)?;
        Some(issue.error.clone())
    };
    let location = Some(ConfigError::Conflict(
        "keep this file outside the state, backup and runtime directories",
    ));

    let master = sandbox.root().join("etc/keys/storage-master.key");
    let master_alias = sandbox.root().join("etc/keys/storage-master-alias.key");
    fs::hard_link(&master, &master_alias)?;
    let hard_linked = mutate(
        &text,
        &format!("master_key_file = \"{}\"", master.display()),
        &format!("master_key_file = \"{}\"", master_alias.display()),
    );
    assert_eq!(
        refusal(&hard_linked, "master_key_file"),
        Some(ConfigError::File(FileFault::SecondName))
    );
    fs::remove_file(master_alias)?;

    let backup_trust = sandbox.root().join("backups/backup-trust.toml");
    fs::copy(
        sandbox.root().join("etc/trust/backup-trust.toml"),
        &backup_trust,
    )?;
    fs::set_permissions(&backup_trust, fs::Permissions::from_mode(0o600))?;
    let trust_under_backup = mutate(
        &text,
        &format!(
            "backup_trust_manifest_file = \"{}/etc/trust/backup-trust.toml\"",
            sandbox.root().display()
        ),
        &format!(
            "backup_trust_manifest_file = \"{}\"",
            backup_trust.display()
        ),
    );
    assert_eq!(
        refusal(&trust_under_backup, "backup_trust_manifest_file"),
        location
    );

    let certificate = sandbox.root().join("backups/server.crt");
    fs::copy(sandbox.root().join("etc/tls/server.crt"), &certificate)?;
    fs::set_permissions(&certificate, fs::Permissions::from_mode(0o600))?;
    let listener_under_backup = mutate(
        &text,
        &format!(
            "tls_certificate_file = \"{}/etc/tls/server.crt\"",
            sandbox.root().display()
        ),
        &format!("tls_certificate_file = \"{}\"", certificate.display()),
    );
    assert_eq!(
        refusal(&listener_under_backup, "tls_certificate_file"),
        location
    );
    Ok(())
}

#[test]
fn a_mistake_that_two_checks_find_is_reported_once() -> TestResult {
    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let motd = sandbox.file("etc/motd", b"welcome\n", 0o644)?;
    fs::hard_link(&motd, sandbox.root().join("etc/motd-2"))?;
    let text = mutate(
        &sandbox.localize(PUBLIC),
        "[privacy]\n",
        &format!("[privacy]\nmotd_file = \"{}\"\n", motd.display()),
    );
    let root = sandbox.root().display();
    let text = mutate(
        &text,
        &format!("backup_dir = \"{root}/backups\""),
        &format!("backup_dir = \"{root}/data/state\""),
    );
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let settings = || {
        let report = Config::parse_text(&text, &resolver, ValidationDepth::Host).err();
        let issues = report.iter().flat_map(ConfigReport::issues);
        issues
            .map(|issue| issue.key.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(settings(), ["storage.state_dir", "privacy.motd_file"]);

    // The same directory has two mistakes now, and each is reported.
    let state = sandbox.root().join("data/state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755))?;
    assert_eq!(
        settings(),
        [
            "storage.backup_dir",
            "storage.state_dir",
            "storage.state_dir",
            "privacy.motd_file"
        ]
    );
    Ok(())
}

#[test]
fn nobody_else_can_reach_a_secret_file() -> TestResult {
    let sandbox = Sandbox::create()?;
    let loose = sandbox.dir("loose", 0o770)?;
    let under_loose = loose.join("key.key");
    fs::write(&under_loose, [7; 32])?;
    fs::set_permissions(&under_loose, fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        open_secret_file(&under_loose, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::OpenParent))
    );

    let linked = sandbox.file("keys/linked.key", &[7; 32], 0o600)?;
    let alias = sandbox.root().join("keys/alias.key");
    fs::hard_link(&linked, &alias)?;
    assert_eq!(
        open_secret_file(&linked, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::SecondName))
    );
    assert_eq!(
        open_secret_file(&alias, SecretLength::Exact(32)).err(),
        Some(ConfigError::File(FileFault::SecondName))
    );
    Ok(())
}
