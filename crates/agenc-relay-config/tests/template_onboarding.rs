#![forbid(unsafe_code)]

//! The configuration that `arcd init` writes, and the descriptor for users.

mod support;

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use agenc_relay_config::{
    Config, ConfigError, ConfigReport, DisplayLabel, DnsName, InitProfile, InitValues,
    ListenerBind, ListenerPurpose, NodeRole, OnboardingDescriptor, OperatorTemplate,
    PublicListener, RATE_ROWS, RateKey, RateSpec, RegistrationPolicy, SecretSet, ValidationDepth,
    encode_base64url, load_config, render_template,
};
use agenc_relay_crypto::SealingKey;
use agenc_relay_types::{AdminPermission, NetworkId, OperatorId, ServerId, ServerName};
use support::{DUAL, ONION, PUBLIC, Sandbox, mutate, parse, trust_manifest};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PROFILES: [InitProfile; 3] = [InitProfile::Public, InitProfile::Onion, InitProfile::Dual];
const ONION_ADDRESS: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

fn values(profile: InitProfile, role: NodeRole) -> Result<InitValues, Box<dyn std::error::Error>> {
    let coordinator = ServerId::from_bytes([2; 16]);
    let public = PublicListener {
        dns_name: DnsName::parse("chat.example")?,
        bind: "203.0.113.1:6698".parse()?,
        tls_spki_sha256: [0x31; 32],
    };
    Ok(InitValues {
        network_id: NetworkId::from_bytes([1; 32]),
        server_id: match role {
            NodeRole::Coordinator => coordinator,
            NodeRole::Edge => ServerId::from_bytes([3; 16]),
        },
        role,
        coordinator_server_id: coordinator,
        server_name: match role {
            NodeRole::Coordinator => ServerName::parse("hub.example")?,
            NodeRole::Edge => ServerName::parse("edge.example")?,
        },
        display_name: DisplayLabel::parse("example")?,
        data_dir: "/var/lib/arcd".into(),
        runtime_dir: "/run/arcd".into(),
        public: profile.has_public().then_some(public),
        onion_tls_spki_sha256: profile.has_onion().then_some([0x32; 32]),
        account_service_public_key: SealingKey::from_bytes([6; 32]).public_key()?,
        operator: OperatorTemplate {
            local_uid: 0,
            operator_id: OperatorId::from_bytes([4; 16]),
            signing_key_fingerprint: [0x35; 32],
        },
    })
}

/// The key files that the documentation of [`InitValues`] lists, with their lengths.
fn key_files(profile: InitProfile, role: NodeRole) -> Vec<(&'static str, usize)> {
    let mut files = vec![
        ("storage-master.key", 32),
        ("rollback-guard.key", 32),
        ("login-index-g1.key", 32),
        ("federation-tls.key", 32),
        ("backup-signing.key", 64),
        ("audit-signing.key", 64),
        ("federation-signing.key", 64),
    ];
    if profile.has_public() {
        files.push(("client-tls.key", 32));
    }
    if profile.has_onion() {
        files.push(("onion-tls.key", 32));
    }
    if role == NodeRole::Coordinator {
        files.extend([
            ("account-service.key", 32),
            ("invitation.key", 32),
            ("opaque-fake-credential.key", 32),
            ("opaque-server-setup.key", 128),
        ]);
    }
    files
}

#[test]
fn the_written_configuration_loads_once_the_files_exist() -> TestResult {
    for profile in PROFILES {
        for role in [NodeRole::Coordinator, NodeRole::Edge] {
            let sandbox = Sandbox::create()?;
            let mut values = values(profile, role)?;
            values.data_dir = sandbox.dir("data", 0o700)?;
            values.runtime_dir = sandbox.dir("run", 0o750)?;
            sandbox.dir("data/state", 0o700)?;
            sandbox.dir("data/backups", 0o700)?;
            sandbox.file(
                "data/trust/backup-trust.toml",
                trust_manifest("backup_trust_version", 4).as_bytes(),
                0o644,
            )?;
            sandbox.file(
                "data/trust/audit-trust.toml",
                trust_manifest("audit_trust_version", 5).as_bytes(),
                0o644,
            )?;
            let text = render_template(&values)?;
            let path = sandbox.config_file(&text)?;
            let load = || {
                load_config(&path, ValidationDepth::Host)
                    .and_then(|config| SecretSet::load(&config))
                    .map(|_| ())
            };
            let files = key_files(profile, role);
            for (index, (name, length)) in files.iter().enumerate() {
                assert!(load().is_err(), "{profile:?} {role:?} works without {name}");
                // The private key of the account service fits the public key of the document.
                let byte = match *name {
                    "account-service.key" => 6,
                    _ => u8::try_from(0x40 + index)?,
                };
                let file = format!("data/keys/{name}");
                sandbox.file(&file, &vec![byte; *length], 0o600)?;
            }
            load().map_err(|report| format!("{profile:?} {role:?}: {report}"))?;
            assert_eq!(text.matches("/data/keys/").count(), files.len());
        }
    }
    Ok(())
}

#[test]
fn the_written_configuration_carries_the_values_of_the_relay() -> TestResult {
    let values = values(InitProfile::Dual, NodeRole::Coordinator)?;
    let config = parse(&render_template(&values)?)?;
    assert_eq!(config.network.network_id, values.network_id);
    assert_eq!(config.network.display_name, values.display_name);
    assert_eq!(config.server.server_id, values.server_id);
    assert_eq!(config.server.name, values.server_name);
    assert_eq!(
        config.accounts.account_service_public_key,
        values.account_service_public_key
    );
    assert_eq!(config.accounts.registration, RegistrationPolicy::Invite);
    assert!(!config.federation.enabled);
    let dns = config.network.dns.ok_or("no DNS endpoint")?;
    assert_eq!(dns.name.as_str(), "chat.example");
    assert_eq!(dns.port, 6698);
    assert_eq!(dns.tls_spki_sha256, Some([0x31; 32]));
    // Everything that has a default is written with it, except the limits, which are comments.
    let short = parse(ONION)?;
    assert_eq!(config.server.shutdown, short.server.shutdown);
    assert_eq!(
        config.server.memory_budget_bytes,
        short.server.memory_budget_bytes
    );
    assert_eq!(config.conversations, short.conversations);
    assert_eq!(config.limits, short.limits);
    assert_eq!(config.privacy, short.privacy);
    assert_eq!(
        config.storage.database_max_bytes,
        short.storage.database_max_bytes
    );
    Ok(())
}

#[test]
fn an_edge_names_no_key_of_the_account_service() -> TestResult {
    let text = render_template(&values(InitProfile::Public, NodeRole::Edge)?)?;
    let config = parse(&text)?;
    assert_eq!(config.network.role, NodeRole::Edge);
    assert_eq!(
        config.network.coordinator_server_id,
        ServerId::from_bytes([2; 16])
    );
    let accounts = &config.accounts;
    for file in [
        &accounts.account_service_private_key_file,
        &accounts.invitation_key_file,
        &accounts.opaque_server_setup_file,
        &accounts.opaque_fake_credential_key_file,
    ] {
        assert!(file.is_none());
    }
    Ok(())
}

#[test]
fn the_operator_may_connect_to_the_local_admin_socket() -> TestResult {
    for uid in [0, 1001, u32::MAX] {
        let mut values = values(InitProfile::Public, NodeRole::Coordinator)?;
        values.operator.local_uid = uid;
        let config = parse(&render_template(&values)?)?;
        let local = config
            .listeners
            .iter()
            .find_map(|listener| listener.local_admin.as_ref())
            .ok_or("no local admin listener")?;
        assert_eq!(local.allowed_uids, [uid]);
        assert!(local.allowed_gids.is_empty());
        let operator = config.moderation.operators.first().ok_or("no operator")?;
        assert!(operator.enabled);
        assert_eq!(operator.local_uids, [uid]);
        assert_eq!(operator.operator_id, values.operator.operator_id);
        assert_eq!(operator.signing_key_fingerprint, [0x35; 32]);
    }
    Ok(())
}

#[test]
fn the_first_operator_has_all_permissions() -> TestResult {
    let config = parse(&render_template(&values(
        InitProfile::Public,
        NodeRole::Coordinator,
    )?)?)?;
    let operator = config.moderation.operators.first().ok_or("no operator")?;
    let has = |permission| operator.permissions.contains(permission);
    assert!(AdminPermission::ALL.into_iter().all(has));
    Ok(())
}

/// A new relay runs every rate default, among them the `preauth_command` burst of 24.
#[test]
fn a_new_relay_runs_the_rate_defaults() -> TestResult {
    for profile in PROFILES {
        let config = parse(&render_template(&values(profile, NodeRole::Coordinator)?)?)?;
        for row in &RATE_ROWS {
            assert_eq!(
                config.limits.rates.get(row.key),
                row.default,
                "{}",
                row.name
            );
        }
        assert_eq!(
            config.limits.rates.get(RateKey::PreauthCommand),
            RateSpec::new(1, 1, 24)
        );
    }
    Ok(())
}

/// The numbers below a comment that names their bounds: the line of the setting and the bounds.
fn bounds_in_comments(text: &str) -> Vec<(&str, (u64, u64))> {
    let bounds = |word: &str| {
        let (low, high) = word.trim_end_matches(['.', ',']).split_once("..")?;
        Some((low.parse().ok()?, high.parse().ok()?))
    };
    let mut announced = VecDeque::new();
    let mut found = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            announced.extend(line.split_whitespace().filter_map(bounds));
        } else if let Some((_, value)) = line.split_once(" = ") {
            let bounds = announced.pop_front();
            found.extend(
                bounds
                    .filter(|_| value.parse::<u64>().is_ok())
                    .map(|bounds| (line, bounds)),
            );
        } else {
            announced.clear();
        }
    }
    found
}

#[test]
fn the_comments_name_the_bounds_of_the_values() -> TestResult {
    let text = render_template(&values(InitProfile::Dual, NodeRole::Coordinator)?)?;
    let settings = bounds_in_comments(&text);
    assert!(settings.len() > 10, "{settings:?}");
    for (line, (low, high)) in settings {
        let (key, _) = line.split_once(" = ").ok_or("no setting")?;
        let is_accepted = |number: u64| {
            let text = mutate(
                &text,
                &format!("\n{line}\n"),
                &format!("\n{key} = {number}\n"),
            );
            let report = parse(&text).err();
            let mut issues = report.iter().flat_map(ConfigReport::issues);
            !issues
                .any(|issue| issue.key.field() == key && issue.error == ConfigError::InvalidValue)
        };
        assert!(
            is_accepted(low) && is_accepted(high),
            "{key}: {low}..{high}"
        );
        assert!(low == 0 || !is_accepted(low - 1), "{key}: {low}..");
        assert!(!is_accepted(high + 1), "{key}: ..{high}");
    }
    Ok(())
}

/// The comments of the document tell an operator how to finish an onion service. Here somebody
/// follows them.
#[test]
fn the_onion_lines_work_once_the_address_is_filled_in() -> TestResult {
    for profile in [InitProfile::Onion, InitProfile::Dual] {
        let text = render_template(&values(profile, NodeRole::Coordinator)?)?;
        assert!(parse(&text)?.network.onion.is_none());
        let text = mutate(
            &text,
            "# onion_address = \"<56 characters>.onion\"",
            &format!("onion_address = \"{ONION_ADDRESS}\""),
        );
        let text = mutate(&text, "# onion_port = ", "onion_port = ");
        let text = mutate(
            &text,
            "# onion_tls_spki_sha256 = ",
            "onion_tls_spki_sha256 = ",
        );
        let onion = parse(&text)?.network.onion.ok_or("no onion endpoint")?;
        assert_eq!(onion.address.as_str(), ONION_ADDRESS);
        assert_eq!((onion.port, onion.tls_spki_sha256), (6697, [0x32; 32]));
    }
    Ok(())
}

/// The same for the listener at which a coordinator waits for its edges.
#[test]
fn the_federation_listener_of_a_coordinator_works_once_its_address_is_filled_in() -> TestResult {
    let edge = render_template(&values(InitProfile::Public, NodeRole::Edge)?)?;
    assert!(!edge.contains("purpose = \"federation\""));

    let text = render_template(&values(InitProfile::Public, NodeRole::Coordinator)?)?;
    let (before, rest) = text
        .split_once("# [[listeners.endpoint]]\n")
        .ok_or("no listener among the comments")?;
    let (lines, after) = rest.split_once("\n\n").ok_or("the comments do not end")?;
    let listener = lines.replace("# ", "").replace("<address>", "203.0.113.1");
    let after = mutate(after, "\nenabled = false\n", "\nenabled = true\n");
    let config = parse(&format!(
        "{before}[[listeners.endpoint]]\n{listener}\n\n{after}"
    ))?;
    let listener = config.listeners.last().ok_or("no listener")?;
    assert_eq!(listener.purpose, ListenerPurpose::Federation);
    assert_eq!(
        listener.bind,
        ListenerBind::Socket("203.0.113.1:7000".parse()?)
    );
    Ok(())
}

#[test]
fn paths_are_written_exactly_or_refused() -> TestResult {
    let mut values = values(InitProfile::Public, NodeRole::Coordinator)?;
    for directory in [
        "/srv/with space",
        "/srv/quote\"and\\backslash",
        "/srv/line\nand\ttab\u{7f}",
        "/srv/\u{fc}ber",
    ] {
        values.data_dir = directory.into();
        let config = parse(&render_template(&values)?)?;
        assert_eq!(config.server.data_dir, PathBuf::from(directory));
        assert_eq!(
            config.storage.master_key_file,
            PathBuf::from(directory).join("keys/storage-master.key")
        );
    }
    for refused in [
        PathBuf::from("relative"),
        PathBuf::from("/srv/../arcd"),
        PathBuf::from(OsStr::from_bytes(b"/srv/\xff")),
    ] {
        values.data_dir = refused;
        let report = render_template(&values).err().ok_or("accepted")?;
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.key.to_string() == "server.data_dir")
        );
    }
    Ok(())
}

#[test]
fn values_that_do_not_go_together_are_refused() -> TestResult {
    let mut wildcard = values(InitProfile::Public, NodeRole::Coordinator)?;
    if let Some(public) = wildcard.public.as_mut() {
        public.bind = "0.0.0.0:6697".parse()?;
    }
    let mut edge = values(InitProfile::Public, NodeRole::Edge)?;
    edge.coordinator_server_id = edge.server_id;
    let mut nested = values(InitProfile::Public, NodeRole::Coordinator)?;
    nested.runtime_dir = nested.data_dir.clone();
    for (values, key) in [
        (wildcard, "listeners.endpoint[0].bind"),
        (edge, "network.coordinator_server_id"),
        (nested, "server.runtime_dir"),
    ] {
        let report = render_template(&values).err().ok_or("accepted")?;
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.key.to_string() == key),
            "{key}: {report}"
        );
    }
    Ok(())
}

#[test]
fn a_profile_has_one_spelling() {
    for (text, profile, public, onion) in [
        ("public", InitProfile::Public, true, false),
        ("onion", InitProfile::Onion, false, true),
        ("dual", InitProfile::Dual, true, true),
    ] {
        assert_eq!(InitProfile::parse(text), Ok(profile));
        assert_eq!((profile.has_public(), profile.has_onion()), (public, onion));
    }
    for text in ["both", "Public", ""] {
        assert_eq!(InitProfile::parse(text), Err(ConfigError::InvalidValue));
    }
}

#[test]
fn the_descriptor_has_what_a_client_needs_from_the_configuration() -> TestResult {
    let key = SealingKey::from_bytes([6; 32]).public_key()?;
    let pin = |byte| encode_base64url(&[byte; 32]);
    let head = "AGENC-CHAT-CONNECT/1\nnetwork-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\nserver-name=chat.example\n";
    let dns = "dns-endpoint=chat.example:6697\n";
    let onion = format!(
        "onion-endpoint={ONION_ADDRESS}:6697\nonion-tls-spki-sha256={}\n",
        pin(7)
    );
    let account = format!(
        "account-service-public-key={}\n",
        encode_base64url(key.as_bytes())
    );
    for (golden, expected) in [
        (PUBLIC, format!("{head}{dns}{account}")),
        (ONION, format!("{head}{onion}{account}")),
        (
            DUAL,
            format!(
                "{head}{dns}dns-tls-spki-sha256={}\n{onion}{account}",
                pin(10)
            ),
        ),
    ] {
        let descriptor = parse(golden)?.onboarding_descriptor();
        let text = descriptor.render()?;
        assert_eq!(text, expected);
        assert_eq!(OnboardingDescriptor::parse(&text)?, descriptor);
    }
    Ok(())
}

/// A new relay with a DNS name has a descriptor at once. One that only Tor reaches has none before
/// its address is known.
#[test]
fn a_new_relay_has_a_descriptor_as_soon_as_it_has_an_address() -> TestResult {
    let descriptor = |profile| -> Result<_, Box<dyn std::error::Error>> {
        let config: Config = parse(&render_template(&values(profile, NodeRole::Coordinator)?)?)?;
        Ok(config.onboarding_descriptor().render())
    };
    for profile in [InitProfile::Public, InitProfile::Dual] {
        let text = descriptor(profile)??;
        assert!(text.contains("dns-endpoint=chat.example:6698\n"));
        assert!(!text.contains("onion"));
    }
    assert!(descriptor(InitProfile::Onion)?.is_err());
    Ok(())
}
