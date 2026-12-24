#![forbid(unsafe_code)]

//! The init template renders and re-parses for every profile, and the onboarding
//! descriptor has the exact line order and literal tokens.

mod support;

use agenc_relay_config::{
    ConfigError, DisplayLabel, DnsName, InitProfile, InitValues, MAX_ONBOARDING_DESCRIPTOR_BYTES,
    NodeRole, OnboardingFacts, OperatorTemplate, RATE_ROWS, RateKey, RateSpec, ValidationStage,
    parse_onboarding_descriptor, render_onboarding, render_template,
};
use agenc_relay_federation_wire::BASE_FEDERATION_PROFILE_TOKEN;
use agenc_relay_types::{NetworkId, OperatorId, RecoveryEpoch, ServerId};
use support::{DUAL, ONION, PUBLIC, parse};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn values(profile: InitProfile) -> Result<InitValues, Box<dyn std::error::Error>> {
    Ok(InitValues {
        profile,
        network_id: NetworkId::from_bytes([1; 32]),
        server_id: ServerId::from_bytes([2; 16]),
        role: NodeRole::Coordinator,
        coordinator_server_id: ServerId::from_bytes([2; 16]),
        server_name: DnsName::parse("chat.example")?,
        display_name: DisplayLabel::parse("example")?,
        data_dir: "/var/lib/arcd".into(),
        runtime_dir: "/run/arcd".into(),
        tls_dir: "/etc/arcd/tls".into(),
        dns_name: matches!(profile, InitProfile::Public | InitProfile::Dual)
            .then(|| DnsName::parse("chat.example"))
            .transpose()?,
        account_service_hpke_public_key: [5; 32],
        operator: OperatorTemplate {
            local_uid: 0,
            operator_id: OperatorId::from_bytes([4; 16]),
            signing_public_key: [6; 32],
        },
    })
}

#[test]
fn generated_admin_admission_and_operator_identity_use_the_same_uid() -> TestResult {
    for uid in [0, 1001, u32::MAX] {
        let mut values = values(InitProfile::Public)?;
        values.operator.local_uid = uid;
        let text = render_template(&values)?.replace(
            "enabled = false\npurpose = \"client_tls\"",
            "enabled = true\npurpose = \"client_tls\"",
        );
        let config = parse(&text)?;
        let local = config
            .listeners
            .iter()
            .find_map(|listener| listener.local_admin.as_ref())
            .ok_or("missing generated local administrator")?;
        assert_eq!(local.allowed_uids, vec![uid]);
        assert!(local.allowed_gids.is_empty());
        let operator = config
            .moderation
            .operators
            .first()
            .ok_or("missing generated operator")?;
        assert_eq!(operator.local_uids, vec![uid]);
        assert_eq!(
            operator.signing_public_key,
            values.operator.signing_public_key
        );
    }
    Ok(())
}

/// The document `arcd init` writes names no `[limits.rate]` table, so a node
/// it initializes runs every rate default, among them the
/// `preauth_command` burst of 24.
#[test]
fn every_profile_runs_the_rate_defaults() -> TestResult {
    for profile in [InitProfile::Public, InitProfile::Onion, InitProfile::Dual] {
        let text = render_template(&values(profile)?)?;
        let enabled = text
            .replace(
                "enabled = false\npurpose = \"client_tls\"",
                "enabled = true\npurpose = \"client_tls\"",
            )
            .replace(
                "enabled = false\npurpose = \"client_onion\"",
                "enabled = true\npurpose = \"client_onion\"",
            );
        let enabled = if profile == InitProfile::Onion {
            enabled.replace(
                "coordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\n# Fill",
                "coordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\nonion_address = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion\"\nonion_tls_spki_sha256 = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\n# Fill",
            )
        } else {
            enabled
        };
        let config = parse(&enabled).map_err(|report| format!("{profile:?}: {report}"))?;
        for row in &RATE_ROWS {
            assert_eq!(
                config.limits.rates.get(row.key),
                row.default,
                "{profile:?} {}",
                row.name
            );
        }
        assert_eq!(
            config.limits.rates.get(RateKey::PreauthCommand),
            RateSpec::new(1, 1, 24),
            "{profile:?}"
        );
    }
    Ok(())
}

#[test]
fn every_profile_renders_a_document_that_parses_with_listeners_disabled() -> TestResult {
    for profile in [InitProfile::Public, InitProfile::Onion, InitProfile::Dual] {
        let text = render_template(&values(profile)?)?;
        assert!(text.contains("config_version = 1"));
        assert!(!text.contains("enabled = true\npurpose"));
        assert!(text.contains("[[listeners.endpoint]]"));
        assert!(text.contains("# Every listener starts disabled"));
        match parse(&text) {
            Ok(_) => {}
            Err(report) => assert!(
                report
                    .issues()
                    .iter()
                    .all(|issue| issue.stage == ValidationStage::LocalIdentity
                        && issue.error == ConfigError::Topology)
            ),
        }
        let enabled = text
            .replace(
                "enabled = false\npurpose = \"client_tls\"",
                "enabled = true\npurpose = \"client_tls\"",
            )
            .replace(
                "enabled = false\npurpose = \"client_onion\"",
                "enabled = true\npurpose = \"client_onion\"",
            );
        let enabled = if profile == InitProfile::Onion {
            enabled.replace(
                "coordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\n# Fill",
                "coordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\nonion_address = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion\"\nonion_tls_spki_sha256 = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\n# Fill",
            )
        } else {
            enabled
        };
        assert!(
            parse(&enabled).is_ok(),
            "{profile:?}: {:?}",
            parse(&enabled).err().map(|r| r.to_string())
        );
    }
    assert_eq!(InitProfile::parse("public"), Ok(InitProfile::Public));
    assert_eq!(InitProfile::parse("onion"), Ok(InitProfile::Onion));
    assert_eq!(InitProfile::parse("dual"), Ok(InitProfile::Dual));
    assert_eq!(InitProfile::parse("both"), Err(ConfigError::InvalidValue));
    Ok(())
}

fn facts() -> OnboardingFacts {
    OnboardingFacts {
        recovery_epoch: RecoveryEpoch::from_bytes([9; 16]),
        account_service_hpke_key_id: [10; 32],
    }
}

#[test]
fn descriptor_lines_occur_in_order_and_omit_absent_endpoints_as_units() -> TestResult {
    let dual = render_onboarding(&parse(DUAL)?, &facts())?;
    let lines: Vec<&str> = dual.lines().collect();
    assert_eq!(lines.len(), 10);
    assert!(dual.ends_with('\n'));
    assert_eq!(lines.first().copied(), Some("AGENC-CHAT-CONNECT/1"));
    assert_eq!(
        lines.get(1).copied(),
        Some("network-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
    );
    assert_eq!(lines.get(2).copied(), Some("server-name=chat.example"));
    assert_eq!(
        lines.get(3).copied(),
        Some("dns-endpoint=chat.example:6697")
    );
    assert!(
        lines.get(4).is_some_and(
            |line| line.starts_with("onion-endpoint=") && line.ends_with(".onion:6697")
        )
    );
    assert_eq!(
        lines.get(5).copied(),
        Some("onion-tls-spki-sha256=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc")
    );
    assert_eq!(
        lines.get(6).copied(),
        Some("recovery-epoch=CQkJCQkJCQkJCQkJCQkJCQ")
    );
    assert_eq!(
        lines.get(7).copied(),
        Some(format!("base-profile-sha256={BASE_FEDERATION_PROFILE_TOKEN}").as_str())
    );
    assert!(
        lines
            .get(8)
            .is_some_and(|line| line.starts_with("account-service-hpke-key-id="))
    );
    assert_eq!(
        lines.get(9).copied(),
        Some("account-service-hpke-public-key=BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU")
    );

    let public = render_onboarding(&parse(PUBLIC)?, &facts())?;
    assert_eq!(public.lines().count(), 8);
    assert!(!public.contains("onion-"));
    let onion = render_onboarding(&parse(ONION)?, &facts())?;
    assert_eq!(onion.lines().count(), 9);
    assert!(!onion.contains("dns-endpoint"));
    assert!(
        onion
            .bytes()
            .all(|byte| byte == b'\n' || byte.is_ascii_graphic())
    );

    let mut none = parse(PUBLIC)?;
    none.network.dns = None;
    assert_eq!(
        render_onboarding(&none, &facts()).err(),
        Some(ConfigError::MissingValue)
    );
    Ok(())
}

#[test]
fn descriptor_parser_requires_exact_order_tokens_and_endpoint_units() -> TestResult {
    let public = render_onboarding(&parse(PUBLIC)?, &facts())?;
    let parsed = parse_onboarding_descriptor(&public)?;
    assert_eq!(parsed.network_id, NetworkId::from_bytes([1; 32]));
    assert_eq!(parsed.server_name, DnsName::parse("chat.example")?);
    assert_eq!(parsed.dns.as_ref().map(|dns| dns.port), Some(6697));
    assert!(parsed.onion.is_none());
    assert_eq!(parsed.recovery_epoch, RecoveryEpoch::from_bytes([9; 16]));
    assert_eq!(parsed.account_service_hpke_key_id, [10; 32]);
    assert_eq!(parsed.account_service_hpke_public_key, [5; 32]);

    let onion = render_onboarding(&parse(ONION)?, &facts())?;
    assert!(parse_onboarding_descriptor(&onion)?.onion.is_some());
    let dual = render_onboarding(&parse(DUAL)?, &facts())?;
    let parsed_dual = parse_onboarding_descriptor(&dual)?;
    assert!(parsed_dual.dns.is_some());
    assert!(parsed_dual.onion.is_some());

    for invalid in [
        public.trim_end().to_owned(),
        public.replace('\n', "\r\n"),
        public.replacen("AGENC-CHAT-CONNECT/1", "AGENC-CHAT-CONNECT/2", 1),
        public.replacen("dns-endpoint=chat.example:6697\n", "", 1),
        public.replacen(BASE_FEDERATION_PROFILE_TOKEN, "invalid", 1),
        format!("{public}extra=value\n"),
        onion.replacen("onion-tls-spki-sha256=", "unexpected-pin=", 1),
    ] {
        assert!(parse_onboarding_descriptor(&invalid).is_err(), "{invalid}");
    }

    let oversized = format!("{}{}", public, "x".repeat(MAX_ONBOARDING_DESCRIPTOR_BYTES));
    assert_eq!(
        parse_onboarding_descriptor(&oversized),
        Err(ConfigError::InvalidDocument)
    );
    Ok(())
}

#[test]
fn descriptor_parser_rejects_noncanonical_scalars_and_reordered_fields() -> TestResult {
    let public = render_onboarding(&parse(PUBLIC)?, &facts())?;
    let key_id_line = public
        .lines()
        .find(|line| line.starts_with("account-service-hpke-key-id="))
        .ok_or("missing HPKE key ID")?;
    let mut reordered = public.lines().map(str::to_owned).collect::<Vec<_>>();
    reordered.swap(1, 2);
    let reordered = format!("{}\n", reordered.join("\n"));
    let duplicated = public.replacen(
        "server-name=chat.example\n",
        "server-name=chat.example\nserver-name=chat.example\n",
        1,
    );
    for invalid in [
        public.replacen(":6697", ":0", 1),
        public.replacen(":6697", ":65536", 1),
        public.replacen(":6697", ":06697", 1),
        public.replacen(key_id_line, &format!("{key_id_line}="), 1),
        reordered,
        duplicated,
    ] {
        assert!(parse_onboarding_descriptor(&invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        parse_onboarding_descriptor(&"x".repeat(MAX_ONBOARDING_DESCRIPTOR_BYTES + 1)),
        Err(ConfigError::InvalidDocument)
    );
    Ok(())
}

#[test]
fn a_descriptor_of_another_profile_is_refused() -> TestResult {
    let current = render_onboarding(&parse(PUBLIC)?, &facts())?;
    parse_onboarding_descriptor(&current)?;
    let other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let descriptor = current.replacen(BASE_FEDERATION_PROFILE_TOKEN, other, 1);
    assert_ne!(descriptor, current);
    assert_eq!(
        parse_onboarding_descriptor(&descriptor),
        Err(ConfigError::InvalidValue)
    );
    Ok(())
}

#[test]
fn edge_template_omits_every_coordinator_only_secret_path() -> TestResult {
    let mut edge = values(InitProfile::Public)?;
    edge.role = NodeRole::Edge;
    edge.coordinator_server_id = ServerId::from_bytes([7; 16]);
    let text = render_template(&edge)?;
    assert!(text.contains("role = \"edge\""));
    assert!(text.contains(&format!(
        "coordinator_server_id = \"{}\"",
        edge.coordinator_server_id.to_base64url()
    )));
    for forbidden in [
        "account_service_hpke_private_key_file",
        "opaque_server_setup_file",
        "opaque_fake_credential_key_file",
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
    Ok(())
}
