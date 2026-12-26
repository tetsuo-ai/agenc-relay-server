#![forbid(unsafe_code)]

//! The rules between tables: one mistake per rule, and exactly the messages it gives.

mod support;

use agenc_relay_config::ListenerPurpose::{
    AdminLocal, AdminTls, ClientOnion, ClientTls, ClientWss, Federation,
};
use agenc_relay_config::{
    Config, ConfigError, ConfigReport, ListenerConfig, ListenerPurpose, SchemaKey, TlsFiles,
    ValidationStage,
};
use support::{DUAL, PUBLIC, SRV3, append_to_table, edge, mutate, parse};

/// A label, a document, and the keys it is refused for, each with a part of the instruction.
type Case = (&'static str, String, Vec<(SchemaKey, &'static str)>);

fn check(stage: ValidationStage, cases: Vec<Case>) {
    for (label, text, expected) in cases {
        let report = parse(&text).err();
        assert!(report.is_some(), "{label}: accepted");
        let issues = report
            .iter()
            .flat_map(|report| report.issues())
            .map(|issue| (issue.stage, issue.key, issue.error.to_string()))
            .collect::<Vec<_>>();
        let matches = issues.len() == expected.len()
            && issues.iter().zip(&expected).all(|(issue, expected)| {
                issue.0 == stage && issue.1 == expected.0 && issue.2.contains(expected.1)
            });
        assert!(matches, "{label}: {expected:?}, got {issues:?}");
    }
}

fn one(key: SchemaKey, instruction: &'static str) -> Vec<(SchemaKey, &'static str)> {
    vec![(key, instruction)]
}

fn listener(index: u16, field: &'static str) -> SchemaKey {
    SchemaKey::indexed("listeners.endpoint", index, field)
}

fn peer(index: u16, field: &'static str) -> SchemaKey {
    SchemaKey::indexed("federation.peer", index, field)
}

fn operator(index: u16, field: &'static str) -> SchemaKey {
    SchemaKey::indexed("moderation.operator", index, field)
}

/// Switches the listener with this name off.
fn without_listener(text: &str, name: &str) -> String {
    mutate(
        text,
        &format!("name = \"{name}\"\nenabled = true"),
        &format!("name = \"{name}\"\nenabled = false"),
    )
}

/// A listener for browsers with a certificate from an authority.
const BROWSERS: &str = r#"name = "browsers"
enabled = true
purpose = "client_wss"
bind = "192.0.2.7:8443"
max_connections = 1000
tls_private_key_file = "/etc/arcd/tls/server.key"
tls_certificate_file = "/etc/arcd/tls/server.crt"
allowed_origins = ["https://chat.example"]
"#;

/// A listener for browsers with a key of the relay, for example behind a web server.
const OWN_KEY_BROWSERS: &str = r#"name = "browsers"
enabled = true
purpose = "client_wss"
bind = "192.0.2.7:8443"
max_connections = 1000
tls_private_key_file = "/etc/arcd/keys/web.key"
allowed_origins = ["https://chat.example"]
"#;

/// Gives the listener for clients over TCP a certificate from an authority.
fn certified(text: &str) -> String {
    mutate(
        text,
        "tls_private_key_file = \"/etc/arcd/keys/client-tls.key\"",
        "tls_private_key_file = \"/etc/arcd/tls/server.key\"\ntls_certificate_file = \"/etc/arcd/tls/server.crt\"",
    )
}

/// Adds a listener after the others.
fn with_listener(text: &str, lines: &str) -> String {
    mutate(
        text,
        "\n[federation]\n",
        &format!("\n[[listeners.endpoint]]\n{lines}\n[federation]\n"),
    )
}

/// The first listener with another purpose, and with a key of the relay or with this certificate
/// from an authority.
fn presenting(
    config: &Config,
    purpose: ListenerPurpose,
    certificate: Option<&str>,
) -> ListenerConfig {
    let mut listener = config.listeners.clone().swap_remove(0);
    listener.purpose = purpose;
    listener.tls = Some(TlsFiles {
        certificate_file: certificate.map(Into::into),
        private_key_file: "/etc/arcd/keys/server.key".into(),
    });
    listener
}

/// The settings that do not name the key which a listener presents.
fn refused_keys(config: &Config, listener: &ListenerConfig, key: u8) -> Vec<SchemaKey> {
    let compared = config.check_announced_key(listener, &[key; 32]);
    let report = compared.err();
    let issues = report.iter().flat_map(|report| report.issues());
    issues.map(|issue| issue.key).collect()
}

#[test]
fn the_goldens_and_the_edge_are_valid() -> Result<(), Box<dyn std::error::Error>> {
    for text in [PUBLIC, DUAL] {
        parse(text)?;
    }
    let config = parse(&edge())?;
    assert_eq!(config.federation.peers.len(), 1);
    assert!(config.accounts.account_service_private_key_file.is_none());
    Ok(())
}

#[test]
fn a_node_knows_which_node_it_is() {
    let key = SchemaKey::new("network", "coordinator_server_id");
    check(
        ValidationStage::LocalIdentity,
        vec![
            (
                "a coordinator with another coordinator",
                mutate(
                    PUBLIC,
                    "coordinator_server_id = \"AgICAgICAgICAgICAgICAg\"",
                    &format!("coordinator_server_id = \"{SRV3}\""),
                ),
                one(key, "use the value of server.server_id"),
            ),
            (
                "an edge that is its own coordinator",
                mutate(
                    &edge(),
                    "server_id = \"AgICAgICAgICAgICAgICAg\"",
                    &format!("server_id = \"{SRV3}\""),
                ),
                one(key, "use the server_id of the coordinator"),
            ),
        ],
    );
}

#[test]
fn what_the_relay_announces_is_served_and_can_be_recognised() {
    let pin = "dns_tls_spki_sha256 = \"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo\"\n";
    let unpinned = mutate(DUAL, pin, "");
    check(
        ValidationStage::LocalIdentity,
        vec![
            (
                "no client listener",
                without_listener(
                    &mutate(PUBLIC, "dns_name = \"chat.example\"\ndns_port = 6697\n", ""),
                    "public",
                ),
                one(
                    SchemaKey::new("listeners", "endpoint"),
                    "enable a client listener",
                ),
            ),
            (
                "a DNS name without a listener",
                without_listener(DUAL, "public"),
                one(SchemaKey::new("network", "dns_name"), "client_tls"),
            ),
            (
                "an onion address without a listener",
                without_listener(DUAL, "onion"),
                one(SchemaKey::new("network", "onion_address"), "client_onion"),
            ),
            (
                "a certificate of its own without a pin",
                unpinned.clone(),
                one(
                    SchemaKey::new("network", "dns_tls_spki_sha256"),
                    "set the SHA-256 of the relay's TLS key",
                ),
            ),
            (
                "a pin although every listener has a certificate from an authority",
                without_listener(&with_listener(DUAL, BROWSERS), "public"),
                one(
                    SchemaKey::new("network", "dns_tls_spki_sha256"),
                    "remove this; it is for the relay's own key",
                ),
            ),
            (
                "the pin of a listener for browsers, where other clients find a certificate",
                with_listener(&certified(DUAL), OWN_KEY_BROWSERS),
                one(
                    SchemaKey::new("network", "dns_tls_spki_sha256"),
                    "remove this; it is for the relay's own key",
                ),
            ),
            (
                "a WebSocket listener with a certificate of its own and no pin",
                mutate(
                    &unpinned,
                    "purpose = \"client_tls\"",
                    "purpose = \"client_wss\"\nallow_missing_origin = true",
                ),
                one(
                    SchemaKey::new("network", "dns_tls_spki_sha256"),
                    "set the SHA-256 of the relay's TLS key",
                ),
            ),
        ],
    );
}

#[test]
fn a_pin_is_needed_only_without_a_certificate_from_an_authority() {
    let pin = "dns_tls_spki_sha256 = \"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo\"\n";
    let certificate = certified(&mutate(DUAL, pin, ""));
    assert!(parse(&certificate).is_ok());
    // Nobody looks for the listener for browsers at the announced name.
    assert!(parse(&with_listener(&certificate, OWN_KEY_BROWSERS)).is_ok());
    // A listener with the relay's own key and one with a certificate can stand side by side.
    let browsers = with_listener(DUAL, BROWSERS);
    assert!(parse(&browsers).is_ok());
    // A listener that is switched off does not need one either.
    let onion_only = without_listener(
        &mutate(
            &mutate(DUAL, pin, ""),
            "dns_name = \"chat.example\"\ndns_port = 6697\n",
            "",
        ),
        "public",
    );
    assert!(parse(&onion_only).is_ok());
}

#[test]
fn only_a_coordinator_that_serves_edges_can_do_without_a_client_listener() {
    let quiet = |text: &str| {
        let text = without_listener(&without_listener(text, "public"), "onion");
        mutate(
            &text,
            "dns_name = \"chat.example\"\ndns_port = 6697\ndns_tls_spki_sha256 = \"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo\"\nonion_address = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion\"\nonion_port = 6697\nonion_tls_spki_sha256 = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\n",
            "",
        )
    };
    assert!(parse(&quiet(DUAL)).is_ok());
    check(
        ValidationStage::LocalIdentity,
        vec![(
            "an edge",
            quiet(&edge()),
            one(
                SchemaKey::new("listeners", "endpoint"),
                "enable a client listener",
            ),
        )],
    );
}

#[test]
fn the_announced_keys_are_those_that_the_listeners_present() -> Result<(), ConfigReport> {
    let mut config = parse(DUAL)?;
    // The document announces the key 10 for its name and 7 for its onion address.
    for (purpose, key) in [(ClientTls, 10), (ClientWss, 10), (ClientOnion, 7)] {
        let own = presenting(&config, purpose, None);
        assert_eq!(refused_keys(&config, &own, key), []);
    }
    let dns = SchemaKey::new("network", "dns_tls_spki_sha256");
    let onion = SchemaKey::new("network", "onion_tls_spki_sha256");
    for (purpose, key, setting) in [
        (ClientTls, 7, dns),
        (ClientWss, 7, dns),
        (ClientOnion, 10, onion),
    ] {
        let own = presenting(&config, purpose, None);
        assert_eq!(refused_keys(&config, &own, key), [setting]);
    }
    for purpose in [Federation, AdminLocal, AdminTls] {
        let own = presenting(&config, purpose, None);
        assert_eq!(refused_keys(&config, &own, 1), []);
    }
    // Nothing announced, nothing to compare.
    config.network.onion = None;
    if let Some(dns) = &mut config.network.dns {
        dns.tls_spki_sha256 = None;
    }
    for purpose in [ClientTls, ClientWss, ClientOnion] {
        let own = presenting(&config, purpose, None);
        assert_eq!(refused_keys(&config, &own, 1), []);
    }
    Ok(())
}

#[test]
fn a_certificate_from_an_authority_may_have_another_key_than_the_relay() -> Result<(), ConfigReport>
{
    let config = parse(DUAL)?;
    let certificate = Some("/etc/arcd/tls/server.crt");
    for purpose in [ClientTls, ClientWss] {
        assert_eq!(
            refused_keys(&config, &presenting(&config, purpose, certificate), 1),
            []
        );
    }
    // Clients of an onion service trust no authority.
    assert_eq!(
        refused_keys(&config, &presenting(&config, ClientOnion, certificate), 1),
        [SchemaKey::new("network", "onion_tls_spki_sha256")]
    );
    Ok(())
}

#[test]
fn only_the_coordinator_has_the_keys_of_the_account_service() {
    let files = [
        (
            "account_service_private_key_file",
            "/etc/arcd/keys/account-service.key",
        ),
        (
            "opaque_server_setup_file",
            "/etc/arcd/keys/opaque-server-setup.key",
        ),
        (
            "opaque_fake_credential_key_file",
            "/etc/arcd/keys/opaque-fake-credential.key",
        ),
        ("invitation_key_file", "/etc/arcd/keys/invitation.key"),
    ];
    for (field, file) in files {
        let line = format!("{field} = \"{file}\"\n");
        let key = SchemaKey::new("accounts", field);
        check(
            ValidationStage::LocalIdentity,
            vec![
                (
                    "a coordinator without the key",
                    mutate(PUBLIC, &line, ""),
                    one(key, "name the file"),
                ),
                (
                    "an edge with the key",
                    mutate(&edge(), "[accounts]\n", &format!("[accounts]\n{line}")),
                    one(key, "only the coordinator may hold this key"),
                ),
            ],
        );
    }
}

#[test]
fn only_registration_by_invitation_needs_the_invitation_key() {
    let without_key = mutate(
        PUBLIC,
        "invitation_key_file = \"/etc/arcd/keys/invitation.key\"\n",
        "",
    );
    for (registration, accepted) in [("invite", false), ("open", true), ("closed", true)] {
        let lines = format!("registration = \"{registration}\"");
        let text = mutate(&without_key, "registration = \"invite\"", &lines);
        assert_eq!(parse(&text).is_ok(), accepted, "{registration}");
        // The key may stay in place while registration is open or closed.
        let text = mutate(PUBLIC, "registration = \"invite\"", &lines);
        assert!(parse(&text).is_ok(), "{registration}");
    }
    // An edge does not decide about registration, so it needs no key for any policy.
    let edge = mutate(
        &edge(),
        "registration = \"open\"",
        "registration = \"invite\"",
    );
    assert!(parse(&edge).is_ok());
}

#[test]
fn directories_are_separate_and_secrets_lie_outside_them() {
    let state_dir = SchemaKey::new("storage", "state_dir");
    let backup_dir = SchemaKey::new("storage", "backup_dir");
    let runtime_dir = SchemaKey::new("server", "runtime_dir");
    let state = |path: &str| {
        mutate(
            PUBLIC,
            "state_dir = \"/srv/agenc/state\"",
            &format!("state_dir = \"{path}\""),
        )
    };
    let backup = |path: &str| {
        mutate(
            PUBLIC,
            "backup_dir = \"/srv/agenc-backups\"",
            &format!("backup_dir = \"{path}\""),
        )
    };
    let runtime = |path: &str| {
        mutate(
            PUBLIC,
            "runtime_dir = \"/run/arcd\"",
            &format!("runtime_dir = \"{path}\""),
        )
    };
    let below_data = "use a directory below server.data_dir";
    let not_data = "use a directory other than server.data_dir";
    let mut cases = vec![
        (
            "state outside the data directory",
            state("/srv/elsewhere"),
            one(state_dir, below_data),
        ),
        (
            "state in the data directory itself",
            state("/srv/agenc"),
            one(state_dir, below_data),
        ),
        (
            "backups inside the state directory",
            backup("/srv/agenc/state/backups"),
            one(state_dir, below_data),
        ),
        (
            "backups in the data directory itself",
            backup("/srv/agenc"),
            vec![(state_dir, below_data), (backup_dir, not_data)],
        ),
        (
            "backups inside the runtime directory",
            backup("/run/arcd/backups"),
            one(backup_dir, not_data),
        ),
        (
            "runtime in the data directory itself",
            runtime("/srv/agenc"),
            vec![(state_dir, below_data), (runtime_dir, not_data)],
        ),
    ];
    for directory in ["/srv/agenc/state", "/srv/agenc-backups", "/run/arcd"] {
        cases.push((
            "a secret in a directory of the daemon",
            mutate(
                PUBLIC,
                "master_key_file = \"/etc/arcd/keys/storage-master.key\"",
                &format!("master_key_file = \"{directory}/master.key\""),
            ),
            one(
                SchemaKey::new("storage", "master_key_file"),
                "outside the state, backup and runtime directories",
            ),
        ));
    }
    check(ValidationStage::LocalIdentity, cases);
}

#[test]
fn every_secret_file_is_kept_out_of_the_state_directory() {
    let secrets = [
        (DUAL, "storage-master"),
        (DUAL, "rollback-guard"),
        (DUAL, "login-index-g1"),
        (DUAL, "backup-signing"),
        (DUAL, "audit-signing"),
        (DUAL, "federation-signing"),
        (DUAL, "federation-tls"),
        (DUAL, "client-tls"),
        (DUAL, "onion-tls"),
        (DUAL, "admin-tls"),
        (DUAL, "account-service"),
        (DUAL, "opaque-server-setup"),
        (DUAL, "opaque-fake-credential"),
        (PUBLIC, "invitation"),
    ];
    for (golden, name) in secrets {
        let text = mutate(
            golden,
            &format!("\"/etc/arcd/keys/{name}.key\""),
            &format!("\"/srv/agenc/state/{name}.key\""),
        );
        let report = parse(&text).err();
        assert!(
            report.is_some_and(|report| report.issues().len() == 1
                && report.to_string().contains("keep this file outside")),
            "{name}"
        );
    }
}

#[test]
fn listeners_are_distinct_and_within_their_ceilings() {
    let all = SchemaKey::new("listeners", "endpoint");
    check(
        ValidationStage::ListenerUnion,
        vec![
            (
                "two listeners with one name",
                mutate(PUBLIC, "name = \"admin\"", "name = \"public\""),
                one(listener(1, "name"), "choose another name"),
            ),
            (
                "two enabled listeners at one address",
                mutate(
                    DUAL,
                    "bind = \"203.0.113.1:7001\"",
                    "bind = \"203.0.113.1:6697\"",
                ),
                one(listener(4, "bind"), "choose another address"),
            ),
            (
                "more client connections than the relay takes",
                mutate(PUBLIC, "max_connections = 50000", "max_connections = 50001"),
                one(
                    listener(0, "max_connections"),
                    "at most the value of limits.client_connections",
                ),
            ),
            (
                "65 admin connections",
                mutate(PUBLIC, "max_connections = 4", "max_connections = 65"),
                one(listener(1, "max_connections"), "at most 64"),
            ),
            (
                "65 federation connections",
                mutate(DUAL, "max_connections = 64", "max_connections = 65"),
                one(listener(2, "max_connections"), "at most 64"),
            ),
            (
                "a WebSocket listener that lets nobody in",
                mutate(
                    PUBLIC,
                    "purpose = \"client_tls\"",
                    "purpose = \"client_wss\"",
                ),
                one(listener(0, "allowed_origins"), "name the web origins"),
            ),
            (
                "two local admin listeners",
                with_listener(
                    PUBLIC,
                    "name = \"admin2\"\nenabled = true\npurpose = \"admin_local\"\nbind = \"/run/arcd/admin2.sock\"\nmax_connections = 4\nallowed_uids = [1001]\n",
                ),
                one(all, "at most one admin_local and one admin_tls"),
            ),
            (
                "two remote admin listeners",
                with_listener(
                    DUAL,
                    "name = \"admin2\"\nenabled = false\npurpose = \"admin_tls\"\nbind = \"203.0.113.1:7002\"\nmax_connections = 4\ntls_private_key_file = \"/etc/arcd/keys/admin2-tls.key\"\n",
                ),
                one(all, "at most one admin_local and one admin_tls"),
            ),
        ],
    );
}

#[test]
fn a_disabled_listener_may_keep_the_address_of_its_replacement() {
    let text = with_listener(
        PUBLIC,
        "name = \"public2\"\nenabled = false\npurpose = \"client_tls\"\nbind = \"203.0.113.1:6697\"\nmax_connections = 4\ntls_private_key_file = \"/etc/arcd/keys/client-tls.key\"\n",
    );
    assert!(parse(&text).is_ok());
}

#[test]
fn only_a_federated_coordinator_listens_for_peers() {
    let unused = "only a coordinator with federation.enabled = true uses it";
    let second = with_listener(
        DUAL,
        "name = \"federation2\"\nenabled = true\npurpose = \"federation\"\nbind = \"203.0.113.1:7002\"\nmax_connections = 64\n",
    );
    check(
        ValidationStage::ListenerUnion,
        vec![
            (
                "federation is off",
                mutate(
                    &mutate(
                        DUAL,
                        "[federation]\nenabled = true",
                        "[federation]\nenabled = false",
                    ),
                    "enabled = true\n\n[storage]",
                    "enabled = false\n\n[storage]",
                ),
                one(listener(2, "enabled"), unused),
            ),
            (
                "the node is an edge",
                mutate(
                    &edge(),
                    "name = \"federation\"\nenabled = false",
                    "name = \"federation\"\nenabled = true",
                ),
                one(listener(2, "enabled"), unused),
            ),
            (
                "a coordinator without a federation listener",
                without_listener(DUAL, "federation"),
                one(
                    SchemaKey::new("listeners", "endpoint"),
                    "enable exactly one federation listener",
                ),
            ),
            (
                "a coordinator with two federation listeners",
                second,
                one(
                    SchemaKey::new("listeners", "endpoint"),
                    "enable exactly one federation listener",
                ),
            ),
        ],
    );
}

/// The rows of two more federation peers: a second edge, and another coordinator.
const SECOND_EDGE: &str = "[[federation.peer]]\nserver_id = \"BAQEBAQEBAQEBAQEBAQEBA\"\nserver_name = \"third.example\"\nrole = \"edge\"\nendpoints = []\nsigning_key_fingerprint = \"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU\"\ntls_spki_sha256 = \"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\"\nenabled = true\n";
const SECOND_COORDINATOR: &str = "[[federation.peer]]\nserver_id = \"BAQEBAQEBAQEBAQEBAQEBA\"\nserver_name = \"other.example\"\nrole = \"coordinator\"\nendpoints = [\"tcp:203.0.113.6:7000\"]\nsigning_key_fingerprint = \"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU\"\ntls_spki_sha256 = \"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\"\nenabled = true\n";

fn with_peer(text: &str, row: &str) -> String {
    mutate(
        text,
        "enabled = true\n\n[storage]",
        &format!("enabled = true\n\n{row}\n[storage]"),
    )
}

#[test]
fn federation_has_its_keys_its_way_and_its_peers() {
    let tcp = "\"tcp:203.0.113.5:7000\"";
    let onion = format!("\"onion:{}.onion:6697\"", "c".repeat(56));
    let edge_text = edge();
    let through_tor = |endpoints: &str| {
        mutate(
            &mutate(&edge_text, tcp, endpoints),
            "[federation]\nenabled = true\n",
            "[federation]\nenabled = true\ntor_socks_endpoint = \"127.0.0.1:9050\"\n",
        )
    };
    let start = edge_text.find("[[federation.peer]]").unwrap_or_default();
    let end = edge_text.find("[storage]").unwrap_or_default();
    check(
        ValidationStage::Topology,
        vec![
            (
                "federation without a signing key",
                mutate(
                    DUAL,
                    "signing_private_key_file = \"/etc/arcd/keys/federation-signing.key\"\n",
                    "",
                ),
                one(
                    SchemaKey::new("federation", "signing_private_key_file"),
                    "name the file with the signing key",
                ),
            ),
            (
                "federation without a TLS key",
                mutate(
                    DUAL,
                    "tls_private_key_file = \"/etc/arcd/keys/federation-tls.key\"\n",
                    "",
                ),
                one(
                    SchemaKey::new("federation", "tls_private_key_file"),
                    "name the file with the TLS key",
                ),
            ),
            (
                "an onion endpoint without Tor",
                mutate(&edge_text, tcp, &onion),
                one(
                    SchemaKey::new("federation", "tor_socks_endpoint"),
                    "set the SOCKS address of the local Tor",
                ),
            ),
            (
                "an edge that would connect directly when Tor fails",
                through_tor(&format!("{onion}, {tcp}")),
                one(peer(0, "endpoints"), "use onion or tcp addresses, not both"),
            ),
            (
                "an edge without a peer",
                format!("{}{}", &edge_text[..start], &edge_text[end..]),
                one(
                    SchemaKey::new("federation", "peer"),
                    "keep exactly one peer",
                ),
            ),
            (
                "an edge with two peers",
                with_peer(&edge_text, SECOND_COORDINATOR),
                vec![
                    (
                        SchemaKey::new("federation", "peer"),
                        "keep exactly one peer",
                    ),
                    (
                        peer(1, "server_id"),
                        "use the value of network.coordinator_server_id",
                    ),
                ],
            ),
        ],
    );
    let two = format!("{onion}, {}", mutate(&onion, "6697", "6698"));
    for endpoints in [&onion, &two] {
        assert!(parse(&through_tor(endpoints)).is_ok());
    }
}

#[test]
fn a_peer_can_be_prepared_while_federation_is_off() {
    let enabled = append_to_table(PUBLIC, "federation", SECOND_EDGE);
    check(
        ValidationStage::Topology,
        vec![(
            "an enabled peer without federation",
            enabled.clone(),
            one(
                peer(0, "enabled"),
                "disable this peer, or set federation.enabled = true",
            ),
        )],
    );
    let prepared = mutate(
        &enabled,
        "tls_spki_sha256 = \"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\"\nenabled = true",
        "tls_spki_sha256 = \"BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\"\nenabled = false",
    );
    assert!(parse(&prepared).is_ok());
}

#[test]
fn a_peer_fits_the_role_of_the_local_node() {
    let on_edge = |old: &str, new: &str| mutate(&edge(), old, new);
    let on_coordinator = |old: &str, new: &str| mutate(DUAL, old, new);
    check(
        ValidationStage::Topology,
        vec![
            (
                "the coordinator is its own peer",
                on_coordinator(
                    "server_id = \"AwMDAwMDAwMDAwMDAwMDAw\"",
                    "server_id = \"AgICAgICAgICAgICAgICAg\"",
                ),
                one(peer(0, "server_id"), "this is the one of the local node"),
            ),
            (
                "the coordinator has a second coordinator",
                on_coordinator("role = \"edge\"", "role = \"coordinator\""),
                one(peer(0, "role"), "use \"edge\""),
            ),
            (
                "the coordinator would dial an edge",
                on_coordinator("endpoints = []", "endpoints = [\"tcp:203.0.113.5:7000\"]"),
                one(peer(0, "endpoints"), "the edges connect to the coordinator"),
            ),
            (
                "the peer of an edge is not the coordinator of the network",
                on_edge(
                    &format!("server_id = \"{SRV3}\"\nserver_name"),
                    "server_id = \"BAQEBAQEBAQEBAQEBAQEBA\"\nserver_name",
                ),
                one(
                    peer(0, "server_id"),
                    "use the value of network.coordinator_server_id",
                ),
            ),
            (
                "the peer of an edge is an edge",
                on_edge(
                    "server_name = \"hub.example\"\nrole = \"coordinator\"",
                    "server_name = \"hub.example\"\nrole = \"edge\"",
                ),
                one(peer(0, "role"), "use \"coordinator\""),
            ),
            (
                "an edge does not know where the coordinator is",
                on_edge("endpoints = [\"tcp:203.0.113.5:7000\"]", "endpoints = []"),
                one(peer(0, "endpoints"), "name an address"),
            ),
        ],
    );
}

#[test]
fn no_two_peers_share_an_identity() {
    assert!(parse(&with_peer(DUAL, SECOND_EDGE)).is_ok());
    let earlier = "an earlier peer has the same value";
    let changes = [
        (
            "BAQEBAQEBAQEBAQEBAQEBA",
            "AwMDAwMDAwMDAwMDAwMDAw",
            "server_id",
            earlier,
        ),
        ("third.example", "edge.example", "server_name", earlier),
        (
            "third.example",
            "chat.example",
            "server_name",
            "this is the name of the local node",
        ),
        (
            "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "tls_spki_sha256",
            earlier,
        ),
        (
            "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU",
            "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg",
            "signing_key_fingerprint",
            earlier,
        ),
        (
            "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU",
            "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY",
            "signing_key_fingerprint",
            "this is the value of tls_spki_sha256",
        ),
    ];
    check(
        ValidationStage::Topology,
        changes
            .into_iter()
            .map(|(old, new, field, instruction)| {
                let row = mutate(SECOND_EDGE, old, new);
                (
                    field,
                    with_peer(DUAL, &row),
                    one(peer(1, field), instruction),
                )
            })
            .collect(),
    );
}

const SECOND_OPERATOR: &str = "\n[[moderation.operator]]\noperator_id = \"BgYGBgYGBgYGBgYGBgYGBg\"\nsigning_key_fingerprint = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\ntls_spki_sha256 = \"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg\"\npermissions = [\"observe\"]\nenabled = true\n";

#[test]
fn no_two_operators_share_an_identity() {
    // Both groups may connect to the local admin socket, and the first operator has one of them.
    let base = mutate(
        DUAL,
        "allowed_uids = [1000]\n",
        "allowed_uids = [1000]\nallowed_gids = [100, 101]\n",
    );
    let base = mutate(
        &base,
        "local_uids = [1000]\n",
        "local_uids = [1000]\nlocal_gids = [100]\n",
    );
    assert!(parse(&format!("{base}{SECOND_OPERATOR}")).is_ok());
    let earlier = "an earlier operator has the same value";
    let changes = [
        (
            "BgYGBgYGBgYGBgYGBgYGBg",
            "BAQEBAQEBAQEBAQEBAQEBA",
            "operator_id",
            earlier,
        ),
        (
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY",
            "signing_key_fingerprint",
            earlier,
        ),
        (
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg",
            "signing_key_fingerprint",
            "this is the value of tls_spki_sha256",
        ),
        (
            "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg",
            "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU",
            "tls_spki_sha256",
            earlier,
        ),
        (
            "permissions",
            "local_uids = [1000]\npermissions",
            "local_uids",
            "remove the user that an earlier operator has",
        ),
        (
            "permissions",
            "local_gids = [100]\npermissions",
            "local_gids",
            "remove the group that an earlier operator has",
        ),
    ];
    check(
        ValidationStage::Topology,
        changes
            .into_iter()
            .map(|(old, new, field, instruction)| {
                let row = mutate(SECOND_OPERATOR, old, new);
                (
                    field,
                    format!("{base}{row}"),
                    one(operator(1, field), instruction),
                )
            })
            .collect(),
    );
}

#[test]
fn operators_can_reach_the_admin_listeners() {
    let pin = "tls_spki_sha256 = \"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU\"\n";
    let remote = one(
        SchemaKey::new("moderation", "operator"),
        "set tls_spki_sha256 of an enabled operator",
    );
    check(
        ValidationStage::Topology,
        vec![
            (
                "a user that may not connect",
                mutate(PUBLIC, "local_uids = [1000]", "local_uids = [2000]"),
                one(operator(0, "local_uids"), "add these users to allowed_uids"),
            ),
            (
                "a group that may not connect",
                mutate(PUBLIC, "local_gids = []", "local_gids = [100]"),
                one(
                    operator(0, "local_gids"),
                    "add these groups to allowed_gids",
                ),
            ),
            (
                "a remote admin listener for nobody",
                mutate(DUAL, pin, ""),
                remote.clone(),
            ),
            (
                "a remote admin listener for a disabled operator",
                mutate(
                    DUAL,
                    "\"process\"]\nenabled = true",
                    "\"process\"]\nenabled = false",
                ),
                remote,
            ),
        ],
    );
    // Without a local admin listener the user IDs of an operator have no effect.
    let start = DUAL.find("[[listeners.endpoint]]\nname = \"admin\"\n");
    let end = DUAL.find("[[listeners.endpoint]]\nname = \"admin-tls\"");
    let remote_only = start
        .zip(end)
        .map(|(start, end)| format!("{}{}", &DUAL[..start], &DUAL[end..]));
    assert!(remote_only.is_some_and(|text| parse(&text).is_ok()));
}

#[test]
fn limits_agree_with_each_other_and_with_the_memory_budget() {
    let budget = |bytes: u64, workers: u64| {
        let text = mutate(
            PUBLIC,
            "memory_budget_bytes = 6442450944",
            &format!("memory_budget_bytes = {bytes}"),
        );
        mutate(
            &text,
            "crypto_worker_threads = 4",
            &format!("crypto_worker_threads = {workers}"),
        )
    };
    let memory = SchemaKey::new("server", "memory_budget_bytes");
    let snapshots = SchemaKey::new("limits", "query_snapshot_bytes_global");
    let conversation = SchemaKey::new("conversations", "conversation_max_bytes");
    let total = SchemaKey::new("conversations", "total_max_bytes");
    let limit = |old: &str, new: &str| mutate(PUBLIC, old, new);
    let output = |control: u64| {
        mutate(
            &limit(
                "client_output_bytes = 1048576",
                "client_output_bytes = 262144",
            ),
            "client_control_output_bytes = 65536",
            &format!("client_control_output_bytes = {control}"),
        )
    };
    let handshakes =
        |limit: u64| append_to_table(DUAL, "limits", &format!("tls_handshakes = {limit}"));
    check(
        ValidationStage::ResourceArithmetic,
        vec![
            (
                "more crypto workers than jobs",
                limit("crypto_worker_threads = 4", "crypto_worker_threads = 13"),
                one(
                    SchemaKey::new("server", "crypto_worker_threads"),
                    "limits.channel_key_jobs + limits.opaque_jobs",
                ),
            ),
            (
                "no room for the largest answer beside the control lines",
                output(196_609),
                one(
                    SchemaKey::new("limits", "client_output_bytes"),
                    "use at least client_control_output_bytes + response_batch_bytes",
                ),
            ),
            (
                "more invitations in a channel than in the network",
                limit("invites_global = 100000", "invites_global = 100"),
                one(
                    SchemaKey::new("limits", "invites_per_channel"),
                    "use at most invites_global",
                ),
            ),
            (
                "more invitations of one user than in the network",
                mutate(
                    &limit("invites_global = 100000", "invites_global = 20"),
                    "invites_per_channel = 256",
                    "invites_per_channel = 20",
                ),
                one(
                    SchemaKey::new("limits", "invites_per_principal"),
                    "use at most invites_global",
                ),
            ),
            (
                "more rows in one snapshot than in all",
                limit(
                    "query_snapshot_rows_global = 100000",
                    "query_snapshot_rows_global = 512",
                ),
                one(
                    SchemaKey::new("limits", "query_snapshot_rows"),
                    "use at most query_snapshot_rows_global",
                ),
            ),
            (
                "a channel whose members nobody can list",
                limit("members_per_channel = 4096", "members_per_channel = 10000"),
                one(
                    SchemaKey::new("limits", "members_per_channel"),
                    "use less than query_snapshot_rows",
                ),
            ),
            (
                "four listeners with TLS for three handshakes",
                handshakes(3),
                one(
                    SchemaKey::new("limits", "tls_handshakes"),
                    "use at least the number of enabled listeners with TLS",
                ),
            ),
            (
                "a database that fits into no backup",
                limit(
                    "backup_max_bytes = 107374182400",
                    "backup_max_bytes = 85899345919",
                ),
                one(
                    SchemaKey::new("storage", "database_max_bytes"),
                    "use at most backup_max_bytes",
                ),
            ),
            (
                "one conversation larger than all",
                limit(
                    "total_max_bytes = 42949672960",
                    "total_max_bytes = 268435455",
                ),
                one(conversation, "use at most total_max_bytes"),
            ),
            (
                "conversations that fill more than half of the database",
                limit(
                    "total_max_bytes = 42949672960",
                    "total_max_bytes = 42949672961",
                ),
                one(total, "use at most half of storage.database_max_bytes"),
            ),
            (
                "a budget below the fixed costs",
                budget(536_870_912, 3),
                one(memory, "raise this or lower crypto_worker_threads"),
            ),
            (
                "a budget of which 32 bytes are left",
                budget(536_870_912, 2),
                vec![
                    (memory, "the largest connection does not fit into it"),
                    (snapshots, "raise server.memory_budget_bytes"),
                ],
            ),
            (
                "more snapshots than memory",
                mutate(
                    &budget(1_073_741_824, 4),
                    "query_snapshot_bytes_global = 67108864",
                    "query_snapshot_bytes_global = 536870912",
                ),
                one(snapshots, "raise server.memory_budget_bytes"),
            ),
        ],
    );
    // The last values that agree.
    for text in [
        output(196_608),
        handshakes(4),
        limit(
            "backup_max_bytes = 107374182400",
            "backup_max_bytes = 85899345920",
        ),
        limit(
            "total_max_bytes = 42949672960",
            "total_max_bytes = 268435456",
        ),
    ] {
        assert!(parse(&text).is_ok());
    }
}

#[test]
fn one_report_names_the_violations_of_all_stages() {
    let text = mutate(
        &mutate(
            &without_listener(DUAL, "onion"),
            "bind = \"203.0.113.1:7001\"",
            "bind = \"203.0.113.1:6697\"",
        ),
        "role = \"edge\"",
        "role = \"coordinator\"",
    );
    let text = append_to_table(&text, "limits", "invites_global = 10");
    let report = parse(&text).err();
    let keys = report
        .iter()
        .flat_map(|report| report.issues())
        .map(|issue| (issue.stage, issue.key.to_string()))
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        [
            (
                ValidationStage::LocalIdentity,
                "network.onion_address".to_owned()
            ),
            (
                ValidationStage::ListenerUnion,
                "listeners.endpoint[4].bind".to_owned()
            ),
            (
                ValidationStage::Topology,
                "federation.peer[0].role".to_owned()
            ),
            (
                ValidationStage::ResourceArithmetic,
                "limits.invites_per_channel".to_owned()
            ),
            (
                ValidationStage::ResourceArithmetic,
                "limits.invites_per_principal".to_owned()
            ),
        ]
    );
    assert!(report.is_some_and(|report| {
        report
            .issues()
            .iter()
            .all(|issue| matches!(issue.error, ConfigError::Conflict(_)))
    }));
}
