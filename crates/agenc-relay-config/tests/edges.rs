#![forbid(unsafe_code)]

//! Listener shapes, array ceilings, scalar literals, report rendering, path resolution, and
//! secret-file identity checks.

mod support;

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use agenc_relay_config::{
    Config, ConfigError, FileFault, HttpsOrigin, PathResolver, RATE_ROWS, RegistrationPolicy,
    SchemaKey, SecretLength, SecretSet, SocksEndpoint, ValidationDepth, ValidationStage,
    load_config, open_secret_file, open_secret_file_with_hook,
};
use support::{PUBLIC, Sandbox, edge, mutate, parse};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn has_field(text: &str, field: &str) -> bool {
    parse(text).err().is_some_and(|report| {
        report
            .issues()
            .iter()
            .any(|issue| issue.key.field() == field)
    })
}

/// The first problem of a document.
fn first_issue(text: &str) -> Option<(ValidationStage, String, ConfigError)> {
    let report = parse(text).err()?;
    let issue = report.issues().first()?;
    Some((issue.stage, issue.key.to_string(), issue.error))
}

#[test]
fn a_peer_has_at_most_eight_distinct_endpoints() {
    let with_endpoints = |endpoints: &[String]| {
        mutate(
            &edge(),
            "endpoints = [\"tcp:203.0.113.5:7000\"]",
            &format!("endpoints = [{}]", endpoints.join(", ")),
        )
    };
    let endpoints = (0..9)
        .map(|index| format!("\"tcp:203.0.113.{}:7000\"", index + 10))
        .collect::<Vec<_>>();
    assert!(parse(&with_endpoints(&endpoints[..8])).is_ok());
    let same = vec![endpoints[0].clone(); 2];
    for refused in [&endpoints, &same] {
        assert_eq!(
            first_issue(&with_endpoints(refused)),
            Some((
                ValidationStage::Scalars,
                "federation.peer[0].endpoints".to_owned(),
                ConfigError::InvalidValue
            ))
        );
    }
}

#[test]
fn the_name_of_a_relay_has_at_most_127_characters() {
    let name = |last: usize| format!("{}.{}.example", "a".repeat(60), "b".repeat(last));
    let of_this = |last| {
        let line = format!("\nname = \"{}\"", name(last));
        mutate(PUBLIC, "\nname = \"chat.example\"", &line)
    };
    let of_another = |last| mutate(&edge(), "hub.example", &name(last));
    for (fits, too_long, key) in [
        (of_this(58), of_this(59), "server.name"),
        (
            of_another(58),
            of_another(59),
            "federation.peer[0].server_name",
        ),
    ] {
        assert!(parse(&fits).is_ok(), "{key}");
        assert_eq!(
            first_issue(&too_long),
            Some((
                ValidationStage::Scalars,
                key.to_owned(),
                ConfigError::Conflict("use at most 127 characters")
            ))
        );
    }
    // Clients look up the other name in the DNS, which allows more.
    let line = format!("dns_name = \"{}\"", name(63));
    assert!(parse(&mutate(PUBLIC, "dns_name = \"chat.example\"", &line)).is_ok());
}

#[test]
fn a_port_for_clients_belongs_to_an_address() {
    for (text, missing) in [
        (
            mutate(PUBLIC, "dns_name = \"chat.example\"\n", ""),
            "network.dns_name",
        ),
        (
            mutate(
                PUBLIC,
                "dns_port = 6697\n",
                "dns_port = 6697\nonion_port = 6697\n",
            ),
            "network.onion_address",
        ),
    ] {
        assert_eq!(
            first_issue(&text),
            Some((
                ValidationStage::RootSchema,
                missing.to_owned(),
                ConfigError::MissingValue
            ))
        );
    }
}

/// The public document with a third listener, which is off.
fn with_listener(purpose: &str, bind: &str, lines: &str) -> String {
    let row = format!(
        "[[listeners.endpoint]]\nname = \"third\"\nenabled = false\npurpose = \"{purpose}\"\n\
         bind = \"{bind}\"\nmax_connections = 1\n{lines}"
    );
    mutate(
        PUBLIC,
        "\n[federation]\n",
        &format!("\n{row}\n[federation]\n"),
    )
}

#[test]
fn a_listener_has_only_the_keys_that_its_purpose_uses() {
    let tcp = "203.0.113.1:7001";
    let socket = "/run/arcd/third.sock";
    let key_file = "tls_private_key_file = \"/etc/arcd/keys/third.key\"\n";
    let certificate = "tls_certificate_file = \"/etc/arcd/tls/third.crt\"\n";
    let origins = "allowed_origins = [\"https://chat.example\"]\n";
    let missing_origin = "allow_missing_origin = true\n";
    let uids = "allowed_uids = [1000]\n";
    let gids = "allowed_gids = [1000]\n";
    let lines = [key_file, certificate, origins, missing_origin, uids, gids];
    let purposes = [
        ("client_tls", tcp, vec![key_file, certificate]),
        (
            "client_wss",
            tcp,
            vec![key_file, certificate, origins, missing_origin],
        ),
        ("client_onion", socket, vec![key_file, certificate]),
        ("federation", tcp, vec![]),
        ("admin_local", socket, vec![uids, gids]),
        ("admin_tls", tcp, vec![key_file, certificate]),
    ];
    for (purpose, bind, used) in purposes {
        let complete = with_listener(purpose, bind, &used.concat());
        // The public document has a local admin listener already.
        assert_eq!(
            first_issue(&complete).map(|(stage, _, _)| stage),
            (purpose == "admin_local").then_some(ValidationStage::ListenerUnion),
            "{purpose}"
        );
        for line in lines.iter().filter(|line| !used.contains(line)) {
            let field = line.split(' ').next().unwrap_or_default();
            let text = with_listener(purpose, bind, &format!("{}{line}", used.concat()));
            assert!(
                first_issue(&text).is_some_and(|(stage, key, error)| {
                    stage == ValidationStage::Scalars
                        && key == format!("listeners.endpoint[2].{field}")
                        && error.to_string().starts_with("remove this")
                }),
                "{purpose} accepted {field}"
            );
        }
    }
}

#[test]
fn a_listener_with_tls_names_its_private_key() {
    for (purpose, bind) in [
        ("client_tls", "203.0.113.1:7001"),
        ("client_wss", "203.0.113.1:7001"),
        ("client_onion", "/run/arcd/third.sock"),
        ("admin_tls", "203.0.113.1:7001"),
    ] {
        for lines in ["", "tls_certificate_file = \"/etc/arcd/tls/third.crt\"\n"] {
            assert_eq!(
                first_issue(&with_listener(purpose, bind, lines)),
                Some((
                    ValidationStage::RootSchema,
                    "listeners.endpoint[2].tls_private_key_file".to_owned(),
                    ConfigError::MissingValue
                )),
                "{purpose}"
            );
        }
    }
}

#[test]
fn the_path_of_a_socket_has_at_most_107_bytes() {
    let listener = |purpose: &str, bytes: usize| {
        let lines = "tls_private_key_file = \"/etc/arcd/keys/third.key\"\n";
        with_listener(purpose, &format!("/run/{}", "s".repeat(bytes - 5)), lines)
    };
    assert!(parse(&listener("client_onion", 107)).is_ok());
    assert!(
        first_issue(&listener("client_onion", 108)).is_some_and(|(stage, key, error)| {
            stage == ValidationStage::Scalars
                && key == "listeners.endpoint[2].bind"
                && error.to_string().contains("at most 107 bytes")
        })
    );
}

#[test]
fn listener_values_are_bounded() {
    let origins = |origins: &[String]| {
        with_listener(
            "client_wss",
            "203.0.113.1:443",
            &format!(
                "tls_private_key_file = \"/etc/arcd/keys/third.key\"\nallowed_origins = [{}]\n",
                origins.join(", ")
            ),
        )
    };
    let many = (0..65)
        .map(|index| format!("\"https://o{index}.example\""))
        .collect::<Vec<_>>();
    assert!(parse(&origins(&many[..64])).is_ok());
    assert!(has_field(&origins(&many), "allowed_origins"));
    assert!(has_field(&origins(&["\"\"".to_owned()]), "allowed_origins"));
    let addresses = [
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:8443",
        "https://192.0.2.7",
    ]
    .map(|origin| format!("\"{origin}\""));
    assert!(parse(&origins(&addresses)).is_ok());

    let uids = |count: u32| {
        let uids = (0..count)
            .map(|index| (1000 + index).to_string())
            .collect::<Vec<_>>();
        mutate(
            PUBLIC,
            "allowed_uids = [1000]",
            &format!("allowed_uids = [{}]", uids.join(", ")),
        )
    };
    assert!(parse(&uids(64)).is_ok());
    assert!(has_field(&uids(65), "allowed_uids"));
    assert!(has_field(
        &mutate(PUBLIC, "max_connections = 50000", "max_connections = 0"),
        "max_connections"
    ));
    for (bind, accepted) in [
        ("[2001:db8::1]:6697", true),
        ("[::]:6697", false),
        ("[ff02::1]:6697", false),
        ("255.255.255.255:6697", false),
    ] {
        let text = mutate(
            PUBLIC,
            "bind = \"203.0.113.1:6697\"",
            &format!("bind = \"{bind}\""),
        );
        assert_eq!(!has_field(&text, "bind"), accepted, "{bind}");
    }
}

#[test]
fn table_arrays_enforce_presence_and_ceilings() {
    let start = PUBLIC.find("[[moderation.operator]]\n");
    let Some(start) = start else {
        assert!(start.is_some(), "public golden lost its operator");
        return;
    };
    let without = &PUBLIC[..start];
    assert!(
        parse(without)
            .err()
            .is_some_and(|report| report.issues().iter().any(|issue| {
                issue.key.field() == "operator" && issue.error == ConfigError::MissingValue
            }))
    );
    let operators = |count: usize| -> String {
        let blocks: Vec<String> = (0..count)
            .map(|index| {
                let first = char::from(ALPHABET.get(index % 64).copied().unwrap_or(b'A'));
                let second = if index >= 64 { 'B' } else { 'A' };
                format!(
                    "[[moderation.operator]]\noperator_id = \"{first}{second}QEBAQEBAQEBAQEBAQEBA\"\nsigning_key_fingerprint = \"{first}{second}YGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY\"\npermissions = [\"observe\"]\nenabled = true\n\n"
                )
            })
            .collect();
        format!("{}{}", &PUBLIC[..start], blocks.concat())
    };
    assert!(
        parse(&operators(64)).is_ok(),
        "{:?}",
        parse(&operators(64)).err().map(|r| r.to_string())
    );
    assert!(
        parse(&operators(65))
            .err()
            .is_some_and(|report| report.issues().iter().any(|issue| {
                issue.key.field() == "operator" && issue.error == ConfigError::InvalidValue
            }))
    );
}

#[test]
fn optional_rows_and_registration_fall_back_to_defaults() -> TestResult {
    let Some(row) = RATE_ROWS.first() else {
        return Err("rate table is empty".into());
    };
    let block = format!(
        "[limits.rate.{}]\nrefill_tokens = {}\nrefill_seconds = {}\nburst = {}\n",
        row.name, row.default.refill_tokens, row.default.refill_seconds, row.default.burst
    );
    let config = parse(&mutate(PUBLIC, &block, ""))?;
    assert_eq!(config.limits.rates.get(row.key), row.default);
    let config = parse(&mutate(PUBLIC, "registration = \"invite\"\n", ""))?;
    assert_eq!(config.accounts.registration, RegistrationPolicy::Invite);
    Ok(())
}

#[test]
fn structural_issues_stop_before_cross_field_rules_and_reports_render() {
    let text = mutate(
        &mutate(PUBLIC, "[privacy]\n", "[privacy]\nbogus = 1\n"),
        "crypto_worker_threads = 4",
        "crypto_worker_threads = 13",
    );
    let report = parse(&text).err();
    assert!(
        report
            .as_ref()
            .is_some_and(|report| report.has_structural_issue())
    );
    assert!(report.as_ref().is_some_and(|report| {
        report
            .issues()
            .iter()
            .all(|issue| issue.stage == ValidationStage::RootSchema)
    }));
    assert!(report.is_some_and(|report| report.to_string()
        == "root-schema: privacy: there is a key here that arcd does not know; look for a \
            spelling mistake"));

    let start = PUBLIC.find("[[moderation.operator]]\n").unwrap_or(0);
    assert!(start > 0, "public golden lost its operator");
    let operators: Vec<String> = (0..64)
        .map(|index| {
            let first = char::from(ALPHABET.get(index).copied().unwrap_or(b'A'));
            format!("[[moderation.operator]]\noperator_id = \"{first}AQEBAQEBAQEBAQEBAQEBA\"\nsigning_key_fingerprint = \"short\"\npermissions = []\nenabled = true\n\n")
        })
        .collect();
    let flood = format!("{}{}", &PUBLIC[..start], operators.concat());
    let report = parse(&flood).err();
    assert!(
        report
            .as_ref()
            .is_some_and(|report| report.is_truncated() && report.issues().len() == 100)
    );
    let rendered = report.map(|report| report.to_string()).unwrap_or_default();
    assert!(rendered.ends_with("; further issues omitted"));
    assert_eq!(rendered.matches("; ").count(), 100);

    assert_eq!(
        SchemaKey::indexed("listeners.endpoint", 2, "bind").to_string(),
        "listeners.endpoint[2].bind"
    );
    assert_eq!(SchemaKey::new("limits.rate", "").to_string(), "limits.rate");
    for stage in [
        ValidationStage::RootSchema,
        ValidationStage::Scalars,
        ValidationStage::PathsAndFileTypes,
        ValidationStage::KeyParsing,
        ValidationStage::LocalIdentity,
        ValidationStage::ListenerUnion,
        ValidationStage::Topology,
        ValidationStage::ResourceArithmetic,
    ] {
        assert!(
            stage
                .as_str()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
        assert_eq!(
            stage.is_structural(),
            matches!(
                stage,
                ValidationStage::RootSchema | ValidationStage::Scalars
            )
        );
    }
    for error in [
        ConfigError::File(FileFault::Missing),
        ConfigError::Syntax(7),
        ConfigError::InvalidDocument,
        ConfigError::MissingValue,
        ConfigError::InvalidValue,
        ConfigError::UnknownKey,
        ConfigError::Overflow,
        ConfigError::Conflict("use another value"),
        ConfigError::HostControl,
    ] {
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn scalar_literals_cover_ipv6_origins_socks_and_base64_lengths() {
    assert!(has_field(
        &mutate(
            PUBLIC,
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\"",
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\""
        ),
        "network_id"
    ));
    assert!(has_field(
        &mutate(
            PUBLIC,
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\"",
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQB\""
        ),
        "network_id"
    ));
    for good in [
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:8443",
        "https://192.0.2.1",
        "https://chat.example:8443",
    ] {
        assert!(
            HttpsOrigin::parse(good).is_ok_and(|origin| origin.as_str() == good),
            "{good}"
        );
    }
    for bad in [
        "https://[::1]x:443",
        "https://[2001:db8::1",
        "https://chat.example:",
        "https://192.0.2.1:70000",
        "https://[2001:DB8::1]",
        "https://exa_mple",
        "https://",
    ] {
        assert_eq!(
            HttpsOrigin::parse(bad).err(),
            Some(ConfigError::InvalidValue),
            "{bad}"
        );
    }
    assert_eq!(
        SocksEndpoint::parse("/run/tor/socks"),
        Ok(SocksEndpoint::Unix(PathBuf::from("/run/tor/socks")))
    );
    assert_eq!(
        SocksEndpoint::parse("/run/../socks").err(),
        Some(ConfigError::InvalidValue)
    );
    assert_eq!(
        SocksEndpoint::parse("10.0.0.1:9050").err(),
        Some(ConfigError::InvalidValue)
    );
    assert!(matches!(
        SocksEndpoint::parse("127.0.0.1:9050"),
        Ok(SocksEndpoint::Loopback(_))
    ));
    assert!(matches!(
        SocksEndpoint::parse("[::1]:9050"),
        Ok(SocksEndpoint::Loopback(_))
    ));
    assert_eq!(
        SocksEndpoint::parse("localhost:9050").err(),
        Some(ConfigError::InvalidValue)
    );
}

#[test]
fn path_resolution_rejects_relative_and_dotted_input() -> TestResult {
    assert!(PathResolver::with_base(PathBuf::from("relative")).is_err());
    assert!(PathResolver::with_base(PathBuf::from("/tmp/../x")).is_err());
    let resolver = PathResolver::with_base(PathBuf::from("/etc/arcd"))?;
    assert!(resolver.resolve("../x").is_err());
    assert!(resolver.resolve("/abs/../x").is_err());
    assert_eq!(
        resolver.resolve("keys/x")?,
        PathBuf::from("/etc/arcd/keys/x")
    );
    assert_eq!(resolver.resolve("/abs/x")?, PathBuf::from("/abs/x"));
    let none = PathResolver::none();
    assert!(none.resolve("keys/x").is_err());
    assert_eq!(none.resolve("/abs/x")?, PathBuf::from("/abs/x"));

    let sandbox = Sandbox::create()?;
    sandbox.populate_host_layout()?;
    let text = sandbox.localize(PUBLIC);
    let path = sandbox.config_file(&text)?;
    let link = sandbox.root().join("etc/link.toml");
    symlink(&path, &link)?;
    assert!(load_config(&link, ValidationDepth::Document).is_err());
    assert!(PathResolver::for_config_file(&path).is_ok());
    assert!(PathResolver::for_config_file(Path::new("/nonexistent-dir/config.toml")).is_err());

    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let host = |text: &str| Config::parse_text(text, &resolver, ValidationDepth::Host);
    sandbox.file("etc/motd.txt", b"welcome\n", 0o644)?;
    let with_motd = text.replace(
        "[privacy]\n",
        &format!(
            "[privacy]\nmotd_file = \"{}/etc/motd.txt\"\n",
            sandbox.root().display()
        ),
    );
    assert!(
        host(&with_motd).is_ok(),
        "{:?}",
        host(&with_motd).err().map(|r| r.to_string())
    );
    let nested = text.replace(
        "keys/storage-master.key\"",
        "keys/storage-master.key/inner\"",
    );
    assert!(
        host(&nested)
            .err()
            .is_some_and(|report| report.issues().iter().any(|issue| {
                issue.stage == ValidationStage::PathsAndFileTypes
                    && issue.key.field() == "master_key_file"
            }))
    );
    fs::remove_dir_all(sandbox.root().join("data/state"))?;
    sandbox.file("data/state", b"", 0o700)?;
    assert!(host(&text).err().is_some_and(|report| {
        report
            .issues()
            .iter()
            .any(|issue| issue.key.field() == "state_dir")
    }));
    fs::remove_file(sandbox.root().join("data/state"))?;
    sandbox.dir("data/real-state", 0o700)?;
    symlink(
        sandbox.root().join("data/real-state"),
        sandbox.root().join("data/state"),
    )?;
    assert!(host(&text).err().is_some_and(|report| {
        report
            .issues()
            .iter()
            .any(|issue| issue.key.field() == "state_dir")
    }));
    Ok(())
}

#[test]
fn secret_identity_is_rechecked_after_open() -> TestResult {
    assert_eq!(
        open_secret_file(Path::new("/tmp/../x.key"), SecretLength::Exact(32)).err(),
        Some(ConfigError::InvalidValue)
    );
    let sandbox = Sandbox::create()?;
    let path = sandbox.file("keys/mode.key", &[7; 32], 0o600)?;
    let loosen = || {
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o640));
    };
    assert_eq!(
        open_secret_file_with_hook(&path, SecretLength::Exact(32), loosen).err(),
        Some(ConfigError::File(FileFault::Changed))
    );
    let grow = sandbox.file("keys/grow.key", &[7; 32], 0o600)?;
    let append = || {
        let _ = fs::write(&grow, [7; 33]);
    };
    assert_eq!(
        open_secret_file_with_hook(&grow, SecretLength::Exact(32), append).err(),
        Some(ConfigError::File(FileFault::Changed))
    );

    sandbox.populate_host_layout()?;
    let resolver = PathResolver::with_base(sandbox.root().join("etc"))?;
    let text = sandbox.localize(PUBLIC).replace("login_index_key_file = ", &format!("login_index_previous_key_file = \"{}/etc/keys/login-index-g0.key\"\nlogin_index_key_file = ", sandbox.root().display()));
    sandbox.file("etc/keys/login-index-g0.key", &[1; 32], 0o600)?;
    let config = Config::parse_text(&text, &resolver, ValidationDepth::Host)?;
    assert!(
        SecretSet::load(&config)
            .err()
            .is_some_and(|report| report.issues().iter().any(|issue| {
                issue.stage == ValidationStage::KeyParsing
                    && issue.key.field() == "login_index_previous_key_file"
            }))
    );
    sandbox.file("etc/keys/login-index-g0.key", &[0x33; 32], 0o600)?;
    assert!(SecretSet::load(&config)?.login_index_previous().is_some());
    Ok(())
}
