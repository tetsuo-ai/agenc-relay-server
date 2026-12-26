#![forbid(unsafe_code)]

//! What is refused while the tables are read, and what a report holds.

mod support;

use agenc_relay_config::{
    Config, ConfigError, ConfigReport, ListenerPurpose, MAX_REPORTED_ISSUES, NodeRole,
    PathResolver, RegistrationPolicy, SchemaKey, ValidationDepth,
};
use support::{DUAL, ONION, PUBLIC, append_to_table, mutate, parse};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The first thing that is wrong with a document.
fn refusal(text: &str) -> Option<ConfigError> {
    let report = parse(text).err()?;
    report.issues().first().map(|issue| issue.error.clone())
}

#[test]
fn each_golden_document_describes_another_kind_of_relay() -> TestResult {
    let public = parse(PUBLIC)?;
    assert_eq!(public.network.role, NodeRole::Coordinator);
    assert_eq!(public.accounts.registration, RegistrationPolicy::Invite);
    assert_eq!(
        public.enabled_purposes(),
        vec![ListenerPurpose::ClientTls, ListenerPurpose::AdminLocal]
    );
    let onion = parse(ONION)?;
    assert!(onion.network.is_onion_only());
    assert_eq!(onion.accounts.registration, RegistrationPolicy::Closed);
    // The public document writes the defaults out, the others leave them away.
    assert_eq!(onion.conversations, public.conversations);
    assert_eq!(public.conversations.retention_days, 30);
    assert_eq!(public.conversations.conversation_max_bytes, 268_435_456);
    assert_eq!(public.conversations.total_max_bytes, 42_949_672_960);
    let dual = parse(DUAL)?;
    assert!(dual.federation.enabled);
    assert_eq!(dual.federation.peers.len(), 1);
    Ok(())
}

#[test]
fn no_table_has_a_key_that_the_relay_does_not_know() {
    let unknown = Some(ConfigError::UnknownKey("unknown_key".to_owned()));
    let tables = [
        "network",
        "server",
        "listeners",
        "federation",
        "storage",
        "accounts",
        "conversations",
        "limits",
        "privacy",
        "moderation",
    ];
    for table in tables {
        let text = append_to_table(PUBLIC, table, "unknown_key = 1");
        let report = parse(&text).err();
        let issue = report.as_ref().and_then(|report| report.issues().first());
        assert_eq!(issue.map(|issue| issue.key.table()), Some(table));
        assert_eq!(issue.map(|issue| issue.error.clone()), unknown);
    }
    for (old, new) in [
        (
            "max_connections = 4\n",
            "max_connections = 4\nunknown_key = 1\n",
        ),
        (
            "\"sessions\"]\nenabled = true\n",
            "\"sessions\"]\nenabled = true\nunknown_key = 1\n",
        ),
        ("burst = 8\n", "burst = 8\nunknown_key = 1\n"),
    ] {
        let text = mutate(PUBLIC, old, new);
        assert_eq!(refusal(&text), unknown, "{old:?}");
    }
    let peer = mutate(
        DUAL,
        "enabled = true\n\n[storage]",
        "enabled = true\nunknown_key = 1\n\n[storage]",
    );
    assert_eq!(refusal(&peer), unknown);
}

#[test]
fn every_key_that_the_relay_does_not_know_is_named() {
    let long = "k".repeat(1_000);
    let keys = format!("burts = 8\n\"two\\nlines\" = 1\n{long} = 1\n");
    let text = mutate(PUBLIC, "[limits]\n", &format!("[limits]\n{keys}"));
    let text = append_to_table(&text, "network", "dns_prot = 6697");
    let report = parse(&text).err();
    let mut lines: Vec<_> = report
        .iter()
        .flat_map(ConfigReport::issues)
        .map(ToString::to_string)
        .collect();
    lines.sort_unstable();
    let line = |table, key: &str| {
        format!("{table}: arcd does not know the key \"{key}\"; look for a spelling mistake")
    };
    let expected = [
        line("limits", "burts"),
        line("limits", &"k".repeat(64)),
        line("limits", "two\\nlines"),
        line("network", "dns_prot"),
    ];
    assert_eq!(lines, expected);
}

#[test]
fn the_document_has_its_ten_tables_and_its_version() {
    let extra = format!("{PUBLIC}\n[extra]\nvalue = 1\n");
    let unknown = ConfigError::UnknownKey("extra".to_owned());
    assert_eq!(refusal(&extra), Some(unknown));
    let missing = mutate(
        PUBLIC,
        "[conversations]\nretention_days = 30\nconversation_max_bytes = 268435456\ntotal_max_bytes = 42949672960\n",
        "",
    );
    let report = parse(&missing).err();
    assert!(report.as_ref().is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key == SchemaKey::new("conversations", "")
                && issue.error == ConfigError::MissingValue
        })
    }));
    let version = mutate(PUBLIC, "config_version = 1", "config_version = 2");
    assert_eq!(refusal(&version), Some(ConfigError::InvalidValue));
    let absent = mutate(PUBLIC, "config_version = 1\n", "");
    assert_eq!(refusal(&absent), Some(ConfigError::MissingValue));
    let wrong_type = mutate(
        &missing,
        "config_version = 1\n",
        "config_version = 1\nconversations = 5\n",
    );
    assert_eq!(refusal(&wrong_type), Some(ConfigError::InvalidDocument));
}

/// Each document is refused at the line where the second key or table stands.
#[test]
fn no_key_and_no_table_stands_there_twice() {
    let shapes = [
        (
            mutate(
                PUBLIC,
                "config_version = 1\n",
                "config_version = 1\nconfig_version = 1\n",
            ),
            "config_version",
        ),
        (
            mutate(
                PUBLIC,
                "display_name = \"example\"\n",
                "display_name = \"example\"\ndisplay_name = \"example\"\n",
            ),
            "display_name",
        ),
        (
            mutate(
                PUBLIC,
                "allowed_gids = []\n",
                "allowed_gids = []\nextra = { a = 1, a = 2 }\n",
            ),
            "extra",
        ),
        (
            format!("{PUBLIC}\n[privacy]\nhistory_enabled = false\n"),
            "[privacy]",
        ),
    ];
    for (text, repeated) in shapes {
        let line = text.lines().count()
            - text
                .lines()
                .rev()
                .position(|line| line.starts_with(repeated))
                .unwrap_or_default();
        assert_eq!(
            refusal(&text),
            Some(ConfigError::Syntax(line)),
            "{repeated}"
        );
    }
}

#[test]
fn no_value_is_converted_to_another_type() {
    let stringly = mutate(PUBLIC, "dns_port = 6697", "dns_port = \"6697\"");
    assert_eq!(refusal(&stringly), Some(ConfigError::MissingValue));
    let negative = mutate(PUBLIC, "dns_port = 6697", "dns_port = -1");
    assert_eq!(refusal(&negative), Some(ConfigError::InvalidValue));
    let empty = mutate(PUBLIC, "display_name = \"example\"", "display_name = \"\"");
    assert_eq!(refusal(&empty), Some(ConfigError::InvalidValue));
    let boolean = mutate(PUBLIC, "allow_guests = true", "allow_guests = 1");
    assert_eq!(refusal(&boolean), Some(ConfigError::MissingValue));
}

#[test]
fn a_list_of_users_names_somebody_and_nobody_twice() {
    for (users, refused) in [
        ("[1000, 1001]", None),
        ("[]", Some(ConfigError::MissingValue)),
        ("[1000, 1001, 1000]", Some(ConfigError::InvalidValue)),
    ] {
        let listed = format!("allowed_uids = {users}");
        let text = mutate(PUBLIC, "allowed_uids = [1000]", &listed);
        assert_eq!(refusal(&text), refused, "{users}");
    }
}

#[test]
fn the_rules_between_settings_come_after_the_single_values() {
    let too_many = mutate(
        PUBLIC,
        "crypto_worker_threads = 4",
        "crypto_worker_threads = 13",
    );
    for (old, new, line) in [
        (
            "[privacy]\n",
            "[privacy]\nbogus = 1\n",
            "privacy: arcd does not know the key \"bogus\"; look for a spelling mistake",
        ),
        (
            "dns_port = 6697",
            "dns_port = 70000",
            "network.dns_port: the value is malformed or out of range",
        ),
    ] {
        let report = parse(&mutate(&too_many, old, new)).err();
        let text = report.map(|report| report.to_string());
        assert_eq!(text.as_deref(), Some(line));
    }
}

#[test]
fn every_wrong_value_is_reported() {
    let mut text = mutate(PUBLIC, "dns_port = 6697", "dns_port = 70000");
    for name in ["client_connections", "sessions_per_account"] {
        text = mutate(&text, &format!("{name} = "), &format!("{name} = 0 #"));
    }
    let report = parse(&text).err();
    let issues = report.iter().flat_map(ConfigReport::issues);
    assert_eq!(
        issues.map(ToString::to_string).collect::<Vec<_>>(),
        [
            "network.dns_port: the value is malformed or out of range",
            "limits.client_connections: the value is malformed or out of range",
            "limits.sessions_per_account: the value is malformed or out of range",
        ]
    );
}

#[test]
fn a_report_names_at_most_a_hundred_mistakes() {
    let mistakes = (0..64)
        .map(|_| "[[moderation.operator]]\npermissions = []\nenabled = true\n")
        .collect::<String>();
    let start = PUBLIC.find("[[moderation.operator]]\n");
    let head = start.and_then(|start| PUBLIC.get(..start));
    let report = parse(&format!("{}{mistakes}", head.unwrap_or_default())).err();
    assert!(report.as_ref().is_some_and(ConfigReport::is_truncated));
    let issues = report.as_ref().map(|report| report.issues().len());
    assert_eq!(issues, Some(MAX_REPORTED_ISSUES));
    assert!(report.is_some_and(|report| report.to_string().ends_with("; and more")));
}

#[test]
fn a_relative_path_begins_at_the_directory_of_the_file() -> TestResult {
    let relative = mutate(PUBLIC, "data_dir = \"/srv/agenc\"", "data_dir = \"data\"").replace(
        "state_dir = \"/srv/agenc/state\"",
        "state_dir = \"data/state\"",
    );
    assert_eq!(refusal(&relative), Some(ConfigError::InvalidValue));
    let resolver = PathResolver::with_base("/srv/agenc-root".into())?;
    let config = Config::parse_text(&relative, &resolver, ValidationDepth::Document)?;
    assert_eq!(
        config.server.data_dir,
        std::path::PathBuf::from("/srv/agenc-root/data")
    );
    assert_eq!(
        config.storage.state_dir,
        std::path::PathBuf::from("/srv/agenc-root/data/state")
    );
    let dotted = mutate(
        PUBLIC,
        "data_dir = \"/srv/agenc\"",
        "data_dir = \"/srv/../agenc\"",
    );
    assert_eq!(refusal(&dotted), Some(ConfigError::InvalidValue));
    assert!(PathResolver::with_base("relative".into()).is_err());
    Ok(())
}

#[test]
fn a_listener_for_browsers_can_be_on_or_off() -> TestResult {
    let disabled = mutate(
        PUBLIC,
        "purpose = \"client_tls\"\nbind = \"203.0.113.1:6697\"",
        "purpose = \"client_wss\"\nbind = \"203.0.113.1:6697\"\nallowed_origins = [\"https://chat.example\"]",
    )
    .replace("name = \"public\"\nenabled = true", "name = \"public\"\nenabled = false");
    // It is written as it should be, but now the relay has no listener for clients.
    let report = parse(&disabled).err();
    let issues = report.iter().flat_map(ConfigReport::issues);
    let settings = issues.map(|issue| issue.key.to_string());
    assert_eq!(
        settings.collect::<Vec<_>>(),
        ["listeners.endpoint", "network.dns_name"]
    );
    let enabled = mutate(
        PUBLIC,
        "purpose = \"client_tls\"\nbind = \"203.0.113.1:6697\"",
        "purpose = \"client_wss\"\nbind = \"203.0.113.1:6697\"\nallowed_origins = [\"https://chat.example\"]",
    );
    assert_eq!(
        parse(&enabled)?.enabled_purposes(),
        vec![ListenerPurpose::ClientWss, ListenerPurpose::AdminLocal]
    );
    Ok(())
}

#[test]
fn history_is_off_unless_the_configuration_enables_it() -> TestResult {
    let configured = mutate(PUBLIC, "history_enabled = false", "history_enabled = true");
    assert!(parse(&configured)?.privacy.history_enabled);
    let absent = mutate(PUBLIC, "history_enabled = false\n", "");
    assert!(!parse(&absent)?.privacy.history_enabled);
    Ok(())
}
