#![forbid(unsafe_code)]

//! What values a setting can have. The document `configuration.md` gives the ranges of the numbers,
//! and the tests of the crate itself compare them.

mod support;

use agenc_relay_config::{ConfigError, LIMIT_ROWS, LimitKey, MAX_CONTACTS, RATE_ROWS};
use agenc_relay_domain::OperationalLimits;
use support::{PUBLIC, mutate, parse};

/// Whether the value of this setting is refused, whatever the others are.
fn scalar_rejects(text: &str, field: &str) -> bool {
    parse(text).err().is_some_and(|report| {
        report
            .issues()
            .iter()
            .any(|issue| issue.key.field() == field && issue.error == ConfigError::InvalidValue)
    })
}

#[test]
fn no_limit_is_larger_than_the_domain_allows() {
    let maximum = |key: LimitKey| {
        LIMIT_ROWS
            .iter()
            .find(|row| row.key == key)
            .map(|row| row.bound.maximum)
    };
    let allowed = OperationalLimits::HARD_MAX.values();
    for (key, allowed) in [
        (LimitKey::SessionsPerAccount, allowed.sessions_per_account),
        (LimitKey::ChannelsPerSession, allowed.channels_per_session),
        (LimitKey::MembersPerChannel, allowed.members_per_channel),
        (LimitKey::Channels, allowed.channels),
        (LimitKey::InvitesPerChannel, allowed.invites_per_channel),
        (LimitKey::InvitesPerPrincipal, allowed.invites_per_principal),
        (LimitKey::InvitesGlobal, allowed.invites_global),
    ] {
        assert_eq!(maximum(key), u64::try_from(allowed).ok(), "{key:?}");
    }
    let contacts = u64::try_from(allowed.contacts_per_account);
    assert_eq!(Ok(MAX_CONTACTS.maximum), contacts);
}

#[test]
fn a_rate_with_another_interval_is_compared_with_the_maximum_too() {
    let creation = "[limits.rate.account_creation]\nrefill_tokens = 1\nrefill_seconds = 720\n";
    let command = "[limits.rate.preauth_command]\nrefill_tokens = 1\nrefill_seconds = 1\n";
    for (table, tokens, seconds, is_possible) in [
        // At most 10 in an hour.
        (creation, 1, 360, true),
        (creation, 1, 359, false),
        // At most 10 in a second.
        (command, 1_000, 100, true),
        (command, 1_000, 99, false),
    ] {
        let name = table.lines().next().unwrap_or_default();
        let faster = format!("{name}\nrefill_tokens = {tokens}\nrefill_seconds = {seconds}\n");
        assert_eq!(
            parse(&mutate(PUBLIC, table, &faster)).is_ok(),
            is_possible,
            "{tokens} in {seconds} s"
        );
    }
}

#[test]
fn no_rate_is_above_its_maximum() {
    for row in &RATE_ROWS {
        let header = format!("[limits.rate.{}]\n", row.name);
        let default = format!(
            "{header}refill_tokens = {}\nrefill_seconds = {}\nburst = {}\n",
            row.default.refill_tokens, row.default.refill_seconds, row.default.burst
        );
        let hard = format!(
            "{header}refill_tokens = {}\nrefill_seconds = {}\nburst = {}\n",
            row.hard.refill_tokens, row.hard.refill_seconds, row.hard.burst
        );
        assert!(
            parse(&mutate(PUBLIC, &default, &hard)).is_ok(),
            "{} rejected its hard row",
            row.name
        );
        let faster = format!(
            "{header}refill_tokens = {}\nrefill_seconds = {}\nburst = {}\n",
            row.hard.refill_tokens + 1,
            row.hard.refill_seconds,
            row.hard.burst
        );
        assert!(
            scalar_rejects(&mutate(PUBLIC, &default, &faster), row.name),
            "{} accepted a faster rate",
            row.name
        );
        let burstier = format!(
            "{header}refill_tokens = {}\nrefill_seconds = {}\nburst = {}\n",
            row.hard.refill_tokens,
            row.hard.refill_seconds,
            row.hard.burst + 1
        );
        assert!(
            scalar_rejects(&mutate(PUBLIC, &default, &burstier), row.name),
            "{} accepted a larger burst",
            row.name
        );
        let zero = format!("{header}refill_tokens = 0\nrefill_seconds = 1\nburst = 1\n");
        assert!(
            scalar_rejects(&mutate(PUBLIC, &default, &zero), row.name),
            "{} accepted zero tokens",
            row.name
        );
        let slow = format!("{header}refill_tokens = 1\nrefill_seconds = 3601\nburst = 1\n");
        assert!(
            scalar_rejects(&mutate(PUBLIC, &default, &slow), row.name),
            "{} accepted 3601 seconds",
            row.name
        );
        let missing = format!("{header}refill_tokens = 1\nrefill_seconds = 1\n");
        assert!(
            parse(&mutate(PUBLIC, &default, &missing)).is_err(),
            "{} accepted a missing burst",
            row.name
        );
    }
}

#[test]
fn a_stop_takes_at_most_two_minutes() {
    // The first phase keeps its 5 seconds.
    let with_last_phase = |seconds: u64| {
        let text = mutate(PUBLIC, "drain_seconds = 20", "drain_seconds = 60");
        let text = mutate(&text, "flush_seconds = 10", "flush_seconds = 30");
        let last = format!("stop_seconds = {seconds}");
        mutate(&text, "stop_seconds = 5", &last)
    };
    assert!(parse(&with_last_phase(25)).is_ok());
    let report = parse(&with_last_phase(26)).err();
    let line = "server.stop_seconds: lower quiesce_seconds, drain_seconds, flush_seconds or \
                stop_seconds; together they have at most 120 seconds";
    assert_eq!(
        report.map(|report| report.to_string()).as_deref(),
        Some(line)
    );
}

#[test]
fn a_value_has_the_form_that_its_setting_needs() {
    let cases = [
        (
            "display_name = \"example\"",
            "display_name = \"exa mple\"",
            "display_name",
        ),
        (
            "display_name = \"example\"",
            "display_name = \"abcdefghijklmnopqrstuvwxyzabcdefg\"",
            "display_name",
        ),
        (
            "dns_name = \"chat.example\"",
            "dns_name = \"Chat.Example\"",
            "dns_name",
        ),
        (
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\"",
            "network_id = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\"",
            "network_id",
        ),
        ("role = \"coordinator\"", "role = \"Coordinator\"", "role"),
        (
            "bind = \"203.0.113.1:6697\"",
            "bind = \"0.0.0.0:6697\"",
            "bind",
        ),
        (
            "bind = \"203.0.113.1:6697\"",
            "bind = \"203.0.113.1:0\"",
            "bind",
        ),
        (
            "bind = \"203.0.113.1:6697\"",
            "bind = \"chat.example:6697\"",
            "bind",
        ),
        (
            "bind = \"203.0.113.1:6697\"",
            "bind = \"224.0.0.1:6697\"",
            "bind",
        ),
        (
            "purpose = \"admin_local\"",
            "purpose = \"admin\"",
            "purpose",
        ),
        (
            "registration = \"invite\"",
            "registration = \"anyone\"",
            "registration",
        ),
        (
            "default_direct_messages = \"allow\"",
            "default_direct_messages = \"none\"",
            "default_direct_messages",
        ),
        (
            "history_default = \"24h\"",
            "history_default = \"48h\"",
            "history_default",
        ),
        (
            "permissions = [\"observe\", \"configure\", \"sessions\"]",
            "permissions = [\"*\"]",
            "permissions",
        ),
        (
            "permissions = [\"observe\", \"configure\", \"sessions\"]",
            "permissions = [\"observe\", \"observe\"]",
            "permissions",
        ),
        (
            "permissions = [\"observe\", \"configure\", \"sessions\"]",
            "permissions = []",
            "permissions",
        ),
        (
            "permissions = [\"observe\", \"configure\", \"sessions\"]",
            "permissions = [\"\"]",
            "permissions",
        ),
        // One character too many, and a text of the right length that is no key.
        (
            "account_service_public_key = \"",
            "account_service_public_key = \"A",
            "account_service_public_key",
        ),
        (
            "account_service_public_key = \"w_mm",
            "account_service_public_key = \"____",
            "account_service_public_key",
        ),
        (
            "allowed_uids = [1000]",
            "allowed_uids = [1000, 1000]",
            "allowed_uids",
        ),
        ("allowed_uids = [1000]", "allowed_uids = []", "allowed_uids"),
        (
            "allowed_gids = []",
            "allowed_gids = [100, 100]",
            "allowed_gids",
        ),
        (
            "operator_id = \"BAQEBAQEBAQEBAQEBAQEBA\"",
            "operator_id = \"short\"",
            "operator_id",
        ),
    ];
    for (old, new, field) in cases {
        let text = mutate(PUBLIC, old, new);
        let report = parse(&text).err();
        assert!(
            report.as_ref().is_some_and(|report| report
                .issues()
                .iter()
                .any(|issue| issue.key.field() == field)),
            "{new} was accepted for {field}"
        );
    }
}

#[test]
fn the_dns_pin_is_optional_but_never_alone() {
    let pin = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    // It is for a key of the relay, not for a certificate from an authority.
    let own_key = mutate(
        PUBLIC,
        "tls_certificate_file = \"/etc/arcd/tls/server.crt\"\n",
        "",
    );
    let with_pin = |lines: &str, pin: &str| {
        mutate(
            &own_key,
            "dns_name = \"chat.example\"\ndns_port = 6697\n",
            &format!("{lines}dns_tls_spki_sha256 = \"{pin}\"\n"),
        )
    };
    let dns = |text: &str| parse(text).ok().and_then(|config| config.network.dns);
    assert_eq!(
        dns(PUBLIC).map(|dns| (dns.port, dns.tls_spki_sha256)),
        Some((6697, None))
    );
    assert_eq!(
        dns(&with_pin("dns_name = \"chat.example\"\n", pin))
            .map(|dns| (dns.port, dns.tls_spki_sha256)),
        Some((6697, Some([7; 32])))
    );
    assert!(scalar_rejects(
        &with_pin("dns_name = \"chat.example\"\n", &pin[1..]),
        "dns_tls_spki_sha256"
    ));
    let report = parse(&with_pin("", pin)).err();
    assert!(report.is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key.field() == "dns_name" && issue.error == ConfigError::MissingValue
        })
    }));
}

#[test]
fn an_onion_address_and_an_origin_have_one_spelling() {
    let onion_base = mutate(PUBLIC, "dns_name = \"chat.example\"\ndns_port = 6697\n", "");
    let with_onion = |address: &str, pin: bool| {
        let mut text = mutate(
            &onion_base,
            "role = \"coordinator\"\ncoordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\n",
            &format!(
                "role = \"coordinator\"\ncoordinator_server_id = \"AgICAgICAgICAgICAgICAg\"\nonion_address = \"{address}\"\n"
            ),
        );
        if pin {
            text = mutate(
                &text,
                "onion_address = ",
                "onion_tls_spki_sha256 = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\nonion_address = ",
            );
        }
        text
    };
    let good = format!("{}.onion", "b".repeat(56));
    assert!(!scalar_rejects(&with_onion(&good, true), "onion_address"));
    assert!(scalar_rejects(
        &with_onion(&format!("{}.onion", "B".repeat(56)), true),
        "onion_address"
    ));
    assert!(scalar_rejects(
        &with_onion(&format!("{}.onion", "b".repeat(55)), true),
        "onion_address"
    ));
    assert!(scalar_rejects(
        &with_onion(&format!("{}.com", "b".repeat(56)), true),
        "onion_address"
    ));
    assert!(scalar_rejects(
        &with_onion(&format!("{}.onion", "1".repeat(56)), true),
        "onion_address"
    ));
    // An address without its pin, and a pin without its address, are both missing values.
    let report = parse(&with_onion(&good, false)).err();
    assert!(report.as_ref().is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key.field() == "onion_tls_spki_sha256" && issue.error == ConfigError::MissingValue
        })
    }));
    let pin_only = mutate(
        PUBLIC,
        "dns_port = 6697\n",
        "dns_port = 6697\nonion_tls_spki_sha256 = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"\n",
    );
    let report = parse(&pin_only).err();
    assert!(report.is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.key.field() == "onion_address" && issue.error == ConfigError::MissingValue
        })
    }));

    let wss = |origins: &str| {
        mutate(
            PUBLIC,
            "purpose = \"client_tls\"\nbind = \"203.0.113.1:6697\"",
            &format!(
                "purpose = \"client_wss\"\nbind = \"203.0.113.1:6697\"\nallowed_origins = [{origins}]"
            ),
        )
    };
    assert!(
        parse(&wss(
            "\"https://chat.example\", \"https://chat.example:8443\""
        ))
        .is_ok()
    );
    for bad in [
        "\"http://chat.example\"",
        "\"https://Chat.example\"",
        "\"https://chat.example/arc\"",
        "\"https://chat.example:0\"",
        "\"https://user@chat.example\"",
        "\"https://chat.example\", \"https://chat.example\"",
        "\"https://\"",
    ] {
        assert!(
            scalar_rejects(&wss(bad), "allowed_origins"),
            "{bad} accepted"
        );
    }
}
