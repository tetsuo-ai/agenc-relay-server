#![forbid(unsafe_code)]

//! Every scalar boundary: minimum minus one, minimum, maximum, and
//! maximum plus one, plus the fixed-value keys and the rate table rows.

mod support;

use agenc_relay_config::{
    AUDIT_RETENTION_DAYS, Bound, CONVERSATION_MAX_BYTES, CONVERSATION_RETENTION_DAYS,
    CONVERSATIONS_TOTAL_MAX_BYTES, CRYPTO_WORKER_THREADS, ConfigError, DATABASE_MAX_BYTES,
    DISK_RESERVE_BYTES, DISK_RESERVE_PERCENT, DRAIN_SECONDS, ENDPOINT_PORT, FLUSH_SECONDS,
    INTEGRITY_CHECKPOINT_MANIFESTS, LIMIT_ROWS, LOG_RETENTION_HOURS, LimitKey, MAX_CONTACTS,
    MAX_SHUTDOWN_SECONDS, MEMORY_BUDGET_BYTES, QUIESCE_SECONDS, RATE_ROWS, RateKey, RateSpec,
    RateTable, SECRET_LOOKUP_FLOOR_MILLISECONDS, STOP_SECONDS, TOKIO_WORKER_THREADS,
    ValidationStage, WHOWAS_RECORDS,
};
use agenc_relay_domain::OperationalLimits;
use support::{PUBLIC, mutate, parse};

/// Returns whether the document is rejected with a scalar-stage issue on `field`.
fn scalar_rejects(text: &str, field: &str) -> bool {
    parse(text).err().is_some_and(|report| {
        report.issues().iter().any(|issue| {
            issue.stage == ValidationStage::Scalars
                && issue.key.field() == field
                && issue.error == ConfigError::InvalidValue
        })
    })
}

/// Returns whether the document carries no scalar-stage issue on `field`; later
/// cross-field stages may still reject a boundary value legitimately.
fn scalar_accepts(text: &str, field: &str) -> bool {
    match parse(text) {
        Ok(_) => true,
        Err(report) => !report
            .issues()
            .iter()
            .any(|issue| issue.stage == ValidationStage::Scalars && issue.key.field() == field),
    }
}

fn with_value(text: &str, field: &str, value: u64) -> String {
    let prefix = format!("\n{field} = ");
    let start = text.find(&prefix).map(|position| position + 1);
    assert!(start.is_some(), "golden document lacks {field}");
    let start = start.unwrap_or(0);
    let end = text[start..]
        .find('\n')
        .map_or(text.len(), |offset| start + offset);
    format!("{}{field} = {value}{}", &text[..start], &text[end..])
}

fn check_bound(text: &str, field: &str, bound: Bound) {
    if bound.minimum > 0 {
        assert!(
            scalar_rejects(&with_value(text, field, bound.minimum - 1), field),
            "{field} accepted minimum minus one"
        );
    }
    assert!(
        scalar_accepts(&with_value(text, field, bound.minimum), field),
        "{field} rejected minimum"
    );
    assert!(
        scalar_accepts(&with_value(text, field, bound.maximum), field),
        "{field} rejected maximum"
    );
    assert!(
        scalar_rejects(&with_value(text, field, bound.maximum + 1), field),
        "{field} accepted maximum plus one"
    );
}

#[test]
fn every_resource_limit_row_is_range_checked() {
    for row in &LIMIT_ROWS {
        check_bound(PUBLIC, row.name, row.bound);
    }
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

/// The `preauth_command` default is one token
/// per second with a burst of 24, inside the unchanged hard row of ten per
/// second with a burst of 50. The golden public document states the default,
/// a document without the table takes it, and the burst is accepted up to the
/// hard 50 and refused at 51 at the default rate.
#[test]
fn the_preauth_command_row_defaults_to_burst_24_within_the_hard_row() {
    let row = RATE_ROWS
        .iter()
        .find(|row| row.key == RateKey::PreauthCommand);
    assert_eq!(
        row.map(|row| (row.name, row.default, row.hard)),
        Some((
            "preauth_command",
            RateSpec::new(1, 1, 24),
            RateSpec::new(10, 1, 50)
        ))
    );
    assert_eq!(
        RateTable::defaults().get(RateKey::PreauthCommand),
        RateSpec::new(1, 1, 24)
    );
    let golden =
        "[limits.rate.preauth_command]\nrefill_tokens = 1\nrefill_seconds = 1\nburst = 24\n";
    assert_eq!(
        parse(PUBLIC)
            .ok()
            .map(|config| config.limits.rates.get(RateKey::PreauthCommand)),
        Some(RateSpec::new(1, 1, 24))
    );
    assert_eq!(
        parse(&mutate(PUBLIC, golden, ""))
            .ok()
            .map(|config| config.limits.rates.get(RateKey::PreauthCommand)),
        Some(RateSpec::new(1, 1, 24))
    );
    for (burst, accepted) in [(1, true), (24, true), (50, true), (51, false)] {
        let block = format!(
            "[limits.rate.preauth_command]\nrefill_tokens = 1\nrefill_seconds = 1\nburst = {burst}\n"
        );
        let text = mutate(PUBLIC, golden, &block);
        if accepted {
            assert_eq!(
                parse(&text)
                    .ok()
                    .map(|config| config.limits.rates.get(RateKey::PreauthCommand)),
                Some(RateSpec::new(1, 1, burst)),
                "burst {burst}"
            );
        } else {
            assert!(
                scalar_rejects(&text, "preauth_command"),
                "burst {burst} accepted"
            );
        }
    }
}

#[test]
fn every_rate_row_is_checked_against_its_hard_ceiling() {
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
fn every_other_bounded_scalar_is_range_checked() {
    let rows: [(&str, Bound); 20] = [
        ("dns_port", ENDPOINT_PORT),
        ("memory_budget_bytes", MEMORY_BUDGET_BYTES),
        ("tokio_worker_threads", TOKIO_WORKER_THREADS),
        ("crypto_worker_threads", CRYPTO_WORKER_THREADS),
        ("quiesce_seconds", QUIESCE_SECONDS),
        ("drain_seconds", DRAIN_SECONDS),
        ("flush_seconds", FLUSH_SECONDS),
        ("stop_seconds", STOP_SECONDS),
        ("database_max_bytes", DATABASE_MAX_BYTES),
        ("disk_reserve_bytes", DISK_RESERVE_BYTES),
        ("disk_reserve_percent", DISK_RESERVE_PERCENT),
        (
            "integrity_checkpoint_manifests",
            INTEGRITY_CHECKPOINT_MANIFESTS,
        ),
        ("max_contacts", MAX_CONTACTS),
        ("retention_days", CONVERSATION_RETENTION_DAYS),
        ("conversation_max_bytes", CONVERSATION_MAX_BYTES),
        ("total_max_bytes", CONVERSATIONS_TOTAL_MAX_BYTES),
        ("log_retention_hours", LOG_RETENTION_HOURS),
        (
            "secret_lookup_floor_milliseconds",
            SECRET_LOOKUP_FLOOR_MILLISECONDS,
        ),
        ("whowas_records", WHOWAS_RECORDS),
        ("audit_retention_days", AUDIT_RETENTION_DAYS),
    ];
    for (field, bound) in rows {
        check_bound(PUBLIC, field, bound);
    }
}

#[test]
fn shutdown_phases_reject_a_sum_above_the_ceiling() {
    let text = with_value(
        &with_value(
            &with_value(PUBLIC, "drain_seconds", 60),
            "flush_seconds",
            30,
        ),
        "stop_seconds",
        26,
    );
    // 5 + 60 + 30 + 26 = 121 exceeds 120.
    let report = parse(&text)
        .err()
        .map(|report| report.to_string())
        .unwrap_or_default();
    for part in [
        "server.stop_seconds: ",
        "quiesce_seconds, drain_seconds, flush_seconds or stop_seconds",
        &format!("at most {MAX_SHUTDOWN_SECONDS} seconds"),
    ] {
        assert!(report.contains(part), "{part}: {report}");
    }
    let exact = with_value(
        &with_value(
            &with_value(PUBLIC, "drain_seconds", 60),
            "flush_seconds",
            30,
        ),
        "stop_seconds",
        25,
    );
    // 5 + 60 + 30 + 25 = 120 is accepted.
    assert!(scalar_accepts(&exact, "stop_seconds"));
}

#[test]
fn string_grammars_reject_noncanonical_input() {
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
fn onion_and_origin_grammars_are_exact() {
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
    assert!(scalar_accepts(&with_onion(&good, true), "onion_address"));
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
    assert!(scalar_accepts(
        &wss("\"https://chat.example\", \"https://chat.example:8443\""),
        "allowed_origins"
    ));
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
