//! Seeds of what operators write: commands and the configuration.

use agenc_relay_admin::{AdminCommand, AdminLine, AuditEvent};
use agenc_relay_config::{Config, PathResolver, ValidationDepth};

use crate::{check, seeds};

#[test]
fn commands_and_audit_events_can_be_read() {
    check("admin_command", &["unsigned"], |name, seed| match name {
        "admin-event" | "maintenance-event" => AuditEvent::decode_exact(seed).is_ok(),
        "typed-command" => AdminCommand::parse(std::str::from_utf8(seed).unwrap()).is_ok(),
        _ => {
            AdminLine::parse(seed).is_ok_and(|line| AdminCommand::parse_exact(line.command).is_ok())
        }
    });
}

#[test]
fn configurations_can_be_read() {
    check("config_document", &["unknown-root"], |_, seed| {
        let text = std::str::from_utf8(seed).unwrap();
        Config::parse_text(text, &PathResolver::none(), ValidationDepth::Document).is_ok()
    });
}

/// The seed is the complete example of the config crate, so it has every key.
#[test]
fn the_configuration_seed_is_current() {
    let path = "crates/agenc-relay-config/tests/golden/public.toml";
    let golden = std::fs::read(crate::repository().join(path)).unwrap();
    assert!(
        seeds("config_document")["public"] == golden,
        "copy {path} to test-data/fuzz-corpus/config_document/public"
    );
}
