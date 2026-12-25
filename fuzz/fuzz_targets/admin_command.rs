#![forbid(unsafe_code)]
#![no_main]

//! What an operator sends and what the audit log keeps of it: a signed line, a command, or an
//! event. The input is read as each of them. Each has one form, so what is accepted is written
//! again byte for byte.

use agenc_relay_admin::{AdminCommand, AdminLine, AuditEvent};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = AdminLine::parse(data) {
        assert_eq!(line.render().as_bytes(), data);
        check_command(line.command);
    } else if let Ok(text) = std::str::from_utf8(data) {
        check_command(text);
    }
    if let Ok(event) = AuditEvent::decode_exact(data) {
        assert_eq!(event.encode(), data);
    }
});

/// However an operator types a command, it has one exact form.
fn check_command(text: &str) {
    let Ok(command) = AdminCommand::parse(text) else {
        assert!(AdminCommand::parse_exact(text).is_err());
        return;
    };
    let exact = command.to_text();
    assert!(AdminCommand::parse_exact(&exact).is_ok_and(|again| again == command));
    assert_eq!(AdminCommand::parse_exact(text).is_ok(), exact == text);
}
