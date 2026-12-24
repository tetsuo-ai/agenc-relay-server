//! The WebSocket listener: origins, ALPN, and equivalence with TCP.

mod equivalence;

use std::io::{BufReader, Write as _};

use crate::support::{
    AdminClient, ArcClient, ClientTransport, DaemonProcess, NodeFixture, TestResult,
    assert_contains, connect_https, read_line,
};

/// Turns the client listener into a WebSocket listener.
pub(super) fn serve_websocket(fixture: &NodeFixture) -> TestResult {
    fixture.replace_in_config(
        "purpose = \"client_tls\"",
        "purpose = \"client_wss\"
allowed_origins = [\"https://chat.example\"]",
    )
}

fn upgrade_status(fixture: &NodeFixture, origin: Option<&str>) -> TestResult<String> {
    let mut stream = connect_https(fixture)?;
    let origin = origin.map_or(String::new(), |value| format!("Origin: {value}\r\n"));
    stream.write_all(format!("GET /arc HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary.ircv3.net\r\n{origin}\r\n", fixture.dns_name).as_bytes())?;
    stream.flush()?;
    read_line(&mut BufReader::new(stream))
}

#[test]
fn wss_origin_reload_and_alpn_are_enforced_by_the_live_listener() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    serve_websocket(&fixture)?;
    let mut process = DaemonProcess::start(&fixture.config_path)?;
    let mut admin = AdminClient::connect(&fixture)?;
    assert!(ArcClient::connect(&fixture).is_err());
    for origin in [
        None,
        Some("null"),
        Some("https://CHAT.example"),
        Some("https://chat.example:443"),
    ] {
        assert!(upgrade_status(&fixture, origin)?.starts_with("HTTP/1.1 403"));
    }
    let mut accepted = ArcClient::connect_transport(&fixture, ClientTransport::TextWebSocket)?;
    fixture.replace_in_config(
        "allowed_origins = [\"https://chat.example\"]",
        "allowed_origins = [\"https://new.example\"]",
    )?;
    assert!(
        admin
            .command_line("REHASH :origin allowlist change")?
            .contains("NOTE REHASH OK")
    );
    assert!(upgrade_status(&fixture, Some("https://chat.example"))?.starts_with("HTTP/1.1 403"));
    assert!(upgrade_status(&fixture, Some("https://new.example"))?.starts_with("HTTP/1.1 101"));
    let caps = accepted.capabilities()?;
    assert_contains(&caps, "sasl=AGENC-OPAQUE")?;
    admin.confirm_process("DIE :WSS Origin test complete")?;
    assert!(process.wait()?.success(), "{}", fixture.log_text());
    Ok(())
}
