//! WebSocket and history, each on and off: what a node then offers.

use agenc_relay_config::{ValidationDepth, load_config};

use super::history::enable_history;
use super::wss::serve_websocket;
use crate::support::{ArcClient, ClientTransport, DaemonProcess, NodeFixture, TestResult, arcd};

fn configure(fixture: &NodeFixture, websocket: bool, history: bool) -> TestResult {
    if websocket {
        serve_websocket(fixture)?;
    }
    if history {
        enable_history(fixture)?;
    }
    Ok(())
}

fn serve_profile(fixture: &NodeFixture, websocket: bool, history: bool) -> TestResult {
    let mut process = DaemonProcess::start(&fixture.config_path)?;
    let transport = if websocket {
        ClientTransport::TextWebSocket
    } else {
        ClientTransport::Tcp
    };
    let mut client = ArcClient::connect_transport(fixture, transport)?;
    let capabilities = client.capabilities()?;
    assert_eq!(
        capabilities
            .iter()
            .any(|line| line.contains("draft/chathistory")),
        history
    );
    let welcome = client.complete_registration("MatrixUser")?;
    assert_eq!(
        welcome.iter().any(|line| line.contains("CHATHISTORY=100")),
        history
    );
    assert_eq!(
        welcome
            .iter()
            .any(|line| line.contains("MSGREFTYPES=msgid,timestamp")),
        history
    );
    process.shut_down(fixture, "profile matrix complete")?;
    Ok(())
}

fn configuration_admitted(output: &std::process::Output) -> bool {
    // check-config reports deployment controls after authenticating the configuration.
    // This fixture does not install a service cgroup; daemon startup remains mandatory below.
    output.status.success()
        || (output.status.code() == Some(2)
            && output.stderr == b"arcd: one or more required host controls are absent\n"
            && output.stdout.starts_with(b"control="))
}

#[test]
fn websocket_and_history_are_offered_exactly_when_configured() -> TestResult {
    for (websocket, history) in [(false, false), (true, false), (false, true), (true, true)] {
        let fixture = NodeFixture::standalone()?;
        configure(&fixture, websocket, history)?;
        load_config(&fixture.config_path, ValidationDepth::Host)?;
        let checked = arcd()
            .args(["check-config", "--config"])
            .arg(&fixture.config_path)
            .output()?;
        assert!(
            configuration_admitted(&checked),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        serve_profile(&fixture, websocket, history)?;
    }
    Ok(())
}
