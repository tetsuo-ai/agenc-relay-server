//! A client names its lines as it likes and does not wait before it sends
//! the next one.

use crate::support::{DaemonProcess, LABEL_CAPS, NodeFixture, TestResult, negotiated, run_network};

/// Labels that could not name a batch, a line for each, and what its answer
/// says.
const LINES: [(&str, &str, &str); 9] = [
    ("a/b", "WHO #room", " 352 alice #room "),
    ("1+1=2", "PING :first", " PONG :first"),
    ("{\"id\":4}", "NAMES #room", " 366 alice #room "),
    ("two\\swords", "TOPIC #room", " 331 alice #room "),
    ("semi\\:colon", "WHOIS alice", " 311 alice alice "),
    ("-", "PRIVMSG nobody :Hello", " 401 alice nobody "),
    ("\u{e4}\u{1f600}", "TIME", " 391 alice "),
    ("line", "LIST #room", " 322 alice #room "),
    ("LINE", "PING :last", " PONG :last"),
];

fn check_labels(fixture: &NodeFixture) -> TestResult {
    let mut alice = negotiated(fixture, LABEL_CAPS)?;
    alice.complete_registration("alice")?;
    alice.exchange("setup", "JOIN #room")?;
    for (label, line, _) in LINES {
        alice.send_labelled(label, line)?;
    }
    let answers = alice.read_answers(&LINES.map(|(label, _, _)| label))?;
    for (label, _, text) in LINES {
        assert!(answers.to(label)?.contains(text), "{label}: {answers:?}");
    }
    assert!(answers.others.is_empty(), "{answers:?}");
    Ok(())
}

#[test]
fn a_node_returns_every_label_with_its_own_answer() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check_labels(&fixture)?;
    daemon.shut_down(&fixture, "labels complete")
}

#[test]
fn an_edge_returns_every_label_with_its_own_answer() -> TestResult {
    run_network(|network, _nodes| check_labels(&network.edge_a))
}
