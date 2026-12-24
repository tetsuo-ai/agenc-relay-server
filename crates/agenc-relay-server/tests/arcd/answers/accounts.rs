//! The account carriers, whose requests and answers span many lines.

use std::time::Instant;

use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, ArcClient, DaemonProcess, IO_TIMEOUT, LABEL_CAPS, NodeFixture,
    SharedAnswers, TestResult, authenticate, failure, negotiated, provision_account,
    replace_credential, run_network,
};

/// Account lines of a guest that lead nowhere: an abort of nothing, another
/// mechanism, malformed chunks, an exchange too many, a transfer that never
/// began, and both commands without their capability.
const REFUSED_LINES: &[(&str, &str)] = &[
    ("AUTHENTICATE *", " 906 "),
    ("AUTHENTICATE PLAIN", " 908 "),
    ("AUTHENTICATE AGENC-OPAQUE", " AUTHENTICATE +"),
    ("AUTHENTICATE AAAA", " 904 "),
    ("AUTHENTICATE AGENC-OPAQUE", " AUTHENTICATE +"),
    ("AUTHENTICATE +", " 904 "),
    ("AUTHENTICATE AGENC-OPAQUE", " 904 "),
    ("ACCTCRED END", " FAIL ACCTCRED UNAVAILABLE "),
    ("CAP REQ :-sasl -agenc.ag/account-credentials", " ACK :"),
    ("AUTHENTICATE AGENC-OPAQUE", " 421 "),
    ("ACCTCRED START 4726", " 421 "),
];

fn check_refused_lines(fixture: &NodeFixture) -> TestResult {
    let mut client = negotiated(
        fixture,
        &format!("{LABEL_CAPS} sasl standard-replies agenc.ag/account-credentials"),
    )?;
    client.complete_registration("visitor")?;
    for (line, text) in REFUSED_LINES {
        let answers = client.exchange("line", line)?;
        assert!(answers.to("line")?.contains(text), "{line}: {answers:?}");
        assert!(answers.others.is_empty(), "{line}: {answers:?}");
    }
    Ok(())
}

/// Waits for the answers to every line sent so far.
fn await_answers(client: &mut ArcClient, answers: &SharedAnswers) -> TestResult {
    let deadline = Instant::now() + IO_TIMEOUT;
    while Instant::now() < deadline {
        client.drain()?;
        if answers.lock().are_complete() {
            return Ok(());
        }
    }
    Err(failure(format!("no answers: {:?}", answers.lock())))
}

/// Logs in, logs out, logs in again and replaces the password, with a label
/// on every line. An edge refuses the logout.
fn check_account_requests(fixture: &NodeFixture) -> TestResult {
    let account_id = provision_account(fixture, ACCOUNT_LOGIN)?;
    let mut client = negotiated(
        fixture,
        &format!("{LABEL_CAPS} sasl standard-replies account-notify agenc.ag/account-credentials"),
    )?;
    client.complete_registration("guest")?;
    let (mut client, answers) = client.label_every_line();
    let log_in = |client: &mut ArcClient| {
        authenticate(client, fixture, ACCOUNT_LOGIN, ACCOUNT_PASSWORD, account_id)?;
        await_answers(client, &answers)
    };
    log_in(&mut client)?;
    client.send("AUTHENTICATE *")?;
    await_answers(&mut client, &answers)?;
    log_in(&mut client)?;
    replace_credential(&mut client, fixture, account_id)?;
    client.expect_closed_without_output()?;
    let answers = answers.lock();
    assert!(answers.are_complete(), "{answers:?}");
    assert!(answers.others.is_empty(), "{answers:?}");
    Ok(())
}

#[test]
fn a_node_answers_every_labelled_carrier_line_once() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check_account_requests(&fixture)?;
    check_refused_lines(&fixture)?;
    daemon.shut_down(&fixture, "labelled carriers complete")
}

#[test]
fn an_edge_answers_every_labelled_carrier_line_once() -> TestResult {
    run_network(|network, _nodes| {
        check_account_requests(&network.edge_a)?;
        check_refused_lines(&network.edge_a)
    })
}
