//! The same ordered application scenario on all three public transports.

mod phases;
mod state;
mod transcript;

use std::io::{BufRead as _, Read as _};

use super::serve_websocket;
use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, ArcClient, ClientTransport, DaemonProcess, NodeFixture,
    TestResult, assert_contains, authenticate, create_account, failure,
};
use transcript::Transcript;

const CAPABILITIES: &str = "agenc.ag/account-create agenc.ag/account-credentials sasl echo-message message-tags message-ids server-time standard-replies agenc.ag/account-controls agenc.ag/channel-controls";

#[derive(Debug, Eq, PartialEq)]
struct Outcome {
    transcript: Vec<(String, Vec<String>)>,
    state: state::Snapshot,
}

fn negotiate(client: &mut ArcClient, trace: &mut Transcript, actor: &str) -> TestResult {
    let lines = client.capabilities()?;
    assert_contains(&lines, "sasl=AGENC-OPAQUE")?;
    trace.record(&format!("{actor} CAP LS 302"), lines);
    trace.command(client, &format!("CAP REQ :{CAPABILITIES}"), " CAP * ACK ")?;
    Ok(())
}

fn registered_guest(
    fixture: &NodeFixture,
    transport: ClientTransport,
    nickname: &str,
    trace: &mut Transcript,
) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect_transport(fixture, transport)?;
    negotiate(&mut client, trace, nickname)?;
    trace.record(
        &format!("register guest {nickname}"),
        client.complete_registration(nickname)?,
    );
    Ok(client)
}

fn scenario(transport: ClientTransport) -> TestResult<Outcome> {
    let fixture = NodeFixture::standalone()?;
    if !matches!(transport, ClientTransport::Tcp) {
        serve_websocket(&fixture)?;
    }
    let mut process = DaemonProcess::start(&fixture.config_path)?;
    let mut trace = Transcript::default();
    let account = {
        let mut creator = ArcClient::connect_transport(&fixture, transport)?;
        negotiate(&mut creator, &mut trace, "creator")?;
        let account = create_account(&mut creator, &fixture, ACCOUNT_LOGIN)?;
        trace.record(
            "authenticated creation response",
            vec!["committed account".into()],
        );
        creator.send("QUIT :creation complete")?;
        trace.record("creator QUIT and EOF", creator_quit_reply(&mut creator)?);
        account
    };
    let mut member = ArcClient::connect_transport(&fixture, transport)?;
    negotiate(&mut member, &mut trace, "member")?;
    authenticate(
        &mut member,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account,
    )?;
    trace.record(
        "authenticated login response",
        vec!["committed same account; SASL 903".into()],
    );
    trace.record(
        "register account Member",
        member.complete_registration("Member")?,
    );
    let mut visitor = registered_guest(&fixture, transport, "Visitor", &mut trace)?;
    phases::commands(&mut member, &mut visitor, &mut trace)?;
    phases::privacy(&mut member, &mut visitor, &mut trace)?;
    phases::normal_close(&mut member, visitor, &mut trace)?;
    phases::malformed_close(&fixture, transport, &mut member, &mut trace)?;
    phases::overload(&fixture, transport, &mut member, &mut trace)?;
    trace.command(&mut member, "WHOIS Member", " 318 ")?;
    member.send("QUIT :equivalence complete")?;
    trace.record("member QUIT and EOF", member.shutdown_lines()?);
    process.shut_down(&fixture, "transport equivalence complete")?;
    Ok(Outcome {
        transcript: trace.normalized(account)?,
        state: state::snapshot(&fixture, account)?,
    })
}

fn creator_quit_reply(client: &mut ArcClient) -> TestResult<Vec<String>> {
    let mut line = String::new();
    client.reader.read_line(&mut line)?;
    if line != ":node.test ERROR :creation complete\r\n" {
        return Err(failure(format!("unexpected creator QUIT reply: {line:?}")));
    }
    let mut extra = [0_u8; 1];
    if client.reader.read(&mut extra)? != 0 {
        return Err(failure("creator QUIT returned output after its ERROR"));
    }
    Ok(vec![line.trim_end_matches(['\r', '\n']).to_owned()])
}

#[test]
fn tcp_text_and_binary_wss_have_identical_transcripts_and_durable_state() -> TestResult {
    let tcp = scenario(ClientTransport::Tcp).map_err(|error| failure(format!("TCP: {error}")))?;
    let text = scenario(ClientTransport::TextWebSocket)
        .map_err(|error| failure(format!("text WebSocket: {error}")))?;
    let binary = scenario(ClientTransport::BinaryWebSocket)
        .map_err(|error| failure(format!("binary WebSocket: {error}")))?;
    assert_eq!(
        text, tcp,
        "text WebSocket application behavior differs from TCP"
    );
    assert_eq!(
        binary, tcp,
        "binary WebSocket application behavior differs from TCP"
    );
    Ok(())
}
