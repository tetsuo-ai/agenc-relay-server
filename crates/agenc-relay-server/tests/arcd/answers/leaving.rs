//! Clients that send everything at once and do not wait for the relay.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;

use crate::support::{
    DaemonProcess, Member, NodeFixture, TestResult, TlsClient, connect_tls, failure, run_network,
    wait_until,
};

/// Connects a client that says all it has to say and then closes its side of the connection.
fn talk_and_leave(fixture: &NodeFixture, nickname: &str, goodbye: &str) -> TestResult<TlsClient> {
    let config = fixture.client_config()?;
    let mut client = connect_tls(fixture.public_address, &fixture.dns_name, config)?;
    let lines = [
        &format!("NICK {nickname}"),
        "USER hurried 0 * :In a hurry",
        &format!("JOIN #{nickname}"),
        &format!("TOPIC #{nickname} :Hello"),
        "TIME",
        goodbye,
    ];
    client.write_all(lines.join("\r\n").as_bytes())?;
    client.conn.send_close_notify();
    client.flush()?;
    client.sock.shutdown(Shutdown::Write)?;
    Ok(client)
}

#[test]
fn a_client_that_has_closed_only_its_side_gets_every_answer() -> TestResult {
    run_network(|network, _nodes| {
        for member in Member::ALL {
            for (name, goodbye, words) in [
                ("silent", "", "connection closed"),
                ("polite", "QUIT :Bye\r\n", "Bye"),
            ] {
                let nickname = format!("{name}{member:?}");
                let mut client = talk_and_leave(network.node(member), &nickname, goodbye)?;
                let mut text = String::new();
                client.read_to_string(&mut text)?;
                let mut rest = text.as_str();
                for answer in [
                    &format!(" 001 {nickname} "),
                    &format!(" 366 {nickname} #{nickname} "),
                    &format!(" TOPIC #{nickname} :Hello\r\n"),
                    &format!(" 391 {nickname} "),
                    &format!(" ERROR :{words}\r\n"),
                ] {
                    let found = rest.split_once(answer);
                    let missing = || failure(format!("{member:?}: no {answer:?} in {text}"));
                    rest = found.ok_or_else(missing)?.1;
                }
                assert_eq!(rest, "", "{member:?}");
            }
        }
        Ok(())
    })
}

/// How the connections have ended, as the log has it.
fn endings(fixture: &NodeFixture) -> Vec<Option<String>> {
    let log = fixture.log_text();
    let ended = log
        .lines()
        .filter(|line| line.contains("event=connection_closed "));
    ended
        .map(|line| {
            let mut words = line.split(' ');
            words.find_map(|word| Some(word.strip_prefix("error=")?.to_owned()))
        })
        .collect()
}

#[test]
fn only_a_client_that_leaves_without_quit_is_lost() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut expected = Vec::new();
    for (nickname, goodbye, ending) in [
        ("silent", "", Some("transport_loss")),
        ("polite", "QUIT :Bye\r\n", None),
    ] {
        drop(talk_and_leave(&fixture, nickname, goodbye)?);
        expected.push(ending.map(str::to_owned));
        wait_until("the connection has ended", || {
            Ok(endings(&fixture).len() == expected.len())
        })?;
    }
    assert_eq!(endings(&fixture), expected);
    daemon.shut_down(&fixture, "clients have left")
}
