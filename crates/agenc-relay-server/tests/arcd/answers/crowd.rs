//! Clients that all send commands at the same moment. Keys are derived, rows
//! are read and batches are stored for some of them while the others go on.

use std::thread;

use crate::support::{
    ACCOUNT_CAPS, ArcClient, DaemonProcess, Member, Network, NodeFixture, TestResult,
    account_session, admit_many_connections, failure, joined, links_established, negotiated,
    run_network_on,
};

const CLIENTS: usize = 12;
/// One client of so many has an account.
const PER_ACCOUNT: usize = 3;
/// Lets one address create every account of the crowd.
const ACCOUNT_RATE: &str =
    "\n[limits.rate.account_creation]\nrefill_tokens = 10\nrefill_seconds = 3600\nburst = 10\n";

/// What every client sends, each starting at another line.
const COMMANDS: &[&str] = &[
    "JOIN #crowd",
    "JOIN #locked wrongkey",
    "TOPIC #crowd :news",
    "ACCT SETTINGS",
    "JOIN #mine{me}",
    "WHO #crowd",
    "CHANCTL REGISTER #mine{me}",
    "ACCT LABEL {me}",
    "PRIVMSG #crowd,#mine{me} :hello",
    "CHATHISTORY LATEST #mine{me} * 5",
    "NICK {me}x",
    "ACCT NICK ADD {me}",
    "MODE #crowd +b $n:pest*",
    "NICK {me}",
    "ACCT CONTACT ADD nobody",
    "AWAY :gone",
    "MONITOR + ghost",
    "ACCT NICK DEL {me}",
    "MODE #mine{me} +k longenough",
    "AWAY",
    "INVITE ghost #crowd",
    "ACCT LABEL {me}y",
    "PART #crowd",
];

/// Reads one answer to each command of client `number`.
fn speak(client: &mut ArcClient, number: usize) -> TestResult {
    let nickname = format!("crowd{number}");
    let commands = COMMANDS.iter().cycle().skip(number * 5);
    for (turn, command) in commands.take(2 * COMMANDS.len()).enumerate() {
        let label = format!("c{turn}");
        let line = command.replace("{me}", &nickname);
        client.send_labelled(&label, &line)?;
        client
            .read_answers(&[&label])
            .map_err(|error| failure(format!("{nickname}, {line}: {error}")))?;
    }
    Ok(())
}

fn member(node: &NodeFixture, number: usize) -> TestResult<ArcClient> {
    let nickname = format!("crowd{number}");
    if number.is_multiple_of(PER_ACCOUNT) {
        let login = format!("crowd-account-{number}");
        return account_session(node, &nickname, &login).map(|(client, _)| client);
    }
    let mut client = negotiated(node, ACCOUNT_CAPS)?;
    client.complete_registration(&nickname)?;
    Ok(client)
}

/// Spreads the clients over `nodes` and lets them all speak at once.
fn answer_a_crowd(nodes: &[&NodeFixture]) -> TestResult {
    let mut crowd = Vec::new();
    let mut owner = None;
    for (number, node) in (0..CLIENTS).zip(nodes.iter().cycle()) {
        crowd.push(member(node, number)?);
        if owner.is_none() {
            let (mut client, _) = joined(node, "owner", "batch", "#locked")?;
            client.send_until("MODE #locked +k secretkey", " MODE ")?;
            owner = Some(client);
        }
    }
    thread::scope(|scope| {
        let speakers: Vec<_> = crowd
            .iter_mut()
            .enumerate()
            .map(|(number, client)| scope.spawn(move || speak(client, number)))
            .collect();
        speakers.into_iter().try_for_each(|speaker| {
            speaker
                .join()
                .map_err(|_| failure("a client of the crowd panicked"))?
        })
    })
}

fn admit_a_crowd(node: &NodeFixture) -> TestResult {
    node.replace_in_config("history_enabled = false", "history_enabled = true")?;
    node.replace_in_config("\n[privacy]", &format!("{ACCOUNT_RATE}\n[privacy]"))
}

#[test]
fn a_node_answers_every_command_of_a_crowd() -> TestResult {
    let node = NodeFixture::standalone()?;
    node.edit_config(admit_many_connections)?;
    admit_a_crowd(&node)?;
    let mut daemon = DaemonProcess::start(&node.config_path)?;
    answer_a_crowd(&[&node])?;
    daemon.shut_down(&node, "crowd answered")
}

#[test]
fn a_network_answers_every_command_of_a_crowd_and_stays_linked() -> TestResult {
    let network = Network::create()?;
    for member in Member::ALL {
        admit_a_crowd(network.node(member))?;
    }
    run_network_on(&network, |network, _nodes| {
        let edges = [&network.edge_a, &network.edge_b];
        let [edge_a, edge_b] = edges;
        answer_a_crowd(&[edge_a, edge_b, &network.coordinator])?;
        for edge in edges {
            assert_eq!(links_established(edge), 1, "{}", edge.log_text());
        }
        Ok(())
    })
}
