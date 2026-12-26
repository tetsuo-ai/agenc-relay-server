//! Whoever shares a channel with a person hears of their changes, whichever
//! node serves either of them.

use std::collections::BTreeSet;

use crate::support::{
    ArcClient, Member, Network, TestResult, joined, login_session, provision_account, run_network,
};

const NOTICES: &str = "account-notify away-notify setname";

#[test]
fn every_node_shows_its_clients_what_a_channel_member_changes() -> TestResult {
    run_network(|network, _nodes| {
        for (index, home) in Member::ALL.into_iter().enumerate() {
            check_changes(network, home, index)?;
        }
        Ok(())
    })
}

/// Lets a person on `home` change everything others are told of.
fn check_changes(network: &Network, home: Member, index: usize) -> TestResult {
    let channel = format!("#changes{index}");
    let nodes = || Member::ALL.into_iter().zip(["a", "b", "c"]);
    let (mut peers, mut quiet, mut strangers) = (Vec::new(), Vec::new(), Vec::new());
    for (member, node) in nodes() {
        let node_of = network.node(member);
        peers.push(joined(node_of, &format!("peer{index}{node}"), NOTICES, &channel)?.0);
        quiet.push(joined(node_of, &format!("quiet{index}{node}"), "batch", &channel)?.0);
        let nickname = format!("stranger{index}{node}");
        strangers.push(joined(node_of, &nickname, NOTICES, "#elsewhere")?.0);
    }
    let login = format!("changing-account-{index}");
    let node = network.node(home);
    let account_id = provision_account(node, &login)?;
    let mut person = login_session(node, &format!("person{index}"), &login, account_id)?;
    person.request_capabilities("setname")?;
    let old = person.join(&channel)?;
    let new = old.replacen("person", "renamed", 1);
    wait_for_join(peers.iter_mut().chain(&mut quiet), &old, &channel)?;
    for stranger in &mut strangers {
        stranger.drain()?;
    }

    for change in [
        format!("NICK renamed{index}"),
        "AWAY :Out to lunch".to_owned(),
        "AWAY".to_owned(),
        "SETNAME :Somebody Else".to_owned(),
        format!("ACCT LABEL Label{index}"),
        format!("PRIVMSG {channel} :Done"),
        format!("PART {channel}"),
        "AWAY :Unseen".to_owned(),
    ] {
        person.send(&change)?;
    }
    person.drain()?;

    let renamed = format!(":{old} NICK :renamed{index}");
    let done = format!(":{new} PRIVMSG {channel} :Done");
    let left = format!(":{new} PART {channel}");
    let all = [
        renamed.clone(),
        format!(":{new} AWAY :Out to lunch"),
        format!(":{new} AWAY"),
        format!(":{new} SETNAME :Somebody Else"),
        format!(":{new} ACCOUNT Label{index}"),
        done.clone(),
        left.clone(),
    ];
    expect(&mut peers, &all, &left)?;
    expect(&mut quiet, &[renamed, done, left.clone()], &left)?;
    for stranger in &mut strangers {
        assert_eq!(stranger.drain()?, Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn every_node_shows_its_clients_that_a_channel_member_left() -> TestResult {
    run_network(|network, _nodes| {
        for (index, home) in Member::ALL.into_iter().enumerate() {
            let channel = format!("#leaving{index}");
            let nickname = format!("leaver{index}");
            let (leaver, prefix) = joined(network.node(home), &nickname, "batch", &channel)?;
            let (mut peers, mut last) = (Vec::new(), String::new());
            for (member, node) in Member::ALL.into_iter().zip(["a", "b", "c"]) {
                let nickname = format!("peer{index}{node}");
                let peer = joined(network.node(member), &nickname, "batch", &channel)?;
                peers.push(peer.0);
                last = peer.1;
            }
            wait_for_join(peers.iter_mut().rev().skip(1), &last, &channel)?;
            leaver.quit("Good night")?;
            for peer in &mut peers {
                let read = peer.read_until(|line| line.contains(" QUIT "))?;
                assert_eq!(read.len(), 1);
                assert!(read[0].starts_with(&format!(":{prefix} QUIT ")));
                assert!(read[0].ends_with(" :Good night"));
                assert_eq!(peer.drain()?, Vec::<String>::new());
            }
        }
        Ok(())
    })
}

#[test]
fn a_new_account_label_is_shown_for_every_session_of_the_account() -> TestResult {
    run_network(|network, _nodes| {
        let homes = [
            (&network.coordinator, &network.edge_a),
            (&network.edge_a, &network.edge_b),
            (&network.edge_b, &network.edge_b),
        ];
        for (index, (first, second)) in homes.into_iter().enumerate() {
            let login = format!("labeled-account-{index}");
            let account_id = provision_account(first, &login)?;
            let open = |node, name: &str| {
                login_session(node, &format!("{name}{index}"), &login, account_id)
            };
            let (mut author, mut other) = (open(first, "author")?, open(second, "other")?);
            let channel = format!("#labels{index}");
            let mut peers = Vec::new();
            for (member, node) in Member::ALL.into_iter().zip(["a", "b", "c"]) {
                let nickname = format!("peer{index}{node}");
                peers.push(joined(network.node(member), &nickname, NOTICES, &channel)?.0);
            }
            for client in [&mut author, &mut other] {
                client.request_capabilities("account-notify")?;
            }
            let of_author = format!(":{} ACCOUNT Label{index}", author.join(&channel)?);
            let last = other.join(&channel)?;
            let of_other = format!(":{last} ACCOUNT Label{index}");
            wait_for_join(peers.iter_mut().chain([&mut author]), &last, &channel)?;

            let mut read =
                author.send_until(&format!("ACCT LABEL Label{index}"), " NOTE ACCT UPDATED ")?;
            read.pop();
            assert_eq!(read, std::slice::from_ref(&of_other));
            assert_eq!(author.drain()?, Vec::<String>::new());
            let both = BTreeSet::from([of_author, of_other]);
            for client in peers.iter_mut().chain([&mut other]) {
                let mut read = Vec::new();
                while read.len() < both.len() {
                    read.extend(client.read_until(|line| line.contains(" ACCOUNT "))?);
                }
                assert_eq!(read.into_iter().collect::<BTreeSet<_>>(), both);
                assert_eq!(client.drain()?, Vec::<String>::new());
            }
        }
        Ok(())
    })
}

/// Has these clients read up to the line that shows who joined last. The people on other nodes can
/// hear of it later than that person.
fn wait_for_join<'a>(
    clients: impl Iterator<Item = &'a mut ArcClient>,
    prefix: &str,
    channel: &str,
) -> TestResult {
    let joined = format!(":{prefix} JOIN {channel}");
    for client in clients {
        client.read_until(|line| line == joined)?;
    }
    Ok(())
}

/// Every client reads exactly `lines`, up to the last of them.
fn expect(clients: &mut [ArcClient], lines: &[String], last: &str) -> TestResult {
    for client in clients {
        let read = client.read_until(|line| line.starts_with(last))?;
        let read: Vec<_> = read
            .iter()
            .map(|line| line.trim_end_matches(" :"))
            .collect();
        assert_eq!(read, lines);
        assert_eq!(client.drain()?, Vec::<String>::new());
    }
    Ok(())
}
