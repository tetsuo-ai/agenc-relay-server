//! A client that monitors nicknames is told about people on every node,
//! whether an edge or the coordinator serves it.

use super::relay::{cut_settled, heal_and_hold, run_relayed};
use crate::support::{
    ArcClient, Network, TestResult, account_session, joined, login_session, negotiated, run_network,
};

/// Adds nicknames nobody the client may see holds.
fn monitor(client: &mut ArcClient, nicknames: &[&str]) -> TestResult {
    client.send(&format!("MONITOR + {}", nicknames.join(",")))?;
    let mut unanswered = nicknames.len();
    client.read_until(|line| {
        unanswered -= usize::from(line.contains(" 731 "));
        unanswered == 0
    })?;
    Ok(())
}

/// The next `730` or `731` a client reads, without the server's name.
fn next_report(client: &mut ArcClient) -> TestResult<String> {
    let lines = client.read_until(is_report)?;
    let report = lines.last().and_then(|line| line.split_once(' '));
    Ok(report
        .map(|(_, report)| report.to_owned())
        .unwrap_or_default())
}

fn is_report(line: &str) -> bool {
    [" 730 ", " 731 "]
        .iter()
        .any(|numeric| line.contains(numeric))
}

/// The watchers on edge A and on the coordinator read the same reports, in
/// order.
fn expect_reports(watchers: &mut [ArcClient; 2], reports: &[&str]) -> TestResult {
    for watcher in watchers {
        for report in reports {
            assert_eq!(next_report(watcher)?, *report);
        }
    }
    Ok(())
}

#[test]
fn watchers_hear_of_people_on_the_other_nodes() -> TestResult {
    run_network(|network, _nodes| shared_channel(network))
}

fn shared_channel(network: &Network) -> TestResult {
    let (ann, _) = joined(&network.edge_a, "ann", "monitor", "#fed")?;
    let (cora, _) = joined(&network.coordinator, "cora", "monitor", "#fed")?;
    let (mut quiet, _) = joined(&network.edge_a, "quiet", "setname", "#fed")?;
    let mut watchers = [ann, cora];
    for client in watchers.iter_mut().chain([&mut quiet]) {
        monitor(client, &["bob", "robert", "carl"])?;
    }

    let (mut bob, _) = joined(&network.edge_b, "bob", "setname", "#fed")?;
    expect_reports(&mut watchers, &["730 * :bob"])?;
    let (mut carl, _) = joined(&network.coordinator, "carl", "setname", "#fed")?;
    expect_reports(&mut watchers, &["730 * :carl"])?;
    bob.send_until("NICK robert", " NICK ")?;
    expect_reports(&mut watchers, &["731 * :bob", "730 * :robert"])?;
    bob.quit("bye")?;
    expect_reports(&mut watchers, &["731 * :robert"])?;

    // Ann stops watching carl, then everybody; cora goes on.
    let [ann, cora] = &mut watchers;
    for (changes, word) in [
        (&["MONITOR - carl"][..], "one"),
        (&["MONITOR + carl", "MONITOR C"], "two"),
    ] {
        for change in changes {
            ann.send(change)?;
        }
        ann.send_until("MONITOR L", " 733 ")?;
        carl.send_until("PART #fed", " PART #fed")?;
        assert_eq!(next_report(cora)?, "731 * :carl");
        carl.join("#fed")?;
        assert_eq!(next_report(cora)?, "730 * :carl");
        carl.send(&format!("PRIVMSG #fed :{word}"))?;
        let heard = ann.read_until(|line| line.ends_with(word))?;
        assert!(!heard.iter().any(|line| is_report(line)), "{heard:?}");
    }
    let heard = quiet.read_until(|line| line.ends_with("two"))?;
    assert!(!heard.iter().any(|line| is_report(line)), "{heard:?}");
    Ok(())
}

#[test]
fn a_hidden_person_is_reported_on_no_node_until_they_show_themselves() -> TestResult {
    run_network(|network, _nodes| presence_policy(network))
}

fn presence_policy(network: &Network) -> TestResult {
    let login = "hiding-account";
    let mut watchers = [
        negotiated(&network.edge_a, "monitor")?,
        negotiated(&network.coordinator, "monitor")?,
    ];
    for (watcher, nickname) in watchers.iter_mut().zip(["ann", "cora"]) {
        watcher.complete_registration(nickname)?;
        monitor(watcher, &["hidden", "elsewhere"])?;
    }
    let (mut hidden, account_id) = account_session(&network.edge_b, "hidden", login)?;
    hidden.send_until("NICK elsewhere", " NICK ")?;
    hidden.quit("unseen")?;

    // The first report is about the session that showed itself.
    let mut hidden = login_session(&network.edge_b, "hidden", login, account_id)?;
    hidden.send_until("ACCT PRESENCE PUBLIC", " ACCT UPDATED ")?;
    expect_reports(&mut watchers, &["730 * :hidden"])?;
    hidden.send_until("NICK elsewhere", " NICK ")?;
    expect_reports(&mut watchers, &["731 * :hidden", "730 * :elsewhere"])?;
    hidden.quit("seen")?;
    expect_reports(&mut watchers, &["731 * :elsewhere"])?;
    Ok(())
}

#[test]
fn a_watcher_hears_after_a_lost_link_what_changed_meanwhile() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let (mut ann, _) = joined(&network.edge_a, "ann", "monitor", "#fed")?;
        monitor(&mut ann, &["bob", "carl", "robert", "dave"])?;
        let (bob, _) = joined(&network.edge_b, "bob", "batch", "#fed")?;
        let (mut carl, _) = joined(&network.coordinator, "carl", "batch", "#fed")?;
        assert_eq!(next_report(&mut ann)?, "730 * :bob");
        assert_eq!(next_report(&mut ann)?, "730 * :carl");

        cut_settled(network, relay)?;
        bob.quit("bye")?;
        carl.read_until(|line| line.contains(" QUIT "))?;
        carl.send_until("NICK robert", " NICK ")?;
        let (_dave, _) = joined(&network.edge_b, "dave", "batch", "#fed")?;
        heal_and_hold(network, relay, || {
            for report in ["731 * :bob", "731 * :carl", "730 * :robert", "730 * :dave"] {
                assert_eq!(next_report(&mut ann)?, report);
            }
            Ok(())
        })
    })
}
