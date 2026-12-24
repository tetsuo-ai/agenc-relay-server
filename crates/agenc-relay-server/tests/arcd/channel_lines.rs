//! What happens in a channel reads alike on every kind of node: the person
//! who does it reads it as the labelled answer, every member as a plain line.

use crate::support::{
    DaemonProcess, LABEL_CAPS, NodeFixture, TestResult, joined, negotiated, run_network,
};

const WARNING: &str = "NOTICE #room :Nickname and cloak masks are weak, reconnectable rules";

/// The lines without the person or node they come from.
fn without_source(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .map(|line| line.split_once(' ').map_or("", |(_, rest)| rest))
        .collect()
}

/// Lets the owner of a channel act on `here` while a member on each of
/// `nodes` reads along.
fn check_lines(here: &NodeFixture, nodes: [&NodeFixture; 3]) -> TestResult {
    let (mut owner, prefix) = joined(here, "owner", LABEL_CAPS, "#room")?;
    let mut members = Vec::new();
    for (index, node) in nodes.into_iter().enumerate() {
        members.push(joined(node, &format!("member{index}"), "setname", "#room")?.0);
        owner.read_until(|line| line.contains(" JOIN "))?;
    }
    let mut guest = negotiated(here, "setname")?;
    guest.complete_registration("guest")?;
    for client in &mut members {
        client.drain()?;
    }

    for (line, warns, shown) in [
        ("MODE #room +b $n:old*", true, "MODE #room +b $n:old*"),
        ("MODE #room -b $n:old*", true, "MODE #room -b $n:old*"),
        (
            "MODE #room +eI $c:h-* $n:friend",
            true,
            "MODE #room +eI $c:h-* $n:friend",
        ),
        (
            "MODE #room +b $u:AAAAAAAAAAAAAAAAAAAAAA",
            false,
            "MODE #room +b $u:AAAAAAAAAAAAAAAAAAAAAA",
        ),
        ("MODE #room +kl secret-key 9", false, "MODE #room +kl * 9"),
        ("MODE #room -kl+m", false, "MODE #room -kl+m"),
        ("MODE #room +v member1", false, "MODE #room +v member1"),
        ("TOPIC #room :Tea", false, "TOPIC #room :Tea"),
        ("TOPIC #room :", false, "TOPIC #room :"),
        ("KICK #room member2 :Bye", false, "KICK #room member2 :Bye"),
    ] {
        let expected: Vec<_> = warns
            .then_some(WARNING)
            .into_iter()
            .chain([shown])
            .collect();
        let answers = owner.exchange("asked", line)?;
        let answer = answers.to("asked")?;
        assert_eq!(without_source(&answer.lines), expected);
        assert_eq!(answer.batch.is_some(), warns, "{line}");
        assert!(answer.contains(&format!(":{prefix} {shown}")), "{answer:?}");
        for member in &mut members {
            let read = member.read_until(|line| line.ends_with(shown))?;
            assert_eq!(without_source(&read), expected);
        }
    }
    assert_eq!(owner.drain()?, Vec::<String>::new());

    owner.send("MODE #room +kl secret-key 9")?;
    owner.read_until(|line| line.ends_with(" MODE #room +kl * 9"))?;
    let answers = owner.exchange("modes", "MODE #room")?;
    let modes = answers.to("modes")?;
    let shown = " 324 owner #room +mntkl * 9";
    assert!(modes.contains(shown), "{modes:?}");
    owner.exchange("invites", "INVITE guest #room")?;
    let invitation = guest.read_until(|line| line.contains(" INVITE "))?;
    assert_eq!(invitation, [format!(":{prefix} INVITE guest #room")]);
    let farewell = format!(":{prefix} PART #room :Until later");
    let answers = owner.exchange("farewell", "PART #room :Until later")?;
    assert_eq!(answers.to("farewell")?.lines, [farewell.as_str()]);
    for member in members.iter_mut().take(2) {
        member.read_until(|line| line == farewell)?;
    }
    Ok(())
}

#[test]
fn a_node_shows_what_happens_in_a_channel() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check_lines(&fixture, [&fixture; 3])?;
    daemon.shut_down(&fixture, "channel lines complete")
}

#[test]
fn an_edge_shows_what_happens_in_a_channel() -> TestResult {
    run_network(|network, _nodes| {
        let nodes = [&network.coordinator, &network.edge_a, &network.edge_b];
        check_lines(&network.edge_a, nodes)
    })
}

#[test]
fn a_coordinator_shows_what_happens_in_a_channel() -> TestResult {
    run_network(|network, _nodes| {
        let nodes = [&network.coordinator, &network.edge_a, &network.edge_b];
        check_lines(&network.coordinator, nodes)
    })
}
