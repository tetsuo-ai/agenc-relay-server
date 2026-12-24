//! A mode line shows what changed on the channel, on every kind of node and
//! to every member. In a registered channel the role of an account is that of
//! all its sessions.

use crate::support::{
    DaemonProcess, LABEL_CAPS, NodeFixture, TestResult, account_session, joined, login_session,
    run_network,
};

/// What the `MODE` lines among `lines` show, with `*` for either of the two
/// sessions, which come in no fixed order.
fn modes(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| line.split_once(" MODE #room "))
        .map(|(_, modes)| modes.replace("phone", "*").replace("desk", "*"))
        .collect()
}

/// Lets an owner on `here` change the modes of a channel that somebody is on
/// with two sessions on `elsewhere`.
fn check_changes(here: &NodeFixture, elsewhere: &NodeFixture) -> TestResult {
    let (mut owner, _) = account_session(here, "owner", "room-owner")?;
    owner.join("#room")?;
    let (mut phone, account) = account_session(elsewhere, "phone", "room-member")?;
    let mut desk = login_session(elsewhere, "desk", "room-member", account)?;
    phone.join("#room")?;
    desk.join("#room")?;
    for client in [&mut owner, &mut phone] {
        client.read_until(|line| line.contains(":desk!") && line.contains(" JOIN "))?;
    }
    let answers = owner.exchange("registered", "CHANCTL REGISTER #room")?;
    let registered = answers.to("registered")?;
    assert!(registered.contains(" NOTE CHANCTL UPDATED #room "));

    for (change, shown) in [
        ("+p", vec!["+p"]),
        ("+smlv-t 5 phone", vec!["+lm-p+s-t+v 5 *", "+v *"]),
        ("+o desk", vec!["+oo * *"]),
        ("+o phone", vec![]),
        ("-m", vec!["-m"]),
        ("-m", vec![]),
        ("-o phone", vec!["-oo * *"]),
    ] {
        let answers = owner.exchange("asked", &format!("MODE #room {change}"))?;
        let answer = answers.to("asked")?;
        assert_eq!(modes(&answer.lines), shown, "{answer:?}");
        assert_eq!(answer.is_acknowledgement(), shown.is_empty());
        for session in [&mut phone, &mut desk] {
            let mut read = Vec::new();
            while read.len() < shown.len() {
                read.extend(modes(&session.read_until(|line| line.contains(" MODE "))?));
            }
            assert_eq!(read, shown);
        }
    }
    for client in [&mut owner, &mut phone, &mut desk] {
        assert_eq!(modes(&client.drain()?), Vec::<String>::new());
    }
    Ok(())
}

/// Lets a new owner on `here` lift the ban of somebody who has left, while a
/// member on `elsewhere` reads along.
fn check_lifted_ban(left: &NodeFixture, here: &NodeFixture, elsewhere: &NodeFixture) -> TestResult {
    let (mut founder, _) = joined(left, "founder", LABEL_CAPS, "#room")?;
    let (mut owner, _) = joined(here, "owner", LABEL_CAPS, "#room")?;
    let (mut member, _) = joined(elsewhere, "member", LABEL_CAPS, "#room")?;
    founder.read_until(|line| line.contains(":member!") && line.contains(" JOIN "))?;
    founder.exchange("ban", "MODE #room +bq $n:old* owner")?;
    founder.quit("gone")?;
    for client in [&mut owner, &mut member] {
        client.read_until(|line| line.contains(":founder!") && line.contains(" QUIT "))?;
    }
    for change in ["-b $n:old*", "+m"] {
        let answers = owner.exchange("asked", &format!("MODE #room {change}"))?;
        assert_eq!(modes(&answers.to("asked")?.lines), [change]);
        let read = member.read_until(|line| line.contains(" MODE "))?;
        assert_eq!(modes(&read), [change]);
    }
    Ok(())
}

fn on_a_node(check: impl FnOnce(&NodeFixture) -> TestResult) -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check(&fixture)?;
    daemon.shut_down(&fixture, "channel modes complete")
}

#[test]
fn a_node_shows_what_changed_on_a_channel() -> TestResult {
    on_a_node(|node| check_changes(node, node))
}

#[test]
fn an_edge_shows_what_changed_on_a_channel() -> TestResult {
    run_network(|network, _nodes| check_changes(&network.edge_a, &network.edge_b))
}

#[test]
fn a_coordinator_shows_what_changed_on_a_channel() -> TestResult {
    run_network(|network, _nodes| check_changes(&network.coordinator, &network.edge_a))
}

#[test]
fn a_node_lifts_the_ban_of_somebody_who_left() -> TestResult {
    on_a_node(|node| check_lifted_ban(node, node, node))
}

#[test]
fn an_edge_lifts_the_ban_of_somebody_who_left() -> TestResult {
    run_network(|network, _nodes| {
        check_lifted_ban(&network.edge_a, &network.edge_b, &network.edge_a)
    })
}

#[test]
fn a_coordinator_lifts_the_ban_of_somebody_who_left() -> TestResult {
    run_network(|network, _nodes| {
        let coordinator = &network.coordinator;
        check_lifted_ban(coordinator, coordinator, &network.edge_a)
    })
}
