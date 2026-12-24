//! Operators on every node who negotiated `invite-notify` read an
//! invitation; other members and other sessions do not.

use crate::support::{
    ArcClient, Network, TestResult, account_session, joined, login_session, negotiated, run_network,
};

#[test]
fn operators_on_every_node_read_an_invitation() -> TestResult {
    run_network(|network, _nodes| invite(network))
}

fn invite(network: &Network) -> TestResult {
    let (mut owner, prefix) = joined(&network.edge_a, "owner", "invite-notify", "#fed")?;
    let mut operators = Vec::new();
    for (node, nickname) in [
        (&network.edge_a, "op-a"),
        (&network.edge_b, "op-b"),
        (&network.coordinator, "op-c"),
    ] {
        operators.push(joined(node, nickname, "invite-notify", "#fed")?.0);
    }
    let mut others = [
        joined(&network.edge_b, "quiet", "setname", "#fed")?.0,
        joined(&network.edge_b, "member", "invite-notify", "#fed")?.0,
        joined(&network.coordinator, "local", "invite-notify", "#fed")?.0,
    ];
    let mut guest = negotiated(&network.edge_b, "invite-notify")?;
    guest.complete_registration("guest")?;
    owner.send("MODE #fed +oooo op-a op-b op-c quiet")?;
    for client in operators.iter_mut().chain(&mut others) {
        client.read_until(|line| line.contains(" MODE #fed +oooo "))?;
    }

    let answer = owner.send_until("INVITE guest #fed", " 341 ")?;
    assert_eq!(
        answer.last().map(String::as_str),
        Some(":edge-a.test 341 owner guest #fed")
    );
    let inviter = [prefix];
    assert_eq!(invitation(&mut guest, " INVITE ")?, inviter);
    owner.send("PRIVMSG #fed :invited")?;
    for operator in &mut operators {
        assert_eq!(invitation(operator, ":invited")?, inviter);
    }
    for client in &mut others {
        assert_eq!(invitation(client, ":invited")?, Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn an_older_invitation_waits_for_its_account_without_being_told_again() -> TestResult {
    run_network(|network, _nodes| return_invited(network))
}

fn return_invited(network: &Network) -> TestResult {
    let login = "invited-account";
    let (mut owner, prefix) = joined(&network.edge_a, "owner", "setname", "#fed")?;
    let (mut operator, _) = joined(&network.edge_b, "operator", "invite-notify", "#fed")?;
    owner.send_until("MODE #fed +io operator", " MODE #fed ")?;
    let (guest, account_id) = account_session(&network.edge_b, "guest", login)?;
    owner.send_until("INVITE guest #fed", " 341 ")?;
    assert_eq!(invitation(&mut operator, " INVITE ")?, [prefix]);
    guest.quit("later")?;
    owner.send_until("TOPIC #fed :changed since", " TOPIC #fed ")?;

    let mut guest = login_session(&network.edge_b, "guest", login, account_id)?;
    guest.join("#fed")?;
    owner.send("PRIVMSG #fed :joined")?;
    assert_eq!(invitation(&mut operator, ":joined")?, Vec::<String>::new());
    Ok(())
}

/// Who invited `guest` to `#fed`, for each such line up to `ending`.
fn invitation(client: &mut ArcClient, ending: &str) -> TestResult<Vec<String>> {
    let lines = client.read_until(|line| line.contains(ending))?;
    let inviters = lines
        .iter()
        .filter_map(|line| line.strip_prefix(':')?.strip_suffix(" INVITE guest #fed"));
    Ok(inviters.map(str::to_owned).collect())
}
