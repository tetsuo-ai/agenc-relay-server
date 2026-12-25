//! What the link between an edge and its coordinator survives, and what a cut link makes up for.

use super::relay::run_relayed;
use crate::support::{
    AdminClient, ArcClient, LABEL_CAPS, Member, TestResult, change_password, joined,
    links_established, login_session, negotiated, provision_account, run_network, start_node, user,
    wait_until,
};

const LOGIN: &str = "link-account";

/// The link comes up again and does not fail over the session that is gone.
#[test]
fn a_session_that_ended_while_its_link_was_cut_ends_on_the_next_link() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let account = provision_account(&network.edge_b, LOGIN)?;
        let mut held = login_session(&network.edge_a, "held", LOGIN, account)?;
        relay.cut(network)?;
        let mut client = ArcClient::connect(&network.edge_b)?;
        client.negotiate_sasl()?;
        change_password(&mut client, &network.edge_b, LOGIN, account)?;
        relay.mend(network, || {
            let farewell = [":edge-a.test ERROR :connection closed"];
            assert_eq!(held.shutdown_lines()?, farewell);
            Ok(())
        })
    })
}

/// The edge has read a message and has said so, but the coordinator never hears it.
#[test]
fn a_link_that_is_cut_again_and_again_loses_no_message() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let (mut near, _) = joined(&network.edge_a, "near", "batch", "#room")?;
        let (mut far, _) = joined(&network.edge_b, "far", "batch", "#room")?;
        near.read_until(|line| line.starts_with(":far!") && line.contains(" JOIN "))?;
        relay.hold_outbound(300);
        for round in 0..3 {
            far.send(&format!("PRIVMSG #room :there {round}"))?;
            let read = near.read_until(|line| line.contains(" PRIVMSG "))?;
            assert!(read[0].ends_with(&format!(" :there {round}")), "{read:?}");
            relay.cut(network)?;
            relay.mend(network, || {
                near.send(&format!("PRIVMSG #room :back {round}"))?;
                let read = far.read_until(|line| line.contains(" PRIVMSG "))?;
                assert!(read[0].ends_with(&format!(" :back {round}")), "{read:?}");
                Ok(())
            })?;
        }
        assert_eq!(near.drain()?, Vec::<String>::new());
        Ok(())
    })
}

/// More than the coordinator reads back at the same time.
const LOST_RESULTS: usize = 8;

#[test]
fn commands_whose_results_were_lost_are_answered_once() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let (mut witness, _) = joined(&network.coordinator, "witness", "away-notify", "#room")?;
        let mut clients = Vec::new();
        for number in 0..LOST_RESULTS {
            let nickname = format!("lost{number}");
            clients.push(joined(&network.edge_a, &nickname, LABEL_CAPS, "#room")?.0);
        }
        relay.hold_inbound(60_000);
        for client in &mut clients {
            client.send_labelled("lost", "AWAY :gone")?;
        }
        for _ in &clients {
            witness.read_until(|line| line.ends_with(" AWAY :gone"))?;
        }
        relay.cut(network)?;
        relay.hold_inbound(0);
        relay.mend(network, || {
            for client in &mut clients {
                let answers = client.read_answers(&["lost"])?;
                let answer = answers.to("lost")?;
                let unknown = " :AWAY: The outcome of the command is not known";
                assert!(answer.contains(unknown), "{answer:?}");
            }
            Ok(())
        })
    })
}

/// Others could write to somebody whose client never hears of it.
#[test]
fn a_registration_whose_result_was_lost_is_undone() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let mut operator = AdminClient::connect(&network.coordinator)?;
        let mut client = negotiated(&network.edge_a, "standard-replies")?;
        // The coordinator hears of the connections in their order.
        let _later = user(&network.edge_a, "later", "batch")?;
        relay.hold_inbound(60_000);
        for line in ["NICK lost", "USER lost 0 * :Somebody", "CAP END"] {
            client.send(line)?;
        }
        wait_until("the coordinator has the session", || operator.finds("lost"))?;
        relay.cut(network)?;
        relay.hold_inbound(0);
        let farewell = client.shutdown_lines()?;
        assert!(
            farewell[0].contains(" FAIL USER UNAVAILABLE "),
            "{farewell:?}"
        );
        relay.mend(network, || {
            wait_until("the session has ended", || Ok(!operator.finds("lost")?))
        })
    })
}

/// Some leave before the coordinator has heard of them, and some after.
#[test]
fn people_who_leave_at_once_do_not_disturb_the_link() -> TestResult {
    run_network(|network, _nodes| {
        for number in 0..24 {
            let mut client = ArcClient::connect(&network.edge_a)?;
            client.send(&format!("NICK brief{number}"))?;
            client.send(&format!("USER brief{number} 0 * :Somebody"))?;
            client.read_until(|line| line.contains(" 001 "))?;
            if number % 2 == 0 {
                client.send_until("TIME", " 391 ")?;
            }
        }
        let mut operator = AdminClient::connect(&network.coordinator)?;
        for number in 0..24 {
            let nickname = format!("brief{number}");
            wait_until("everybody has left", || Ok(!operator.finds(&nickname)?))?;
        }
        assert_eq!(links_established(&network.edge_a), 1);
        Ok(())
    })
}

/// One of them has left while the wire was cut, and the other one was there until the end.
#[test]
fn people_of_an_edge_that_crashed_are_gone_when_it_is_back() -> TestResult {
    run_relayed(|network, relay, nodes| {
        let (mut witness, _) = joined(&network.edge_b, "witness", "batch", "#room")?;
        let (leaver, _) = joined(&network.edge_a, "leaver", "batch", "#room")?;
        let (_loser, _) = joined(&network.edge_a, "loser", "batch", "#room")?;
        relay.cut(network)?;
        leaver.quit("bye")?;
        nodes.daemon(Member::EdgeA).kill()?;
        *nodes.daemon(Member::EdgeA) = start_node(&network.edge_a)?;
        relay.mend(network, || {
            for _ in 0..2 {
                witness.read_until(|line| line.contains(" QUIT "))?;
            }
            for nickname in ["leaver", "loser"] {
                user(&network.edge_b, nickname, "batch")?;
            }
            Ok(())
        })
    })
}
