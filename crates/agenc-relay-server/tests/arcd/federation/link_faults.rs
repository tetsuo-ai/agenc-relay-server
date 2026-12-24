//! What a cut link and a removed session may and may not do to the
//! federation link of an edge.

use std::thread;
use std::time::Duration;

use super::relay::{
    cut, cut_settled, heal_and_hold, link_events, run_relayed, wait_for_established,
};
use crate::support::{
    ACCOUNT_PASSWORD, ArcClient, LABEL_CAPS, TestResult, authenticate, failure, login_session,
    negotiated, provision_account, register_when_available, replace_credential,
};

const LOGIN: &str = "link-faults-account";
/// Cuts of edge A's link in the in-flight test.
const IN_FLIGHT_CUTS: usize = 4;
/// How long the relay holds what edge A sends in the in-flight test: long
/// enough that each cut drops the acknowledgement edge A wrote just before.
const IN_FLIGHT_HOLD: Duration = Duration::from_millis(300);
/// Clients that lose a result at once: more than the coordinator reads back
/// at the same time.
const LOST_RESULTS: usize = 8;

/// While edge A's link is cut, the account's credential change on edge B
/// fences every session of the account, edge A's too. Edge A declares its
/// session again on the next link; the coordinator refuses that origin
/// alone, the session's removal ends its connection, and the link stays up.
#[test]
fn a_declaration_naming_a_fenced_session_is_refused_for_its_origin() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let account = provision_account(&network.edge_b, LOGIN)?;
        let mut session_a = login_session(&network.edge_a, "sessiona", LOGIN, account)?;
        cut_settled(network, relay)?;
        let mut changer = ArcClient::connect(&network.edge_b)?;
        changer.negotiate_sasl()?;
        authenticate(
            &mut changer,
            &network.edge_b,
            LOGIN,
            ACCOUNT_PASSWORD,
            account,
        )?;
        changer.complete_registration("changer")?;
        replace_credential(&mut changer, &network.edge_b, account)?;
        heal_and_hold(network, relay, || {
            // The fence reaches edge A with the replayed events and ends the
            // session's connection.
            let _tail = session_a.shutdown_lines();
            ArcClient::connect(&network.edge_a)?.complete_registration("afterfence")?;
            Ok(())
        })
    })
}

/// Each round edge A applies a channel message from edge B and writes its
/// acknowledgement, which the relay still holds when the link is cut. The
/// next link resumes: it neither closes nor links again meanwhile, and the
/// channel keeps carrying messages in both directions.
#[test]
fn a_link_cut_while_acknowledgements_are_in_flight_resumes() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let mut near = register_when_available(&network.edge_a, "near")?;
        let mut far = register_when_available(&network.edge_b, "far")?;
        near.send_until("JOIN #flight", " 366 near #flight ")?;
        far.send_until("JOIN #flight", " 366 far #flight ")?;
        near.read_until(|line| line.starts_with(":far!") && line.contains(" JOIN #flight"))?;
        let before = link_events(network);
        relay.hold_outbound(IN_FLIGHT_HOLD);
        for round in 0..IN_FLIGHT_CUTS {
            let (closures, established) = link_events(network);
            far.send(&format!("PRIVMSG #flight :outbound {round}"))?;
            near.read_until(|line| line.ends_with(&format!(" :outbound {round}")))?;
            // No wait: the acknowledgement of that message is still in
            // flight when the link is cut.
            cut(network, relay)?;
            relay.heal();
            wait_for_established(network, established + 1)?;
            near.send(&format!("PRIVMSG #flight :returned {round}"))?;
            far.read_until(|line| line.ends_with(&format!(" :returned {round}")))?;
            let resumed = (closures + 1, established + 1);
            if link_events(network) != resumed {
                return Err(failure(format!(
                    "edge A's link did not resume after cut {round}: {resumed:?} -> {:?}",
                    link_events(network)
                )));
            }
        }
        thread::sleep(Duration::from_secs(2));
        let expected = (before.0 + IN_FLIGHT_CUTS, before.1 + IN_FLIGHT_CUTS);
        if link_events(network) != expected {
            return Err(failure(format!(
                "edge A's link failed after its last resume: {expected:?} -> {:?}",
                link_events(network)
            )));
        }
        Ok(())
    })
}

/// The coordinator executes a command of each client, and the link is cut
/// before a result arrives. Edge A asks for all of them on the next link,
/// which stays up, and each client reads one answer.
#[test]
fn a_link_that_lost_many_results_resumes() -> TestResult {
    run_relayed(|network, relay, _nodes| {
        let mut clients = Vec::new();
        for number in 0..LOST_RESULTS {
            let mut client = negotiated(&network.edge_a, LABEL_CAPS)?;
            client.complete_registration(&format!("lost{number}"))?;
            client.exchange("ready", "AWAY")?;
            clients.push(client);
        }
        relay.hold_inbound(Duration::from_secs(10));
        for client in &mut clients {
            client.send_labelled("lost", "AWAY :gone")?;
        }
        thread::sleep(Duration::from_secs(1));
        cut(network, relay)?;
        relay.hold_inbound(Duration::ZERO);
        heal_and_hold(network, relay, || {
            for client in &mut clients {
                let answers = client.read_answers(&["lost"])?;
                let answer = answers.to("lost")?;
                assert!(answer.contains(" FAIL AWAY UNAVAILABLE "), "{answer:?}");
            }
            Ok(())
        })
    })
}
