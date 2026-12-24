//! An edge that restarts before an origin deletion's acknowledgement is
//! durable replays the deletion its link sent, and its link comes up and
//! stays up. A client authenticated as an account registers on edge A, which
//! queues its origin's update, and its connection ends: right after the
//! welcome, while the update usually waits for its journal write, or once
//! the update has gone out on a link that is then cut, so the coordinator
//! never reads it. The relay between edge A and the coordinator holds what
//! the coordinator sends edge A, and the link is cut once the coordinator's
//! count of authenticated sessions drops, which it does when it closes the
//! client's session after committing the deletion, so the deletion's
//! acknowledgement is lost; edge A restarts.

use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_types::AccountId;

use super::relay::{Relay, cut, link_events, run_relayed, wait_for_established};
use crate::support::{
    ACCOUNT_PASSWORD, AdminClient, ArcClient, Member, NETWORK_WAIT, Network, RunningNetwork,
    TestResult, authenticate, failure, provision_account, start_node,
};

/// How long the relay holds what the coordinator sends edge A while a link
/// comes up: each answer of the handshake waits that long, within the hello
/// deadline.
const ANSWER_HOLD: Duration = Duration::from_millis(1_200);
/// How long the relay holds what the coordinator sends edge A over a link
/// that is up, so a cut drops the acknowledgement of a deletion the
/// coordinator committed.
const LINKED_HOLD: Duration = Duration::from_secs(3);
/// How long the relay holds what edge A sends while its update is to be
/// dropped by a cut.
const UPDATE_HOLD: Duration = Duration::from_secs(2);
/// Time for edge A to journal and send what a closed connection owes, well
/// within either hold.
const SETTLE: Duration = Duration::from_millis(500);
/// How long edge A's restored link must stay up.
const HOLD_UP: Duration = Duration::from_secs(5);
/// The account the client on edge A authenticates as.
const LOGIN: &str = "origin-journal-account";

/// Sends `client`'s registration, ending its capability negotiation,
/// and reads until its welcome begins.
fn register(client: &mut ArcClient, nickname: &str) -> TestResult {
    client.send(&format!("NICK {nickname}"))?;
    client.send(&format!("USER {nickname} 0 * :Origin Journal"))?;
    client.send("CAP END")?;
    let _welcome = client.read_until(|line| line.contains(&format!(" 001 {nickname} ")))?;
    Ok(())
}

/// A connection to edge A authenticated as `account` before registration,
/// so the session its registration opens is an authenticated one.
fn logged_in(network: &Network, account: AccountId) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(&network.edge_a)?;
    client.send("CAP LS 302")?;
    let _advertised =
        client.read_until(|line| line.contains(" CAP * LS ") && !line.contains(" CAP * LS * :"))?;
    client.request_capabilities("sasl")?;
    authenticate(
        &mut client,
        &network.edge_a,
        LOGIN,
        ACCOUNT_PASSWORD,
        account,
    )?;
    Ok(client)
}

/// The authenticated sessions the coordinator holds, network-wide.
fn authenticated_sessions(network: &Network) -> TestResult<u64> {
    AdminClient::connect(&network.coordinator)?
        .stats("RUNTIME")?
        .into_iter()
        .find(|(name, _)| name == "authenticated_sessions")
        .map(|(_, value)| value)
        .ok_or_else(|| failure("the authenticated session counter is missing"))
}

/// Waits until the coordinator holds no more than `count` authenticated
/// sessions: it closes the deleted origin's session once it has committed
/// the deletion, whose acknowledgement it sent before.
fn sessions_closed_to(network: &Network, count: u64) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while authenticated_sessions(network)? > count {
        if Instant::now() >= deadline {
            return Err(failure("the deleted origin's session never closed"));
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// With the deletion committed and its acknowledgement held in the relay,
/// cuts the link, restarts edge A and heals the link. Requires that edge A
/// links once, that its link stays up and that a guest then registers on
/// it.
fn restart_before_the_acknowledgement(
    network: &Network,
    relay: &Relay,
    nodes: &mut RunningNetwork,
) -> TestResult {
    cut(network, relay)?;
    relay.hold_inbound(Duration::ZERO);
    assert!(nodes.daemon(Member::EdgeA).stop()?.success());
    let (closures, established) = link_events(network);
    *nodes.daemon(Member::EdgeA) = start_node(&network.edge_a)?;
    relay.heal();
    wait_for_established(network, established + 1)?;
    thread::sleep(HOLD_UP);
    if link_events(network) != (closures, established + 1) {
        return Err(failure(format!(
            "edge A's link failed after it restarted: {:?} -> {:?}",
            (closures, established + 1),
            link_events(network)
        )));
    }
    ArcClient::connect(&network.edge_a)?.complete_registration("afterrestart")?;
    Ok(())
}

/// The connection ends right after the welcome, usually before the update
/// its registration queued has gone out: the live link's deletion then names
/// the acknowledged generation and its next sequence, which the coordinator
/// commits on the ready link. The restarted edge must replay that deletion.
#[test]
fn a_restarted_edge_replays_the_deletion_its_live_link_sent() -> TestResult {
    run_relayed(|network, relay, nodes| {
        let account = provision_account(&network.edge_b, LOGIN)?;
        let before = authenticated_sessions(network)?;
        let mut client = logged_in(network, account)?;
        register(&mut client, "unsent")?;
        relay.hold_inbound(LINKED_HOLD);
        drop(client);
        // Edge A journals and sends the deletion and the coordinator commits
        // it, then closes the session; the acknowledgement is still held.
        sessions_closed_to(network, before)?;
        restart_before_the_acknowledgement(network, relay, nodes)
    })
}

/// The update goes out on a link that is cut before the coordinator reads
/// it, and the connection ends while the link is down. The next link
/// replays the deletion, naming that update at sequence zero, and the
/// coordinator, which never committed the update, closes the origin at the
/// generation it holds; the restarted edge replays the same deletion to the
/// coordinator, ready again with the origin already deleted.
#[test]
fn a_restarted_edge_replays_the_deletion_of_an_update_the_coordinator_never_read() -> TestResult {
    run_relayed(|network, relay, nodes| {
        let account = provision_account(&network.edge_b, LOGIN)?;
        let before = authenticated_sessions(network)?;
        let mut client = logged_in(network, account)?;
        relay.hold_outbound(UPDATE_HOLD);
        register(&mut client, "carried")?;
        thread::sleep(SETTLE);
        cut(network, relay)?;
        relay.hold_outbound(Duration::ZERO);
        drop(client);
        thread::sleep(SETTLE);
        relay.hold_inbound(ANSWER_HOLD);
        let (_, established) = link_events(network);
        relay.heal();
        wait_for_established(network, established + 1)?;
        relay.hold_inbound(LINKED_HOLD);
        // The suspended session stays the coordinator's until the replayed
        // deletion commits and the coordinator closes it; the deletion's
        // acknowledgement is then still held in the relay.
        sessions_closed_to(network, before)?;
        restart_before_the_acknowledgement(network, relay, nodes)
    })
}
