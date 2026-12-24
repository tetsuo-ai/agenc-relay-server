//! Channels shared by clients of two edges and of the coordinator.

use super::wait_for_partition;
use crate::support::{
    ArcClient, Member, Network, RunningNetwork, TestResult, assert_contains, failure,
    register_when_available, run_network,
};

/// Whether `user` and `host` are a public cloak framed as `u-<10 base32>` and
/// `h-<16 base32>.invalid`, checked independently of the daemon's formatter.
fn is_framed_cloak(user: &str, host: &str) -> bool {
    fn base32(text: &str, length: usize) -> bool {
        text.len() == length
            && text
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    }
    user.strip_prefix("u-").is_some_and(|user| base32(user, 10))
        && host
            .strip_prefix("h-")
            .and_then(|host| host.strip_suffix(".invalid"))
            .is_some_and(|host| base32(host, 16))
}

/// Requires a line `:<nickname>!<user>@<host><rest>` with a framed cloak.
fn assert_remote_mask(lines: &[String], nickname: &str, rest: &str) -> TestResult {
    let framed = lines.iter().any(|line| {
        line.strip_prefix(':')
            .and_then(|line| line.strip_suffix(rest))
            .and_then(|source| source.strip_prefix(nickname))
            .and_then(|source| source.strip_prefix('!'))
            .and_then(|source| source.split_once('@'))
            .is_some_and(|(user, host)| is_framed_cloak(user, host))
    });
    if framed {
        Ok(())
    } else {
        Err(failure(format!(
            "no framed {nickname} mask before {rest:?}: {lines:?}"
        )))
    }
}

/// Requires a WHOIS 311 for `nickname` whose user and host fields are framed.
fn assert_remote_whois(lines: &[String], nickname: &str) -> TestResult {
    let framed = lines.iter().any(|line| {
        matches!(
            line.split(' ').collect::<Vec<_>>().as_slice(),
            [_, "311", _, target, user, host, ..]
                if *target == nickname && is_framed_cloak(user, host)
        )
    });
    if framed {
        Ok(())
    } else {
        Err(failure(format!(
            "no framed WHOIS fields for {nickname}: {lines:?}"
        )))
    }
}

#[test]
fn clients_on_two_edges_share_channels_through_the_coordinator() -> TestResult {
    run_network(exercise_channels)
}

fn exercise_channels(network: &Network, nodes: &mut RunningNetwork) -> TestResult {
    let mut alice = register_when_available(&network.edge_a, "alice")?;
    let mut bob = register_when_available(&network.edge_b, "bob")?;

    // Cross-edge JOIN, NAMES, PRIVMSG, TOPIC, and KICK.
    alice.send("JOIN #fed")?;
    let joined = alice.read_until(|line| line.contains(" 366 alice #fed "))?;
    assert_contains(&joined, " JOIN #fed")?;
    assert_contains(&joined, " 353 alice = #fed :~alice")?;
    bob.send("JOIN #fed")?;
    let joined = bob.read_until(|line| line.contains(" 366 bob #fed "))?;
    let members = joined
        .iter()
        .find(|line| line.contains(" 353 bob = #fed :"));
    let members = members.and_then(|line| line.split_once(" :"));
    let mut members: Vec<_> = members.map_or("", |(_, names)| names).split(' ').collect();
    members.sort_unstable();
    assert_eq!(members, ["bob", "~alice"]);
    let seen = alice.read_until(|line| line.starts_with(":bob!") && line.contains(" JOIN #fed"))?;
    assert_contains(&seen, " JOIN #fed")?;
    bob.send("PRIVMSG #fed :hello from edge b")?;
    let relayed = alice.read_until(|line| line.contains("PRIVMSG #fed :hello from edge b"))?;
    // Edge A renders bob, a user homed on edge B, with the framed mask, and
    // the WHOIS reply the coordinator renders for edge A frames bob's user
    // and host fields.
    assert_remote_mask(&relayed, "bob", " PRIVMSG #fed :hello from edge b")?;
    alice.send("WHOIS bob")?;
    let whois = alice.read_until(|line| line.contains(" 318 alice bob "))?;
    assert_remote_whois(&whois, "bob")?;
    alice.send("TOPIC #fed :federated topic")?;
    let topic = bob.read_until(|line| line.contains("TOPIC #fed :federated topic"))?;
    assert_contains(&topic, ":alice!")?;
    exercise_federated_modes(&mut alice, &mut bob)?;
    alice.send("KICK #fed bob :moving on")?;
    let kicked = bob.read_until(|line| line.contains("KICK #fed bob :moving on"))?;
    assert_contains(&kicked, ":alice!")?;
    bob.send("JOIN #fed")?;
    bob.read_until(|line| line.contains(" 366 bob #fed "))?;
    alice.read_until(|line| line.starts_with(":bob!") && line.contains(" JOIN #fed"))?;

    // Local work never leaves the edge: PING answers while the link stays
    // up and after it is lost.
    alice.send("PING :probe")?;
    alice.read_until(|line| line.ends_with("PONG :probe") || line.contains(" PONG "))?;

    // A coordinator crash partitions both edges: global work fails closed
    // with NETWORK_UNAVAILABLE and nothing is queued.
    nodes.daemon(Member::Coordinator).kill()?;
    let refused = wait_for_partition(&mut alice)?;
    assert_contains(&refused, "FAIL PRIVMSG NETWORK_UNAVAILABLE")?;
    alice.send("PING :still local")?;
    alice.read_until(|line| line.contains("PONG"))?;

    // The coordinator restarts from its durable state; both edges resume
    // or resynchronize and traffic flows again.
    nodes.start_member(network, Member::Coordinator)?;
    let mut carol = register_when_available(&network.edge_a, "carol")?;
    let mut dave = register_when_available(&network.edge_b, "dave")?;
    carol.send("JOIN #after")?;
    carol.read_until(|line| line.contains(" 366 carol #after "))?;
    dave.send("JOIN #after")?;
    dave.read_until(|line| line.contains(" 366 dave #after "))?;
    carol.read_until(|line| line.starts_with(":dave!") && line.contains(" JOIN #after"))?;
    dave.send("PRIVMSG #after :back again")?;
    carol.read_until(|line| line.contains("PRIVMSG #after :back again"))?;

    // Privacy canaries: no log names a client or the peer address.
    for (label, fixture) in [
        ("coordinator", &network.coordinator),
        ("edge a", &network.edge_a),
        ("edge b", &network.edge_b),
    ] {
        let text = fixture.log_text();
        for needle in [
            "alice",
            "bob",
            "carol",
            "dave",
            "#fed",
            "hello from edge b",
            "federated-key",
        ] {
            if text.contains(needle) {
                return Err(failure(format!("{label} log leaked {needle:?}")));
            }
        }
        if text.contains(&network.address.to_string()) {
            return Err(failure(format!(
                "{label} log leaked the federation address"
            )));
        }
    }
    Ok(())
}

fn exercise_federated_modes(alice: &mut ArcClient, bob: &mut ArcClient) -> TestResult {
    alice.send("CAP REQ :standard-replies")?;
    alice.read_until(|line| line.contains(" ACK "))?;
    for (command, expected) in [
        ("MODE #fed +l 3", " MODE #fed +l 3"),
        ("MODE #fed +v :bob", " MODE #fed +v bob"),
        ("MODE #fed +k :federated-key", " MODE #fed +k "),
        ("MODE #fed +k :federated-key-two", " MODE #fed +k "),
    ] {
        alice.send(command)?;
        let acknowledged = alice
            .read_until(|line| {
                line.contains(" MODE #fed ") || line.contains(" FAIL ") || line.contains(" 4")
            })
            .map_err(|error| failure(format!("alice awaiting {expected:?}: {error}")))?;
        assert_contains(&acknowledged, expected)?;
        bob.read_until(|line| line.contains(expected))
            .map_err(|error| failure(format!("bob awaiting {expected:?}: {error}")))?;
    }
    bob.send("PART #fed")?;
    bob.read_until(|line| line.contains(" PART #fed"))?;
    alice.read_until(|line| line.starts_with(":bob!") && line.contains(" PART #fed"))?;
    bob.send("JOIN #fed federated-key-two")?;
    bob.read_until(|line| line.contains(" 366 bob #fed "))?;
    alice.read_until(|line| line.starts_with(":bob!") && line.contains(" JOIN #fed"))?;
    for (command, expected) in [
        ("MODE #fed -k", " MODE #fed -k"),
        ("MODE #fed -l", " MODE #fed -l"),
    ] {
        alice.send(command)?;
        bob.read_until(|line| line.contains(expected))?;
        alice.read_until(|line| line.contains(expected))?;
    }
    Ok(())
}

/// An edge sends a JOIN to its coordinator as a request with a durable
/// record and fetches the NAMES pages itself; the edge's own JOIN
/// continuation, plain or labeled, must answer and then release the command
/// behind it. A JOIN of a local `&` channel by a client of the coordinator
/// itself writes nothing durable and projects nothing to the edges, so the
/// coordinator applies it in the step that admits it, as a node of its own
/// does; it must still answer, plain or labeled, before the TIME behind it.
#[test]
fn joins_on_a_coordinator_and_its_edge_answer_before_the_next_command() -> TestResult {
    run_network(|network, _nodes| {
        exercise_edge_join_continuation(network)?;
        exercise_coordinator_local_join(network)
    })
}

fn exercise_edge_join_continuation(network: &Network) -> TestResult {
    let mut erin = register_when_available(&network.edge_a, "erin")?;
    erin.send("JOIN #plain")?;
    erin.send("AWAY :behind a join")?;
    let replies = erin.read_until(|line| line.contains(" 306 erin "))?;
    assert_contains(&replies, " 353 erin = #plain :")?;
    let names = position_of(&replies, |line| line.contains(" 366 erin #plain "))?;
    let away = position_of(&replies, |line| line.contains(" 306 erin "))?;
    require_before(&replies, names, away, "the 366 must precede the AWAY reply")?;

    erin.send("CAP REQ :message-tags batch labeled-response")?;
    erin.read_until(|line| line.contains(" ACK "))?;
    erin.send("@label=join JOIN #labeled")?;
    erin.send("@label=away AWAY")?;
    let replies = erin.read_until(|line| line.contains(" 305 erin "))?;
    assert_contains(&replies, "@label=join ")?;
    assert_contains(&replies, " 366 erin #labeled ")?;
    let ended = position_of(&replies, |line| line.contains(" BATCH -"))?;
    let away = position_of(&replies, |line| {
        line.starts_with("@label=away ") && line.contains(" 305 erin ")
    })?;
    require_before(
        &replies,
        ended,
        away,
        "the JOIN's label batch must end before the AWAY reply",
    )
}

fn exercise_coordinator_local_join(network: &Network) -> TestResult {
    let mut cora = register_when_available(&network.coordinator, "cora")?;
    cora.send("JOIN &plain")?;
    cora.send("TIME")?;
    let replies = cora.read_until(|line| line.contains(" 391 cora "))?;
    assert_contains(&replies, " JOIN &plain")?;
    assert_contains(&replies, " 353 cora = &plain :")?;
    let names = position_of(&replies, |line| line.contains(" 366 cora &plain "))?;
    let time = position_of(&replies, |line| line.contains(" 391 cora "))?;
    require_before(&replies, names, time, "the 366 must precede the TIME reply")?;

    cora.send("CAP REQ :message-tags batch labeled-response")?;
    cora.read_until(|line| line.contains(" ACK "))?;
    cora.send("@label=join JOIN &labeled")?;
    cora.send("@label=time TIME")?;
    let labeled_time = |line: &str| line.starts_with("@label=time ") && line.contains(" 391 cora ");
    let replies = cora.read_until(labeled_time)?;
    assert_contains(&replies, "@label=join ")?;
    assert_contains(&replies, " JOIN &labeled")?;
    assert_contains(&replies, " 353 cora = &labeled :")?;
    assert_contains(&replies, " 366 cora &labeled ")?;
    let ended = position_of(&replies, |line| line.contains(" BATCH -"))?;
    let time = position_of(&replies, labeled_time)?;
    require_before(
        &replies,
        ended,
        time,
        "the JOIN's label batch must end before the TIME reply",
    )
}

fn position_of(lines: &[String], found: impl Fn(&str) -> bool) -> TestResult<usize> {
    lines
        .iter()
        .position(|line| found(line))
        .ok_or_else(|| failure(format!("expected reply is missing: {lines:?}")))
}

/// Requires the reply at index `first` to precede the reply at index `then`,
/// as a failure the caller reports with both daemons' logs.
fn require_before(lines: &[String], first: usize, then: usize, rule: &str) -> TestResult {
    if first < then {
        Ok(())
    } else {
        Err(failure(format!("{rule}: {lines:?}")))
    }
}
