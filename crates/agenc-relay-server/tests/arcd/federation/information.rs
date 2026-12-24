//! The information queries an edge answers itself, and the counters each node
//! publishes.

use super::wait_for_partition;
use crate::support::{
    ArcClient, Member, Network, RunningNetwork, TestResult, assert_contains, failure,
    register_when_available, run_network, welcome_when_available,
};

/// An edge answers `MOTD`, `LUSERS`, `VERSION`, `TIME`, `ADMIN` and `INFO`
/// itself, plain and labeled, and the connection stays open; `LINKS` reaches
/// the coordinator's directory. After the coordinator is killed the edge
/// still answers the six, while `LINKS` fails closed.
#[test]
fn an_edge_answers_its_information_queries_and_keeps_the_connection() -> TestResult {
    run_network(exercise_edge_information)
}

/// Each query with the numeric that ends its reply; the fixture configures
/// no MOTD.
const EDGE_INFORMATION: [(&str, &str); 6] = [
    ("MOTD", " 422 "),
    ("LUSERS", " 255 "),
    ("VERSION", " 374 "),
    ("TIME", " 391 "),
    ("ADMIN", " 374 "),
    ("INFO", " 374 "),
];

fn exercise_edge_information(network: &Network, nodes: &mut RunningNetwork) -> TestResult {
    let mut iris = register_when_available(&network.edge_a, "iris")?;
    edge_information_round(&mut iris, "active")?;
    iris.send("CAP REQ :message-tags batch labeled-response")?;
    iris.read_until(|line| line.contains(" ACK "))?;
    labeled_edge_information_round(&mut iris, "active")?;
    // LINKS is the coordinator's directory query; its reply follows the
    // coordinator's single-node rendering.
    iris.send("LINKS")?;
    iris.read_until(|line| line.contains(" 374 iris :End of INFO"))?;
    iris.send("PING :links")?;
    iris.read_until(|line| line.ends_with(" :links"))?;

    nodes.daemon(Member::Coordinator).kill()?;
    let refused = wait_for_partition(&mut iris)?;
    assert_contains(&refused, "FAIL PRIVMSG NETWORK_UNAVAILABLE")?;
    edge_information_round(&mut iris, "partitioned")?;
    labeled_edge_information_round(&mut iris, "partitioned")?;
    iris.send("LINKS")?;
    iris.read_until(|line| line.contains("FAIL LINKS NETWORK_UNAVAILABLE"))?;
    iris.send("PING :still-open")?;
    iris.read_until(|line| line.ends_with(" :still-open"))?;
    Ok(())
}

/// Sends the six queries and a PING and reads until every reply and the
/// PONG arrived. The PING is answered at once, while the queries wait behind
/// whatever the connection still has in flight (right after registration,
/// the origin update that carries its session), so the PONG may come first;
/// the replies themselves arrive in order.
fn edge_information_round(client: &mut ArcClient, phase: &str) -> TestResult {
    for (query, _) in EDGE_INFORMATION {
        client.send(query)?;
    }
    let marker = format!(" :information-{phase}");
    client.send(&format!("PING{marker}"))?;
    let mut answered = 0;
    let mut ponged = false;
    let replies = client.read_until(|line| {
        ponged |= line.ends_with(&marker);
        if let Some((_, ending)) = EDGE_INFORMATION.get(answered)
            && line.starts_with(":edge-a.test")
            && line.contains(ending)
        {
            answered += 1;
        }
        ponged && answered == EDGE_INFORMATION.len()
    })?;
    if replies.iter().any(|line| line.contains(" FAIL ")) {
        return Err(failure(format!("{phase}: refused: {replies:?}")));
    }
    Ok(())
}

/// The same with a label on each query: each reply is one labeled line or
/// one labeled batch, and each ends before the next begins.
fn labeled_edge_information_round(client: &mut ArcClient, phase: &str) -> TestResult {
    for (query, _) in EDGE_INFORMATION {
        client.send(&format!("@label={} {query}", query.to_ascii_lowercase()))?;
    }
    let marker = format!(" :labeled-{phase}");
    client.send(&format!("PING{marker}"))?;
    let mut answered = 0;
    let mut ponged = false;
    let replies = client.read_until(|line| {
        ponged |= line.ends_with(&marker);
        if let Some((query, ending)) = EDGE_INFORMATION.get(answered) {
            let label = query.to_ascii_lowercase();
            let single = line.starts_with(&format!("@label={label} ")) && line.contains(ending);
            let batch_end = line.ends_with(&format!(" BATCH -{label}"));
            if single || batch_end {
                answered += 1;
            }
        }
        ponged && answered == EDGE_INFORMATION.len()
    })?;
    if replies.iter().any(|line| line.contains(" FAIL ")) {
        return Err(failure(format!("{phase}: refused: {replies:?}")));
    }
    Ok(())
}

/// An edge answers `LUSERS` in one fixed form that holds no count: two
/// edges serving different clients and channels send the same reply apart
/// from the server prefix and the nickname, and neither a JOIN and a PART on
/// an edge nor the loss of the coordinator changes it. The coordinator
/// counts the whole network.
#[test]
fn edges_answer_lusers_in_one_fixed_form() -> TestResult {
    run_network(exercise_static_lusers)
}

/// The fixed `LUSERS` reply, with the server prefix and the nickname written
/// as `lusers` writes them.
const STATIC_LUSERS: [&str; 2] = [
    ":<server> 251 <nick> :User counts are not published by this server",
    ":<server> 255 <nick> :Local counts are not published by this server",
];

fn exercise_static_lusers(network: &Network, nodes: &mut RunningNetwork) -> TestResult {
    // Edge A serves one client and no channel, edge B two clients and a
    // channel.
    let mut lena = register_when_available(&network.edge_a, "lena")?;
    let mut omar = register_when_available(&network.edge_b, "omar")?;
    let _pia = register_when_available(&network.edge_b, "pia")?;
    omar.send("JOIN #b-side")?;
    omar.read_until(|line| line.contains(" 366 omar #b-side "))?;
    let on_a = lusers(&mut lena, "edge-a.test", "lena")?;
    let on_b = lusers(&mut omar, "edge-b.test", "omar")?;
    if on_a != on_b {
        return Err(failure(format!("the edges differ: {on_a:?} {on_b:?}")));
    }
    require_static(&on_a, "edge a")?;
    // The coordinator counts the whole network: the three edge clients, its
    // own client and the channel on edge B.
    let mut cora = register_when_available(&network.coordinator, "cora")?;
    require_counted(&mut cora, 4, 1, "the coordinator")?;
    // A JOIN and a PART on edge A leave its reply as it was, while the
    // coordinator counts the new channel.
    lena.send("JOIN #a-side")?;
    lena.read_until(|line| line.contains(" 366 lena #a-side "))?;
    require_static(&lusers(&mut lena, "edge-a.test", "lena")?, "after a JOIN")?;
    require_counted(&mut cora, 4, 2, "the coordinator after a JOIN")?;
    lena.send("PART #a-side")?;
    lena.read_until(|line| line.contains(" PART #a-side"))?;
    require_static(&lusers(&mut lena, "edge-a.test", "lena")?, "after a PART")?;
    // So does the loss of the coordinator.
    nodes.daemon(Member::Coordinator).kill()?;
    let refused = wait_for_partition(&mut lena)?;
    assert_contains(&refused, "FAIL PRIVMSG NETWORK_UNAVAILABLE")?;
    require_static(&lusers(&mut lena, "edge-a.test", "lena")?, "partitioned")
}

/// Sends `LUSERS` and returns its reply lines with the server prefix and the
/// nickname replaced, so that replies compare across edges.
fn lusers(client: &mut ArcClient, server: &str, nickname: &str) -> TestResult<Vec<String>> {
    client.send("LUSERS")?;
    let end = format!(":{server} 255 {nickname} ");
    let lines = client.read_until(|line| line.starts_with(&end))?;
    let mut reply = Vec::new();
    for line in &lines {
        for code in ["251", "252", "253", "254", "255", "265", "266"] {
            if let Some(rest) = line.strip_prefix(&format!(":{server} {code} {nickname} ")) {
                reply.push(format!(":<server> {code} <nick> {rest}"));
            }
        }
    }
    Ok(reply)
}

/// Sends `LUSERS` and a `PING` to the coordinator's client `cora` and
/// requires the reply read through its `266` to be the counted form for
/// `users` sessions and `channels` channels network-wide.
fn require_counted(
    cora: &mut ArcClient,
    users: usize,
    channels: usize,
    moment: &str,
) -> TestResult {
    cora.send("LUSERS")?;
    cora.send("PING :counted")?;
    let lines = cora.read_until(|line| line.ends_with(" :counted"))?;
    let reply: Vec<&str> = lines
        .iter()
        .map(String::as_str)
        .filter(|line| {
            ["251", "252", "253", "254", "255", "265", "266"]
                .iter()
                .any(|code| line.starts_with(&format!(":core.test {code} cora ")))
        })
        .collect();
    let expected = [
        format!(":core.test 251 cora :There are {users} users on one server"),
        ":core.test 252 cora 0 :operator(s) online".to_owned(),
        ":core.test 253 cora 0 :unknown connection(s)".to_owned(),
        format!(":core.test 254 cora {channels} :channels formed"),
        format!(":core.test 255 cora :There are {users} users on one server"),
        format!(":core.test 265 cora {users} {users} :Current local users {users}, max {users}"),
        format!(":core.test 266 cora {users} {users} :Current local users {users}, max {users}"),
    ];
    if reply
        .iter()
        .copied()
        .eq(expected.iter().map(String::as_str))
    {
        Ok(())
    } else {
        Err(failure(format!(
            "{moment}: LUSERS is not the counted form for {users} users and {channels} channels: {reply:?}"
        )))
    }
}

fn require_static(reply: &[String], moment: &str) -> TestResult {
    if reply.iter().map(String::as_str).eq(STATIC_LUSERS) {
        Ok(())
    } else {
        Err(failure(format!(
            "{moment}: LUSERS is not the fixed form: {reply:?}"
        )))
    }
}

/// Every welcome's `RPL_LUSER*` counters are the figures of its node's own
/// `LUSERS` reply: two edges serving different clients send the same fixed
/// form apart from the server prefix and the nickname, and the coordinator's
/// welcome counts the whole network's sessions, as clients join on the
/// coordinator and on the edges.
#[test]
fn welcome_counters_match_each_nodes_lusers_reply() -> TestResult {
    run_network(|network, _nodes| exercise_welcome_counters(network))
}

fn exercise_welcome_counters(network: &Network) -> TestResult {
    // Edge A serves one client, edge B two.
    let (mut uma, welcome_a) = welcome_when_available(&network.edge_a, "uma")?;
    let _vic = register_when_available(&network.edge_b, "vic")?;
    let (mut wes, welcome_b) = welcome_when_available(&network.edge_b, "wes")?;
    let on_a = welcome_counters(&welcome_a, "edge-a.test", "uma");
    let on_b = welcome_counters(&welcome_b, "edge-b.test", "wes");
    if on_a != on_b {
        return Err(failure(format!(
            "the edges' welcomes differ: {on_a:?} {on_b:?}"
        )));
    }
    require_static(&on_a, "edge a's welcome")?;
    // Each edge's welcome is its LUSERS reply.
    require_static(&lusers(&mut uma, "edge-a.test", "uma")?, "edge a")?;
    require_static(&lusers(&mut wes, "edge-b.test", "wes")?, "edge b")?;
    // The coordinator counts the edges' three clients with its own, in its
    // welcome as in its LUSERS reply, as clients join on both.
    let _xia = coordinator_counts(network, "xia", 4)?;
    let (_yan, welcome) = welcome_when_available(&network.edge_a, "yan")?;
    require_static(
        &welcome_counters(&welcome, "edge-a.test", "yan"),
        "a later welcome on edge a",
    )?;
    let _zed = coordinator_counts(network, "zed", 6)?;
    Ok(())
}

/// The `RPL_LUSER*` lines of a welcome with the server prefix and the
/// nickname replaced, as `lusers` writes them.
fn welcome_counters(lines: &[String], server: &str, nickname: &str) -> Vec<String> {
    let mut counters = Vec::new();
    for line in lines {
        for code in ["251", "252", "253", "254", "255", "265", "266"] {
            if let Some(rest) = line.strip_prefix(&format!(":{server} {code} {nickname} ")) {
                counters.push(format!(":<server> {code} <nick> {rest}"));
            }
        }
    }
    counters
}

/// Registers `nickname` on the coordinator and requires its welcome and its
/// `LUSERS` reply to count `users` sessions.
fn coordinator_counts(network: &Network, nickname: &str, users: usize) -> TestResult<ArcClient> {
    let (mut client, welcome) = welcome_when_available(&network.coordinator, nickname)?;
    let expected = [format!(
        ":<server> 251 <nick> :There are {users} users and 0 services on 1 servers"
    )];
    let counters = welcome_counters(&welcome, "core.test", nickname);
    if counters != expected {
        return Err(failure(format!(
            "{nickname}'s welcome does not count {users} users: {counters:?}"
        )));
    }
    client.send("LUSERS")?;
    let reply = client.read_until(|line| line.contains(&format!(" 266 {nickname} ")))?;
    let summary = format!(":core.test 251 {nickname} :There are {users} users on one server");
    if !reply.contains(&summary) {
        return Err(failure(format!(
            "{nickname}'s LUSERS does not count {users} users: {reply:?}"
        )));
    }
    Ok(client)
}
