//! How the nodes of a network show the people on all of them.

use crate::support::{ArcClient, TestResult, assert_contains, failure, joined, run_network};

/// Whether `prefix` shows only a nickname and two random words.
fn is_cloaked(prefix: &str) -> bool {
    let is_random = |word: &str, length: usize| {
        let is_base32 = |byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7');
        word.len() == length && word.bytes().all(is_base32)
    };
    prefix
        .strip_prefix("bob!u-")
        .and_then(|rest| rest.strip_suffix(".invalid"))
        .and_then(|rest| rest.split_once("@h-"))
        .is_some_and(|(user, host)| is_random(user, 10) && is_random(host, 16))
}

#[test]
fn a_person_has_the_same_name_on_every_node() -> TestResult {
    run_network(|network, _nodes| {
        let nodes = [&network.edge_a, &network.edge_b, &network.coordinator];
        let mut readers = Vec::new();
        for (node, nickname) in nodes.into_iter().zip(["ann", "ben", "cora"]) {
            readers.push(joined(node, nickname, "userhost-in-names", "#room")?.0);
        }
        let (mut bob, prefix) = joined(&network.edge_b, "bob", "batch", "#room")?;
        assert!(is_cloaked(&prefix), "{prefix}");
        let address = prefix.split_once('!').map_or("", |(_, address)| address);
        let fields = address.replace('@', " ");
        for reader in &mut readers {
            reader.read_until(|line| line == format!(":{prefix} JOIN #room"))?;
            for (question, end, shown) in [
                ("NAMES #room", " 366 ", prefix.clone()),
                ("WHO bob", " 315 ", format!(" * {fields} ")),
                ("WHOIS bob", " 318 ", format!(" bob {fields} * ")),
                ("USERHOST bob", " 302 ", format!("bob=+{address}")),
            ] {
                let answer = reader.send_until(question, end)?;
                assert_contains(&answer, &shown)?;
            }
        }
        bob.send("NICK bert")?;
        for reader in &mut readers {
            reader.read_until(|line| line == format!(":{prefix} NICK :bert"))?;
            let answer = reader.send_until("WHOWAS bob", " 369 ")?;
            assert_contains(&answer, &format!(" bob {fields} * "))?;
        }
        bob.quit("bye")?;
        for reader in &mut readers {
            reader.read_until(|line| line.starts_with(":bert!") && line.contains(" QUIT "))?;
            for nickname in ["bob", "bert"] {
                let answer = reader.send_until(&format!("WHOWAS {nickname}"), " 369 ")?;
                assert_contains(&answer, &format!(" {nickname} :No WHOWAS history"))?;
            }
        }
        Ok(())
    })
}

/// What `LUSERS` answers first.
fn count(client: &mut ArcClient) -> TestResult<String> {
    let lines = client.send_until("LUSERS", " 251 ")?;
    let line = lines.last().and_then(|line| line.split_once(" :"));
    line.map(|(_, text)| text.to_owned())
        .ok_or_else(|| failure("LUSERS says nothing"))
}

#[test]
fn a_coordinator_counts_everybody_and_an_edge_nobody() -> TestResult {
    run_network(|network, _nodes| {
        let (mut ann, _) = joined(&network.edge_a, "ann", "batch", "#room")?;
        let (mut cora, _) = joined(&network.coordinator, "cora", "batch", "#room")?;
        let (ben, _) = joined(&network.edge_b, "ben", "batch", "#room")?;
        cora.read_until(|line| line.starts_with(":ben!") && line.contains(" JOIN "))?;
        assert_eq!(count(&mut cora)?, "There are 3 users on this network");
        ben.quit("bye")?;
        cora.read_until(|line| line.starts_with(":ben!") && line.contains(" QUIT "))?;
        assert_eq!(count(&mut cora)?, "There are 2 users on this network");
        let nobody = "User counts are not published by this server";
        assert_eq!(count(&mut ann)?, nobody);
        Ok(())
    })
}
