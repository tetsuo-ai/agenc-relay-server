//! A JOIN that names several channels answers each of them, on the
//! coordinator and on an edge, with and without `standard-replies`.

use crate::support::{
    ArcClient, NodeFixture, TestResult, account_session, failure, run_network, welcomed,
};

#[test]
fn a_join_of_several_channels_answers_each_target() -> TestResult {
    run_network(|network, _nodes| {
        let fixture = &network.coordinator;
        let (mut owner, _) = account_session(fixture, "manager", "join-authority")?;
        for (channel, mode) in [
            ("#acap", "+l 1"),
            ("#zkey", "+k test-join-key"),
            ("#hidden", "+s"),
            ("#zhidden", "+s"),
        ] {
            owner.join(channel)?;
            owner.send_until(&format!("MODE {channel} {mode}"), " MODE ")?;
        }
        for (node, name, standard) in [
            (fixture, "coreplain", false),
            (fixture, "corestandard", true),
            (&network.edge_a, "edgeplain", false),
            (&network.edge_a, "edgestandard", true),
        ] {
            exercise(node, name, standard).map_err(|e| failure(format!("{name}: {e}")))?;
        }
        Ok(())
    })
}

fn exercise(node: &NodeFixture, nick: &str, standard: bool) -> TestResult {
    let caps = if standard {
        "message-tags batch labeled-response standard-replies"
    } else {
        "message-tags batch labeled-response"
    };
    let mut client = welcomed(node, nick, Some(caps), None)?.client;
    client
        .send_until("JOIN #xagain", &format!(" 366 {nick} #xagain "))
        .map_err(|e| failure(format!("first single JOIN: {e}")))?;
    let original = format!("#zkey,#b{nick},#acap,#hidden,#xagain,#y{nick}");
    let mixed = exchange(&mut client, "mixed", &original)
        .map_err(|e| failure(format!("mixed JOIN: {e}")))?;
    check_refusals(&mixed, nick, standard)?;
    for name in [format!("#b{nick}"), format!("#y{nick}")] {
        assert_eq!(
            mixed
                .iter()
                .filter(|line| line.contains(&format!(" 366 {nick} {name} ")))
                .count(),
            1
        );
        assert_eq!(
            mixed
                .iter()
                .filter(|line| line.contains(&format!(" JOIN {name}")))
                .count(),
            1
        );
    }
    for (label, names) in [
        ("all-first", "#hidden,#zkey,#xagain,#acap"),
        ("all-middle", "#xagain,#acap,#hidden,#zkey"),
        ("all-last", "#acap,#zkey,#xagain,#hidden"),
    ] {
        let refused =
            exchange(&mut client, label, names).map_err(|e| failure(format!("{label}: {e}")))?;
        check_refusals(&refused, nick, standard)?;
        assert!(
            !refused.iter().any(|line| line.contains(" 366 ")
                || line.contains("!client@") && line.contains(" JOIN "))
        );
    }
    let hidden = exchange(&mut client, "both-hidden", "#zhidden,#hidden")?;
    for name in ["#hidden", "#zhidden"] {
        let refusal = unavailable(nick, name, standard);
        assert_eq!(
            hidden
                .iter()
                .filter(|line| line.ends_with(&refusal))
                .count(),
            1,
            "{hidden:?}"
        );
    }
    client.send_until("TIME", &format!(" 391 {nick} "))?;
    Ok(())
}

fn exchange(client: &mut ArcClient, label: &str, names: &str) -> TestResult<Vec<String>> {
    client.send(&format!("@label={label} JOIN {names}"))?;
    let start = format!("@label={label} ");
    let open = client.read_until(|line| line.starts_with(&start))?;
    let opened = open
        .last()
        .and_then(|line| line.split_once(" BATCH +"))
        .and_then(|(_, suffix)| suffix.split_whitespace().next())
        .ok_or("missing labeled JOIN batch")?;
    let close = format!(" BATCH -{opened}");
    let body = client.read_until(|line| line.ends_with(&close))?;
    let tag = format!("@batch={opened} ");
    Ok(body
        .into_iter()
        .filter(|line| line.starts_with(&tag))
        .collect())
}

/// How the refusal of a hidden channel ends.
fn unavailable(nick: &str, channel: &str, standard: bool) -> String {
    if standard {
        format!(" FAIL JOIN SECRET_UNAVAILABLE {channel} :Channel is unavailable")
    } else {
        format!(" 403 {nick} {channel} :No such channel")
    }
}

fn check_refusals(lines: &[String], nick: &str, standard: bool) -> TestResult {
    let refusals = [
        format!(" 471 {nick} #acap :Cannot join channel (+l)"),
        format!(" 475 {nick} #zkey :Cannot join channel (+k)"),
        format!(" 443 {nick} {nick} #xagain :is already on channel"),
        unavailable(nick, "#hidden", standard),
    ];
    for refusal in &refusals {
        let count = lines.iter().filter(|line| line.ends_with(refusal)).count();
        if count != 1 {
            return Err(failure(format!(
                "{nick} expected one {refusal} and got {count}: {lines:?}"
            )));
        }
    }
    let errors = lines.iter().filter(|line| is_refusal(line)).count();
    assert_eq!(errors, refusals.len(), "{lines:?}");
    Ok(())
}

/// Whether a line of a batch is a FAIL or an error numeric.
fn is_refusal(line: &str) -> bool {
    line.split(' ')
        .nth(2)
        .is_some_and(|command| command == "FAIL" || command.starts_with('4'))
}
