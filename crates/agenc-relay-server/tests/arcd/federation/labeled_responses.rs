//! The one labeled response a client of an edge gets for each labeled
//! mutation.

use crate::support::{
    ArcClient, Network, TestResult, failure, register_when_available, run_network,
};

/// A labeled channel `PRIVMSG` or `NOTICE` from a client of an edge gets
/// exactly one labeled logical response, as a client of the coordinator
/// does: a labeled `ACK` without `echo-message`, and its
/// labeled echo with it. Every other member's copy, on the same edge, on the
/// other edge and on the coordinator, carries no label.
#[test]
fn an_edge_gives_a_labeled_channel_message_one_labeled_response() -> TestResult {
    run_network(|network, _nodes| {
        exercise_labeled_channel_messages(network)?;
        verify_labeled_public_topics(network)?;
        verify_labeled_channel_modes(network)?;
        verify_labeled_kicks(network)?;
        verify_labeled_departures(network)
    })
}

/// The labeled messages the client of edge A sends to `#echo`, each with
/// whether it negotiated `echo-message` by then.
const LABELED_CHANNEL_MESSAGES: [(&str, &str, bool); 4] = [
    ("p1", "PRIVMSG #echo :privmsg without echo", false),
    ("n1", "NOTICE #echo :notice without echo", false),
    ("p2", "PRIVMSG #echo :privmsg with echo", true),
    ("n2", "NOTICE #echo :notice with echo", true),
];

fn exercise_labeled_channel_messages(network: &Network) -> TestResult {
    let mut iris = register_when_available(&network.edge_a, "iris")?;
    let mut jon = register_when_available(&network.edge_a, "jon")?;
    let mut lia = register_when_available(&network.edge_b, "lia")?;
    let mut kai = register_when_available(&network.coordinator, "kai")?;
    for client in [&mut iris, &mut jon] {
        client.send("CAP REQ :message-tags batch labeled-response")?;
        client.read_until(|line| line.contains(" ACK "))?;
    }
    for (client, nickname) in [
        (&mut kai, "kai"),
        (&mut iris, "iris"),
        (&mut jon, "jon"),
        (&mut lia, "lia"),
    ] {
        client.send("JOIN #echo")?;
        client.read_until(|line| line.contains(&format!(" 366 {nickname} #echo ")))?;
    }
    let mut echoing = false;
    for (label, message, echo) in LABELED_CHANNEL_MESSAGES {
        if echo && !echoing {
            iris.send("CAP REQ :echo-message")?;
            iris.read_until(|line| line.contains(" ACK "))?;
            echoing = true;
        }
        let lines = labeled_exchange(&mut iris, label, message)?;
        let text = message.split_once(" :").map_or("", |(_, text)| text);
        let labeled: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains(&format!("label={label}")))
            .collect();
        let response = match labeled.as_slice() {
            [response] => response.as_str(),
            _ => {
                return Err(failure(format!(
                    "{message}: not one labeled response: {lines:?}"
                )));
            }
        };
        let single = if echo {
            let echoed = response
                .strip_prefix(&format!("@label={label} :iris!"))
                .is_some_and(|rest| rest.ends_with(&format!(" {message}")));
            echoed
                && lines
                    .iter()
                    .filter(|line| line.ends_with(&format!(" :{text}")))
                    .count()
                    == 1
        } else {
            response == format!("@label={label} :edge-a.test ACK")
                && lines
                    .iter()
                    .all(|line| !line.ends_with(&format!(" :{text}")))
        };
        if !single {
            return Err(failure(format!(
                "{message}: the response is not its labeled {}: {lines:?}",
                if echo { "echo" } else { "ACK" }
            )));
        }
    }
    // Every other member, on edge A, on edge B and on the coordinator,
    // received the four messages without a label.
    for (client, nickname) in [(&mut jon, "jon"), (&mut lia, "lia"), (&mut kai, "kai")] {
        let mut received = 0;
        let lines = client.read_until(|line| {
            if LABELED_CHANNEL_MESSAGES
                .iter()
                .any(|(_, message, _)| line.ends_with(&format!(" {message}")))
            {
                received += 1;
            }
            received == LABELED_CHANNEL_MESSAGES.len()
        })?;
        if lines
            .iter()
            .any(|line| line.contains("label=") || line.contains("batch="))
        {
            return Err(failure(format!(
                "{nickname}: a copy carries a label: {lines:?}"
            )));
        }
    }
    // A labeled mutation has one original reply even without echo-message.
    // The remote projection carries no per-client nickname audience.
    iris.send("CAP REQ :-echo-message")?;
    iris.read_until(|line| line.contains(" ACK "))
        .map_err(|e| failure(format!("disable echo-message: {e}")))?;
    verify_nickname_echo(&mut iris, &mut jon, &mut lia, "iris", "IrisTwo")?;
    kai.send("CAP REQ :message-tags batch labeled-response")?;
    kai.read_until(|line| line.contains(" ACK "))?;
    let mut cora = register_when_available(&network.coordinator, "cora")?;
    cora.send("JOIN #echo")?;
    cora.read_until(|line| line.contains(" 366 cora #echo "))?;
    verify_nickname_echo(&mut kai, &mut cora, &mut lia, "kai", "KaiTwo")?;
    for (node, name) in [
        (&network.coordinator, "solocore"),
        (&network.edge_a, "soloedge"),
    ] {
        let mut solo = register_when_available(node, name)?;
        solo.send("CAP REQ :message-tags batch labeled-response setname")?;
        solo.read_until(|line| line.contains(" ACK "))?;
        let lines = labeled_exchange(&mut solo, "solo-name", "SETNAME :New  Display")?;
        let replies: Vec<_> = lines
            .iter()
            .filter(|line| line.contains(" SETNAME ") || line.starts_with("@label=solo-name "))
            .collect();
        if !matches!(replies.as_slice(), [reply] if reply.starts_with(&format!("@label=solo-name :{name}!")) && reply.ends_with(" SETNAME :New Display"))
        {
            return Err(failure(format!(
                "{name}: expected one labeled prepared SETNAME echo, received {replies:?}"
            )));
        }
        solo.send("CAP REQ :-setname")?;
        solo.read_until(|line| line.contains(" ACK "))?;
        let lines = labeled_exchange(&mut solo, "no-name-cap", "SETNAME :Silent Change")?;
        let replies: Vec<_> = lines
            .iter()
            .filter(|line| line.starts_with("@label=no-name-cap ") || line.contains(" SETNAME "))
            .collect();
        if !matches!(replies.as_slice(), [reply] if reply.ends_with(" ACK")) {
            return Err(failure(format!(
                "{name}: expected one labeled ACK, received {replies:?}"
            )));
        }
    }
    Ok(())
}

fn verify_labeled_departures(network: &Network) -> TestResult {
    for (node, nick, watcher, channels) in [
        (
            &network.coordinator,
            "corepart",
            "corewatch",
            ["#coreparta", "#corepartb"],
        ),
        (
            &network.edge_a,
            "edgepart",
            "edgewatch",
            ["#edgeparta", "#edgepartb"],
        ),
    ] {
        let mut member = register_when_available(node, nick)?;
        let mut observer = register_when_available(node, watcher)?;
        member.send("CAP REQ :message-tags batch labeled-response")?;
        member.read_until(|line| line.contains(" ACK "))?;
        for channel in channels {
            for (client, user) in [(&mut observer, watcher), (&mut member, nick)] {
                client.send(&format!("JOIN {channel}"))?;
                client.read_until(|line| line.contains(&format!(" 366 {user} {channel} ")))?;
            }
        }
        let frames = labeled_exchange(
            &mut member,
            "depart",
            &format!("PART {} :later", channels.join(",")),
        )?;
        let batch = frames
            .iter()
            .find_map(|frame| {
                let mut fields = frame.split_ascii_whitespace();
                (fields.next()? == "@label=depart" && fields.nth(1)? == "BATCH")
                    .then(|| fields.next()?.strip_prefix('+'))
                    .flatten()
            })
            .ok_or_else(|| failure(format!("{nick} lacked its labeled departure batch")))?;
        for channel in channels {
            let suffix = format!(" PART {channel} :later");
            let copies: Vec<_> = frames
                .iter()
                .filter(|line| line.ends_with(&suffix))
                .collect();
            if !matches!(copies.as_slice(), [only] if only.starts_with(&format!("@batch={batch} :{nick}!")))
            {
                return Err(failure(format!(
                    "{nick} did not receive its unique departure from {channel}"
                )));
            }
        }
        let mut count = 0;
        let observed = observer.read_until(|line| {
            if line.starts_with(&format!(":{nick}!")) && line.contains(" PART ") {
                count += 1;
            }
            count == 2
        })?;
        for channel in channels {
            let suffix = format!(" PART {channel} :later");
            if observed
                .iter()
                .filter(|line| line.starts_with(&format!(":{nick}!")) && line.ends_with(&suffix))
                .count()
                != 1
            {
                return Err(failure(format!(
                    "{watcher} did not receive an ordinary departure from {channel}"
                )));
            }
        }
        verify_mixed_departures(&mut member, &mut observer, nick, channels)?;
    }
    Ok(())
}

fn verify_mixed_departures(
    member: &mut ArcClient,
    observer: &mut ArcClient,
    nick: &str,
    [joined, unjoined]: [&str; 2],
) -> TestResult {
    member.send(&format!("JOIN {joined}"))?;
    member.read_until(|line| line.contains(&format!(" 366 {nick} {joined} ")))?;
    let absent = format!("#never{nick}");
    let other_absent = format!("#other{nick}");
    // Put the absent name first on the client wire, where the previous fallback attributed
    // an error to the wrong target and prevented the authorized departure.
    let frames = labeled_exchange(
        member,
        "mixedleave",
        &format!("PART {absent},{unjoined},{joined} :together"),
    )?;
    verify_departure_batch(
        &frames,
        "mixedleave",
        &[
            format!(" PART {joined} :together"),
            format!(" 482 {nick} {unjoined} :Permission denied for channel"),
            format!(" 403 {nick} {absent} :No such channel"),
        ],
    )?;
    let suffix = format!(" PART {joined} :together");
    let observed = observer.read_until(|line| line.ends_with(&suffix))?;
    if !observed
        .iter()
        .any(|line| line.starts_with(&format!(":{nick}!")) && line.ends_with(&suffix))
    {
        return Err(failure("observer missed the original accepted departure"));
    }

    let refused = labeled_exchange(member, "refusedleave", &format!("PART {unjoined},{absent}"))?;
    verify_departure_batch(
        &refused,
        "refusedleave",
        &[
            format!(" 482 {nick} {unjoined} :Permission denied for channel"),
            format!(" 403 {nick} {absent} :No such channel"),
        ],
    )?;
    let absent_only = labeled_exchange(
        member,
        "absentleave",
        &format!("PART {other_absent},{absent}"),
    )?;
    verify_departure_batch(
        &absent_only,
        "absentleave",
        &[
            format!(" 403 {nick} {absent} :No such channel"),
            format!(" 403 {nick} {other_absent} :No such channel"),
        ],
    )?;
    Ok(())
}

fn verify_departure_batch(frames: &[String], label: &str, outcomes: &[String]) -> TestResult {
    let expected_label = format!("@label={label}");
    let batch = frames
        .iter()
        .find_map(|frame| {
            let mut fields = frame.split_ascii_whitespace();
            (fields.next()? == expected_label && fields.nth(1)? == "BATCH")
                .then(|| fields.next()?.strip_prefix('+'))
                .flatten()
        })
        .ok_or_else(|| failure(format!("missing original batch for {label}: {frames:?}")))?;
    let tag = format!("@batch={batch} ");
    let scoped: Vec<_> = frames
        .iter()
        .filter(|frame| frame.starts_with(&tag))
        .collect();
    if scoped.len() != outcomes.len()
        || !outcomes
            .iter()
            .all(|suffix| scoped.iter().filter(|line| line.ends_with(suffix)).count() == 1)
    {
        return Err(failure(format!(
            "wrong target decisions for {label}: {scoped:?}"
        )));
    }
    Ok(())
}

fn verify_labeled_kicks(network: &Network) -> TestResult {
    for (node, actor, channel, first, second, watcher) in [
        (
            &network.coordinator,
            "corekick",
            "#corekick",
            "cka",
            "ckz",
            "cwatchkick",
        ),
        (
            &network.edge_a,
            "edgekick",
            "#edgekick",
            "eka",
            "ekz",
            "ewatchkick",
        ),
    ] {
        let mut owner = register_when_available(node, actor)?;
        let mut observer = register_when_available(&network.edge_b, watcher)?;
        let mut one = register_when_available(node, first)?;
        let mut two = register_when_available(&network.edge_b, second)?;
        for client in [&mut owner, &mut observer] {
            client.send("CAP REQ :message-tags batch labeled-response")?;
            client.read_until(|line| line.contains(" ACK "))?;
        }
        for (client, name) in [
            (&mut owner, actor),
            (&mut observer, watcher),
            (&mut one, first),
            (&mut two, second),
        ] {
            client.send(&format!("JOIN {channel}"))?;
            client.read_until(|line| line.contains(&format!(" 366 {name} {channel} ")))?;
        }
        owner
            .read_until(|line| line.contains(&format!(":{second}!")) && line.contains(" JOIN "))?;
        let frames = labeled_exchange(
            &mut owner,
            "removeboth",
            &format!("KICK {channel} {second},{first} :first removal"),
        )?;
        let outcomes = [
            format!(" KICK {channel} {first} :first removal"),
            format!(" KICK {channel} {second} :first removal"),
        ];
        verify_departure_batch(&frames, "removeboth", &outcomes)?;
        for suffix in &outcomes {
            if frames.iter().filter(|line| line.ends_with(suffix)).count() != 1 {
                return Err(failure(format!(
                    "{actor}: duplicate ordinary removal: {frames:?}"
                )));
            }
        }
        let mut count = 0;
        let mut observed = observer.read_until(|line| {
            if outcomes.iter().any(|suffix| line.ends_with(suffix)) {
                count += 1;
            }
            count == 2
        })?;
        observer.send("PING :both-kicks-observed")?;
        observed.extend(observer.read_until(|line| line.ends_with(" :both-kicks-observed"))?);
        for suffix in &outcomes {
            if observed
                .iter()
                .filter(|line| line.starts_with(&format!(":{actor}!")) && line.ends_with(suffix))
                .count()
                != 1
            {
                return Err(failure(format!(
                    "{watcher}: expected one ordinary removal from {actor}: {observed:?}"
                )));
            }
        }
        for (client, suffix) in [(&mut one, &outcomes[0]), (&mut two, &outcomes[1])] {
            client.read_until(|line| {
                line.starts_with(&format!(":{actor}!")) && line.ends_with(suffix)
            })?;
        }
        one.send(&format!("JOIN {channel}"))?;
        one.read_until(|line| line.contains(&format!(" 366 {first} {channel} ")))?;
        owner.read_until(|line| {
            line.starts_with(&format!(":{first}!")) && line.contains(" JOIN ")
        })?;
        let frames = labeled_exchange(
            &mut owner,
            "mixedkick",
            &format!("KICK {channel} nobody,{second},{first} :again"),
        )?;
        verify_departure_batch(
            &frames,
            "mixedkick",
            &[
                format!(" 401 {actor} nobody :No such nick"),
                format!(" 401 {actor} {second} :No such nick"),
                format!(" KICK {channel} {first} :again"),
            ],
        )?;
        let frames = labeled_exchange(
            &mut owner,
            "absentkick",
            &format!("KICK {channel} absentone,absenttwo"),
        )?;
        let refused = labeled_exchange(
            &mut observer,
            "unprivileged",
            &format!("KICK {channel} absentone,absenttwo"),
        )?;
        if refused
            .iter()
            .filter(|line| line.starts_with("@label=unprivileged ") && line.contains(" 482 "))
            .count()
            != 1
            || refused.iter().any(|line| line.contains(" 401 "))
        {
            return Err(failure(format!(
                "target lookup escaped the original moderator check: {refused:?}"
            )));
        }
        verify_departure_batch(
            &frames,
            "absentkick",
            &[
                format!(" 401 {actor} absentone :No such nick"),
                format!(" 401 {actor} absenttwo :No such nick"),
            ],
        )?;
    }
    Ok(())
}

fn verify_labeled_channel_modes(network: &Network) -> TestResult {
    for (node, first, second, channel) in [
        (
            &network.coordinator,
            "coremodes",
            "coremodpeer",
            "#coremodes",
        ),
        (&network.edge_a, "edgemodes", "edgemodpeer", "#edgemodes"),
    ] {
        let mut owner = register_when_available(node, first)?;
        let mut observer = register_when_available(&network.edge_b, second)?;
        owner.send("CAP REQ :message-tags batch labeled-response")?;
        owner.read_until(|line| line.contains(" ACK "))?;
        for (client, nickname) in [(&mut owner, first), (&mut observer, second)] {
            client.send(&format!("JOIN {channel}"))?;
            client.read_until(|line| line.contains(&format!(" 366 {nickname} {channel} ")))?;
        }
        let mask = format!(
            "+b $a:{}",
            agenc_relay_types::AccountRandomId::from_bytes([71; 16]).to_text()
        );
        let voice = format!("+v {second}");
        let vector = format!("+o-o {second} {second}");
        let half_operator = format!("+h {second}");
        for (label, request, local, projected) in [
            ("moderated", "+m", "+m", "+m"),
            ("key", "+k private-test-key", "+k", "+k *"),
            ("limit", "+l 17", "+l 17", "+l 17"),
            ("clear", "-m", "-m", "-m"),
            ("voice", voice.as_str(), voice.as_str(), voice.as_str()),
            ("mask", mask.as_str(), mask.as_str(), mask.as_str()),
            ("compoundprefix", &vector, &vector, &half_operator),
        ] {
            // The coordinator omits a join key. The federation projection sends presence only.
            let expected = if node.public_address == network.coordinator.public_address {
                local
            } else {
                projected
            };
            let end = format!(" MODE {channel} {expected}");
            let received =
                labeled_exchange(&mut owner, label, &format!("MODE {channel} {request}"))?;
            let own: Vec<_> = received
                .iter()
                .filter(|line| {
                    line.contains(" MODE ") || line.starts_with(&format!("@label={label} "))
                })
                .collect();
            if !matches!(own.as_slice(), [line] if line.starts_with(&format!("@label={label} :{first}!")) && line.ends_with(&end))
            {
                return Err(failure(format!(
                    "original {first} channel mode {label} did not have exactly one labeled echo"
                )));
            }
            let end = format!(" MODE {channel} {projected}");
            let mut broadcast =
                observer
                    .read_until(|line| line.ends_with(&end))
                    .map_err(|error| {
                        failure(format!("observer awaiting {first} mode {label}: {error}"))
                    })?;
            let barrier = format!("observed-{label}");
            observer.send(&format!("PING :{barrier}"))?;
            broadcast.extend(observer.read_until(|line| line.ends_with(&format!(" :{barrier}")))?);
            let copies: Vec<_> = broadcast
                .iter()
                .filter(|line| line.ends_with(&end))
                .collect();
            if !matches!(copies.as_slice(), [line] if !line.contains("label=") && line.contains(&format!(":{first}!")))
            {
                return Err(failure(format!(
                    "ordinary {first} mode {label} had {} matching copies, original actor {}, requester label {}",
                    copies.len(),
                    copies
                        .iter()
                        .any(|line| line.contains(&format!(":{first}!"))),
                    copies.iter().any(|line| line.contains("label="))
                )));
            }
        }
    }
    Ok(())
}

fn verify_labeled_public_topics(network: &Network) -> TestResult {
    let full_topic = "é".repeat(512);
    for (node, owner_name, member_name, channel) in [
        (
            &network.coordinator,
            "coretopic",
            "coremember",
            "#coretopic",
        ),
        (&network.edge_a, "edgetopic", "edgemember", "#edgetopic"),
    ] {
        let mut owner = register_when_available(node, owner_name)?;
        let mut member = register_when_available(node, member_name)?;
        owner.send("CAP REQ :message-tags batch labeled-response")?;
        owner.read_until(|line| line.contains(" ACK "))?;
        for (client, nick) in [(&mut owner, owner_name), (&mut member, member_name)] {
            client.send(&format!("JOIN {channel}"))?;
            client.read_until(|line| line.contains(&format!(" 366 {nick} {channel} ")))?;
        }
        for (label, value) in [("set-topic", full_topic.as_str()), ("clear-topic", "")] {
            let command = format!("TOPIC {channel} :{value}");
            let received = labeled_exchange(&mut owner, label, &command)?;
            let own = received
                .iter()
                .filter(|line| {
                    line.contains(" TOPIC ") || line.starts_with(&format!("@label={label} "))
                })
                .collect::<Vec<_>>();
            if !matches!(own.as_slice(), [line] if line.starts_with(&format!("@label={label} :{owner_name}!")) && line.ends_with(&command))
            {
                return Err(failure(format!(
                    "{owner_name} did not receive one original labeled topic"
                )));
            }
            let notification = member.read_until(|line| line.ends_with(&command))?;
            if !notification
                .last()
                .is_some_and(|line| line.starts_with(&format!(":{owner_name}!")))
            {
                return Err(failure(
                    "channel member did not receive the original user's ordinary topic",
                ));
            }
            member.send(&format!("TOPIC {channel}"))?;
            let code = if value.is_empty() { 331 } else { 332 };
            let prefix = format!(" {code} {member_name} {channel} ");
            let read = member.read_until(|line| line.contains(&prefix))?;
            if !value.is_empty() && !read.last().is_some_and(|line| line.ends_with(value)) {
                return Err(failure("public topic readback differed"));
            }
        }
    }
    Ok(())
}

fn verify_nickname_echo(
    sender: &mut ArcClient,
    local_observer: &mut ArcClient,
    other_edge: &mut ArcClient,
    before: &str,
    after: &str,
) -> TestResult {
    let lines = labeled_exchange(sender, "self-nick", &format!("NICK {after}"))
        .map_err(|e| failure(format!("original {before} rename: {e}")))?;
    let own: Vec<_> = lines
        .iter()
        .filter(|line| line.contains(" NICK "))
        .collect();
    let expected_source = format!(":{before}!");
    let expected_target = |line: &str| {
        line.split_once(" NICK ")
            .is_some_and(|(_, target)| target.strip_prefix(':').unwrap_or(target) == after)
    };
    let label_count = lines
        .iter()
        .filter(|line| line.starts_with("@label=self-nick "))
        .count();
    if !matches!(own.as_slice(), [line] if line.strip_prefix("@label=self-nick ").is_some_and(|line|
        line.starts_with(&expected_source) && expected_target(line)))
        || label_count != 1
    {
        return Err(failure(format!(
            "expected one original labeled nickname echo: {lines:?}"
        )));
    }
    let copies = local_observer
        .read_until(|line| line.contains(" NICK "))
        .map_err(|e| failure(format!("local observer of {before} rename: {e}")))?;
    let copy = copies.last().ok_or("missing local nickname notification")?;
    if !copy.starts_with(&expected_source) || !expected_target(copy) {
        return Err(failure(format!(
            "unexpected local nickname notification: {copy}"
        )));
    }
    other_edge.send(&format!("WHOIS {after}"))?;
    let observed = other_edge.read_until(|line| line.contains(" 318 "))?;
    if !observed
        .iter()
        .any(|line| line.contains(&format!(" 311 lia {after} ")))
        || observed
            .iter()
            .any(|line| line.contains("self-nick") || line.contains(" NICK "))
    {
        return Err(failure(format!(
            "unexpected cross-edge nickname view: {observed:?}"
        )));
    }
    Ok(())
}

/// Sends `message` labeled `label`, then a `PING`, and reads until both the
/// `PONG` and a line with the label arrived; a second `PING` then lets any
/// further line about the message arrive before it. Returns every line read.
fn labeled_exchange(client: &mut ArcClient, label: &str, message: &str) -> TestResult<Vec<String>> {
    client.send(&format!("@label={label} {message}"))?;
    client.send(&format!("PING :sent-{label}"))?;
    let (sent, tag) = (format!(" :sent-{label}"), format!("@label={label} "));
    let (mut ponged, mut labeled) = (false, false);
    let mut lines = client.read_until(|line| {
        ponged |= line.ends_with(&sent);
        labeled |= line.starts_with(&tag);
        ponged && labeled
    })?;
    client.send(&format!("PING :settled-{label}"))?;
    let settled = format!(" :settled-{label}");
    lines.extend(client.read_until(|line| line.ends_with(&settled))?);
    Ok(lines)
}
