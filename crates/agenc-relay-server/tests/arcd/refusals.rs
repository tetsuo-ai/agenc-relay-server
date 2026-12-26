//! What a client is told about a request that cannot be done as asked: the
//! reply names the reason and the target, whether the client is on the node
//! that owns the state or on an edge.

use agenc_relay_config::encode_base64url;

use crate::support::{
    ArcClient, NodeFixture, Places, Registration, TestResult, account_session, assert_contains,
    failure, login_session, negotiated, on_a_node_and_on_an_edge, on_configured_nodes, start_node,
    user, write_private,
};

const PLAIN: &str = "message-tags batch labeled-response";
const STANDARD: &str = "message-tags batch labeled-response standard-replies";

/// The whole answer to `command`, without tags and sources: the labeled line,
/// or every line of the labeled batch.
fn answer(client: &mut ArcClient, command: &str) -> TestResult<Vec<String>> {
    client.send(&format!("@label=asked {command}"))?;
    let read = client.read_until(|line| line.starts_with("@label=asked "))?;
    let first = read.last().map(|line| content(line)).unwrap_or_default();
    let Some(batch) = first
        .strip_prefix("BATCH +")
        .and_then(|opened| opened.split(' ').next())
    else {
        return Ok(vec![first.to_owned()]);
    };
    let (closing, tag) = (format!(" BATCH -{batch}"), format!("@batch={batch} "));
    let read = client.read_until(|line| line.ends_with(&closing))?;
    Ok(read
        .iter()
        .filter(|line| line.starts_with(&tag))
        .map(|line| content(line).to_owned())
        .collect())
}

/// A line without its tags and its source.
fn content(line: &str) -> &str {
    let untagged = match line.strip_prefix('@') {
        Some(tagged) => tagged.split_once(' ').map_or("", |(_, rest)| rest),
        None => line,
    };
    match untagged.strip_prefix(':') {
        Some(sourced) => sourced.split_once(' ').map_or("", |(_, rest)| rest),
        None => untagged,
    }
}

/// Requires each command to be answered with exactly one reply.
fn assert_answers(client: &mut ArcClient, expected: &[(&str, &str)]) -> TestResult {
    for (command, reply) in expected {
        let answered = answer(client, command)?;
        if answered != [*reply] {
            return Err(failure(format!(
                "{command:?} was answered with {answered:?} instead of {reply:?}"
            )));
        }
    }
    Ok(())
}

/// Requires each unlabeled command, which the grammar refuses, to be answered
/// with its reply.
fn assert_refused_by_grammar(client: &mut ArcClient, expected: &[(&str, &str)]) -> TestResult {
    for (command, reply) in expected {
        client.send(command)?;
        client
            .read_until(|line| content(line) == *reply)
            .map_err(|error| failure(format!("{command:?}: {error}")))?;
    }
    Ok(())
}

#[test]
fn a_refusal_names_the_reason_and_the_target() -> TestResult {
    on_a_node_and_on_an_edge(
        |&Places {
             here, elsewhere, ..
         }| {
            let mut founder = user(elsewhere, "founder", PLAIN)?;
            founder.join("#room")?;
            let mut member = user(elsewhere, "member", PLAIN)?;
            member.join("#room")?;
            let _outsider = user(elsewhere, "outsider", PLAIN)?;
            let mut op = user(here, "op", PLAIN)?;
            op.join("#room")?;
            let no_role = "482 op #room :Permission denied for channel";
            assert_answers(
                &mut op,
                &[
                    ("KICK #room member", no_role),
                    ("TOPIC #room :news", no_role),
                    ("MODE #room +m", no_role),
                    ("INVITE outsider #room", no_role),
                    ("NICK founder", "433 op founder :Nickname is already in use"),
                    ("MODE founder", "502 op :Cant change mode for other users"),
                    ("MODE ghost +i", "502 op :Cant change mode for other users"),
                    ("MODE op +x", "501 op :Unknown MODE flag"),
                    ("MODE op -i", "461 op MODE :User mode i cannot be removed"),
                    ("PART #absent", "403 op #absent :No such channel"),
                    ("PRIVMSG ghost :hi", "401 op ghost :No such nick"),
                ],
            )?;
            assert_refused_by_grammar(
                &mut op,
                &[
                    ("NICK 1op", "432 op 1op :Erroneous nickname"),
                    ("NICK", "431 op :No nickname given"),
                    ("TOPIC", "461 op TOPIC :Not enough parameters"),
                    (
                        "KICK #room a,b,c,d,e",
                        "461 op KICK :Invalid command arguments",
                    ),
                    ("UNHEARD", "421 op UNHEARD :Unknown command"),
                ],
            )?;
            founder.send("MODE #room +o op")?;
            op.read_until(|line| line.ends_with(" MODE #room +o op"))?;
            // Nobody learns from a refusal that a user is online elsewhere.
            assert_answers(
                &mut op,
                &[
                    (
                        "KICK #room ghost",
                        "441 op ghost #room :They aren't on that channel",
                    ),
                    (
                        "KICK #room Outsider",
                        "441 op Outsider #room :They aren't on that channel",
                    ),
                    (
                        "MODE #room +v ghost",
                        "441 op ghost #room :They aren't on that channel",
                    ),
                    (
                        "MODE #room +v Outsider",
                        "441 op Outsider #room :They aren't on that channel",
                    ),
                    ("MODE #room +x", "472 op x :is unknown mode char to me"),
                    ("MODE #room +b troll", "461 op MODE :Invalid mode mask"),
                    ("MODE #room -b $n:troll", "ACK"),
                    (
                        "MODE #room -v founder",
                        "461 op MODE :Role is not the member's highest role",
                    ),
                    ("INVITE ghost #room", "401 op ghost :No such nick"),
                    (
                        "INVITE Member #room",
                        "443 op Member #room :is already on channel",
                    ),
                    ("INVITE op #room", "443 op op #room :is already on channel"),
                    ("KICK #room founder", no_role),
                ],
            )?;
            // The members were there before this server knew the channel.
            op.send_until("MODE #room +v member", " MODE #room +v member")?;
            op.send_until("KICK #room member :bye", " KICK #room member :bye")?;
            member.read_until(|line| line.ends_with(" KICK #room member :bye"))?;
            Ok(())
        },
    )
}

#[test]
fn a_refused_join_names_the_rule_that_refused_it() -> TestResult {
    on_a_node_and_on_an_edge(
        |&Places {
             here, elsewhere, ..
         }| {
            let mut founder = user(elsewhere, "founder", PLAIN)?;
            for (channel, mode) in [
                ("#keyed", "+k test-join-key"),
                ("#invited", "+i"),
                ("#full", "+l 1"),
                ("#closed", "+b $n:guest"),
            ] {
                founder.join(channel)?;
                let command = format!("MODE {channel} {mode}");
                let letter = mode.split(' ').next().unwrap_or_default();
                founder.send_until(&command, &format!(" MODE {channel} {letter}"))?;
            }
            for capabilities in [PLAIN, STANDARD] {
                let mut guest = user(here, "guest", capabilities)?;
                guest.join("#open")?;
                assert_answers(
                    &mut guest,
                    &[
                        ("JOIN #keyed", "475 guest #keyed :Cannot join channel (+k)"),
                        (
                            "JOIN #invited",
                            "473 guest #invited :Cannot join channel (+i)",
                        ),
                        ("JOIN #full", "471 guest #full :Cannot join channel (+l)"),
                        (
                            "JOIN #closed",
                            "474 guest #closed :Cannot join channel (+b)",
                        ),
                        ("JOIN #open", "443 guest guest #open :is already on channel"),
                    ],
                )?;
                let answered = answer(&mut guest, "JOIN #keyed,#open,#new,#full")?;
                for expected in [
                    "475 guest #keyed ",
                    "443 guest guest #open ",
                    "JOIN #new",
                    "366 guest #new ",
                    "471 guest #full ",
                ] {
                    let lines = answered.iter().filter(|line| line.starts_with(expected));
                    assert_eq!(lines.count(), 1, "{expected}: {answered:?}");
                }
                guest.quit("next dialect")?;
            }
            Ok(())
        },
    )
}

#[test]
fn a_hidden_channel_is_refused_like_an_absent_one() -> TestResult {
    on_a_node_and_on_an_edge(
        |&Places {
             here, elsewhere, ..
         }| {
            let (mut owner, _) = account_session(elsewhere, "owner", "hidden-owner")?;
            owner.join("#hidden")?;
            owner.send_until("MODE #hidden +s", " MODE #hidden +s")?;
            // A member on the asking user's own server makes the channel known there.
            let (mut insider, _) = account_session(here, "insider", "hidden-insider")?;
            owner.send_until("INVITE insider #hidden", " 341 ")?;
            insider.read_until(|line| line.contains(" INVITE insider "))?;
            insider.join("#hidden")?;
            for capabilities in [PLAIN, STANDARD] {
                let mut stranger = user(here, "stranger", capabilities)?;
                let no_guests = "477 owner stranger :Guests cannot join this channel";
                assert_answers(&mut owner, &[("INVITE stranger #hidden", no_guests)])?;
                for command in [
                    "PART #channel",
                    "TOPIC #channel",
                    "TOPIC #channel :news",
                    "NAMES #channel",
                    "MODE #channel",
                    "MODE #channel +n",
                    "MODE #channel -n",
                    "MODE #channel +m",
                    "MODE #channel +b",
                    "MODE #channel -b $n:nobody",
                    "MODE #channel +v owner",
                    "KICK #channel owner",
                    "KICK #channel ghost",
                    "INVITE insider #channel",
                    "PRIVMSG #channel :hi",
                    "WHO #channel",
                    "LIST #channel",
                ] {
                    let ask = |stranger: &mut ArcClient, name: &str| {
                        let answered = answer(stranger, &command.replace("#channel", name))?;
                        TestResult::Ok(answered.join("\n").replace(name, "#channel"))
                    };
                    let hidden = ask(&mut stranger, "#hidden")?;
                    let absent = ask(&mut stranger, "#absent")?;
                    assert_eq!(hidden, absent, "{command}");
                    let busy = hidden.starts_with("263 ") || hidden.contains("SERVER_BUSY");
                    assert!(!busy, "{command} was not decided: {hidden}");
                }
                stranger.quit("next dialect")?;
            }
            Ok(())
        },
    )
}

#[test]
fn a_control_of_a_channel_is_refused_by_what_the_user_may_know() -> TestResult {
    let enable_history = |node: &NodeFixture| {
        node.replace_in_config("history_enabled = false", "history_enabled = true")
    };
    on_configured_nodes(
        enable_history,
        |&Places {
             here, elsewhere, ..
         }| {
            let (mut owner, account) = account_session(elsewhere, "owner", "control-owner")?;
            owner.join("#listed")?;
            owner.join("#hidden")?;
            owner.send_until("MODE #hidden +s", " MODE #hidden +s")?;
            let mut member = login_session(here, "member", "control-owner", account)?;
            owner.send_until("INVITE member #hidden", " 341 ")?;
            member.read_until(|line| line.contains(" INVITE member "))?;
            member.join("#hidden")?;
            member.join("#listed")?;
            let (mut stranger, _) = account_session(here, "stranger", "control-stranger")?;
            for client in [&mut member, &mut stranger] {
                client.request_capabilities("message-ids server-time draft/chathistory")?;
            }
            assert_answers(
                &mut member,
                &[(
                    "CHATHISTORY LATEST #listed * 5",
                    "FAIL CHATHISTORY BAD_STATE :Command is not valid in the current state",
                )],
            )?;
            for channel in ["#hidden", "#absent"] {
                let unknown = format!("403 stranger {channel} :No such channel");
                for command in [
                    format!("CHANCTL REGISTER {channel}"),
                    format!("CHANCTL HISTORY {channel} ON"),
                    format!("CHATHISTORY LATEST {channel} * 5"),
                ] {
                    assert_answers(&mut stranger, &[(&command, &unknown)])?;
                }
            }
            assert_answers(
                &mut stranger,
                &[
                    (
                        "CHANCTL REGISTER #listed",
                        "482 stranger #listed :Permission denied for channel",
                    ),
                    (
                        "CHATHISTORY LATEST #listed * 5",
                        "442 stranger #listed :You're not on that channel",
                    ),
                ],
            )?;
            let mut unprepared = user(here, "unprepared", PLAIN)?;
            assert_refused_by_grammar(
                &mut unprepared,
                &[(
                    "CHANCTL REGISTER #listed",
                    "421 unprepared CHANCTL :A capability that this command needs is not enabled",
                )],
            )?;
            owner.send_until("CHANCTL REGISTER #listed", " CHANCTL UPDATED ")?;
            assert_answers(
                &mut owner,
                &[
                    (
                        "CHANCTL REGISTER #listed",
                        "FAIL CHANCTL BAD_STATE :Command is not valid in the current state",
                    ),
                    (
                        "MODE #listed -q owner",
                        "FAIL MODE BAD_STATE :Command is not valid in the current state",
                    ),
                ],
            )
        },
    )
}

#[test]
fn a_channel_has_no_history_in_a_network_that_keeps_no_messages() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let (mut owner, _) = account_session(here, "owner", "forgetful-owner")?;
        owner.join("#room")?;
        owner.send_until("CHANCTL REGISTER #room", " CHANCTL UPDATED ")?;
        let refused = "FAIL CHANCTL BAD_STATE :Command is not valid in the current state";
        let updated = "NOTE CHANCTL UPDATED #room :Channel setting updated";
        assert_answers(
            &mut owner,
            &[
                ("CHANCTL HISTORY #room ON", refused),
                ("CHANCTL HISTORY #room 7D", refused),
                ("CHANCTL HISTORY #room OFF", updated),
            ],
        )
    })
}

#[test]
fn a_channel_always_refuses_messages_from_outside() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        for (nickname, capabilities, refusal) in [
            (
                "plain",
                PLAIN,
                "461 plain MODE :Channel mode n cannot be removed",
            ),
            (
                "standard",
                STANDARD,
                "FAIL MODE INVALID_ARGUMENT :Channel mode n cannot be removed",
            ),
        ] {
            let mut founder = user(here, nickname, capabilities)?;
            let channel = format!("#{nickname}");
            founder.join(&channel)?;
            let shown = answer(&mut founder, &format!("MODE {channel} +n"))?;
            assert_contains(&shown, &format!("324 {nickname} {channel} +nt"))?;
            let refused = format!("MODE {channel} -n");
            assert_answers(&mut founder, &[(&refused, refusal)])?;
            let applied = format!(" MODE {channel} +m");
            founder.send_until(&format!("MODE {channel} +nm"), &applied)?;
            founder.send_until(&format!("PART {channel}"), " PART ")?;
        }
        Ok(())
    })
}

#[test]
fn a_list_of_nicknames_that_is_nearly_full_takes_those_that_fit() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut watcher = user(here, "watcher", PLAIN)?;
        for (first, end) in [(0, 20), (20, 40), (40, 60), (60, 80), (80, 99)] {
            let names: Vec<_> = (first..end).map(|number| format!("n{number}")).collect();
            let told = answer(&mut watcher, &format!("MONITOR + {}", names.join(",")))?;
            assert_eq!(told.len(), names.len());
        }
        assert_eq!(
            answer(&mut watcher, "MONITOR + last,late,later")?,
            [
                "731 watcher :last",
                "734 watcher 100 late,later :Monitor list is full"
            ]
        );
        let full = "734 watcher 100 late :Monitor list is full";
        assert_answers(&mut watcher, &[("MONITOR + late", full)])
    })
}

#[test]
fn a_repeated_setting_leaves_the_session_usable() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut user = user(here, "steady", PLAIN)?;
        user.join("#room")?;
        for command in ["MODE steady +i", "AWAY :lunch", "MODE #room +nt"] {
            for _ in 0..2 {
                answer(&mut user, command)?;
            }
        }
        user.send_until("TOPIC #room :news", " TOPIC #room :news")?;
        user.send_until("PART #room", " PART #room")?;
        Ok(())
    })
}

#[test]
fn a_capability_request_too_long_to_acknowledge_gets_nak() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut client = ArcClient::connect(here)?;
        client.capabilities()?;
        let request = format!("CAP REQ :{}", ["setname"; 62].join(" "));
        assert!(request.len() <= 510, "the request itself is a legal line");
        let refused = client.send_until(&request, " CAP * ")?;
        assert_contains(&refused, " CAP * NAK :setname setname ")?;
        client.request_capabilities("setname")?;
        client.complete_registration("patient")?;
        Ok(())
    })
}

#[test]
fn a_tag_key_outside_the_grammar_reaches_nobody() -> TestResult {
    on_a_node_and_on_an_edge(
        |&Places {
             here, elsewhere, ..
         }| {
            let mut reader = user(elsewhere, "reader", PLAIN)?;
            reader.join("#room")?;
            let mut writer = user(here, "writer", PLAIN)?;
            writer.join("#room")?;
            let mut rogue = user(here, "rogue", PLAIN)?;
            rogue.join("#room")?;
            writer.send("@+draft/reply=abc PRIVMSG #room :first")?;
            let first = reader.read_until(|line| line.ends_with(" PRIVMSG #room :first"))?;
            assert_contains(&first, "+draft/reply=abc")?;
            rogue.send("@+draft/re_ply=abc PRIVMSG #room :second")?;
            // The relay may end the connection.
            let _read = rogue.drain();
            writer.send("PRIVMSG #room :third")?;
            let read = reader.read_until(|line| line.ends_with(" PRIVMSG #room :third"))?;
            assert!(!read.iter().any(|line| line.contains("second")), "{read:?}");
            Ok(())
        },
    )
}

#[test]
fn messages_to_the_operators_of_a_channel_are_not_offered() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut client = negotiated(here, PLAIN)?;
        let welcome = client.complete_registration("sender")?;
        assert_contains(&welcome, " PREFIX=(qaohv)~&@%+ ")?;
        assert!(
            !welcome.iter().any(|line| line.contains("STATUSMSG")),
            "{welcome:?}"
        );
        client.join("#room")?;
        assert_refused_by_grammar(
            &mut client,
            &[(
                "PRIVMSG @#room :hi",
                "461 sender PRIVMSG :Invalid command arguments",
            )],
        )
    })
}

#[test]
fn a_refused_realname_can_be_corrected() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut client = ArcClient::connect(here)?;
        client.send("NICK hasty")?;
        let unprepared = "USER hasty 0 * :\u{4e2d}\u{00ad}";
        let refused = client.send_until(unprepared, " USER ")?;
        assert_contains(
            &refused,
            " USER :The text has a character that is not allowed",
        )?;
        client.send_until("USER hasty 0 * :Hasty", " 001 hasty ")?;
        Ok(())
    })
}

#[test]
fn a_display_name_may_be_empty() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut client = user(here, "nameless", "setname")?;
        let echo = client.send_until("SETNAME :", " SETNAME ")?;
        assert!(
            echo.iter().any(|line| line.ends_with(" SETNAME :")),
            "{echo:?}"
        );
        let whois = client.send_until("WHOIS nameless", " 318 ")?;
        assert!(
            whois
                .iter()
                .any(|line| line.contains(" 311 nameless nameless ") && line.ends_with(" * :")),
            "{whois:?}"
        );
        Ok(())
    })
}

#[test]
fn a_refusal_addresses_the_nickname_that_a_client_has_now() -> TestResult {
    on_a_node_and_on_an_edge(|&Places { here, .. }| {
        let mut client = user(here, "before", PLAIN)?;
        answer(&mut client, "NICK after")?;
        for (command, refusal) in [
            ("NOSUCH", "421 after NOSUCH :Unknown command"),
            ("JOIN", "461 after JOIN :Not enough parameters"),
            ("PART #absent", "403 after #absent :No such channel"),
            ("WHOIS nobody", "401 after nobody :No such nick"),
        ] {
            assert_eq!(
                answer(&mut client, command)?.first().map(String::as_str),
                Some(refusal)
            );
        }
        Ok(())
    })
}

#[test]
fn a_relay_that_wants_an_access_token_says_so_to_whoever_has_none() -> TestResult {
    let node = NodeFixture::standalone()?;
    let key = node.config_path.with_file_name("access.key");
    write_private(&key, &[5; 32])?;
    let setting = format!("[accounts]\naccess_token_key_file = {key:?}\n");
    node.replace_in_config("[accounts]\n", &setting)?;
    let mut daemon = start_node(&node)?;

    let mut stranger = ArcClient::connect(&node)?;
    stranger.send("NICK stranger")?;
    stranger.send("USER stranger 0 * :Stranger")?;
    let lines = stranger.shutdown_lines()?;
    let told: Vec<&str> = lines.iter().map(|line| content(line)).collect();
    let refusal = [
        "464 stranger :Password incorrect",
        "ERROR :Access token rejected",
    ];
    assert_eq!(told, refusal);

    let mut guest = ArcClient::connect(&node)?;
    guest.send(&format!("PASS {}", encode_base64url(&[5; 32])))?;
    let registration = guest.try_register("guest")?;
    assert!(matches!(registration, Registration::Welcome(_)));
    daemon.shut_down(&node, "tested")
}
