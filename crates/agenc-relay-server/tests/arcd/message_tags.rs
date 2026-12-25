//! What the relay states about a message reaches every client that asks for
//! it, and only those, in the same words on every kind of node.

use crate::support::{
    ACCOUNT_LOGIN, ArcClient, DaemonProcess, NodeFixture, TestResult, account_session, failure,
    joined, on_configured_nodes, run_network,
};

const TAGS: &str = "message-tags echo-message message-ids server-time account-tag";

/// The tags of the next `command` message, without its label.
fn read_tags(client: &mut ArcClient, command: &str) -> TestResult<Vec<String>> {
    let lines = client.read_until(|line| line.contains(&format!(" {command} ")))?;
    let line = lines.last().ok_or_else(|| failure("no message"))?;
    let tags = line
        .strip_prefix('@')
        .and_then(|tagged| tagged.split_once(' '))
        .map_or("", |(tags, _)| tags);
    Ok(tags
        .split(';')
        .filter(|tag| !tag.is_empty() && !tag.starts_with("label="))
        .map(str::to_owned)
        .collect())
}

/// Lets a client on `here` speak to clients on all of `nodes`.
fn check_tags(here: &NodeFixture, nodes: [&NodeFixture; 3]) -> TestResult {
    let (mut speaker, _) = account_session(here, "speaker", ACCOUNT_LOGIN)?;
    speaker.send_until("ACCT LABEL Alice", " ACCT UPDATED ")?;
    speaker.request_capabilities(TAGS)?;
    speaker.join("#room")?;
    let mut listeners = Vec::new();
    for (index, node) in nodes.into_iter().enumerate() {
        let (curious, _) = joined(node, &format!("curious{index}"), TAGS, "#room")?;
        let (plain, _) = joined(node, &format!("plain{index}"), "echo-message", "#room")?;
        listeners.push((curious, plain));
    }
    speaker.send("@+typing=active TAGMSG #room")?;
    let echo = read_tags(&mut speaker, "TAGMSG")?;
    assert_eq!(echo.last().map(String::as_str), Some("+typing=active"));
    for (curious, _) in &mut listeners {
        assert_eq!(read_tags(curious, "TAGMSG")?, echo);
    }
    for target in ["#room", "curious0", "curious1", "curious2"] {
        speaker.send(&format!("@+draft/reply=first PRIVMSG {target} :Hello"))?;
        let echo = read_tags(&mut speaker, "PRIVMSG")?;
        let [account, id, time, reply] = echo.as_slice() else {
            return Err(failure(format!("{target}: {echo:?}")));
        };
        assert_eq!(account, "account=Alice");
        assert!(id.starts_with("msgid="), "{id}");
        assert!(time.starts_with("time=20") && time.ends_with('Z'), "{time}");
        assert_eq!(reply, "+draft/reply=first");
        for (index, (curious, plain)) in listeners.iter_mut().enumerate() {
            if target == "#room" {
                assert!(read_tags(plain, "PRIVMSG")?.is_empty());
            }
            if target == "#room" || target == format!("curious{index}") {
                assert_eq!(read_tags(curious, "PRIVMSG")?, echo, "{target}");
            }
        }
    }
    Ok(())
}

#[test]
fn a_node_tags_every_copy_of_a_message_alike() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check_tags(&fixture, [&fixture; 3])?;
    daemon.shut_down(&fixture, "message tags complete")
}

#[test]
fn all_nodes_of_a_network_tag_every_copy_of_a_message_alike() -> TestResult {
    run_network(|network, _nodes| {
        let nodes = [&network.edge_a, &network.edge_b, &network.coordinator];
        check_tags(&network.edge_a, nodes)
    })
}

/// The relay does not look at the tags of a client. So no tag that it takes keeps a message from
/// the people of a channel, or from its history.
#[test]
fn a_message_goes_out_and_is_remembered_with_every_tag_that_a_client_can_send() -> TestResult {
    on_configured_nodes(
        |node| node.replace_in_config("history_enabled = false", "history_enabled = true"),
        |place| {
            let (mut speaker, _) = account_session(place.here, "speaker", ACCOUNT_LOGIN)?;
            speaker.request_capabilities("message-ids server-time draft/chathistory")?;
            speaker.join("#room")?;
            for command in ["CHANCTL REGISTER #room", "CHANCTL HISTORY #room ON"] {
                speaker.send_until(command, " NOTE CHANCTL UPDATED ")?;
            }
            let (mut listener, _) = joined(place.elsewhere, "listener", "message-tags", "#room")?;

            let longest = format!("+{}", "k".repeat(254));
            for name in [&longest, "+agenc.ag/mood"] {
                let line = format!("@{name}=good PRIVMSG #room :Hello");
                speaker.send(&line)?;
                assert_eq!(
                    read_tags(&mut listener, "PRIVMSG")?,
                    [format!("{name}=good")]
                );
            }
            let answers = speaker.exchange("read", "CHATHISTORY LATEST #room * 10")?;
            let remembered = answers.to("read")?;
            assert!(
                remembered.contains(&format!(";{longest}=good ")),
                "{remembered:?}"
            );
            assert!(
                remembered.contains(";+agenc.ag/mood=good "),
                "{remembered:?}"
            );

            let too_long = format!("@{longest}k=good PRIVMSG #room :Hello");
            let refusal = " FAIL PRIVMSG INVALID_ARGUMENT :The message tags are too long";
            speaker.send_until(&too_long, refusal)?;
            Ok(())
        },
    )
}
