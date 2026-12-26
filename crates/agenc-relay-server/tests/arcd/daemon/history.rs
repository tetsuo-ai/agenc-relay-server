//! What a relay remembers of a channel, until somebody wants it forgotten.

use std::fs;

use agenc_relay_storage::TableId;
use agenc_relay_types::{AccountId, ChannelInstanceId};

use crate::operations::restore::{RestoreKind, restore_node};
use crate::support::{
    ACCOUNT_LOGIN, AdminClient, ArcClient, DaemonProcess, Member, Network, NodeDatabase,
    NodeFixture, TestResult, account_session, assert_contains, failure, joined, login_session,
    on_configured_nodes, run_network_on, start_node,
};

const HISTORY_CAPS: &str = "message-ids server-time draft/chathistory";

/// A running relay that remembers `#room`, whose owner has said `texts` there.
fn seeded(texts: &[&str]) -> TestResult<(NodeFixture, DaemonProcess, ArcClient, AccountId)> {
    let node = NodeFixture::standalone()?;
    node.replace_in_config("history_enabled = false", "history_enabled = true")?;
    let daemon = start_node(&node)?;
    let (mut owner, account) = account_session(&node, "owner", ACCOUNT_LOGIN)?;
    open_room(&mut owner)?;
    for text in texts {
        let line = format!("PRIVMSG #room :{text}");
        owner.send_until(&line, &line)?;
    }
    Ok((node, daemon, owner, account))
}

/// Makes `#room`, which keeps its messages.
fn open_room(owner: &mut ArcClient) -> TestResult {
    owner.request_capabilities(HISTORY_CAPS)?;
    owner.join("#room")?;
    for command in ["CHANCTL REGISTER #room", "CHANCTL HISTORY #room ON"] {
        owner.send_until(command, " NOTE CHANCTL UPDATED ")?;
    }
    Ok(())
}

/// Comes back to `#room` after the relay has started again.
fn return_to_room(node: &NodeFixture, account: AccountId) -> TestResult<ArcClient> {
    let mut client = login_session(node, "reader", ACCOUNT_LOGIN, account)?;
    client.request_capabilities(HISTORY_CAPS)?;
    client.join("#room")?;
    Ok(client)
}

/// The messages of `#room` with their tags, as the relay remembers them.
fn remembered(client: &mut ArcClient) -> TestResult<Vec<String>> {
    let answers = client.exchange("asked", "CHATHISTORY LATEST #room * 100")?;
    let answer = answers.to("asked")?;
    assert_eq!(answer.batch.as_deref(), Some("chathistory #room"));
    Ok(answer.lines.clone())
}

#[test]
fn messages_are_remembered_across_restarts_even_without_history() -> TestResult {
    let (node, mut daemon, mut owner, account) = seeded(&["first", "second"])?;
    let messages = remembered(&mut owner)?;
    assert_eq!(messages.len(), 2);
    assert!(messages[0].contains(":owner!") && messages[0].ends_with(" :first"));
    daemon.shut_down(&node, "history off")?;

    node.replace_in_config("history_enabled = true", "history_enabled = false")?;
    let mut daemon = start_node(&node)?;
    let mut client = login_session(&node, "reader", ACCOUNT_LOGIN, account)?;
    let offered = client.capabilities()?;
    assert!(!offered.iter().any(|line| line.contains("chathistory")));
    client.join("#room")?;
    client.send_until("PRIVMSG #room :unheard", " PRIVMSG #room :unheard")?;
    client.send_until("CHATHISTORY LATEST #room * 100", " 421 reader CHATHISTORY ")?;
    daemon.shut_down(&node, "history on")?;

    node.replace_in_config("history_enabled = false", "history_enabled = true")?;
    let mut daemon = start_node(&node)?;
    assert_eq!(remembered(&mut return_to_room(&node, account)?)?, messages);
    daemon.shut_down(&node, "tested")
}

/// The coordinator finds the answer to the first question in its database, and deletes it with the
/// message that follows.
#[test]
fn a_client_of_an_edge_reads_the_history_before_and_after_a_restart() -> TestResult {
    let network = Network::create()?;
    for member in Member::ALL {
        let node = network.node(member);
        node.replace_in_config("history_enabled = false", "history_enabled = true")?;
    }
    run_network_on(&network, |network, nodes| {
        let (mut owner, _) = account_session(&network.edge_a, "owner", ACCOUNT_LOGIN)?;
        open_room(&mut owner)?;
        owner.send_until("PRIVMSG #room :before", " PRIVMSG #room :before")?;
        let messages = remembered(&mut owner)?;
        assert_eq!(messages.len(), 1);
        nodes.stop_member(network, Member::Coordinator, "restarted")?;
        nodes.start_member(network, Member::Coordinator)?;
        owner.send_until("PRIVMSG #room :after", " PRIVMSG #room :after")?;
        let all = remembered(&mut owner)?;
        assert_eq!((all.len(), &all[..1]), (2, &messages[..]));
        Ok(())
    })
}

/// Makes a backup while people talk, and starts the relay again from nothing but this backup.
fn restored(node: &NodeFixture, daemon: &mut DaemonProcess) -> TestResult<DaemonProcess> {
    AdminClient::connect(node)?.run("BACKUP CREATE :while people talk")?;
    daemon.kill()?;
    let backup = fs::read_dir(node.config_path_value("backup_dir")?)?.next();
    let backup = backup.ok_or_else(|| failure("no backup"))??.path();
    restore_node(node, &backup, RestoreKind::Disaster)?;
    start_node(node)
}

/// A message changes no row of its channel. So the numbers of the newest messages are the highest
/// ones in the backup, and those of later messages have to come behind them.
#[test]
fn a_restored_relay_remembers_the_old_messages_and_new_ones() -> TestResult {
    let (node, mut daemon, mut owner, account) = seeded(&["first", "second"])?;
    let messages = remembered(&mut owner)?;
    let mut daemon = restored(&node, &mut daemon)?;
    let mut client = return_to_room(&node, account)?;
    assert_eq!(remembered(&mut client)?, messages);
    client.send_until("PRIVMSG #room :third", " PRIVMSG #room :third")?;
    let all = remembered(&mut client)?;
    assert_eq!(all[..2], messages[..]);
    assert!(all[2].ends_with(" :third"));
    daemon.shut_down(&node, "tested")
}

/// The only channel in the database of a stopped relay, if there is one, and how many messages are
/// there.
fn stored_messages(node: &NodeFixture) -> TestResult<(Option<ChannelInstanceId>, usize)> {
    let database = NodeDatabase::open(node)?;
    let channel = match database.rows(TableId::Channel)?.as_slice() {
        [] => None,
        [(key, _)] => Some(ChannelInstanceId::from_bytes(key.as_slice().try_into()?)),
        more => return Err(failure(format!("{} channels are stored", more.len()))),
    };
    // The last bytes of a key count the messages. Number zero is about the channel.
    let rows = database.rows(TableId::History)?;
    let messages = rows.iter().filter(|(key, _)| !key.ends_with(&[0; 8]));
    let count = messages.count();
    database.close()?;
    Ok((channel, count))
}

/// The messages stay until their time is over, whether the channel has ended or not. A restore
/// leaves out a channel that is not registered.
#[test]
fn the_messages_of_a_channel_that_is_gone_can_be_restored() -> TestResult {
    let unregister = ("CHANCTL UNREGISTER #room", " NOTE CHANCTL UPDATED ");
    let leave = ("PART #room", " PART #room");
    for commands in [&[unregister][..], &[unregister, leave]] {
        let (node, mut daemon, mut owner, _) = seeded(&["first", "second"])?;
        for (command, answer) in commands {
            owner.send_until(command, answer)?;
        }
        let mut daemon = restored(&node, &mut daemon)?;
        daemon.shut_down(&node, "to look at the disk")?;
        assert_eq!(stored_messages(&node)?, (None, 2));
    }
    Ok(())
}

#[test]
fn a_purge_deletes_the_messages_from_the_disk_once_it_is_confirmed() -> TestResult {
    let (node, mut daemon, _owner, account) = seeded(&["forget this"])?;
    daemon.shut_down(&node, "to look at the disk")?;
    let (channel, count) = stored_messages(&node)?;
    let channel = channel.ok_or_else(|| failure("no channel"))?;
    assert_eq!(count, 1);

    let mut daemon = start_node(&node)?;
    let mut client = return_to_room(&node, account)?;
    let mut operator = AdminClient::connect(&node)?;
    let purge = format!("CHANNEL HISTORY PURGE {} :a wish", channel.to_base64url());
    let token = operator.request_confirmation(&purge)?;
    assert_eq!(remembered(&mut client)?.len(), 1);
    let answer = operator.confirm(token)?;
    assert_contains(&answer, "NOTE CHANNEL OK ")?;
    assert!(remembered(&mut client)?.is_empty());
    client.send_until("PRIVMSG #room :a new start", " PRIVMSG #room ")?;
    assert_eq!(remembered(&mut client)?.len(), 1);
    client.quit("bye")?;
    operator.run(&purge)?;
    daemon.shut_down(&node, "to look at the disk")?;
    assert_eq!(stored_messages(&node)?, (Some(channel), 0));
    Ok(())
}

/// An edge hears nothing of these commands, and what it knows of the channel stays true.
#[test]
fn people_go_on_after_an_operator_has_emptied_or_closed_a_channel() -> TestResult {
    on_configured_nodes(
        |node| node.replace_in_config("history_enabled = false", "history_enabled = true"),
        |place| {
            let (mut owner, _) = account_session(place.owner, "owner", ACCOUNT_LOGIN)?;
            owner.join("#room")?;
            for command in ["CHANCTL REGISTER #room", "CHANCTL HISTORY #room ON"] {
                owner.send_until(command, " NOTE CHANCTL UPDATED ")?;
            }
            let (mut member, _) = joined(place.here, "member", "batch", "#room")?;
            let (friend, account) = account_session(place.elsewhere, "friend", "friend")?;
            owner.send_until("INVITE friend #room", " 341 owner friend #room")?;
            friend.quit("later")?;

            let mut operator = AdminClient::connect(place.owner)?;
            let shown = operator.command("SHOW CHANNEL #room")?;
            let id = shown.iter().find_map(|line| line.split_once(" channel :"));
            let (_, id) = id.ok_or_else(|| failure(format!("{shown:?}")))?;
            operator.run(&format!("CHANNEL HISTORY PURGE {id} :a wish"))?;
            owner.send("PRIVMSG #room :a new start")?;
            member.read_until(|line| line.ends_with(" PRIVMSG #room :a new start"))?;

            operator.run(&format!("CHANNEL QUARANTINE {id} :spam"))?;
            // The invitation comes to the edge with the first session of its account there.
            let _friend = login_session(place.here, "friend", "friend", account)?;
            member.send_until("PRIVMSG #room :Hello", " 404 member #room ")?;
            member.request_capabilities(&format!("{HISTORY_CAPS} standard-replies"))?;
            member.send_until("CHATHISTORY LATEST #room * 5", " BAD_STATE ")?;
            owner.send("PRIVMSG member :Hello")?;
            member.read_until(|line| line.ends_with(" PRIVMSG member :Hello"))?;
            Ok(())
        },
    )
}
