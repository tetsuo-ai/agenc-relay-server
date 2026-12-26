//! A relay whose database is as large as its limits allow, or larger. It stores nothing that makes
//! its rows larger, but everything that ends or is deleted goes.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_domain::ChannelNameValue;
use agenc_relay_storage::TableId;
use agenc_relay_types::ChannelInstanceId;

use super::conversations::{CAPABILITIES, NOW, add_member, create, join, node};
use super::support::{NODE, Node, TestResult, saw};
use super::*;
use crate::test_support::FrameSink;

/// How many rows a table has.
fn rows(node: &mut Node, table: TableId) -> TestResult<usize> {
    Ok(node.context()?.index().rows_of(table))
}

/// A relay with a member whose channel `#room` keeps one message.
async fn keeper() -> TestResult<(Node, Arc<FrameSink>, ChannelInstanceId)> {
    let mut node = node()?;
    node.context()?.enable_history_for_test(true);
    let sink = node.negotiate(1, "sasl standard-replies agenc.ag/channel-controls")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    for line in [
        "JOIN #room",
        "CHANCTL REGISTER #room",
        "CHANCTL HISTORY #room 1H",
        "PRIVMSG #room :hello",
    ] {
        node.line(1, line)?;
        node.settle().await?;
    }
    // The message, and what the relay knows of the history.
    assert_eq!(rows(&mut node, TableId::History)?, 2);
    let name = ChannelNameValue::parse("#room")?;
    let room = node.context()?.domain().resolve_channel(&name);
    Ok((node, sink, room.ok_or("no channel")?))
}

#[tokio::test]
async fn everybody_can_leave() -> TestResult {
    let mut node = Node::new()?;
    node.negotiate(1, "sasl")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    node.register(2, "guest").await?;
    for number in [1, 2] {
        node.line(number, "JOIN #room")?;
        node.settle().await?;
    }
    node.fill_database()?;
    for number in [1, 2] {
        node.line(number, "PART #room")?;
        node.settle().await?;
        node.close(number)?;
        node.settle().await?;
    }
    for table in [TableId::Session, TableId::Channel, TableId::ChannelName] {
        assert_eq!(rows(&mut node, table)?, 0, "{table:?}");
    }
    Ok(())
}

#[tokio::test]
async fn an_account_can_be_deleted_with_its_devices_and_conversations() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let mut bob = add_member(&mut node, 2, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    join(&mut node, &mut bob, &mut ann, id).await?;
    node.fill_database()?;
    node.negotiate(9, "sasl")?;
    for login in ["person-2", "person-1"] {
        let (answer, _) = node.log_in(9, login, LoginAction::DeleteAccount).await?;
        assert!(matches!(answer, AccountAnswer::Deleted), "{login}");
        while node.go_on().await? {}
    }
    for table in [
        TableId::Account,
        TableId::OpaqueRecord,
        TableId::Session,
        TableId::Roster,
        TableId::Conversation,
    ] {
        assert_eq!(rows(&mut node, table)?, 0, "{table:?}");
    }
    Ok(())
}

#[tokio::test]
async fn an_operator_can_close_an_encrypted_channel() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    create(&mut node, &mut ann, "#talk").await?;
    node.fill_database()?;
    let closed = node.operate("CHANNEL CLOSE #talk :spam").await?;
    assert_eq!(closed, Ok(()));
    while node.go_on().await? {}
    assert_eq!(rows(&mut node, TableId::Conversation)?, 0);
    Ok(())
}

#[tokio::test]
async fn old_messages_go() -> TestResult {
    let (mut node, ..) = keeper().await?;
    node.fill_database()?;
    node.context()?.set_wall_for_test(NOW + 3_600);
    // The relay looks for old messages after everything that it stores.
    node.close(1)?;
    for _ in 0..2 {
        node.settle().await?;
    }
    assert_eq!(rows(&mut node, TableId::History)?, 1);
    Ok(())
}

#[tokio::test]
async fn a_channel_ends_and_its_messages_go_when_their_time_is_over() -> TestResult {
    let (mut node, ..) = keeper().await?;
    node.fill_database()?;
    for line in ["CHANCTL UNREGISTER #room", "PART #room"] {
        node.line(1, line)?;
        node.settle().await?;
    }
    for table in [TableId::Channel, TableId::ChannelName] {
        assert_eq!(rows(&mut node, table)?, 0, "{table:?}");
    }
    assert_eq!(rows(&mut node, TableId::History)?, 2);
    node.context()?.set_wall_for_test(NOW + 3_600);
    node.close(1)?;
    for _ in 0..3 {
        node.settle().await?;
    }
    assert_eq!(rows(&mut node, TableId::History)?, 0);
    Ok(())
}

#[tokio::test]
async fn an_operator_can_delete_the_messages_of_a_channel() -> TestResult {
    let (mut node, _sink, room) = keeper().await?;
    node.fill_database()?;
    let purge = format!("CHANNEL HISTORY PURGE {} :spam", room.to_base64url());
    let mut answer = node.begin_operation(&purge)?;
    node.settle().await?;
    assert_eq!(rows(&mut node, TableId::History)?, 2);
    assert!(answer.try_recv().is_err(), "the message is still there");
    node.settle().await?;
    assert_eq!(rows(&mut node, TableId::History)?, 1);
    assert_eq!(answer.try_recv()?, Ok(()));
    Ok(())
}

#[tokio::test]
async fn a_history_that_is_too_large_only_refuses_more_messages() -> TestResult {
    let (mut node, sink, _) = keeper().await?;
    node.fill_database()?;
    node.line(1, "PRIVMSG #room :more")?;
    let busy = format!(":{NODE} FAIL PRIVMSG SERVER_BUSY :Server is busy");
    assert_eq!(sink.lines().last(), Some(&busy));
    node.line(1, "NICK other")?;
    node.settle().await?;
    assert!(saw(&sink, " NICK :other"));
    Ok(())
}
