//! The session of a connection that has ended is deleted as soon as storage is free.
#![forbid(unsafe_code)]

use agenc_relay_storage::{FilesystemCause, StorageError};

use super::lost_sessions::store_session;
use super::support::{Harness, Node, Role, TestResult, commands, saw};
use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::FrameSink;

/// Storage was busy when the connection ended, and nothing happens on this node since.
#[tokio::test]
async fn an_idle_node_still_ends_a_session_that_had_to_wait() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = harness.register(1, "leaver").await?;
    let user = harness.state(1)?.bound.ok_or("no session")?.user_id;
    let nickname = Nickname::parse("leaver")?;
    let context = harness.fixture.context_mut()?;
    let account = agenc_relay_domain::AccountState::new(
        agenc_relay_testkit::account_id(51),
        [51; 32],
        agenc_relay_types::Generation::new(1),
        context.domain().revision(),
    );
    let other = context.domain().plan_account_created(account)?;
    let nobody = FanoutRequest::empty();
    let staged = context.stage_durable(other, nobody, None);
    staged.map_err(|error| format!("{error:?}"))?;

    harness.close(1)?;
    assert!(!harness.router.ended.is_empty());
    assert!(harness.router.is_settled(), "the stop ends it itself");

    // The router does not hear that storage is free again.
    harness.fixture.commit_staged_batch().await?;
    let context = harness.fixture.context_mut()?;
    assert_eq!(context.domain().resolve_nickname(&nickname), Some(user));
    harness
        .router
        .maintenance(context, MaintenanceEvent::Minute);
    assert!(context.is_storing());
    assert!(context.domain().session(user).is_some());

    harness.settle().await?;
    let context = harness.fixture.context_mut()?;
    assert!(context.domain().session(user).is_none());
    assert!(context.domain().resolve_nickname(&nickname).is_none());
    assert!(harness.router.is_settled());
    Ok(())
}

#[tokio::test]
async fn a_client_that_leaves_while_its_session_is_stored_loses_it_again() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = harness.open(1, true)?;
    harness.line(1, "NICK leaver")?;
    harness.line(1, "USER leaver 0 * :Leaver")?;
    let pending = harness.router.pending_registrations.values().next();
    let user = pending.ok_or("no session is stored")?.bound.user_id;
    harness.close(1)?;
    harness.settle().await?;
    let context = harness.fixture.context_mut()?;
    assert!(context.domain().session(user).is_some());
    assert!(context.is_storing(), "its end is staged");

    harness.settle().await?;
    let context = harness.fixture.context_mut()?;
    assert!(context.domain().session(user).is_none());
    assert!(harness.router.is_settled());
    Ok(())
}

/// Storage is busy with the end of the first one while the others go.
#[tokio::test]
async fn clients_that_go_at_the_same_time_share_a_batch() -> TestResult {
    let farewells = [
        ("silent", None, "connection closed"),
        ("polite", Some("QUIT :Gone fishing"), "Gone fishing"),
        ("brief", Some("QUIT"), "Client Quit"),
        ("wide", Some("QUIT :one\ttwo"), "one\ttwo"),
        ("rude", Some("QUIT :\u{7}\u{7}"), "connection closed"),
        ("broken", None, "connection closed"),
    ];
    let mut node = Node::new()?;
    let stays = node.register(1, "stays").await?;
    for (number, (nickname, _, _)) in (2..).zip(farewells) {
        node.register(number, nickname).await?;
    }
    for number in 1..=7 {
        node.line(number, "JOIN #room")?;
        node.settle().await?;
    }
    let before = stays.lines().len();
    for (number, (_, goodbye, _)) in (2..).zip(farewells) {
        goodbye.map_or(Ok(()), |line| node.line(number, line))?;
    }
    for number in 2..=7 {
        node.close(number)?;
    }
    for left in [6, 1] {
        node.settle().await?;
        assert_eq!(node.context()?.domain().session_user_ids().count(), left);
    }
    assert!(!node.context()?.is_storing());
    let read = stays.lines().split_off(before);
    let last_words = read.iter().filter_map(|line| {
        let (mask, words) = line.split_once(" QUIT :")?;
        let (nickname, _) = mask.strip_prefix(':')?.split_once('!')?;
        Some((nickname, words))
    });
    let expected = farewells.map(|(nickname, _, words)| (nickname, words));
    assert_eq!(last_words.collect::<BTreeMap<_, _>>(), expected.into());
    assert_eq!(read.len(), expected.len(), "{read:?}");
    Ok(())
}

/// A client leaves while storage is busy, so its last line has to wait. Returns what somebody else
/// in the channel reads.
async fn leave_with_a_line_that_waits(node: &mut Node) -> TestResult<Arc<FrameSink>> {
    let stays = node.register(1, "stays").await?;
    node.register(2, "leaver").await?;
    for number in [1, 2] {
        node.line(number, "JOIN #room")?;
        node.settle().await?;
    }
    node.line(1, "TOPIC #room :News")?;
    node.line(2, "PRIVMSG #room :Goodbye")?;
    node.close(2)?;
    Ok(stays)
}

#[tokio::test]
async fn the_last_line_of_a_client_is_carried_out_before_its_session_ends() -> TestResult {
    let mut node = Node::new()?;
    let stays = leave_with_a_line_that_waits(&mut node).await?;
    let before = stays.lines().len();
    for _ in 0..2 {
        node.settle().await?;
    }
    let read = stays.lines().split_off(before);
    assert_eq!(commands(&read), ["TOPIC", "PRIVMSG", "QUIT"], "{read:?}");
    assert_eq!(node.context()?.domain().session_count(), 1);
    Ok(())
}

/// Its line is not carried out any more, so nobody may wait for that.
#[tokio::test]
async fn a_client_that_has_left_does_not_hold_up_a_stop() -> TestResult {
    let mut node = Node::new()?;
    let stays = leave_with_a_line_that_waits(&mut node).await?;
    node.context()?.quiesce_for_test();
    node.settle().await?;
    assert_eq!(node.context()?.sessions().len(), 1);
    assert!(!saw(&stays, "Goodbye"), "{:?}", stays.lines());
    Ok(())
}

/// The others hear different things of them.
#[tokio::test]
async fn clients_that_leave_share_no_batch_with_those_that_an_operator_removes() -> TestResult {
    let mut harness = Harness::new(Role::Coordinator)?;
    let stays = harness.register(1, "stays").await?;
    let _leaver = harness.register(2, "leaver").await?;
    for number in [1, 2] {
        harness.line(number, "JOIN #room")?;
        harness.settle().await?;
    }
    let edge = ServerId::from_bytes([90; 16]);
    let first = store_session(&mut harness, edge, 3).await?;
    let second = store_session(&mut harness, edge, 4).await?;
    for user in [first, second] {
        let context = harness.fixture.context_mut()?;
        assert!(harness.router.remove_user_of_edge(context, user));
    }
    harness.line(2, "QUIT :Gone fishing")?;
    harness.close(2)?;
    for left in [3, 2, 1] {
        harness.settle().await?;
        let context = harness.fixture.context_mut()?;
        assert_eq!(context.domain().session_user_ids().count(), left);
    }
    assert!(saw(&stays, " QUIT :Gone fishing"), "{:?}", stays.lines());
    Ok(())
}

/// Its account may be deleted at that moment, for example.
#[tokio::test]
async fn a_session_that_ends_while_its_end_waits_is_not_ended_twice() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let mut users = Vec::new();
    for number in 1..=3 {
        let _sink = harness.register(number, &format!("guest{number}")).await?;
        users.push(harness.state(number)?.bound.ok_or("no session")?.user_id);
    }
    let context = harness.fixture.context_mut()?;
    let end = context.domain().plan_session_disconnected(users[1])?;
    let staged = context.stage_durable(end, FanoutRequest::empty(), None);
    staged.map_err(|error| format!("{error:?}"))?;
    for number in 1..=3 {
        harness.close(number)?;
    }
    for left in [2, 0] {
        harness.settle().await?;
        let context = harness.fixture.context_mut()?;
        assert_eq!(context.domain().session_user_ids().count(), left);
    }
    assert!(!harness.fixture.context_mut()?.is_storing());
    Ok(())
}

/// Thousands of clients may be connected, and the time of a stop is short.
#[tokio::test]
async fn sessions_end_together_when_the_relay_stops() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    for number in 1..=4 {
        let _sink = harness.register(number, &format!("guest{number}")).await?;
    }
    harness.fixture.context_mut()?.quiesce_for_test();
    for number in 1..=4 {
        harness.close(number)?;
    }
    // The first one did not have to wait.
    for left in [3, 0] {
        harness.settle().await?;
        let context = harness.fixture.context_mut()?;
        assert_eq!(context.domain().session_user_ids().count(), left);
    }
    assert!(!harness.fixture.context_mut()?.is_storing());
    Ok(())
}

/// A disk that is nearly full. Storage takes nothing then, not even a deletion.
const NO_ROOM: StorageError =
    StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);

#[tokio::test]
async fn others_are_served_while_storage_refuses_the_end_of_a_session() -> TestResult {
    let mut node = Node::new()?;
    node.register(1, "leaver").await?;
    let other = node.register(2, "other").await?;
    let user = node.session(1)?.user_id;
    let is_there = |node: &mut Node| -> TestResult<bool> {
        Ok(node.context()?.domain().session(user).is_some())
    };
    node.close(1)?;
    for _ in 0..2 {
        assert!(node.context()?.is_storing(), "its end is staged");
        node.refuse_batch(NO_ROOM)?;
        assert!(!node.context()?.is_storing(), "others have their turn");
        assert!(is_there(&mut node)?);
        node.advance(999)?;
        assert!(!node.context()?.is_storing());

        node.line(2, "JOIN #room")?;
        node.settle().await?;
        assert!(saw(&other, " 366 other #room "), "{:?}", other.lines());
        node.line(2, "PART #room")?;
        node.settle().await?;
        assert!(!node.context()?.is_storing(), "the pause goes on");
        node.advance(1)?;
    }
    node.settle().await?;
    assert!(!is_there(&mut node)?);
    assert!(!node.context()?.is_storing());
    Ok(())
}
