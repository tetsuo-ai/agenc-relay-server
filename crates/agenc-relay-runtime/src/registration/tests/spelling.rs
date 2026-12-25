//! How the relay spells the names of channels and people.
#![forbid(unsafe_code)]

use super::support::{NODE, Node, TestResult};
use crate::test_support::{FrameSink, apply_live_plan};

/// Alice owns `#Room`, and Bob has joined it.
async fn room() -> TestResult<(Node, [std::sync::Arc<FrameSink>; 2])> {
    let mut node = Node::new()?;
    let alice = node.register(1, "Alice").await?;
    node.line(1, "JOIN #Room")?;
    node.settle().await?;
    let bob = node.register(2, "Bob").await?;
    node.line(2, "JOIN #ROOM")?;
    node.settle().await?;
    node.deliver_until(&bob, " 366 Bob #Room ")?;
    Ok((node, [alice, bob]))
}

/// Whether the client has a line that ends like this.
fn has(client: &FrameSink, end: &str) -> bool {
    client.lines().iter().any(|line| line.ends_with(end))
}

#[tokio::test]
async fn what_the_relay_shows_has_its_own_spelling() -> TestResult {
    let (mut node, [alice, bob]) = room().await?;
    assert!(has(&bob, " JOIN #Room"), "{:?}", bob.lines());
    assert!(has(&bob, " 331 Bob #Room :No topic is set"));

    node.line(1, "TOPIC #ROOM :Welcome")?;
    node.settle().await?;
    node.line(2, "TOPIC #ROOM")?;
    node.line(1, "WHO #ROOM")?;
    node.line(1, "MODE ALICE")?;
    node.line(1, "KICK #ROOM BOB")?;
    node.settle().await?;
    node.line(1, "INVITE BOB #ROOM")?;
    node.settle().await?;
    for end in [" TOPIC #Room :Welcome", " KICK #Room Bob"] {
        assert!(has(&alice, end), "{end}: {:?}", alice.lines());
        assert!(has(&bob, end), "{end}: {:?}", bob.lines());
    }
    for end in [" 332 Bob #Room :Welcome", " INVITE Bob #Room"] {
        assert!(has(&bob, end), "{end}: {:?}", bob.lines());
    }
    for end in [" 221 Alice +i", " 341 Alice Bob #Room"] {
        assert!(has(&alice, end), "{end}: {:?}", alice.lines());
    }
    let rows = alice.lines();
    let mut rows = rows.iter().filter(|line| line.contains(" 352 Alice "));
    assert!(rows.all(|line| line.contains(" 352 Alice #Room ")));
    Ok(())
}

#[tokio::test]
async fn a_refusal_and_the_end_of_who_repeat_what_was_typed() -> TestResult {
    let (mut node, [alice, _]) = room().await?;
    node.line(1, "WHO #ROOM")?;
    node.line(1, "KICK #ROOM NOBODY")?;
    node.line(1, "WHOIS NOBODY")?;
    for end in [
        " 315 Alice #ROOM :End of WHO list",
        " 401 Alice NOBODY :No such nick",
    ] {
        assert!(has(&alice, end), "{end}: {:?}", alice.lines());
    }
    Ok(())
}

#[tokio::test]
async fn the_topic_of_somebody_who_has_left_is_the_relays() -> TestResult {
    let (mut node, [alice, _]) = room().await?;
    node.line(1, "MODE #Room -t")?;
    node.settle().await?;
    node.line(2, "TOPIC #Room :Mine")?;
    node.settle().await?;
    let bob = node.session(2)?.user_id;
    let left = node.context()?.domain().plan_session_disconnected(bob)?;
    apply_live_plan(node.context()?, left)?;
    node.line(1, "TOPIC #Room")?;
    let carol = node.register(3, "Carol").await?;
    node.line(3, "JOIN #Room")?;
    node.settle().await?;
    for (client, name) in [(&alice, "Alice"), (&carol, "Carol")] {
        let setter = format!(" 333 {name} #Room {NODE} ");
        let lines = client.lines();
        assert!(lines.iter().any(|line| line.contains(&setter)), "{lines:?}");
    }
    Ok(())
}
