//! The relay forgets the invitations that have run out.
#![forbid(unsafe_code)]

use agenc_relay_domain::DomainError;
use agenc_relay_storage::StorageError;
use agenc_relay_types::ChannelName;

use super::support::{Node, TestResult, saw};
use crate::sync::Arc;
use crate::test_support::FrameSink;

/// How long an invitation is valid, in milliseconds.
const LIFETIME: u64 = 10 * 60 * 1_000;

/// A node with two channels that each have invitations for two people. The one for Ben into the
/// second channel is a second younger than the others.
async fn inviting() -> TestResult<Node> {
    let mut node = Node::new()?;
    for (number, nickname) in [(1, "owner"), (2, "ann"), (3, "ben")] {
        node.register(number, nickname).await?;
    }
    for line in [
        "JOIN #one",
        "JOIN #two",
        "INVITE ann #one",
        "INVITE ben #one",
    ] {
        order(&mut node, line).await?;
    }
    order(&mut node, "INVITE ann #two").await?;
    node.advance(1_000)?;
    order(&mut node, "INVITE ben #two").await?;
    Ok(node)
}

async fn order(node: &mut Node, line: &str) -> TestResult {
    node.line(1, line)?;
    node.settle().await
}

/// How many invitations the two channels have.
fn invitations(node: &mut Node) -> TestResult<[usize; 2]> {
    let domain = node.context()?.domain();
    let count = |name: &str| -> Result<usize, DomainError> {
        let channel = domain.resolve_channel(&ChannelName::parse(name)?);
        let channel = channel.and_then(|channel| domain.channel(channel));
        let channel = channel.ok_or(DomainError::NotFound)?;
        Ok(channel.pending_invites().count())
    };
    Ok([count("#one")?, count("#two")?])
}

/// Lets the node store everything that it has to do, and returns the number of batches.
async fn settle_all(node: &mut Node) -> TestResult<usize> {
    let mut batches = 0;
    while node.context()?.is_storing() {
        node.settle().await?;
        batches += 1;
    }
    Ok(batches)
}

#[tokio::test]
async fn old_invitations_go_within_a_minute_one_channel_at_a_time() -> TestResult {
    let mut node = inviting().await?;
    assert_eq!(invitations(&mut node)?, [2, 2]);
    node.advance(LIFETIME - 1_001)?;
    node.minute()?;
    assert_eq!(settle_all(&mut node).await?, 0, "none has run out");

    node.advance(1)?;
    assert!(!node.context()?.is_storing(), "the minute is not over");
    node.minute()?;
    assert_eq!(settle_all(&mut node).await?, 2);
    assert_eq!(invitations(&mut node)?, [0, 1]);

    node.advance(1_000)?;
    order(&mut node, "AWAY :lunch").await?;
    assert_eq!(settle_all(&mut node).await?, 0, "the minute is not over");
    node.minute()?;
    assert_eq!(settle_all(&mut node).await?, 1);
    assert_eq!(invitations(&mut node)?, [0, 0]);
    Ok(())
}

#[tokio::test]
async fn old_invitations_wait_for_storage() -> TestResult {
    let mut node = inviting().await?;
    node.advance(LIFETIME)?;
    node.line(1, "AWAY :lunch")?;
    assert!(node.context()?.is_storing());
    node.minute()?;
    assert_eq!(settle_all(&mut node).await?, 3);
    assert_eq!(invitations(&mut node)?, [0, 0]);
    Ok(())
}

#[tokio::test]
async fn after_a_refusal_old_invitations_wait_a_little() -> TestResult {
    let mut node = inviting().await?;
    node.advance(LIFETIME)?;
    node.minute()?;
    node.refuse_batch(StorageError::Unavailable)?;
    assert!(!node.context()?.is_storing());
    assert_eq!(invitations(&mut node)?, [2, 2]);
    node.advance(1_000)?;
    assert_eq!(settle_all(&mut node).await?, 2);
    assert_eq!(invitations(&mut node)?, [0, 0]);
    Ok(())
}

/// Nobody reads anything about it.
#[tokio::test]
async fn nobody_hears_that_an_invitation_has_run_out() -> TestResult {
    let mut node = Node::new()?;
    let mut sinks = Vec::new();
    for (number, nickname) in [(1, "owner"), (2, "ann")] {
        sinks.push(node.register(number, nickname).await?);
    }
    order(&mut node, "JOIN #one").await?;
    order(&mut node, "INVITE ann #one").await?;
    assert!(sinks.iter().any(|sink| saw(sink, " INVITE ann ")));
    node.advance(LIFETIME)?;
    let lines = |sinks: &[Arc<FrameSink>]| -> Vec<usize> {
        sinks.iter().map(|sink| sink.lines().len()).collect()
    };
    let before = lines(&sinks);
    node.minute()?;
    assert_eq!(settle_all(&mut node).await?, 1);
    assert_eq!(lines(&sinks), before);
    Ok(())
}
