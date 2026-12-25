//! Deriving the key of a channel takes a while, and the session that waits for it can end
//! meanwhile.
#![forbid(unsafe_code)]

use super::support::{Node, TestResult};
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::FrameSink;

const KEY: &str = "opensesame";

/// Ends the session of client 2 while its last line waits for a key, and lets the key come then.
async fn end_before_the_key(node: &mut Node) -> TestResult {
    let user = node.session(2)?.user_id;
    let context = node.context()?;
    assert!(!context.is_storing(), "the line waits");
    let end = context.domain().plan_session_disconnected(user)?;
    let nobody = FanoutRequest::empty();
    let staged = context.stage_durable(end, nobody, None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    node.settle().await?;
    assert!(!node.is_open(2)?);
    node.finish_work().await
}

/// Nothing comes of the line, and the relay goes on for `other`, who is client 1.
fn nothing_happened(node: &mut Node, other: &FrameSink, read: usize) -> TestResult {
    assert!(!node.context()?.is_storing());
    assert_eq!(other.lines().len(), read);
    node.line(1, "PING :x")?;
    assert_eq!(other.lines().len(), read + 1);
    Ok(())
}

#[tokio::test]
async fn a_key_opens_no_channel_after_the_end_of_its_session() -> TestResult {
    let mut node = Node::new()?;
    let owner = node.register(1, "owner").await?;
    node.line(1, "JOIN #vault")?;
    node.settle().await?;
    node.line(1, &format!("MODE #vault +k {KEY}"))?;
    node.finish_work().await?;
    node.settle().await?;
    node.register(2, "late").await?;
    node.line(2, &format!("JOIN #vault {KEY}"))?;
    let read = owner.lines().len();
    end_before_the_key(&mut node).await?;
    nothing_happened(&mut node, &owner, read)
}

#[tokio::test]
async fn a_key_locks_no_channel_after_the_end_of_its_session() -> TestResult {
    let mut node = Node::new()?;
    let guest = node.register(1, "guest").await?;
    node.register(2, "late").await?;
    node.line(2, "JOIN #vault")?;
    node.settle().await?;
    node.line(2, &format!("MODE #vault +k {KEY}"))?;
    let read = guest.lines().len();
    end_before_the_key(&mut node).await?;
    nothing_happened(&mut node, &guest, read)?;
    // The channel has ended with its only member.
    node.line(1, "JOIN #vault")?;
    node.settle().await
}
