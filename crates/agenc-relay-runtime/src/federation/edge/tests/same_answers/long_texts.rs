//! A client reads the longest message of the day that an operator can write, on every relay with
//! the default limits.
#![forbid(unsafe_code)]

use super::super::*;
use super::stage::run_single;

/// 256 lines with 65,535 bytes. What the relay adds to them does not fit into one answer.
fn longest_text() -> String {
    let lines = (0..256).map(|number| format!("{number:0>255}"));
    lines.collect::<Vec<_>>().join("\n")
}

fn prepare(fixture: &mut StateCoreFixture) -> TestResult {
    let context = fixture.context_mut()?;
    context.use_default_limits_for_test()?;
    context.set_motd_for_test(Some(&longest_text()));
    Ok(())
}

/// It comes with the welcome, and the next line of the client waits for its end.
async fn read_it_twice(relay: Relay, name: &str) -> TestResult {
    let mut amy = register_when_available(&relay.inbox, 1, "amy", None).await?;
    amy.line("MOTD").await?;
    amy.line("PING :read").await?;
    let lines = amy.wait_for(" PONG :read").await?;
    let line = format!(":{name} 372 amy :");
    let mut expected = vec![format!(":{name} 375 amy :Message of the day")];
    expected.extend(longest_text().split('\n').map(|text| line.clone() + text));
    expected.push(format!(":{name} 376 amy :End of MOTD"));
    let first = lines.iter().position(|line| line.contains(" 375 "));
    let texts = lines.get(first.ok_or("no text")?..).unwrap_or_default();
    assert_eq!(texts.len(), 2 * expected.len() + 1);
    for text in texts.chunks_exact(expected.len()) {
        assert_eq!(text, expected);
    }
    Ok(())
}

#[tokio::test]
async fn a_client_of_a_node_reads_a_long_message_of_the_day() -> TestResult {
    run_single(prepare, |node| read_it_twice(node, HUB_NAME)).await
}

#[tokio::test]
async fn a_client_of_an_edge_reads_a_long_message_of_the_day() -> TestResult {
    run_network(prepare, |_, edge| read_it_twice(edge, EDGE_NAME)).await
}
