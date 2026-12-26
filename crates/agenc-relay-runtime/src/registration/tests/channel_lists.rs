//! Commands that name several channels at once.
#![forbid(unsafe_code)]

use agenc_relay_config::RateTable;

use super::support::{Node, TestResult, command, saw};
use crate::connection::ConnectionGeneration;
use crate::test_support::seed_channels;

/// The channel in every line of the client that has this command.
fn channels_of(lines: &[String], command: &str) -> Vec<String> {
    let inside = format!(" {command} ");
    let channel = |line: &String| {
        let (_, rest) = line.split_once(&inside)?;
        rest.split(' ').next().map(str::to_owned)
    };
    lines.iter().filter_map(channel).collect()
}

#[tokio::test]
async fn every_key_of_a_join_opens_the_channel_that_it_is_written_for() -> TestResult {
    let mut node = Node::new()?;
    let owner = node.register(1, "alice").await?;
    node.line(1, "JOIN #beta,#alpha")?;
    node.settle().await?;
    for change in [
        "MODE #alpha +k the-key-of-alpha",
        "MODE #beta +k the-key-of-beta",
    ] {
        node.line(1, change)?;
        node.finish_work().await?;
        node.settle().await?;
    }
    node.deliver_until(&owner, "MODE #beta +k")?;

    let guest = node.register(2, "bob").await?;
    node.line(2, "JOIN #beta,#alpha the-key-of-beta,the-key-of-alpha")?;
    node.finish_work().await?;
    node.finish_work().await?;
    node.settle().await?;
    node.deliver_until(&guest, " 366 bob #beta ")?;
    assert_eq!(channels_of(&guest.lines(), "JOIN"), ["#alpha", "#beta"]);
    Ok(())
}

#[tokio::test]
async fn a_channel_without_a_key_of_its_own_is_joined_without_one() -> TestResult {
    let mut node = Node::new()?;
    node.register(1, "alice").await?;
    node.line(1, "JOIN #open")?;
    node.settle().await?;

    let guest = node.register(2, "bob").await?;
    node.line(2, "JOIN #open,#new a-key-for-open")?;
    node.finish_work().await?;
    node.settle().await?;
    node.deliver_until(&guest, " 366 bob #open ")?;
    assert_eq!(channels_of(&guest.lines(), "JOIN"), ["#new", "#open"]);
    Ok(())
}

/// Other long answers take all rows that the relay keeps at a time.
#[tokio::test]
async fn a_join_is_carried_out_although_its_names_have_no_room() -> TestResult {
    let mut node = Node::new()?;
    node.register(1, "alice").await?;
    let guest = node.register(2, "bob").await?;
    let context = node.context()?;
    context.use_default_limits_for_test();
    let mut others = Vec::new();
    for _ in 0..10 {
        let reader = ConnectionGeneration::new(1);
        let kept = context.prepare_query_snapshot(reader, 10_000, 1)?;
        others.push(kept.finish(10_000, 1)?);
    }
    let before = guest.lines().len();
    node.line(2, "JOIN #open")?;
    node.settle().await?;
    let lines = guest.lines();
    let answer = lines.get(before..).ok_or("no answer")?;
    let commands: Vec<&str> = answer.iter().map(|line| command(line)).collect();
    assert_eq!(commands, ["JOIN", "331", "263"], "{answer:?}");
    assert_eq!(
        answer.last().map(String::as_str),
        Some(":server.example 263 bob JOIN :Query snapshot expired")
    );

    drop(others);
    node.line(2, "NAMES #open")?;
    assert!(saw(&guest, " 353 bob = #open :~bob"), "{:?}", guest.lines());
    Ok(())
}

#[tokio::test]
async fn channels_are_left_in_the_order_of_their_names() -> TestResult {
    let mut node = Node::new()?;
    let client = node.register(1, "alice").await?;
    let names = ["#echo", "#bravo", "#delta", "#alpha", "#charlie"];
    for leave in [format!("PART {}", names.join(",")), "JOIN 0".to_owned()] {
        for name in names {
            node.line(1, &format!("JOIN {name}"))?;
            node.settle().await?;
            node.deliver_until(&client, &format!(" 366 alice {name} "))?;
        }
        let before = client.lines().len();
        node.line(1, &leave)?;
        node.settle().await?;
        assert!(saw(&client, " PART #echo"), "{:?}", client.lines());
        let lines = client.lines();
        let left = channels_of(lines.get(before..).unwrap_or_default(), "PART");
        assert_eq!(
            left,
            ["#alpha", "#bravo", "#charlie", "#delta", "#echo"],
            "{leave}"
        );
    }
    Ok(())
}

/// A LIST costs the more the more channels there are. A client who has asked nothing for a while
/// can always pay for it.
#[tokio::test]
async fn the_default_rates_let_a_client_list_many_channels() -> TestResult {
    const CHANNELS: usize = 60;
    let mut node = Node::new()?;
    let names: Vec<String> = (0..CHANNELS).map(|number| format!("#c{number}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    seed_channels(node.context()?, &names, 1)?;
    node.context()?.buckets_mut().reload(RateTable::defaults());
    let sink = node.register(1, "alice").await?;
    for listed in [CHANNELS, CHANNELS, 2 * CHANNELS] {
        node.line(1, "LIST")?;
        assert_eq!(channels_of(&sink.lines(), "322 alice").len(), listed);
        node.advance(5_000)?;
    }
    Ok(())
}
