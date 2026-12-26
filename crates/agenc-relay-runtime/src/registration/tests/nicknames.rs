//! A client keeps the nickname that it asks for until it has a session, and hears at once when it
//! cannot have it.
#![forbid(unsafe_code)]

use agenc_relay_storage::{FilesystemCause, StorageError};

use super::support::{Harness, Node, Role, TestResult, saw};
use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::remote_session_seed;

const IN_USE: &str = " 433 * taken :Nickname is already in use";

#[tokio::test]
async fn a_nickname_is_kept_for_the_first_connection_that_asks() -> TestResult {
    for role in [Role::Hosted, Role::Plain, Role::Edge] {
        let mut harness = Harness::new(role)?;
        let first = harness.open(1, true)?;
        let second = harness.open(2, true)?;
        harness.line(1, "NICK taken")?;
        harness.line(2, "NICK taken")?;
        assert!(first.lines().is_empty(), "{:?}", first.lines());
        assert!(saw(&second, IN_USE), "{:?}", second.lines());
        assert!(harness.state(2)?.lease.is_none());
        let owner = harness.router.leases.get(&Nickname::parse("taken")?);
        assert_eq!(owner, Some(&ConnectionGeneration::new(1)));

        harness.line(2, "NICK free")?;
        assert_eq!(second.lines().len(), 1, "{:?}", second.lines());
        assert!(harness.state(2)?.lease.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_client_keeps_its_nickname_when_it_cannot_have_another() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.open(1, true)?;
    let _owner = harness.register(2, "taken").await?;
    let other = harness.open(3, true)?;
    harness.line(1, "NICK first")?;
    harness.line(1, "NICK taken")?;
    let refusal = " 433 first taken :Nickname is already in use";
    assert!(saw(&sink, refusal), "{:?}", sink.lines());
    harness.line(3, "NICK first")?;
    let refusal = " 433 * first :Nickname is already in use";
    assert!(saw(&other, refusal), "{:?}", other.lines());

    harness.line(1, "USER first 0 * :Real")?;
    harness.settle().await?;
    assert!(saw(&sink, " 001 first "), "{:?}", sink.lines());
    Ok(())
}

#[tokio::test]
async fn the_nickname_of_a_session_cannot_be_kept() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _owner = harness.register(1, "taken").await?;
    let second = harness.open(2, true)?;
    harness.line(2, "NICK taken")?;
    assert!(saw(&second, IN_USE), "{:?}", second.lines());
    assert!(harness.router.leases.is_empty());
    Ok(())
}

/// A client of an edge can get the nickname while a client of this node still registers.
#[tokio::test]
async fn a_client_whose_nickname_is_taken_in_the_last_moment_chooses_another() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.open(1, true)?;
    harness.line(1, "NICK taken")?;
    let context = harness.fixture.context_mut()?;
    let elsewhere = ServerId::from_bytes([99; 16]);
    let seed = remote_session_seed(context, elsewhere, "taken")?;
    let opened = context.domain().plan_session_opened(seed)?;
    let nobody = FanoutRequest::empty();
    let staged = context.stage_durable(opened, nobody, None);
    staged.map_err(|error| format!("{error:?}"))?;
    harness.fixture.commit_staged_batch().await?;

    let outcome = harness.line(1, "USER taken 0 * :Real")?;
    assert!(matches!(outcome, RouteOutcome::Continue));
    assert!(saw(&sink, IN_USE), "{:?}", sink.lines());
    assert!(harness.router.pending_registrations.is_empty());
    assert!(harness.router.leases.is_empty());

    harness.line(1, "NICK free")?;
    harness.settle().await?;
    assert!(saw(&sink, " 001 free "), "{:?}", sink.lines());
    Ok(())
}

#[tokio::test]
async fn a_client_keeps_its_nickname_when_storage_refuses_another() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "first").await?;
    node.line(1, "NICK second")?;
    node.refuse_batch(StorageError::FilesystemRejected(
        FilesystemCause::InsufficientCapacity,
    ))?;
    node.line(1, "USER first 0 * :Real")?;
    for refusal in [" 263 first NICK :", " 462 first :You may not reregister"] {
        assert!(saw(&sink, refusal), "{refusal}: {:?}", sink.lines());
    }
    Ok(())
}

#[tokio::test]
async fn a_connection_that_ends_releases_only_its_own_nickname() -> TestResult {
    let nickname = Nickname::parse("keeper")?;
    let other = ConnectionGeneration::new(2);
    for owner in [None, Some(other)] {
        let mut harness = Harness::new(Role::Plain)?;
        let _sink = harness.open(1, true)?;
        harness.line(1, "NICK keeper")?;
        if let Some(owner) = owner {
            harness.router.leases.insert(nickname.clone(), owner);
        }
        harness.close(1)?;
        assert_eq!(harness.router.leases.get(&nickname), owner.as_ref());
    }
    Ok(())
}
