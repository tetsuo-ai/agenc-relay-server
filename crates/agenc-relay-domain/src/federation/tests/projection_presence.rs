//! Which edges hear what their own sessions learn about the nicknames they
//! monitor.
#![forbid(unsafe_code)]

use super::sessions::MAX_EVENT_WATCHERS;
use super::*;
use crate::{AccountCommand, MAX_MONITORED_NICKNAMES, PresenceCommand, PresencePolicy};
use agenc_relay_types::FederationEventKind as K;

fn nicknames(names: &[&str]) -> Result<Vec<NicknameValue>, DomainError> {
    names
        .iter()
        .map(|name| NicknameValue::parse(name))
        .collect()
}

fn monitor(harness: &mut Harness, watcher: UserId, names: &[&str]) -> Result<(), DomainError> {
    let list = nicknames(names)?;
    let add = || CanonicalCommand::presence(PresenceCommand::MonitorAdd(list.clone()));
    let projection = harness.run(watcher, add, &MutationContext::default())?;
    assert_eq!(event_count(&projection), 0);
    Ok(())
}

fn join(harness: &mut Harness, user: UserId) -> Result<MutationProjection, DomainError> {
    let name = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    harness.run(user, join, &MutationContext::default())
}

/// The last event for an edge, which must be a presence change.
fn last_change(
    projection: &MutationProjection,
    edge: ServerId,
) -> Result<&PresenceChange, DomainError> {
    let delta = projection.edges.iter().find(|delta| delta.target == edge);
    match delta.and_then(|delta| delta.events.last()) {
        Some(ProjectedEvent::PresenceChanged(change)) => Ok(change),
        _ => Err(DomainError::NotFound),
    }
}

fn change(
    watchers: &[UserId],
    offline: &[&str],
    online: &[&str],
) -> Result<PresenceChange, DomainError> {
    Ok(PresenceChange {
        watchers: watchers.to_vec(),
        offline: nicknames(offline)?,
        online: nicknames(online)?,
    })
}

#[test]
fn a_session_nobody_may_see_reaches_only_its_home_edge() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    for (n, home) in [(1, EDGE_A), (3, EDGE_B)] {
        let watcher = harness.open(n, home)?;
        monitor(&mut harness, watcher, &["user2"])?;
    }
    let seed = harness.seed(2, EDGE_B)?;
    let plan = harness.state.plan_session_opened(seed)?;
    let projection = harness.commit(plan, &MutationContext::default())?;
    assert_eq!(kinds(&events_for(&projection, EDGE_B)), [K::SessionVisible]);
    assert_eq!(event_count(&projection), 1);
    Ok(())
}

#[test]
fn a_change_reaches_the_edges_of_the_watchers_it_concerns() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let outsider = harness.open(3, EDGE_A)?;
    let coordinated = harness.open(4, LOCAL)?;
    for watcher in [alice, outsider, coordinated] {
        monitor(&mut harness, watcher, &["user2", "renamed"])?;
    }
    for member in [alice, coordinated] {
        join(&mut harness, member)?;
    }

    let joined = join(&mut harness, bob)?;
    assert_eq!(
        kinds(&events_for(&joined, EDGE_A)),
        [K::MemberJoined, K::PresenceChanged]
    );
    assert!(last_change(&joined, EDGE_A)? == &change(&[alice], &[], &["user2"])?);
    assert!(last_change(&joined, EDGE_B).is_err());
    assert!(events_for(&joined, LOCAL).is_empty());

    let nickname = NicknameValue::parse("renamed")?;
    let rename = || Ok(CanonicalCommand::nick(nickname.clone()));
    let renamed = harness.run(bob, rename, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&renamed, EDGE_A)),
        [K::NicknameChanged, K::PresenceChanged]
    );
    assert!(last_change(&renamed, EDGE_A)? == &change(&[alice], &["user2"], &["renamed"])?);

    let plan = harness.state.plan_session_disconnected(bob)?;
    let closed = harness.commit(plan, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&closed, EDGE_A)),
        [K::SessionHidden, K::PresenceChanged]
    );
    assert!(last_change(&closed, EDGE_A)? == &change(&[alice], &["renamed"], &[])?);
    Ok(())
}

/// The plan says nothing about the watched person to an edge that shares no
/// channel with them, except that they left.
#[test]
fn an_edge_without_a_shared_channel_hears_of_a_contact_leaving() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let (alice, _) = harness.open_registered(1, EDGE_A, 41)?;
    let (bob, account) = harness.open_registered(2, EDGE_B, 42)?;
    monitor(&mut harness, alice, &["user2"])?;
    let show = || {
        Ok(CanonicalCommand::account(AccountCommand::Presence(
            PresencePolicy::Public,
        )))
    };
    let shown = harness.run(bob, show, &MutationContext::default())?;
    assert!(last_change(&shown, EDGE_A)? == &change(&[alice], &[], &["user2"])?);
    assert_eq!(events_for(&shown, EDGE_A).len(), 1);
    let plan = harness.state.plan_session_disconnected(bob)?;
    let closed = harness.commit(plan, &MutationContext::default())?;
    assert!(last_change(&closed, EDGE_A)? == &change(&[alice], &["user2"], &[])?);
    assert_eq!(events_for(&closed, EDGE_A).len(), 1);
    assert!(harness.state.account(account).is_some());
    Ok(())
}

#[test]
fn more_watchers_than_one_event_names_are_told_by_several() -> Result<(), DomainError> {
    let watchers: Vec<UserId> = (0..=u128::try_from(MAX_EVENT_WATCHERS)
        .map_err(|_| DomainError::Overflow)?)
        .map(|n| UserId::from_bytes(n.to_be_bytes()))
        .collect();
    let names: Vec<String> = (0..MAX_MONITORED_NICKNAMES)
        .map(|n| format!("user{n}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let whole = change(&watchers, &["gone"], &names)?;
    let events: Vec<ProjectedEvent> = presence_events(&whole, &watchers).collect();
    let (first, last) = watchers.split_at(MAX_EVENT_WATCHERS);
    let copies = [
        change(first, &["gone"], &names)?,
        change(last, &["gone"], &names)?,
    ];
    assert!(events == copies.map(ProjectedEvent::PresenceChanged));
    Ok(())
}
