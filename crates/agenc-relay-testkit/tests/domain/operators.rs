//! What operators do to accounts and channels.

use agenc_relay_domain::DomainError;
use agenc_relay_testkit::{account_id, channel_id};
use agenc_relay_types::UtcSecond;

use crate::world::{NOW, World};

const UNKNOWN: Result<(), DomainError> = Err(DomainError::NotFound);

#[test]
fn an_account_is_suspended_until_a_certain_time() {
    let mut world = World::new();
    let account = world.person("Person").account_id.unwrap();
    let end = UtcSecond::from_unix_seconds(NOW.get() + 60);
    let last = UtcSecond::from_unix_seconds(NOW.get() + 59);
    let before = world.state.revision();
    world.state.admin_suspend_account(account, end).unwrap();

    assert!(world.state.revision() > before);
    let suspended = world.state.account(account).unwrap();
    assert_eq!(suspended.revision(), world.state.revision());
    assert_eq!(suspended.suspended_until(last), Some(end));
    assert_eq!(suspended.suspended_until(end), None);
    assert!(world.state.account_is_suspended(account, last));
    assert!(!world.state.account_is_suspended(account, end));
    // It stays in the account until an operator ends it.
    assert!(world.state.account_has_admin_suspension(account));
}

#[test]
fn a_suspension_ends_once() {
    let mut world = World::new();
    let [account, other] = ["Person", "Other"].map(|name| world.person(name).account_id.unwrap());
    let end = UtcSecond::from_unix_seconds(NOW.get() + 60);
    for account in [account, other] {
        world.state.admin_suspend_account(account, end).unwrap();
    }
    let before = world.state.revision();
    world.state.admin_restore_account(account).unwrap();
    let after = world.state.revision();
    assert!(after > before);
    assert_eq!(world.state.account(account).unwrap().revision(), after);
    assert!(!world.state.account_has_admin_suspension(account));
    assert!(world.state.account_has_admin_suspension(other));

    assert_eq!(world.state.admin_restore_account(account), UNKNOWN);
    assert_eq!(world.state.revision(), after);
}

#[test]
fn a_registered_channel_is_closed_once() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let room = world.channel_id("#room");
    assert_eq!(world.state.admin_quarantine_channel(room), UNKNOWN);
    world.register(owner, "#room");

    let (before, of_channel) = (world.state.revision(), world.channel("#room").revision());
    world.state.admin_quarantine_channel(room).unwrap();
    let after = world.state.revision();
    assert!(after > before && world.state.channel_is_quarantined(room));
    // The edges do not hear of it.
    assert_eq!(world.channel("#room").revision(), of_channel);

    assert_eq!(world.state.admin_quarantine_channel(room), UNKNOWN);
    assert_eq!(world.state.revision(), after);
}

#[test]
fn an_unknown_account_or_channel_is_neither_changed_nor_closed() {
    let mut world = World::new();
    let (account, channel) = (account_id(1), channel_id(1));
    let state = &mut world.state;
    let before = state.revision();
    assert_eq!(state.admin_suspend_account(account, NOW), UNKNOWN);
    assert_eq!(state.admin_restore_account(account), UNKNOWN);
    assert_eq!(state.admin_quarantine_channel(channel), UNKNOWN);
    assert_eq!(state.revision(), before);
    assert!(!state.account_is_suspended(account, UtcSecond::from_unix_seconds(0)));
    assert!(!state.account_has_admin_suspension(account));
    assert!(!state.channel_is_quarantined(channel));
}
