//! Whether the relay counts right how much memory its conversations take.
//!
//! These tests measure their process, so each of them needs one of its own:
//! `cargo nextest run -p agenc-relay-runtime --lib conversations::tests::memory --run-ignored only`
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_conversations::identity::{ConversationId, Device, Principal};
use agenc_relay_conversations::policy::{Channel, ConversationPolicy, Role};
use agenc_relay_conversations::service::Event;
use agenc_relay_conversations::stored::{
    Member as Reader, StoredConversation, StoredLog, StoredMembers,
};
use agenc_relay_types::{AccountId, AccountRandomId};

use super::desk::TestResult;
use super::people::{name_as, open_channel, policy};
use super::*;
use crate::conversations::state::Conversations;
use crate::test_support::{FIXTURE_NETWORK, TEST_CONVERSATION_LIMITS};

/// How many people there are. Each of them takes part in many conversations.
const PEOPLE: usize = 5_000;
const DAY: u64 = 24 * 60 * 60 * 1_000;

/// The memory of this process, in bytes.
fn resident() -> TestResult<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mut lines = status.lines();
    let line = lines.find_map(|line| line.strip_prefix("VmRSS:"));
    let kilobytes = line.and_then(|line| line.trim().strip_suffix(" kB"));
    Ok(kilobytes.ok_or("no VmRSS")?.parse::<u64>()? * 1_024)
}

/// A number in the first bytes of an ID or a hash.
fn numbered<const N: usize>(number: usize) -> [u8; N] {
    let mut bytes = [1; N];
    for (byte, digit) in bytes.iter_mut().zip(number.to_be_bytes()) {
        *byte = digit;
    }
    bytes
}

fn person(number: usize) -> Principal {
    let number = number % PEOPLE;
    Principal {
        account: AccountId::from_random(AccountRandomId::from_bytes(numbered(number))),
        root: numbered(number),
    }
}

/// The devices of these people.
fn devices(people: &[Principal], count: u8) -> Vec<Device> {
    let devices = people.iter().flat_map(|person| {
        (0..count).map(|number| {
            let mut leaf_hash = person.root;
            leaf_hash[31] = number;
            Device {
                principal: *person,
                leaf_hash,
            }
        })
    });
    devices.collect()
}

fn channel(people: &[Principal], number: usize) -> ConversationPolicy {
    let (admin, others) = people.split_at(1);
    let mut channel: Channel = open_channel(&format!("#room-{number}"), admin);
    for one in others {
        name_as(&mut channel, *one, Role::Member);
    }
    policy(channel)
}

/// Fills a relay with conversations whose logs go back for a month.
fn compare(count: usize, make: impl Fn(usize) -> (ConversationPolicy, Vec<Device>)) -> TestResult {
    let mut known = Conversations::new(TEST_CONVERSATION_LIMITS);
    let before = resident()?;
    for number in 0..count {
        let (policy, devices) = make(number);
        let mut members = StoredMembers::default();
        for device in &devices {
            members.devices.insert(*device, Reader::new(0));
        }
        let creator = devices[0].principal.account;
        let mut record = StoredConversation::new(policy, creator, BTreeSet::new());
        record.present = members.accounts();
        let mut log = StoredLog::new(0, 40_000);
        for day in 0..30 {
            log.append(day * DAY, Event::Message(vec![0; 100]), 30 * DAY)?;
        }
        let mut update = Update::default();
        let id = ConversationId::from_bytes(numbered(number));
        update.create(id, record, members, log);
        known.apply(update, &[]);
    }
    let (taken, counted) = (resident()? - before, known.memory());
    let each = |bytes| bytes / u64::try_from(count).unwrap_or(u64::MAX);
    let each = format!("{} bytes each, counted {}", each(taken), each(counted));
    println!("{each}");
    // It depends on what was in memory before.
    assert!(
        taken / 10 * 9 < counted && counted < taken / 10 * 15,
        "{each}"
    );
    Ok(())
}

fn compare_direct(phones: u8) -> TestResult {
    compare(20_000, |number| {
        let [one, other] = [person(number), person(number + 1 + number / PEOPLE)];
        let policy = ConversationPolicy::direct(FIXTURE_NETWORK, one, other);
        (policy, devices(&[one, other], phones))
    })
}

fn compare_channels(count: usize, members: usize, phones: u8) -> TestResult {
    compare(count, |number| {
        let people = (0..members).map(|one| person(number * members + one));
        let people: Vec<_> = people.collect();
        (channel(&people, number), devices(&people, phones))
    })
}

#[test]
#[ignore = "measures the memory of its process"]
fn direct_conversations_take_what_is_counted() -> TestResult {
    compare_direct(1)
}

#[test]
#[ignore = "measures the memory of its process"]
fn direct_conversations_of_two_devices_each_take_what_is_counted() -> TestResult {
    compare_direct(2)
}

#[test]
#[ignore = "measures the memory of its process"]
fn small_channels_take_what_is_counted() -> TestResult {
    compare_channels(10_000, 10, 2)
}

#[test]
#[ignore = "measures the memory of its process"]
fn full_channels_take_what_is_counted() -> TestResult {
    compare_channels(1_000, 254, 1)
}
