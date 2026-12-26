#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! What a relay stores: the bytes of its rows, and how the bookkeeping of a log compares with a
//! plain list of its entries.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use agenc_relay_conversations::identity::{Device, Principal};
use agenc_relay_conversations::limits::MAX_EARLIER_ACCOUNTS;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::Event;
use agenc_relay_conversations::stored::*;
use agenc_relay_conversations::{Encoded, EncodingError};
use agenc_relay_types::{AccountId, AccountRandomId, NetworkId};
use common::Dice;
use sha2::{Digest as _, Sha256};

const DAY: u64 = 24 * 60 * 60 * 1_000;

fn account(number: u16) -> AccountId {
    let mut bytes = [0xA0; 16];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    AccountRandomId::from_bytes(bytes).to_account_id()
}

fn accounts(numbers: impl IntoIterator<Item = u16>) -> BTreeSet<AccountId> {
    numbers.into_iter().map(account).collect()
}

fn principal(number: u16) -> Principal {
    Principal {
        account: account(number),
        root: [5; 32],
    }
}

fn direct() -> ConversationPolicy {
    ConversationPolicy::direct(NetworkId::from_bytes([7; 32]), principal(1), principal(2))
}

/// The row has exactly these bytes, and every part of them is refused.
#[track_caller]
fn known<T: Encoded + PartialEq + Debug>(row: &T, parts: &[&[u8]]) {
    let bytes = parts.concat();
    assert_eq!(row.encode().unwrap(), bytes);
    assert_eq!(T::decode(&bytes).unwrap(), *row);
    for end in 0..bytes.len() {
        assert_eq!(T::decode(&bytes[..end]), Err(EncodingError::Malformed));
    }
    assert!(T::decode(&[&bytes[..], &[0]].concat()).is_err());
}

#[test]
fn a_conversation_has_this_row() {
    let mut row = StoredConversation::new(direct(), account(1), None);
    row.before = accounts([3, 4]);
    row.phase = Phase::Frozen;
    row.left = accounts([2]);
    row.left_at = 5;
    let id = |number| *account(number).random().as_bytes();
    known(
        &row,
        &[
            &[1, 2],
            &direct().encode().unwrap(),
            &[16],
            &id(1),
            &[16],
            &id(2),
            &[0, 0, 0, 0, 0, 0, 0, 5],
            &[32],
            &id(3),
            &id(4),
        ],
    );
}

#[test]
fn a_conversation_needs_a_valid_policy_and_sorted_accounts() {
    let mut row = StoredConversation::new(direct(), account(1), None);
    row.before = accounts([3, 4]);
    let bytes = row.encode().unwrap();
    // The two accounts of the policy follow the version, the network and the kind.
    let mut swapped = bytes.clone();
    let start = 2 + 1 + 32 + 1;
    let (low, high) = swapped[start..start + 96].split_at_mut(48);
    low.swap_with_slice(high);
    assert_eq!(
        StoredConversation::decode(&swapped),
        Err(EncodingError::Malformed)
    );
    let mut unsorted = bytes.clone();
    let end = unsorted.len();
    let (one, next) = unsorted[end - 32..].split_at_mut(16);
    one.swap_with_slice(next);
    assert_eq!(
        StoredConversation::decode(&unsorted),
        Err(EncodingError::Malformed)
    );
    let mut twice = bytes;
    twice.copy_within(end - 32..end - 16, end - 16);
    assert_eq!(
        StoredConversation::decode(&twice),
        Err(EncodingError::Malformed)
    );
}

#[test]
fn members_are_sorted_and_each_is_there_once() {
    let mut row = StoredMembers::default();
    for leaf in [8, 9] {
        let device = Device {
            principal: principal(1),
            leaf_hash: [leaf; 32],
        };
        row.devices.insert(device, Member::new(0));
    }
    let bytes = row.encode().unwrap();
    // The hash of the leaf key follows the account and the root key.
    let leaf = bytes.len() - 96 + 16 + 32;
    for wrong in [7, 8] {
        let mut bytes = bytes.clone();
        bytes[leaf..leaf + 32].fill(wrong);
        let decoded = StoredMembers::decode(&bytes);
        assert_eq!(decoded, Err(EncodingError::Malformed), "{wrong}");
    }
}

#[test]
fn members_have_this_row() {
    let device = |leaf| Device {
        principal: principal(1),
        leaf_hash: [leaf; 32],
    };
    let mut row = StoredMembers::default();
    row.devices.insert(device(9), Member::new(0x0203));
    let mut reader = Member::new(0);
    reader.acknowledged = 7;
    row.devices.insert(device(8), reader);
    let id = *account(1).random().as_bytes();
    known(
        &row,
        &[
            &[1, 0x40, 2 * 96],
            &id,
            &[5; 32],
            &[8; 32],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
            &id,
            &[5; 32],
            &[9; 32],
            &[0, 0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0],
        ],
    );
    assert_eq!(row.accounts(), accounts([1]));
}

#[test]
fn a_device_reads_from_the_commit_with_which_it_joined() {
    let mut member = Member::new(9);
    assert_eq!((member.first(), member.done()), (9, 8));
    assert!(member.waits_for(9) && !member.waits_for(8));
    member.acknowledged = 9;
    assert_eq!(member.done(), 9);
    assert!(!member.waits_for(9));
    // The first entry has the number 1, and the creator needs no Welcome.
    let creator = Member::new(0);
    assert_eq!((creator.first(), creator.done()), (1, 0));
    assert!(!creator.waits_for(0));
}

#[test]
fn packages_have_these_rows() {
    known(
        &StoredLastResort::new(0x0102, vec![7; 3]),
        &[&[1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 7, 7, 7]],
    );
    let mut row = StoredPackages::default();
    row.packages.push(PackageEntry {
        hash: [6; 16],
        expires_at: 5,
    });
    known(&row, &[&[1, 24], &[6; 16], &[0, 0, 0, 0, 0, 0, 0, 5]]);
    // The relay has to find its packages under the same name for ever.
    let name = Sha256::digest(b"\x1cARC-MLS/1 stored key packageone");
    assert_eq!(package_hash(b"one"), name[..16]);
}

#[test]
fn a_log_has_this_row() {
    let mut log = StoredLog::new(1_000, 0x0506);
    log.append(2_000, Event::Message(vec![1; 10]), DAY).unwrap();
    log.append(3_000, Event::Commit(vec![2; 20]), DAY).unwrap();
    log.advance(1, 0x0700, 0x0800);
    // An entry has two numbers, a kind and the length of what follows.
    let bytes = (2 * (18 + ROW_BYTES) + 30).to_be_bytes();
    let number = |value: u64| value.to_be_bytes();
    known(
        &log,
        &[
            &[1],
            &number(1),
            &number(2),
            &number(3_000),
            &number(1),
            &[32],
            &number(1),
            &number(2_000),
            &number(3_000),
            &bytes,
            &[32],
            &number(2),
            &number(1),
            &number(0x0700),
            &number(0x0800),
            &[0],
        ],
    );
}

/// The row of a log with three segments, the current group and two earlier commits.
fn log_row(numbers: &[[u64; 4]; 7]) -> Vec<u8> {
    let mut row = vec![1];
    for (index, numbers) in numbers.iter().enumerate() {
        // The lengths of the three lists.
        match index {
            1 => row.extend([0x40, 3 * 32]),
            4 => row.push(32),
            5 => row.extend([0x40, 2 * 32]),
            _ => {}
        }
        row.extend(numbers.iter().flat_map(|number| number.to_be_bytes()));
    }
    row
}

#[test]
fn a_log_needs_numbers_that_fit_together() {
    let mut log = StoredLog::new(1_000, 7);
    for epoch in 1..=3 {
        let commit = Event::Commit(vec![1; 200]);
        log.append(epoch * DAY, commit, DAY).unwrap();
        log.advance(epoch, 8, 9);
    }
    let right = [
        // The epoch, the last entry, when it was accepted, the oldest row.
        [3, 3, 3 * DAY, 1],
        // The segments: the first entry, when it and the last one were accepted, the bytes.
        [1, DAY, DAY, 347],
        [2, 2 * DAY, 2 * DAY, 347],
        [3, 3 * DAY, 3 * DAY, 347],
        // The current group and the earlier ones: the commit, the epoch, both lengths.
        [3, 3, 8, 9],
        [1, 1, 8, 9],
        [2, 2, 8, 9],
    ];
    assert_eq!(log.encode().unwrap(), log_row(&right));
    let too_much = (1 << 50) + 1;
    for (row, column, value) in [
        (0, 0, 2),           // the current group belongs to an epoch that has not come yet
        (0, 1, 2),           // the last segment starts behind the last entry
        (0, 1, u64::MAX),    // no entry can follow
        (0, 2, 3 * DAY + 1), // the last entry is not the last one of the last segment
        (0, 3, 0),           // rows are numbered from 1
        (0, 3, 2),           // the row of an entry that can be read is deleted
        (1, 0, 2),           // two segments start with the same entry
        (1, 1, DAY + 1),     // a segment starts after its end
        (1, 2, 2 * DAY + 1), // a segment ends after the start of the next one
        (1, 3, too_much),
        (1, 3, ROW_BYTES - 1), // fewer bytes than its only row has
        (3, 0, 4),             // the last segment has no entries
        (4, 0, 4),             // a commit that has not come yet
        (4, 0, 2),             // the current group is not the newest one
        (4, 1, 2),
        (4, 2, too_much),
        (4, 3, too_much),
        (5, 0, 2), // the earlier ones are not in order
        (5, 1, 2),
    ] {
        let mut numbers = right;
        numbers[row][column] = value;
        let decoded = StoredLog::decode(&log_row(&numbers));
        assert_eq!(
            decoded,
            Err(EncodingError::Malformed),
            "{row}, {column}: {value}"
        );
    }

    // In a log without entries no other number says that these are too large.
    let empty = StoredLog::new(1_000, 7).encode().unwrap();
    for start in [1, 9, 17] {
        let mut row = empty.clone();
        row[start..start + 8].fill(0xFF);
        let decoded = StoredLog::decode(&row);
        assert_eq!(decoded, Err(EncodingError::Malformed), "{start}");
    }
}

#[test]
fn who_has_left_is_remembered_as_long_as_it_matters() {
    let before_next =
        |row: &StoredConversation| StoredConversation::new(direct(), account(1), Some(row)).before;
    let mut row = StoredConversation::new(direct(), account(1), None);
    row.before = accounts([4, 5]);
    row.present = accounts([1, 3, 4]);
    assert_eq!(row.accounts(), accounts([1, 2, 3, 4]));
    // The last one leaves without an entry.
    for (number, entry) in [(2, Some(7)), (3, Some(9)), (4, None)] {
        assert!(row.has(account(number)));
        row.leave(account(number), entry);
        assert!(!row.has(account(number)));
    }
    assert_eq!(row.left_at, 9);
    assert!(row.has(account(1)) && !row.has(account(5)));
    assert_eq!(row.accounts(), accounts([1]));
    assert_eq!(before_next(&row), accounts([1, 5]));

    // Now the first one is named, the second one is in the group, and nothing is there of the third.
    row.go_on(direct(), accounts([1, 3]), []);
    assert_eq!(row.left, accounts([2, 3]));
    row.go_on(direct(), accounts([1]), [account(2)]);
    assert_eq!(row.left, accounts([]));
    assert_eq!(row.accounts(), accounts([1, 2]));
    assert_eq!(before_next(&row), accounts([1, 2, 5]));

    let network = NetworkId::from_bytes([7; 32]);
    let next = ConversationPolicy::direct(network, principal(1), principal(6));
    row.go_on(next.clone(), accounts([1]), []);
    assert_eq!(row.policy, next);
    assert_eq!(row.accounts(), accounts([1, 6]));
}

#[test]
fn who_has_left_a_conversation_stays_away_from_the_next_one() {
    let mut old = StoredConversation::new(direct(), account(1), None);
    old.present = accounts([1, 3, 4]);
    for number in [1, 2, 3] {
        old.leave(account(number), Some(8));
    }
    // The creator comes back by itself.
    let new = StoredConversation::new(direct(), account(1), Some(&old));
    assert_eq!(new.left, accounts([2, 3]));
    assert_eq!(new.left_at, 0);
    assert_eq!(new.accounts(), accounts([1]));
    assert_eq!(new.before, accounts([4]));
}

#[test]
fn a_conversation_remembers_only_so_many_earlier_accounts() {
    let limit = u16::try_from(MAX_EARLIER_ACCOUNTS).unwrap();
    let mut row = StoredConversation::new(direct(), account(1), None);
    row.before = accounts(1_000..1_000 + limit);
    row.encode().unwrap();
    let next = StoredConversation::new(direct(), account(1), Some(&row)).before;
    assert_eq!(next.len(), MAX_EARLIER_ACCOUNTS);
    // Those that take part now come first.
    assert!(next.is_superset(&accounts([1, 2])));
    row.before.insert(account(1));
    assert_eq!(row.encode(), Err(EncodingError::Limit));
}

fn roll(dice: &mut Dice, sides: u64) -> u64 {
    u64::try_from(dice.roll(usize::try_from(sides).unwrap())).unwrap()
}

/// A log as a list of everything that it stands for.
#[derive(Clone, Default)]
struct Entries {
    /// Time and bytes of each entry.
    entries: BTreeMap<u64, (u64, u64)>,
    head: u64,
    /// The commits: the bytes of the group, those of the Welcome, and whether it is needed.
    commits: BTreeMap<u64, (u64, u64, bool)>,
}

impl Entries {
    fn trim(&mut self, first: u64) {
        self.entries.retain(|number, _| *number >= first);
        let current = self.commits.keys().last().copied();
        for (number, (_, _, is_needed)) in &mut self.commits {
            *is_needed &= *number >= first;
        }
        self.commits
            .retain(|number, (_, _, is_needed)| *is_needed || Some(*number) == current);
    }
}

/// Everything that is exact in both is equal. The bytes of the entries are an estimate that is
/// exact if all entries have the same length.
#[track_caller]
fn compare(log: &StoredLog, list: &Entries, is_exact: bool) {
    assert_eq!(StoredLog::decode(&log.encode().unwrap()).unwrap(), *log);
    let first = list.entries.keys().next().copied();
    assert_eq!(log.first(), first.unwrap_or(list.head + 1));
    assert_eq!(log.head(), list.head);
    assert_eq!(log.is_empty(), list.entries.is_empty());
    let commits: Vec<_> = list
        .commits
        .iter()
        .map(|(number, (group, welcome, is_needed))| {
            (*number, *group, if *is_needed { *welcome } else { 0 })
        })
        .collect();
    let epochs = log.epochs();
    let epochs: Vec<_> = epochs
        .map(|one| (one.sequence, one.group, one.welcome))
        .collect();
    assert_eq!(epochs, commits);
    let of_commits: u64 = commits
        .iter()
        .map(|(_, group, welcome)| {
            group + ROW_BYTES + if *welcome > 0 { welcome + ROW_BYTES } else { 0 }
        })
        .sum();
    let of_entries: u64 = list.entries.values().map(|(_, bytes)| bytes).sum();
    let counted = log.bytes() - CONVERSATION_BYTES - of_commits;
    if is_exact {
        // Each cut inside a segment rounds down.
        assert!(
            counted <= of_entries && of_entries - counted < 200,
            "{counted} {of_entries}"
        );
    }
    assert_eq!(counted == 0, of_entries == 0);
}

#[test]
fn a_log_counts_like_a_list() {
    for seed in 0..300 {
        let mut dice = Dice(seed);
        let is_exact = seed % 2 == 0;
        let retention = 32 * 1_000;
        let mut now = 5_000;
        let mut log = StoredLog::new(now, 500);
        let mut list = Entries::default();
        list.commits.insert(0, (500, 0, false));
        for _ in 0..200 {
            now += roll(&mut dice, 700);
            match roll(&mut dice, 12) {
                0..=6 => {
                    let length = if is_exact {
                        100
                    } else {
                        1 + roll(&mut dice, 500)
                    };
                    let event = Event::Message(vec![0; usize::try_from(length).unwrap()]);
                    let (entry, row) = log.append(now, event, retention).unwrap();
                    list.head += 1;
                    assert_eq!((entry.sequence, entry.accepted_at), (list.head, now));
                    assert_eq!(entry.encode().unwrap(), row);
                    list.entries.insert(list.head, (now, row_bytes(row.len())));
                }
                7 | 8 => {
                    let event = Event::Commit(vec![0; 100]);
                    let (_, row) = log.append(now, event, retention).unwrap();
                    list.head += 1;
                    let current = list.commits.keys().last().copied();
                    list.commits
                        .retain(|number, (_, _, needed)| *needed || Some(*number) != current);
                    list.entries.insert(list.head, (now, row_bytes(row.len())));
                    let epoch = log.epoch() + 1;
                    let (group, welcome) = (1 + roll(&mut dice, 5_000), roll(&mut dice, 3) * 100);
                    let size = |length| usize::try_from(length).unwrap();
                    log.advance(epoch, size(group), size(welcome));
                    list.commits
                        .insert(list.head, (group, welcome, welcome > 0));
                }
                9 => {
                    let first = log.first() + roll(&mut dice, log.head() + 2 - log.first());
                    log.trim(first);
                    list.trim(first);
                }
                10 => {
                    let commits: Vec<_> = list.commits.keys().copied().collect();
                    let gone =
                        commits[usize::try_from(roll(&mut dice, 8)).unwrap() % commits.len()];
                    let current = commits.last().copied();
                    log.forget_welcomes(|commit| {
                        commit != gone && list.commits.get(&commit).is_some_and(|one| one.2)
                    });
                    list.commits.get_mut(&gone).unwrap().2 = false;
                    if Some(gone) != current {
                        list.commits.remove(&gone);
                    }
                }
                _ => {
                    let limit = CONVERSATION_BYTES + roll(&mut dice, 20_000);
                    let before = log.first();
                    log.trim_to(limit);
                    assert!(log.bytes() <= limit || log.is_empty());
                    list.trim(log.first());
                    assert!(log.first() >= before);
                }
            }
            compare(&log, &list, is_exact);
        }
        // Without a group nothing can be added, but what a device needs stays.
        log.end();
        list.commits.retain(|_, (_, _, is_needed)| *is_needed);
        compare(&log, &list, is_exact);
        assert_eq!(log.group(), None);
        log.trim(u64::MAX);
        assert_eq!(log.bytes(), CONVERSATION_BYTES);
    }
}

#[test]
fn entries_go_when_they_are_too_old() {
    // A segment covers a 32nd of the retention time.
    let retention = 32_000;
    let mut log = StoredLog::new(0, 1);
    for second in 0..100 {
        let event = Event::Message(vec![0; 10]);
        log.append(second * 500, event, retention).unwrap();
    }
    // Later entries make no difference, also if they come long after the others.
    let event = Event::Message(vec![0; 10]);
    log.append(80_000, event, retention).unwrap();
    let is_kept = |number: u64, now: u64| log.first_after(now, retention) <= number;
    for number in 1..=100 {
        let accepted_at = (number - 1) * 500;
        assert!(is_kept(number, accepted_at + retention), "{number}");
        assert!(
            !is_kept(number, accepted_at + retention + 1_500 + 1),
            "{number}"
        );
    }
    // A clock that is set back deletes nothing.
    assert_eq!(log.first_after(0, retention), 1);
    assert_eq!(StoredLog::new(5, 1).first_after(u64::MAX, retention), 1);
}

#[test]
fn time_never_goes_back_in_a_log() {
    let mut log = StoredLog::new(5_000, 1);
    let mut append = |now| {
        let entry = log.append(now, Event::Message(vec![0; 10]), DAY).unwrap();
        entry.0.accepted_at
    };
    assert_eq!(
        [4_000, 6_000, 5_000].map(&mut append),
        [5_000, 6_000, 6_000]
    );
}

#[test]
fn a_log_that_is_too_long_loses_only_what_it_has_to() {
    let mut log = StoredLog::new(0, 1);
    let before = log.bytes();
    for _ in 0..100 {
        log.append(0, Event::Message(vec![0; 10]), DAY).unwrap();
    }
    let entry = (log.bytes() - before) / 100;
    for excess in [1, entry - 1, entry + 1, 50 * entry - 1, 100 * entry - 1] {
        let mut log = log.clone();
        log.trim_to(log.bytes() - excess);
        assert_eq!(log.first() - 1, excess.div_ceil(entry), "{excess}");
    }

    // Here nearly everything is the Welcome of the first commit. It goes with the commit alone.
    let mut log = StoredLog::new(0, 1);
    log.append(0, Event::Commit(vec![0; 10]), DAY).unwrap();
    log.advance(1, 1, 100_000);
    for _ in 0..100 {
        log.append(0, Event::Message(vec![0; 10]), DAY).unwrap();
    }
    log.trim_to(log.bytes() - 50_000);
    assert_eq!(log.first(), 2);
}

#[test]
fn a_log_row_stays_short() {
    let retention = 365 * DAY;
    let mut log = StoredLog::new(0, 1);
    for hour in 0..2 * 365 * 24 {
        let now = hour * DAY / 24;
        log.append(now, Event::Message(vec![0; 10]), retention)
            .unwrap();
        log.trim(log.first_after(now, retention));
        assert!(log.encode().unwrap().len() < 1_200);
    }
}
