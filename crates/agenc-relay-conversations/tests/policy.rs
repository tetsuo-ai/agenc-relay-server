#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The policy has exactly one encoding, and it says who is admitted.

mod common;

use agenc_relay_conversations::EncodingError;
use agenc_relay_conversations::identity::Principal;
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, JoinRule, Kind, Participant, PolicyError, PostingRule, Role,
    Visibility,
};
use agenc_relay_types::{AccountId, AccountRandomId, NetworkId};
use common::{NETWORK, account, channel, person, policy, renewed, vector};
use tls_codec::Serialize as _;

fn participant(number: u16, role: Role) -> Participant {
    let principal = Principal {
        account: account(number),
        root: [1; 32],
    };
    Participant { principal, role }
}

fn three() -> Channel {
    channel(&[person(1), person(2), person(3)], JoinRule::Invited)
}

/// A policy with exactly this content. The constructor would sort the lists.
fn unsorted(channel: Channel) -> ConversationPolicy {
    let mut policy = policy(three());
    policy.kind = Kind::Channel(channel);
    policy
}

/// The change leads to a policy that can be neither written nor read.
#[track_caller]
fn refused(change: impl FnOnce(&mut Channel), expected: PolicyError) {
    let mut channel = three();
    change(&mut channel);
    let policy = unsorted(channel);
    assert_eq!(policy.encode(), Err(expected));
    // A cheating member writes it without the validation.
    let bytes = policy.tls_serialize_detached().unwrap();
    assert_eq!(ConversationPolicy::decode(&bytes), Err(expected));
}

#[test]
fn the_bytes_are_those_of_the_specification() {
    let id = |byte| AccountRandomId::from_bytes([byte; 16]).to_account_id();
    let person = |byte, root| Principal {
        account: id(byte),
        root: [root; 32],
    };
    let (ann, bob) = (person(1, 0x81), person(2, 0x82));
    let direct = ConversationPolicy::direct(NETWORK, bob, ann);
    let expected = [
        &[1][..],
        &[7; 32],
        &[1],
        &[1; 16],
        &[0x81; 32],
        &[2; 16],
        &[0x82; 32],
    ]
    .concat();
    assert_eq!(direct.encode().unwrap(), expected);
    assert_eq!(ConversationPolicy::decode(&expected), Ok(direct));

    let channel = Channel {
        name: "#lab".into(),
        topic: "tests".into(),
        join: JoinRule::Open,
        posting: PostingRule::Admins,
        visibility: Visibility::Listed,
        // They get sorted.
        participants: vec![
            Participant {
                principal: bob,
                role: Role::Member,
            },
            Participant {
                principal: ann,
                role: Role::Admin,
            },
        ],
        banned: vec![id(6), id(5)],
    };
    let expected = [
        &[1][..],
        &[7; 32],
        &[2],
        b"\x04#lab\x05tests\x02\x02\x01",
        // Two participants with 49 bytes each.
        &[0x40, 98],
        &[1; 16],
        &[0x81; 32],
        &[2],
        &[2; 16],
        &[0x82; 32],
        &[1],
        &[32],
        &[5; 16],
        &[6; 16],
    ]
    .concat();
    let policy = policy(channel);
    assert_eq!(policy.encode().unwrap(), expected);
    assert_eq!(ConversationPolicy::decode(&expected), Ok(policy));
}

#[test]
fn every_other_encoding_is_refused() {
    let good = policy(three()).encode().unwrap();
    assert!(ConversationPolicy::decode(&good).is_ok());
    let malformed = Err(PolicyError::Encoding(EncodingError::Malformed));

    // Every byte that is missing and one that is too many.
    for length in 0..good.len() {
        assert_eq!(ConversationPolicy::decode(&good[..length]), malformed);
    }
    let longer = [good.as_slice(), &[0]].concat();
    assert_eq!(ConversationPolicy::decode(&longer), malformed);

    let with = |position: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[position] = value;
        ConversationPolicy::decode(&bytes)
    };
    let kind = 33;
    let settings = 34 + 5 + 6;
    let last_role = good.len() - 2;
    for (position, valid) in [
        (0, &[1][..]),
        (kind, &[2]),
        (settings, &[1, 2]),
        (settings + 1, &[1, 2]),
        (settings + 2, &[0, 1]),
        (last_role, &[1, 2]),
    ] {
        for value in 0..=u8::MAX {
            if valid.contains(&value) {
                assert!(with(position, value).is_ok());
            } else {
                assert_eq!(with(position, value), malformed, "{position}: {value}");
            }
        }
    }
    // The same name with its length in two bytes.
    let mut long = good.clone();
    long.splice(34..35, [0x40, 0x04]);
    assert_eq!(ConversationPolicy::decode(&long), malformed);
    // Bytes that are not UTF-8 in the topic.
    assert_eq!(with(34 + 5 + 1, 0xFF), malformed);
}

#[test]
fn the_order_and_the_names_hold() {
    use PolicyError::{Banned, Name, Participants};

    refused(|c| c.participants.swap(0, 1), Participants);
    refused(|c| c.participants[1] = c.participants[0], Participants);
    // One account twice with different roots.
    refused(
        |c| c.participants[1].principal.account = c.participants[0].principal.account,
        Participants,
    );
    refused(|c| c.participants.clear(), Participants);
    refused(|c| c.participants[0].role = Role::Member, Participants);
    refused(|c| c.banned = vec![account(2)], Banned);
    refused(|c| c.banned = vec![account(9), account(8)], Banned);
    refused(|c| c.banned = vec![account(9), account(9)], Banned);
    for name in [
        "", "#", "lab", "&lab", "#Lab", "#a b", "#a,b", "#\u{e4}", "##", "#a\u{7}",
    ] {
        refused(|c| c.name = name.into(), Name);
    }
    let direct = |one: Principal, other: Principal| {
        let policy = ConversationPolicy::direct(NETWORK, one, other);
        assert_eq!(policy.encode(), Err(PolicyError::Accounts));
        let bytes = policy.tls_serialize_detached().unwrap();
        assert_eq!(
            ConversationPolicy::decode(&bytes),
            Err(PolicyError::Accounts)
        );
    };
    direct(person(1), person(1));
    direct(person(1), renewed(1));
    let mut swapped = ConversationPolicy::direct(NETWORK, person(1), person(2));
    let Kind::Direct(people) = &mut swapped.kind else {
        panic!("not a direct conversation");
    };
    std::mem::swap(&mut people.low, &mut people.high);
    assert_eq!(swapped.encode(), Err(PolicyError::Accounts));
}

#[test]
fn the_limits_hold() {
    // A channel with lists and texts of these lengths, and its bytes put together by hand.
    let name = |length| format!("#{}", "x".repeat(length - 1));
    let value = |[name_length, topic, participants, banned]: [usize; 4]| {
        let mut channel = three();
        channel.name = name(name_length);
        channel.topic = "x".repeat(topic);
        channel.participants = (0..participants as u16)
            .map(|n| participant(n, Role::Admin))
            .collect();
        channel.banned = (1_000..).take(banned).map(account).collect();
        policy(channel)
    };
    let id = |n| *account(n).random().as_bytes();
    let bytes = |[name_length, topic, participants, banned]: [usize; 4]| {
        let participants =
            (0..participants as u16).flat_map(|n| [&id(n)[..], &[1; 32], &[2]].concat());
        let banned = (1_000..).take(banned).flat_map(id);
        [
            &[1][..],
            &[7; 32],
            &[2],
            &vector(name(name_length).as_bytes()),
            &vector(&b"x".repeat(topic)),
            &[1, 1, 0],
            &vector(&participants.collect::<Vec<u8>>()),
            &vector(&banned.collect::<Vec<u8>>()),
        ]
        .concat()
    };

    let longest = bytes([64, 390, 256, 256]);
    assert_eq!(longest.len(), 17_139);
    assert_eq!(value([64, 390, 256, 256]).encode().unwrap(), longest);
    assert_eq!(
        ConversationPolicy::decode(&longest),
        Ok(value([64, 390, 256, 256]))
    );
    let shortest = bytes([2, 0, 1, 0]);
    assert_eq!(value([2, 0, 1, 0]).encode().unwrap(), shortest);
    assert!(ConversationPolicy::decode(&shortest).is_ok());
    let limit = PolicyError::Encoding(EncodingError::Limit);
    for too_long in [
        [65, 390, 256, 256],
        [64, 391, 256, 256],
        [64, 390, 257, 256],
        [64, 390, 256, 257],
    ] {
        assert_eq!(value(too_long).encode(), Err(limit));
        assert_eq!(ConversationPolicy::decode(&bytes(too_long)), Err(limit));
    }
}

/// Texts are untrusted, and any UTF-8 is a topic.
#[test]
fn a_topic_is_any_text() {
    for topic in ["", "two\nlines", "\u{202e}\0", "\u{1f980}"] {
        let mut channel = three();
        channel.topic = topic.into();
        let bytes = policy(channel.clone()).encode().unwrap();
        let Kind::Channel(read) = ConversationPolicy::decode(&bytes).unwrap().kind else {
            panic!("not a channel");
        };
        assert_eq!(read, channel);
    }
}

#[test]
fn who_is_admitted() {
    let direct = ConversationPolicy::direct(NETWORK, person(1), person(2));
    assert!(direct.admits(&person(1)) && direct.admits(&person(2)));
    assert!(!direct.admits(&person(3)) && !direct.admits(&renewed(1)));
    assert!(!direct.is_admin(&person(1)));
    assert!(direct.may_post(&person(1)) && !direct.may_post(&person(3)));
    assert_eq!(direct.named(account(1)), Some(person(1)));
    assert_eq!(direct.named(account(3)), None);
    assert_eq!(direct.principals(), [person(1), person(2)]);

    let mut rules = three();
    let invited = policy(rules.clone());
    assert!((1..=3).all(|n| invited.admits(&person(n))));
    assert!(!invited.admits(&person(4)) && !invited.admits(&renewed(2)));
    assert!(invited.is_admin(&person(1)));
    assert!(!invited.is_admin(&renewed(1)) && !invited.is_admin(&person(2)));
    assert_eq!(invited.named(account(2)), Some(person(2)));
    assert_eq!(invited.principals(), [person(1), person(2), person(3)]);

    rules.join = JoinRule::Open;
    rules.banned = vec![account(5)];
    let open = policy(rules.clone());
    assert!(open.admits(&person(4)) && open.admits(&renewed(4)));
    assert!(!open.admits(&renewed(2)));
    assert!(!open.admits(&person(5)) && !open.admits(&renewed(5)));
    assert_eq!(open.named(account(4)), None);
    assert!(open.may_post(&person(4)) && !open.may_post(&person(5)));

    rules.posting = PostingRule::Admins;
    let quiet = policy(rules);
    assert!(quiet.may_post(&person(1)) && !quiet.may_post(&person(2)));
    assert!(!quiet.may_post(&renewed(1)));
}

#[test]
fn who_replaces_a_conversation_and_when() {
    // Which of the four people has the root key that the policy names.
    let goes_on = |policy: &ConversationPolicy, current: &[u16]| {
        let is_current = |principal: &Principal| current.iter().any(|n| person(*n) == *principal);
        policy.can_go_on(is_current)
    };
    let who = |policy: &ConversationPolicy| -> Vec<u16> {
        let numbers = 1..=4;
        numbers
            .filter(|n| policy.may_be_replaced_by(account(*n)))
            .collect()
    };

    let direct = ConversationPolicy::direct(NETWORK, person(1), person(2));
    assert_eq!(who(&direct), [1, 2]);
    assert!(goes_on(&direct, &[1, 2]));
    for current in [&[1][..], &[2], &[], &[3, 4]] {
        assert!(!goes_on(&direct, current));
    }

    let mut rules = three();
    rules.participants[1].role = Role::Admin;
    let channel = policy(rules);
    assert_eq!(who(&channel), [1, 2]);
    // One admin is enough, and nobody else counts.
    for current in [&[1, 2, 3][..], &[1], &[2]] {
        assert!(goes_on(&channel, current));
    }
    for current in [&[3][..], &[4], &[]] {
        assert!(!goes_on(&channel, current));
    }
}

#[test]
fn what_never_changes() {
    let old = policy(three());
    let changed = |change: fn(&mut Channel)| {
        let mut channel = three();
        change(&mut channel);
        old.may_become(&policy(channel))
    };
    assert!(changed(|c| c.topic = "new".into()));
    assert!(changed(|c| c.join = JoinRule::Open));
    assert!(changed(|c| c.posting = PostingRule::Admins));
    assert!(changed(|c| c.visibility = Visibility::Listed));
    assert!(changed(|c| c.participants.truncate(1)));
    assert!(!changed(|c| c.name = "#new".into()));
    let elsewhere = ConversationPolicy::channel(NetworkId::from_bytes([8; 32]), three());
    assert!(!old.may_become(&elsewhere));
    let direct = ConversationPolicy::direct(NETWORK, person(1), person(2));
    assert!(direct.may_become(&direct));
    assert!(!old.may_become(&direct) && !direct.may_become(&old));
    for other in [person(3), renewed(2)] {
        assert!(!direct.may_become(&ConversationPolicy::direct(NETWORK, person(1), other)));
    }
}

/// The accounts of a policy are compared by their random part, which is what the bytes contain.
#[test]
fn accounts_are_ordered_like_their_bytes() {
    let ids: Vec<AccountId> = (0..400).map(account).collect();
    assert!(ids.is_sorted_by_key(|id| *id.random().as_bytes()));
    assert!(ids.is_sorted());
}
