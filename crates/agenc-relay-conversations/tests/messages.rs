#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The content of messages, their length on the wire, and the running hash over them.

mod common;

use std::collections::BTreeSet;

use agenc_relay_conversations::client::{Error, Message};
use agenc_relay_conversations::message::{
    Comparison, Content, ContentKind, History, Seen, message_hash, message_id,
};
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::service::{Event, Request};
use agenc_relay_conversations::{Encoded as _, EncodingError};
use common::{
    NOW, Phone, Read, Relay, Rosters, assert_talk, channel, direct, person, policy, vector,
};
use tls_codec::Serialize as _;

/// `Hash("message", "message")`. This number and the heads come from an independent calculation.
const HASH: [u8; 32] = [
    0xD5, 0xAE, 0x97, 0xDC, 0x41, 0x21, 0xD9, 0x37, 0xB0, 0xAC, 0xAB, 0x74, 0x10, 0xCA, 0x5B, 0x5E,
    0x49, 0x0A, 0xD5, 0xA7, 0x5A, 0x20, 0xFF, 0xF1, 0x6B, 0x3A, 0x30, 0x0E, 0x27, 0x8E, 0x64, 0x23,
];
/// The head of the epoch with the authenticator "authenticator" after 0, 1 and 2 such messages.
const HEADS: [[u8; 32]; 3] = [
    [
        0x97, 0x1B, 0xF6, 0x5B, 0x56, 0x14, 0x14, 0xDC, 0x53, 0x03, 0x9C, 0x63, 0x5D, 0x9C, 0x18,
        0x0A, 0xA9, 0x28, 0xFC, 0x66, 0xCA, 0xA4, 0x1E, 0xBF, 0x0D, 0x33, 0xF2, 0x8E, 0x82, 0xAD,
        0xB6, 0x04,
    ],
    [
        0x72, 0xFF, 0xC2, 0x5F, 0xEE, 0x31, 0x24, 0xCD, 0xAF, 0xEF, 0xAA, 0xAE, 0xE3, 0x8E, 0xE6,
        0x75, 0x82, 0x05, 0x6E, 0xCB, 0x87, 0x17, 0x11, 0xFB, 0x0E, 0x17, 0xE2, 0x0E, 0x9B, 0x20,
        0xAB, 0xDA,
    ],
    [
        0x95, 0x43, 0x7D, 0x09, 0x76, 0x6B, 0x17, 0xED, 0x57, 0x8F, 0x9D, 0x3A, 0x1E, 0x89, 0x39,
        0xE3, 0xCA, 0x4B, 0xF6, 0xFC, 0x7A, 0x69, 0x79, 0x8E, 0x71, 0xD4, 0x9E, 0x6E, 0x99, 0x39,
        0x23, 0x31,
    ],
];

#[test]
fn a_message_has_a_name() {
    assert_eq!(message_hash(b"message"), HASH);
    assert_eq!(message_id(&HASH).as_bytes(), &HASH[..16]);
}

#[test]
fn the_running_hash() {
    let mut history = History::new(b"authenticator");
    for (count, head) in (0..).zip(HEADS) {
        assert_eq!(history.newest(), Seen { count, head });
        history.push(&HASH);
    }
}

/// A history of so many messages, and what the device stored after each of them.
fn history(count: u32) -> (History, Vec<Seen>) {
    let mut history = History::new(b"authenticator");
    let mut stored = vec![history.newest()];
    for number in 0..count {
        history.push(&message_hash(&number.to_be_bytes()));
        stored.push(history.newest());
    }
    (history, stored)
}

#[test]
fn a_sender_is_compared_with_the_own_history() {
    let (own, stored) = history(3_000);
    let other_epoch = History::new(b"another epoch").newest();
    for (number, seen) in stored.iter().enumerate() {
        let behind = 3_000 - number;
        let wrong = Seen {
            head: other_epoch.head,
            ..*seen
        };
        let expected = if behind < 1_024 {
            (Comparison::Same, Comparison::Different)
        } else {
            (Comparison::Unknown, Comparison::Unknown)
        };
        assert_eq!((own.compare(seen), own.compare(&wrong)), expected);
    }
    // Nobody has seen more than what stands before the message.
    let mut ahead = own.clone();
    ahead.push(&HASH);
    assert_eq!(own.compare(&ahead.newest()), Comparison::Different);
    let far_ahead = Seen {
        count: u32::MAX,
        ..own.newest()
    };
    assert_eq!(own.compare(&far_ahead), Comparison::Different);
    // The same messages in another order.
    let [mut one, mut other] = [History::new(b"a"), History::new(b"a")];
    let hashes = [message_hash(b"1"), message_hash(b"2")];
    for (one_hash, other_hash) in hashes.iter().zip(hashes.iter().rev()) {
        one.push(one_hash);
        other.push(other_hash);
    }
    assert_eq!(one.compare(&other.newest()), Comparison::Different);
}

#[test]
fn a_stored_history_continues() {
    for count in [0, 1, 2, 1_022, 1_023, 1_024, 1_025, 3_000] {
        let (own, stored) = history(count);
        let restored = History::restore(stored.iter().copied()).unwrap();
        assert_eq!(restored, own);
        // The last 1,024 heads are enough.
        let enough = stored.len().saturating_sub(1_024);
        let restored = History::restore(stored[enough..].iter().copied()).unwrap();
        assert_eq!(restored, own);
    }
    let (_, stored) = history(4);
    assert_eq!(History::restore([]), None);
    let gap = [stored[0], stored[2]];
    let twice = [stored[1], stored[1]];
    let backwards = [stored[2], stored[1]];
    for wrong in [gap, twice, backwards] {
        assert_eq!(History::restore(wrong), None);
    }
    let last = Seen {
        count: u32::MAX,
        ..stored[0]
    };
    assert_eq!(History::restore([last, stored[0]]), None);
}

/// Two people with one device each, in a conversation.
fn two() -> (Relay, Phone, Phone) {
    let rosters = Rosters::default();
    let mut ann = Phone::new(person(1), &rosters);
    let mut bob = Phone::new(person(2), &rosters);
    let mut relay = ann.create(&direct(1, 2), &rosters);
    ann.add(&mut relay, &mut [&mut bob]);
    (relay, ann, bob)
}

/// Encrypts any bytes.
fn encrypt(phone: &mut Phone, plaintext: &[u8]) -> Vec<u8> {
    let (client, group) = phone.both();
    group
        .create_message(client.provider, client.signer, plaintext)
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
}

#[test]
fn what_a_message_says() {
    let (_, mut ann, mut bob) = two();
    for (kind, body) in [
        (ContentKind::Text, "hello"),
        (ContentKind::Action, "waves"),
        (ContentKind::Text, "zwei\nZeilen \u{202e}\u{1f980}"),
    ] {
        let content = Content::new(NOW, bob.history.newest(), kind, body.into());
        let (client, group) = bob.both();
        let sent = client.send(group, &content).unwrap();
        let (client, group) = ann.both();
        let read = client.read_message(group, &sent.message).unwrap();
        let expected = Message::From {
            device: bob.device,
            content: Some(content),
        };
        assert_eq!(read, expected);
    }
}

/// The message counts for the running hash like any other.
#[test]
fn a_message_that_this_program_cannot_display() {
    let (mut relay, mut ann, mut bob) = two();
    let content = |version: u8, kind: u8, body: &[u8]| {
        let head = bob.history.newest().head;
        [&[version][..], &[0; 12], &head, &[kind], &vector(body)].concat()
    };
    let good = content(1, 1, b"hello");
    let others = [
        content(1, 3, b"a photo"),
        content(2, 1, b"another version"),
        content(1, 1, b"\xFF"),
        content(1, 1, b""),
        content(1, 1, &[b'x'; 16_385]),
        [good.as_slice(), &[0]].concat(),
        Vec::new(),
    ];
    for (plaintext, is_text) in [(good, true)]
        .into_iter()
        .chain(others.into_iter().map(|other| (other, false)))
    {
        let message = encrypt(&mut bob, &plaintext);
        let (client, group) = ann.both();
        let read = client.read_message(group, &message).unwrap();
        let Message::From { device, content } = read else {
            panic!("{read:?}");
        };
        assert_eq!((device, content.is_some()), (bob.device, is_text));
        ann.history.push(&message_hash(&message));
        bob.history.push(&message_hash(&message));
    }
    assert_talk(&mut relay, &mut [&mut ann, &mut bob]);
}

#[test]
fn a_text_has_1_to_16384_bytes() {
    let (_, mut ann, mut bob) = two();
    let mut send = |length: usize| {
        let seen = bob.history.newest();
        let content = Content::new(NOW, seen, ContentKind::Text, "x".repeat(length));
        let (client, group) = bob.both();
        client.send(group, &content)
    };
    assert_eq!(
        send(0).unwrap_err(),
        Error::Encoding(EncodingError::Malformed)
    );
    assert_eq!(
        send(16_385).unwrap_err(),
        Error::Encoding(EncodingError::Limit)
    );
    let longest = send(16_384).unwrap();
    println!("the longest message has {} bytes", longest.message.len());
    // The relay takes it.
    Request::from(longest.clone()).encode().unwrap();
    let read = ann.read(&Event::Message(longest.message)).unwrap();
    assert!(matches!(read, Read::Text(_, text, _) if text.len() == 16_384));
}

/// The relay sees the length of a message only up to 256 bytes. This holds for the creator of a
/// group and for those who enter it.
#[test]
fn messages_are_padded() {
    let (_, ann, bob) = two();
    for mut phone in [ann, bob] {
        let lengths: Vec<usize> = (1..=1_024)
            .map(|length| {
                let text = "x".repeat(length);
                phone.encrypt(&text).message.len()
            })
            .collect();
        let different: BTreeSet<usize> = lengths.iter().copied().collect();
        println!("{different:?}");
        let steps: Vec<usize> = different.into_iter().collect();
        assert!(steps.windows(2).all(|pair| pair[1] - pair[0] == 256));
        assert_eq!(steps.len(), 5);
        assert!(lengths.is_sorted());
    }
}

/// The text of a message stays out of what programs print.
#[test]
fn a_text_is_not_printed() {
    let seen = History::new(b"").newest();
    let content = Content::new(NOW, seen, ContentKind::Text, "a secret".into());
    assert_eq!(format!("{content:?}"), "Content { kind: Text, .. }");
}

/// A sender that fell behind by more than what others remember is not suspicious.
#[test]
fn a_sender_that_is_far_behind() {
    let rosters = Rosters::default();
    let mut ann = Phone::new(person(1), &rosters);
    let mut bob = Phone::new(person(2), &rosters);
    let mut cat = Phone::new(person(3), &rosters);
    let people = [person(1), person(2), person(3)];
    let rules = policy(channel(&people, JoinRule::Invited));
    let mut relay = ann.create(&rules, &rosters);
    ann.add(&mut relay, &mut [&mut bob, &mut cat]);

    // Cat is offline while Ann writes 1,023 messages, and then one more.
    let early = [cat.encrypt("first"), cat.encrypt("second")];
    for (number, message) in (0..).zip(early) {
        let count = if number == 0 { 1_023 } else { 1 };
        for _ in 0..count {
            ann.say(&mut relay, "x");
        }
        relay.send(&cat.device, &message).unwrap();
        let Some(Read::Text(_, _, comparison)) = bob.sync(&relay).pop() else {
            panic!("not a text");
        };
        let expected = if number == 0 {
            Comparison::Same
        } else {
            Comparison::Unknown
        };
        assert_eq!(comparison, expected);
    }
}

/// MLS numbers the messages of a device, so those that never reach the log leave a gap.
#[test]
fn a_device_skips_up_to_1000_lost_messages() {
    let (mut relay, mut ann, mut bob) = two();
    for _ in 0..1_000 {
        ann.encrypt("lost");
    }
    ann.say(&mut relay, "here I am");
    assert_eq!(bob.hear(&relay), ["here I am"]);

    // One more, and nobody can decrypt what she says until the epoch ends.
    for _ in 0..1_001 {
        ann.encrypt("lost");
    }
    for _ in 0..2 {
        ann.say(&mut relay, "does anybody hear me?");
        assert!(matches!(bob.sync(&relay)[..], [Read::Unreadable(_)]));
    }
    ann.refresh(&mut relay);
    assert_talk(&mut relay, &mut [&mut ann, &mut bob]);
}
