#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Objects in lines, their numbers, and large objects in parts.

mod common;

use std::sync::Arc;

use agenc_relay_conversations::EncodingError;
use agenc_relay_conversations::framing::{
    FramingError, Incoming, Kind, Line, Outgoing, Received, RequestNumbers,
};
use agenc_relay_conversations::limits::{
    MAX_DOWNLOAD_BYTES, MAX_LINK_OBJECT_BYTES, MAX_OBJECT_BYTES,
};
use agenc_relay_conversations::service::{DownloadPart, PartJoiner};
use common::Dice;

const LINE: usize = 6_144;
const PART: usize = 262_144;

fn object(length: usize) -> Arc<[u8]> {
    let mut dice = Dice(length as u64);
    (0..length).map(|_| dice.roll(256) as u8).collect()
}

fn lines(kind: Kind, id: u32, object: &Arc<[u8]>) -> Vec<String> {
    Outgoing::new(kind, id, Arc::clone(object))
        .unwrap()
        .collect()
}

/// Takes one line in a connection of a client, with memory for everything.
fn push(incoming: &mut Incoming, line: &str) -> Result<Option<Received>, FramingError> {
    incoming.push(&Line::parse(line)?, MAX_OBJECT_BYTES, |_| true)
}

#[test]
fn the_lines_are_those_of_the_specification() {
    let small: Arc<[u8]> = b"\xFB\xFF\xFE!".as_slice().into();
    for (kind, id, expected) in [
        (Kind::Client, 1, "1 4 0 :-__-IQ"),
        (Kind::Client, 0, "0 4 0 :-__-IQ"),
        (Kind::Call, 4_294_967_295, "CALL 4294967295 4 0 :-__-IQ"),
        (Kind::Return, 7, "RETURN 7 4 0 :-__-IQ"),
        (Kind::Notify, 0, "NOTIFY 0 4 0 :-__-IQ"),
    ] {
        assert_eq!(lines(kind, id, &small), [expected]);
        let line = Line::parse(expected).unwrap();
        assert_eq!((line.kind(), line.id()), (kind, id));
    }
    // 6,144 bytes are 8,192 characters.
    let long: Arc<[u8]> = vec![0; LINE + 1].into();
    let start = format!("1 6145 0 :{}", "A".repeat(8_192));
    assert_eq!(
        lines(Kind::Client, 1, &long),
        [start.as_str(), "1 6145 6144 :AA"]
    );
}

#[test]
fn an_object_knows_how_many_lines_are_left() {
    for (length, count) in [(1, 1), (LINE, 1), (LINE + 1, 2), (MAX_OBJECT_BYTES, 107)] {
        let mut outgoing = Outgoing::new(Kind::Client, 1, object(length)).unwrap();
        for left in (0..count).rev() {
            assert_eq!(outgoing.len(), left + 1);
            assert!(outgoing.next().is_some());
        }
        assert_eq!(outgoing.len(), 0);
        assert!(outgoing.next().is_none());
    }
}

#[test]
fn an_object_comes_back() {
    const KINDS: &[Kind] = &[Kind::Client, Kind::Call, Kind::Return, Kind::Notify];
    let mut incoming = Incoming::new(KINDS);
    for (kind, id, length) in [
        (Kind::Client, 1, 1),
        (Kind::Client, 2, LINE - 1),
        (Kind::Client, 3, LINE),
        (Kind::Client, 4, LINE + 1),
        (Kind::Client, 0, 2 * LINE),
        (Kind::Client, 5, MAX_OBJECT_BYTES),
        (Kind::Call, 9, MAX_LINK_OBJECT_BYTES),
        (Kind::Return, 9, 100_000),
        (Kind::Notify, 0, 65_536),
    ] {
        let object = object(length);
        let lines = lines(kind, id, &object);
        assert_eq!(lines.len(), length.div_ceil(LINE));
        let mut granted = Vec::new();
        let mut received = None;
        for line in &lines {
            assert!(received.is_none());
            assert!(line.len() < 8_250);
            let reserve = |more| {
                granted.push(more);
                true
            };
            received = incoming
                .push(&Line::parse(line).unwrap(), usize::MAX, reserve)
                .unwrap();
            assert_eq!(incoming.is_unfinished(), received.is_none());
        }
        let received = received.expect("the object is complete");
        assert_eq!((received.kind, received.id), (kind, id));
        assert!(received.bytes.as_deref() == Some(&*object));
        // The memory was asked for step by step, and never more than the object needs.
        assert_eq!(granted.iter().sum::<usize>(), length);
        assert!(granted.iter().all(|more| *more <= 65_536));
        assert_eq!(granted.len(), length.div_ceil(65_536));
    }
}

/// A line that the IRC parser has taken apart already.
#[test]
fn the_parameters_of_a_parsed_line() {
    let mut incoming = Incoming::new(&[Kind::Client, Kind::Call]);
    let mut push = |parameters: &[&str], trailing: Option<&str>| {
        let line = Line::from_parameters(parameters, trailing)?;
        incoming.push(&line, MAX_LINK_OBJECT_BYTES, |_| true)
    };
    let received = push(&["1", "4", "0"], Some("-__-IQ")).unwrap().unwrap();
    assert_eq!(received.bytes.as_deref(), Some(&b"\xFB\xFF\xFE!"[..]));
    let received = push(&["CALL", "3", "4", "0"], Some("-__-IQ"));
    assert_eq!(received.unwrap().unwrap().kind, Kind::Call);
    for (parameters, trailing) in [
        (&["1", "4", "0"][..], None),
        (&["1", "4", "0", "-__-IQ"], None),
        (&["1", "4"], Some("-__-IQ")),
        (&["1", "4", "0", "0"], Some("-__-IQ")),
        (&["CALL", "CALL", "1", "4", "0"], Some("-__-IQ")),
        (&[], Some("-__-IQ")),
    ] {
        assert_eq!(push(parameters, trailing), Err(FramingError::Malformed));
    }
}

#[test]
fn a_line_has_exactly_one_form() {
    for line in [
        "",
        ":",
        " :",
        "1 4 0",
        "1 4 0:-__-IQ",
        "1 4 0 -__-IQ",
        "1 4 :-__-IQ",
        "1 4 0 0 :-__-IQ",
        "1  4 0 :-__-IQ",
        " 1 4 0 :-__-IQ",
        "1 4 0  :-__-IQ",
        // Numbers with zeros, signs or other digits, and those that are too large.
        "01 4 0 :-__-IQ",
        "1 04 0 :-__-IQ",
        "1 4 00 :-__-IQ",
        "+1 4 0 :-__-IQ",
        "-1 4 0 :-__-IQ",
        "1 0x4 0 :-__-IQ",
        "\u{661} 4 0 :-__-IQ",
        "4294967296 4 0 :-__-IQ",
        "1 4294967296 0 :-__-IQ",
        // Words that are none.
        "call 1 4 0 :-__-IQ",
        "SEND 1 4 0 :-__-IQ",
        "CALL1 4 0 :-__-IQ",
        // Data that is not unpadded base64url of 4 bytes.
        "1 4 0 :",
        "1 4 0 :-__-IQ==",
        "1 4 0 :+//+IQ",
        "1 4 0 :-__-IR",
        "1 4 0 :-__-I",
        "1 4 0 :-__-",
        "1 4 0 :-__-IQAA",
        "1 4 0 : -__-IQ",
        "1 4 0 :-__-IQ ",
        "1 4 0 :-__-\u{e4}Q",
    ] {
        let mut incoming = Incoming::new(&[Kind::Client]);
        assert_eq!(
            push(&mut incoming, line),
            Err(FramingError::Malformed),
            "{line:?}"
        );
    }
    // A line that is not the last one carries 6,144 bytes, no more and no fewer.
    for length in [LINE - 1, LINE + 1, 2 * LINE] {
        let data = "A".repeat((length * 4).div_ceil(3));
        let mut incoming = Incoming::new(&[Kind::Client]);
        let line = format!("1 20000 0 :{data}");
        assert_eq!(push(&mut incoming, &line), Err(FramingError::Malformed));
    }
}

#[test]
fn the_lines_have_to_be_in_order() {
    let first = object(3 * LINE);
    let second = object(3 * LINE + 1);
    let one = lines(Kind::Client, 1, &first);
    let two = lines(Kind::Client, 2, &first);
    let other_total = lines(Kind::Client, 1, &second);
    let link = lines(Kind::Call, 1, &first);
    for wrong in [
        // The end of an object without its start, a gap, a line twice.
        vec![&one[1]],
        vec![&one[0], &one[2]],
        vec![&one[0], &one[0]],
        vec![&one[0], &one[1], &one[1]],
        // Two objects mixed.
        vec![&one[0], &two[0]],
        vec![&one[0], &two[1]],
        vec![&one[0], &other_total[1]],
        // An object of the link on the connection of a client.
        vec![&link[0]],
        vec![&one[0], &link[1]],
    ] {
        let mut incoming = Incoming::new(&[Kind::Client]);
        let (last, before) = wrong.split_last().unwrap();
        for line in before {
            assert_eq!(push(&mut incoming, line), Ok(None));
        }
        assert_eq!(push(&mut incoming, last), Err(FramingError::Order));
    }

    // Each kind has its numbers.
    const LINK: &[Kind] = &[Kind::Call, Kind::Return, Kind::Notify];
    let small = object(1);
    for (kind, id) in [(Kind::Call, 0), (Kind::Return, 0), (Kind::Notify, 1)] {
        let refused = Outgoing::new(kind, id, Arc::clone(&small)).err();
        assert_eq!(refused, Some(FramingError::Order));
    }
    for line in ["CALL 0 1 0 :AA", "RETURN 0 1 0 :AA", "NOTIFY 1 1 0 :AA"] {
        let mut incoming = Incoming::new(LINK);
        assert_eq!(push(&mut incoming, line), Err(FramingError::Order));
    }
    // A call and an answer with the same number and length are two objects.
    let mut incoming = Incoming::new(LINK);
    assert_eq!(push(&mut incoming, &link[0]), Ok(None));
    let answer = lines(Kind::Return, 1, &first);
    assert_eq!(push(&mut incoming, &answer[1]), Err(FramingError::Order));
    // An edge does not take calls.
    let mut incoming = Incoming::new(&[Kind::Return, Kind::Notify]);
    assert_eq!(
        push(&mut incoming, "CALL 1 1 0 :AA"),
        Err(FramingError::Order)
    );
    assert_eq!(push(&mut incoming, "1 1 0 :AA"), Err(FramingError::Order));
}

#[test]
fn the_length_of_an_object_is_limited() {
    const KINDS: &[Kind] = &[Kind::Client, Kind::Call, Kind::Return, Kind::Notify];
    let empty: Arc<[u8]> = Vec::new().into();
    for (kind, start, most) in [
        (Kind::Client, "1", MAX_OBJECT_BYTES),
        (Kind::Call, "CALL 1", MAX_LINK_OBJECT_BYTES),
        (Kind::Return, "RETURN 1", MAX_OBJECT_BYTES),
        (Kind::Notify, "NOTIFY 0", MAX_LINK_OBJECT_BYTES),
    ] {
        let id = u32::from(kind != Kind::Notify);
        let new = |object: &Arc<[u8]>| Outgoing::new(kind, id, Arc::clone(object)).err();
        assert_eq!(new(&empty), Some(FramingError::Limit));
        assert_eq!(new(&vec![0; most].into()), None);
        assert_eq!(new(&vec![0; most + 1].into()), Some(FramingError::Limit));
        // The other side refuses it with the first line.
        let data = "A".repeat(8_192);
        for (total, limit, expected) in [
            (most, usize::MAX, Ok(None)),
            (most + 1, usize::MAX, Err(FramingError::Limit)),
            // The caller may permit less, for a session without a device for example.
            (20_000, 20_000, Ok(None)),
            (20_001, 20_000, Err(FramingError::Limit)),
        ] {
            let line = format!("{start} {total} 0 :{data}");
            let line = Line::parse(&line).unwrap();
            assert_eq!(Incoming::new(KINDS).push(&line, limit, |_| true), expected);
        }
    }
    let mut incoming = Incoming::new(&[Kind::Client]);
    assert_eq!(push(&mut incoming, "1 0 0 :"), Err(FramingError::Limit));
}

/// The lines of an object without memory pass by, and the one after it arrives.
#[test]
fn an_object_without_memory_has_no_bytes_at_its_end() {
    let long = lines(Kind::Client, 1, &object(200_000));
    // The lines 0, 10, 21 and 32 need more memory than there is.
    for refused_at in [0, 10, 21, 32] {
        let mut incoming = Incoming::new(&[Kind::Client]);
        let mut asked = Vec::new();
        for (number, line) in long.iter().enumerate() {
            let line = Line::parse(line).unwrap();
            let result = incoming.push(&line, MAX_OBJECT_BYTES, |more| {
                asked.push((number, more));
                number != refused_at
            });
            let is_last = number == long.len() - 1;
            assert_eq!(incoming.is_unfinished(), !is_last);
            let lost = Received {
                kind: Kind::Client,
                id: 1,
                bytes: None,
            };
            assert_eq!(result, Ok(is_last.then_some(lost)));
        }
        // Nobody is asked again once it is given up.
        let growth = [(0, 65_536), (10, 65_536), (21, 65_536), (32, 3_392)];
        let until = growth.iter().position(|(line, _)| *line == refused_at);
        assert_eq!(asked, growth[..=until.unwrap()]);
        let next = push(&mut incoming, "2 1 0 :AA").unwrap().unwrap();
        assert_eq!((next.id, next.bytes), (2, Some(vec![0])));
    }

    // Broken lines are refused as ever.
    for (broken, expected) in [
        ("1 200000 0 :AA", FramingError::Order),
        ("2 200000 6144 :AA", FramingError::Order),
        ("1 200000 6144 :AA", FramingError::Malformed),
    ] {
        let mut incoming = Incoming::new(&[Kind::Client]);
        let first = Line::parse(&long[0]).unwrap();
        let begun = incoming.push(&first, MAX_OBJECT_BYTES, |_| false);
        assert_eq!(begun, Ok(None));
        assert_eq!(push(&mut incoming, broken), Err(expected));
    }
}

/// A relay takes whatever arrives.
#[test]
fn random_lines_are_no_problem() {
    let mut dice = Dice(5);
    let object = object(20_000);
    let mut finished = 0;
    for _ in 0..2_000 {
        let mut incoming = Incoming::new(&[Kind::Client]);
        for mut line in lines(Kind::Client, 1, &object) {
            if dice.roll(4) == 0 {
                let position = dice.roll(line.len().min(20));
                let character = b"0123456789 :-ACLN"[dice.roll(17)] as char;
                line.replace_range(position..=position, character.encode_utf8(&mut [0; 4]));
            }
            match push(&mut incoming, &line) {
                Ok(None) => {}
                Ok(Some(received)) => {
                    assert_eq!(received.bytes.unwrap().len(), object.len());
                    finished += 1;
                }
                Err(_) => break,
            }
        }
    }
    assert!((200..2_000).contains(&finished), "{finished}");
}

#[test]
fn requests_are_numbered() {
    let mut client = RequestNumbers::default();
    let mut relay = RequestNumbers::default();
    // Nothing is answered that was not asked.
    assert_eq!(relay.next_answer(), None);
    assert_eq!(client.check_answer(1), Err(FramingError::Order));
    for id in 1..=8 {
        assert_eq!(client.next_request(), Some(id));
        relay.check_request(id).unwrap();
    }
    // Eight are open.
    assert_eq!(client.next_request(), None);
    assert_eq!(relay.clone().check_request(9), Err(FramingError::Order));
    assert_eq!(relay.next_answer(), Some(1));
    client.check_answer(1).unwrap();
    assert_eq!(client.next_request(), Some(9));
    relay.check_request(9).unwrap();
    for id in 2..=9 {
        assert_eq!(relay.next_answer(), Some(id));
        client.check_answer(id).unwrap();
    }
    assert_eq!(relay.next_answer(), None);

    // Other numbers than the next one.
    for wrong in [0, 9, 11, u32::MAX] {
        assert_eq!(relay.clone().check_request(wrong), Err(FramingError::Order));
    }
    client.next_request();
    client.next_request();
    for wrong in [0, 9, 11] {
        assert_eq!(client.clone().check_answer(wrong), Err(FramingError::Order));
    }
    client.check_answer(10).unwrap();
}

#[test]
fn a_large_object_in_parts() {
    for length in [1, PART - 1, PART, PART + 1, 3 * PART, 700_000] {
        let object = object(length);
        let mut joiner = PartJoiner::default();
        let mut parts = 0;
        let (epoch, joined) = loop {
            assert_eq!(joiner.offset(), (parts * PART) as u64);
            let part = DownloadPart::cut(5, &object, joiner.offset());
            assert_eq!(part.total as usize, length);
            parts += 1;
            if let Some(joined) = joiner.push(part).unwrap() {
                break joined;
            }
        };
        assert_eq!((epoch, parts), (5, length.div_ceil(PART)));
        assert!(joined == *object);
        // The joiner is ready for the next object.
        assert_eq!(joiner.offset(), 0);
    }
}

/// Every offset has an answer. Otherwise a client would not learn that its object is gone.
#[test]
fn behind_the_end_of_an_object() {
    let length = PART + 1;
    let object = object(length);
    let part = |offset| DownloadPart::cut(5, &object, offset);
    let last = part(length as u64 - 1);
    assert_eq!(last.part, object[length - 1..]);
    for offset in [length as u64, length as u64 + 1, u64::MAX] {
        let nothing = DownloadPart {
            part: Vec::new(),
            ..last.clone()
        };
        assert_eq!(part(offset), nothing);
        // Nobody needs it as long as the object stays the same.
        let mut joiner = PartJoiner::default();
        assert_eq!(joiner.push(part(0)), Ok(None));
        assert_eq!(joiner.push(nothing), Err(EncodingError::Malformed));
    }
}

#[test]
fn a_download_starts_again_when_the_object_changes() {
    let old = object(700_000);
    // Another epoch, another length, or both. The client has read two parts, and the new object may
    // have only one of them, or end where the second one ends.
    for (new_epoch, length) in [
        (6, 700_000),
        (5, 700_001),
        (6, 600_000),
        (6, 2 * PART),
        (6, 400_000),
        (6, PART),
        (6, 1),
        (5, 1),
    ] {
        let new: Arc<[u8]> = object(length + 1)[1..].into();
        let mut joiner = PartJoiner::default();
        for _ in 0..2 {
            let part = DownloadPart::cut(5, &old, joiner.offset());
            assert_eq!(joiner.push(part), Ok(None));
        }
        let part = DownloadPart::cut(new_epoch, &new, joiner.offset());
        assert_eq!(joiner.push(part), Ok(None));
        assert_eq!(joiner.offset(), 0);
        let (epoch, joined) = loop {
            let part = DownloadPart::cut(new_epoch, &new, joiner.offset());
            if let Some(joined) = joiner.push(part).unwrap() {
                break joined;
            }
        };
        assert!(epoch == new_epoch && joined == *new);
    }
}

#[test]
fn a_wrong_part_is_refused() {
    let part = |total: usize, length: usize| DownloadPart {
        epoch: 5,
        total: total as u32,
        part: vec![1; length],
    };
    for (part, expected) in [
        (part(0, 0), EncodingError::Malformed),
        (part(10, 0), EncodingError::Malformed),
        (part(10, 9), EncodingError::Malformed),
        (part(10, 11), EncodingError::Malformed),
        (part(300_000, PART - 1), EncodingError::Malformed),
        (part(300_000, 300_000), EncodingError::Malformed),
        (part(MAX_DOWNLOAD_BYTES + 1, PART), EncodingError::Limit),
    ] {
        assert_eq!(PartJoiner::default().push(part), Err(expected));
    }
    assert_eq!(
        PartJoiner::default().push(part(MAX_DOWNLOAD_BYTES, PART)),
        Ok(None)
    );
    let mut joiner = PartJoiner::default();
    assert_eq!(joiner.push(part(300_000, PART)), Ok(None));
    assert_eq!(
        joiner.push(part(300_000, PART)),
        Err(EncodingError::Malformed)
    );
}
