#![forbid(unsafe_code)]
#![no_main]

//! Objects in the lines of `CONV`. The first byte selects who receives and how much memory there
//! is. The rest is an object to cut into lines, and also the lines that somebody sends.

use agenc_relay_conversations::framing::{Incoming, Kind, Line, Outgoing};
use agenc_relay_conversations::limits::MAX_LINK_OBJECT_BYTES;
use libfuzzer_sys::fuzz_target;

/// What a relay or a client, the coordinator and an edge accept.
const RECEIVERS: [&[Kind]; 3] = [
    &[Kind::Client],
    &[Kind::Call],
    &[Kind::Return, Kind::Notify],
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let selector = usize::from(selector);
    let kinds = RECEIVERS[selector % RECEIVERS.len()];
    if let Ok(lines) = std::str::from_utf8(input) {
        check_lines(kinds, lines, selector / RECEIVERS.len());
    }
    for kind in kinds {
        check_round_trip(kinds, *kind, input);
    }
});

/// Whatever arrives, an object has the length that its lines announce, and its memory was granted.
/// Or it has no bytes, because the one time that memory was refused was for it. Before that it is
/// granted `grants` times.
fn check_lines(kinds: &'static [Kind], lines: &str, mut grants: usize) {
    let mut incoming = Incoming::new(kinds);
    let mut granted = 0;
    let mut is_lost = false;
    for text in lines.split('\n') {
        let Ok(line) = Line::parse(text) else {
            return;
        };
        let reserve = |bytes| {
            granted += bytes;
            is_lost = grants == 0;
            grants = grants.checked_sub(1).unwrap_or(usize::MAX);
            !is_lost
        };
        match incoming.push(&line, MAX_LINK_OBJECT_BYTES, reserve) {
            Ok(Some(object)) => {
                assert!(kinds.contains(&object.kind));
                let length = object.bytes.map(|bytes| bytes.len());
                assert_eq!(length, (!is_lost).then_some(granted));
                assert!(!incoming.is_unfinished());
                (granted, is_lost) = (0, false);
            }
            Ok(None) => assert!(incoming.is_unfinished()),
            Err(_) => return,
        }
    }
}

fn check_round_trip(kinds: &'static [Kind], kind: Kind, object: &[u8]) {
    let id = u32::from(kind != Kind::Notify);
    let Ok(outgoing) = Outgoing::new(kind, id, object.into()) else {
        assert!(object.is_empty());
        return;
    };
    let mut incoming = Incoming::new(kinds);
    let mut received = None;
    for text in outgoing {
        assert!(received.is_none());
        let line = Line::parse(&text).expect("a line that was cut");
        received = incoming
            .push(&line, object.len(), |_| true)
            .expect("the next line");
    }
    let received = received.expect("the last line");
    assert_eq!((received.kind, received.id), (kind, id));
    assert_eq!(received.bytes.as_deref(), Some(object));
}
