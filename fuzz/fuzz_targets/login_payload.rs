#![forbid(unsafe_code)]
#![no_main]

//! Binary messages in the parameters of `AUTHENTICATE`. The first byte says how long a message may
//! be. The rest is a message to cut, and also the parameters of a client, one to a line.

use agenc_relay_client_wire::{PAYLOAD_CHUNK_CHARACTERS, PayloadJoiner, split_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    check_round_trip(input);
    if let Ok(parameters) = std::str::from_utf8(input) {
        check_parameters(parameters, usize::from(selector) * 100);
    }
});

fn check_round_trip(message: &[u8]) {
    let chunks = split_payload(message);
    let mut joiner = PayloadJoiner::new(message.len());
    let last = chunks.len() - 1;
    for (index, chunk) in chunks.iter().enumerate() {
        assert!((1..=PAYLOAD_CHUNK_CHARACTERS).contains(&chunk.len()));
        let joined = joiner.push(chunk).expect("a chunk of a message is refused");
        assert_eq!(joined.is_some(), index == last);
        assert!(joined.is_none_or(|joined| *joined == message));
    }
}

fn check_parameters(parameters: &str, limit: usize) {
    let mut joiner = PayloadJoiner::new(limit);
    for parameter in parameters.split('\n') {
        match joiner.push(parameter) {
            Ok(Some(message)) => assert!(message.len() <= limit),
            Ok(None) => {}
            Err(_) => return,
        }
    }
}
