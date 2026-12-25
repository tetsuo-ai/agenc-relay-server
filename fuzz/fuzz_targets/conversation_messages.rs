#![forbid(unsafe_code)]
#![no_main]

//! Requests, answers and notices about conversations, and what else goes through the relay or
//! into its tables. The first byte selects one. Each has one encoding, so what is accepted is
//! written again byte for byte.

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::message::Content;
use agenc_relay_conversations::service::{
    Call, ClaimPackages, Create, DescribeAccounts, Download, Failure, Fetch, FindAccount,
    FindChannel, GetRosters, GroupObject, LinkGet, ListChannels, LogEntry, Notice, Notify,
    Operation, PutRoster, Request, Sync, WelcomeObject,
};
use libfuzzer_sys::fuzz_target;

const CHECKS: [fn(&[u8]); 21] = [
    check_encoding::<Request>,
    check_encoding::<Notice>,
    check_encoding::<Call>,
    check_encoding::<Notify>,
    check_encoding::<Failure>,
    check_encoding::<LogEntry>,
    check_encoding::<WelcomeObject>,
    check_encoding::<GroupObject>,
    check_encoding::<Content>,
    check_answer::<GetRosters>,
    check_answer::<PutRoster>,
    check_answer::<DescribeAccounts>,
    check_answer::<FindAccount>,
    check_answer::<FindChannel>,
    check_answer::<ListChannels>,
    check_answer::<LinkGet>,
    check_answer::<ClaimPackages>,
    check_answer::<Sync>,
    check_answer::<Create>,
    check_answer::<Fetch>,
    check_answer::<Download>,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&selector, input)) = data.split_first() {
        CHECKS[usize::from(selector) % CHECKS.len()](input);
    }
});

fn check_encoding<T: Encoded>(input: &[u8]) {
    if let Ok(message) = T::decode(input) {
        assert_eq!(message.encode().as_deref(), Ok(input));
    }
}

fn check_answer<O: Operation>(input: &[u8]) {
    if let Ok(answer) = O::decode_answer(input) {
        assert_eq!(O::encode_answer(&answer).as_deref(), Ok(input));
    }
}
