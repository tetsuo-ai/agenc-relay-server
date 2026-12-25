#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The seeds of the fuzz targets `conversation_*` are values that the targets accept. The example
//! `conversation-seeds` writes them.

mod common;

use std::fs;
use std::path::Path;

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::check::{Checker, message_epoch};
use agenc_relay_conversations::framing::{Incoming, Kind, Line};
use agenc_relay_conversations::identity::{Credential, Device, Principal, Roster};
use agenc_relay_conversations::link::{LEAF_KEY_BYTES, LinkApproval, LinkRequest, LinkSecret};
use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginFinish, DeviceLoginStart};
use agenc_relay_conversations::message::Content;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::*;
use agenc_relay_conversations::stored::*;
use agenc_relay_types::AccountRandomId;
use common::{NETWORK, NOW};

/// Checks that there are this many seeds and that the target accepts all of them.
fn check(target: &str, count: usize, is_accepted: impl Fn(&[u8]) -> bool) {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-data/fuzz-corpus");
    let files: Vec<_> = fs::read_dir(corpus.join(target)).unwrap().collect();
    assert_eq!(files.len(), count, "{target}");
    for file in files {
        let path = file.unwrap().path();
        assert!(is_accepted(&fs::read(&path).unwrap()), "{path:?}");
    }
}

fn is<T: Encoded>(content: &[u8]) -> bool {
    T::decode(content).is_ok()
}

fn is_result<O: Operation>(content: &[u8]) -> bool {
    matches!(O::decode_answer(content), Ok(Ok(_)))
}

#[test]
fn lines_give_objects() {
    check("conversation_lines", 3, |seed| {
        let kinds: &[Kind] = match seed[0] % 3 {
            0 => &[Kind::Client],
            1 => &[Kind::Call],
            _ => &[Kind::Return, Kind::Notify],
        };
        let mut incoming = Incoming::new(kinds);
        let text = std::str::from_utf8(&seed[1..]).unwrap();
        for line in text.lines() {
            let line = Line::parse(line).unwrap();
            incoming.push(&line, 10_000, |_| true).unwrap();
        }
        !incoming.is_unfinished()
    });
}

#[test]
fn messages_have_the_form_that_their_first_byte_says() {
    check("conversation_messages", 47, |seed| {
        let content = &seed[1..];
        match seed[0] {
            0 => is::<Request>(content),
            1 => is::<Notice>(content),
            2 => is::<Call>(content),
            3 => is::<Notify>(content),
            4 => is::<Failure>(content),
            5 => is::<LogEntry>(content),
            6 => is::<WelcomeObject>(content),
            7 => is::<GroupObject>(content),
            8 => is::<Content>(content),
            9 => is_result::<GetRosters>(content),
            10 => is_result::<PutRoster>(content),
            11 => is_result::<DescribeAccounts>(content),
            12 => is_result::<FindAccount>(content),
            13 => is_result::<FindChannel>(content),
            14 => is_result::<ListChannels>(content),
            15 => is_result::<LinkGet>(content),
            16 => is_result::<ClaimPackages>(content),
            17 => is_result::<Sync>(content),
            18 => is_result::<Create>(content),
            19 => is_result::<Fetch>(content),
            20 => is_result::<Download>(content),
            _ => false,
        }
    });
}

#[test]
fn documents_have_the_form_that_their_first_byte_says() {
    check("conversation_documents", 11, |seed| {
        let content = &seed[1..];
        match seed[0] {
            0 => ConversationPolicy::decode(content).is_ok(),
            1 => Roster::open(content, NETWORK).is_ok(),
            2 => content.len() == 16 + 2 * 73,
            3 => {
                let (leaf_key, credential) = content.split_at(LEAF_KEY_BYTES);
                let credential = Credential::decode(credential).unwrap();
                credential.verify(NETWORK, leaf_key).is_ok()
            }
            4 => LinkSecret::parse(std::str::from_utf8(content).unwrap()).is_ok(),
            5 => is::<LinkRequest>(content),
            6 => is::<LinkApproval>(content),
            7 => is::<DeviceLoginStart>(content),
            8 => is::<DeviceLoginChallenge>(content),
            9 => is::<DeviceLoginFinish>(content),
            _ => false,
        }
    });
}

#[test]
fn rows_have_the_form_that_their_first_byte_says() {
    check("conversation_rows", 6, |seed| {
        let content = &seed[1..];
        match seed[0] {
            0 => is::<StoredConversation>(content),
            1 => is::<StoredMembers>(content),
            2 => is::<StoredLog>(content),
            3 => is::<StoredLastResort>(content),
            4 => is::<StoredPackages>(content),
            _ => false,
        }
    });
}

#[test]
fn requests_pass_the_checks_of_the_relay() {
    let checker = Checker::new(NETWORK).unwrap();
    check("conversation_checks", 6, |seed| {
        let (account, rest) = seed.split_first_chunk().unwrap();
        let (root, rest) = rest.split_first_chunk().unwrap();
        let (leaf_hash, rest) = rest.split_first_chunk().unwrap();
        let (length, rest) = rest.split_first_chunk().unwrap();
        let (group, request) = rest.split_at(usize::from(u16::from_be_bytes(*length)));
        let sender = Device {
            principal: Principal {
                account: AccountRandomId::from_bytes(*account).to_account_id(),
                root: *root,
            },
            leaf_hash: *leaf_hash,
        };
        let group = GroupObject::decode(group).unwrap();
        match Request::decode(request).unwrap() {
            Request::PutPackages(request) => checker
                .key_package(&request.one_time[0].0, &sender, NOW)
                .is_ok(),
            Request::Create(request) => checker.create(&request, &sender).is_ok(),
            Request::Commit(request) => checker.commit(&group, &request, &sender, NOW).is_ok(),
            Request::Send(request) => message_epoch(&request).is_ok(),
            _ => false,
        }
    });
}
