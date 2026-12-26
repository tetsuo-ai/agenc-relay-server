#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! What fits into an answer or a notice, what a request costs, and bytes from strangers.

mod common;

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::limits::{MAX_LISTED, MAX_NOTICE_ENTRY_BYTES, MAX_OBJECT_BYTES};
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::service::*;
use agenc_relay_conversations::{Encoded as _, EncodingError};
use common::{CONVERSATION, Dice, account};

#[test]
fn long_entries_are_only_announced() {
    let entry = |length: usize| LogEntry {
        sequence: 7,
        accepted_at: 1,
        event: Event::Commit(vec![1; length - 17 - 4]),
    };
    let longest = entry(MAX_NOTICE_ENTRY_BYTES);
    assert_eq!(longest.encode().unwrap().len(), MAX_NOTICE_ENTRY_BYTES);
    assert_eq!(
        Notice::about(CONVERSATION, longest.clone()),
        Notice::Entry {
            conversation: CONVERSATION,
            entry: longest
        }
    );
    assert_eq!(
        Notice::about(CONVERSATION, entry(MAX_NOTICE_ENTRY_BYTES + 1)),
        Notice::Advanced {
            conversation: CONVERSATION,
            head: 7
        }
    );
}

#[test]
fn an_answer_holds_as_many_entries_as_fit() {
    let entry = |sequence| LogEntry {
        sequence,
        accepted_at: 1,
        event: Event::Message(vec![1; 20_480]),
    };
    let entries = fit((1..=100).map(entry).collect());
    let count = entries.len();
    assert_eq!(count, 31);
    let answer = |entries| Ok(Fetched { entries, head: 100 });
    let bytes = Fetch::encode_answer(&answer(entries)).unwrap();
    assert!(bytes.len() <= MAX_OBJECT_BYTES);
    let one_more = (1..).take(count + 1).map(entry).collect();
    assert_eq!(
        Fetch::encode_answer(&answer(one_more)),
        Err(EncodingError::Limit)
    );

    // An answer can be full to the last byte. The last entry has 17 bytes before the message and 4
    // for its length; there are 5 bytes before the list and 8 after it.
    let with_last = |length| {
        let last = LogEntry {
            sequence: 32,
            accepted_at: 1,
            event: Event::Message(vec![1; length]),
        };
        fit((1..=31).map(entry).chain([last]).collect())
    };
    let length = MAX_OBJECT_BYTES - 5 - 8 - 31 * (17 + 4 + 20_480) - 17 - 4;
    let full = with_last(length);
    assert_eq!(full.len(), 32);
    let bytes = Fetch::encode_answer(&answer(full)).unwrap();
    assert_eq!(bytes.len(), MAX_OBJECT_BYTES);
    assert_eq!(with_last(length + 1).len(), 31);

    // The longest commit that a request can carry fits into an answer.
    let commit = Request::from(Commit {
        conversation: CONVERSATION,
        after: 1,
        commit: vec![1; MAX_OBJECT_BYTES - 1 - 32 - 8 - 4 - 2 - 1],
        group_info: vec![1],
        welcome: Vec::new(),
    });
    assert_eq!(commit.encode().unwrap().len(), MAX_OBJECT_BYTES);
    let Request::Commit(commit) = commit else {
        panic!("not a commit");
    };
    let entries = fit(vec![LogEntry {
        sequence: 1,
        accepted_at: 1,
        event: Event::Commit(commit.commit),
    }]);
    assert_eq!(entries.len(), 1);
    Fetch::encode_answer(&answer(entries)).unwrap();

    // 100 rosters of full length do not fit, the longest list of names does.
    let rosters = fit(vec![RosterEntry::Roster(vec![1; 7_105]); 100]);
    assert_eq!(rosters.len(), 92);
    GetRosters::encode_answer(&Ok(RosterEntries { entries: rosters })).unwrap();
    let name = "x".repeat(32);
    let descriptions = vec![
        Description {
            label: name.clone(),
            nickname: name,
        };
        100
    ];
    DescribeAccounts::encode_answer(&Ok(Descriptions { descriptions })).unwrap();
    let info = |number| ChannelInfo {
        conversation: CONVERSATION,
        name: format!("{number:064}"),
        topic: "x".repeat(390),
        join: JoinRule::Open,
        accounts: 256,
    };
    let list = ChannelList {
        channels: (0..100).map(info).collect(),
        more: true,
    };
    ListChannels::encode_answer(&Ok(list)).unwrap();
    let state = |number: u16| ConversationState {
        conversation: ConversationId::from_bytes(
            [&number.to_be_bytes()[..], &[0; 30]]
                .concat()
                .try_into()
                .unwrap(),
        ),
        epoch: 1,
        head: 1,
        first: 1,
        frozen: false,
        welcome: false,
        standing: Standing::Member,
    };
    // An account takes part in 1,024 conversations, and at most as many replaced ones are listed.
    let conversations = (0..8_000).map(state).collect();
    let answer = Sync::encode_answer(&Ok(SyncResult {
        roster_number: 1,
        one_time: 1,
        last_resort: 1,
        conversations,
    }));
    answer.unwrap();
}

#[test]
fn what_a_request_costs() {
    let conversation = CONVERSATION;
    let create = Create {
        group_info: vec![1],
        ratchet_tree: vec![1],
    };
    let commit = Commit {
        conversation,
        after: 0,
        commit: vec![1],
        group_info: vec![1],
        welcome: vec![],
    };
    let roster = PutRoster {
        roster: vec![1],
        replaces: 0,
        approved: None,
    };
    let claim = ClaimPackages {
        conversation,
        account: account(1),
    };
    let send = Send {
        conversation,
        message: vec![1],
    };
    let fetch = Fetch {
        conversation,
        after: 0,
    };
    let mut least: Vec<(Request, usize)> = vec![
        (create.into(), 20),
        (commit.into(), 20),
        (roster.into(), 20),
        (claim.into(), 10),
        (send.into(), 1),
        (Sync {}.into(), 1),
        (fetch.into(), 1),
    ];
    for (count, units) in [(1, 1), (10, 1), (11, 2), (MAX_LISTED, 10)] {
        let accounts = vec![account(1); count];
        least.push((DescribeAccounts { accounts }.into(), units));
        let known = Known {
            account: account(1),
            known: 0,
        };
        let accounts = vec![known; count];
        least.push((GetRosters { accounts }.into(), units));
    }
    for (request, least) in least {
        for (answer, units) in [
            (0, 1),
            (1, 1),
            (32_768, 1),
            (32_769, 2),
            (262_144, 8),
            (MAX_OBJECT_BYTES, 20),
        ] {
            assert_eq!(request.units(answer), units.max(least));
        }
    }
}

/// A relay reads whatever a client sends, and a client whatever a relay sends.
#[test]
fn random_bytes_are_no_problem() {
    let mut dice = Dice(1);
    let id = CONVERSATION.as_bytes();
    let samples: Vec<Vec<u8>> = vec![
        [&[1, 24][..], &[1; 24]].concat(),
        [&[2][..], b"\x06roster\x44\xE0", &[1; 1_248]].concat(),
        [&[3, 32][..], &[1; 32]].concat(),
        b"\x04\x03bob".to_vec(),
        b"\x05\x04#lab".to_vec(),
        [&[9][..], b"\x04last\x08\x03one\x03two"].concat(),
        [&[13][..], id, b"\x06commit\x04info\x00"].concat(),
        [&[18, 40][..], id, &[0; 8]].concat(),
    ];
    let mut valid = 0;
    for _ in 0..20_000 {
        let mut bytes = samples[dice.roll(samples.len())].clone();
        for _ in 0..=dice.roll(3) {
            match dice.roll(3) {
                0 => bytes.truncate(dice.roll(bytes.len() + 1)),
                1 => bytes.push(dice.roll(256) as u8),
                _ => {
                    let position = dice.roll(bytes.len().max(1));
                    if let Some(byte) = bytes.get_mut(position) {
                        *byte = dice.roll(256) as u8;
                    }
                }
            }
        }
        // Whatever can be read is written the same way again.
        if let Ok(request) = Request::decode(&bytes) {
            assert_eq!(request.encode().unwrap(), bytes);
            valid += 1;
        }
        if let Ok(notice) = Notice::decode(&bytes) {
            assert_eq!(notice.encode().unwrap(), bytes);
        }
        if let Ok(answer) = Sync::decode_answer(&bytes) {
            assert_eq!(Sync::encode_answer(&answer).unwrap(), bytes);
        }
        if let Ok(answer) = ListChannels::decode_answer(&bytes) {
            assert_eq!(ListChannels::encode_answer(&answer).unwrap(), bytes);
        }
        if let Ok(object) = GroupObject::decode(&bytes) {
            assert_eq!(object.encode().unwrap(), bytes);
        }
    }
    println!("{valid} of 20,000 were valid requests");
}
