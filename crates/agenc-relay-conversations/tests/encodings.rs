#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The bytes of every structure, written down by hand from the specification, and every limit of a
//! list or a text at its edge.

mod common;

use std::fmt::Debug;

use agenc_relay_conversations::identity::{ConversationId, DeviceId, Principal, RosterDevice};
use agenc_relay_conversations::limits::{MAX_LINK_OBJECT_BYTES, MAX_OBJECT_BYTES};
use agenc_relay_conversations::link::{
    ApprovedLink, LinkApproval, LinkApproved, LinkId, LinkRequest,
};
use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginFinish, DeviceLoginStart};
use agenc_relay_conversations::message::{Content, ContentKind, Seen};
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::service::*;
use agenc_relay_conversations::{Encoded, EncodingError};
use agenc_relay_crypto::{SealingKey, SigningKey};
use agenc_relay_types::{AccountId, AccountRandomId, NetworkId, RecoveryEpoch, ServerId, UserId};
use common::vector;
use tls_codec::{Deserialize, Serialize};

const ACCOUNT: [u8; 16] = [0xA1; 16];
const OTHER: [u8; 16] = [0xA2; 16];
const CONVERSATION: [u8; 32] = [0xC0; 32];
const DEVICE: [u8; 16] = [0xDE; 16];
const LINK: [u8; 16] = [0x1D; 16];
const MAC: [u8; 32] = [0x3A; 32];
const NETWORK: [u8; 32] = [7; 32];

fn account(bytes: [u8; 16]) -> AccountId {
    AccountRandomId::from_bytes(bytes).to_account_id()
}

fn conversation() -> ConversationId {
    ConversationId::from_bytes(CONVERSATION)
}

fn device() -> DeviceId {
    DeviceId::from_bytes(DEVICE)
}

fn link() -> LinkId {
    LinkId::from_bytes(LINK)
}

fn read<T: Deserialize>(bytes: &[u8]) -> Result<T, EncodingError> {
    Ok(T::tls_deserialize_exact(bytes)?)
}

fn write<T: Serialize>(value: &T) -> Result<Vec<u8>, EncodingError> {
    Ok(value.tls_serialize_detached()?)
}

/// The value has exactly this encoding. A part of it or more than it is not an encoding.
#[track_caller]
fn known<T: Serialize + Deserialize + PartialEq + Debug>(value: &T, parts: &[&[u8]]) {
    let bytes = parts.concat();
    assert_eq!(write(value).unwrap(), bytes);
    assert_eq!(read::<T>(&bytes).unwrap(), *value);
    for end in 0..bytes.len() {
        assert_eq!(
            read::<T>(&bytes[..end]),
            Err(EncodingError::Malformed),
            "the first {end} bytes"
        );
    }
    let longer = [&bytes[..], &[0]].concat();
    assert!(read::<T>(&longer).is_err());
}

/// The same for a request, whose first byte is the number of the operation.
#[track_caller]
fn known_request(request: impl Into<Request>, parts: &[&[u8]]) {
    let request = request.into();
    known(&request, parts);
    let bytes = parts.concat();
    assert_eq!(request.encode().unwrap(), bytes);
    assert_eq!(Request::decode(&bytes).unwrap(), request);
}

/// The same for a successful answer, whose first byte is 0.
#[track_caller]
fn known_answer<O: Operation>(output: O::Output, parts: &[&[u8]])
where
    O::Output: PartialEq + Debug,
{
    let bytes = [&[0], parts.concat().as_slice()].concat();
    let answer = Ok(output);
    assert_eq!(O::encode_answer(&answer).unwrap(), bytes);
    assert_eq!(O::decode_answer(&bytes).unwrap(), answer);
    for end in 0..bytes.len() {
        assert_eq!(
            O::decode_answer(&bytes[..end]),
            Err(EncodingError::Malformed),
            "the first {end} bytes"
        );
    }
    assert!(O::decode_answer(&[&bytes[..], &[0]].concat()).is_err());
}

#[test]
fn identities() {
    known(
        &Principal {
            account: account(ACCOUNT),
            root: [0x55; 32],
        },
        &[&ACCOUNT, &[0x55; 32]],
    );
    known(
        &RosterDevice {
            leaf_hash: [1; 32],
            login_hash: [2; 32],
            name: "Büro".into(),
            added_at: 1_900_000_000,
        },
        &[
            &[1; 32],
            &[2; 32],
            b"\x05B\xC3\xBCro",
            &[0, 0, 0, 0, 0x71, 0x3F, 0xB3, 0x00],
        ],
    );
}

#[test]
fn the_messages_of_a_login() {
    let start = DeviceLoginStart::new(NetworkId::from_bytes(NETWORK), account(ACCOUNT), device());
    known(&start, &[&[0, 1], &NETWORK, &ACCOUNT, &DEVICE]);
    assert_eq!(start.encode().unwrap().len(), DeviceLoginStart::MAX_BYTES);

    let challenge = DeviceLoginChallenge {
        server: ServerId::from_bytes([0x5E; 16]),
        recovery_epoch: RecoveryEpoch::from_bytes([0xEE; 16]),
        time: 1_900_000_000_123,
        challenge: [0xCC; 32],
    };
    known(
        &challenge,
        &[
            &[0x5E; 16],
            &[0xEE; 16],
            &[0, 0, 1, 0xBA, 0x60, 0xD3, 0x38, 0x7B],
            &[0xCC; 32],
        ],
    );
    assert_eq!(
        challenge.encode().unwrap().len(),
        DeviceLoginChallenge::MAX_BYTES
    );

    let key = SigningKey::from_seed(&[1; 64]).public_key();
    let bytes = [
        key.as_bytes().as_slice(),
        &[0x51; 3_373],
        &[0x40, 0x46],
        &[0x40; 70],
    ]
    .concat();
    let finish = DeviceLoginFinish::decode(&bytes).unwrap();
    assert_eq!(finish.roster, [0x40; 70]);
    known(&finish, &[&bytes]);
}

fn link_request() -> (LinkRequest, Vec<u8>) {
    let login_key = SigningKey::from_seed(&[1; 64]).public_key();
    let seal_key = SealingKey::from_bytes([2; 32]).public_key().unwrap();
    let bytes = [
        &[0, 1][..],
        &NETWORK,
        login_key.as_bytes(),
        &[0x1F; 1_312],
        seal_key.as_bytes(),
    ]
    .concat();
    let request = LinkRequest::new(
        NetworkId::from_bytes(NETWORK),
        login_key,
        Box::new([0x1F; 1_312]),
        seal_key,
    );
    (request, bytes)
}

#[test]
fn the_structures_of_a_link() {
    let (request, bytes) = link_request();
    known(&request, &[&bytes]);
    assert_eq!(bytes.len(), LinkRequest::MAX_BYTES);
    let approval = LinkApproval {
        principal: Principal {
            account: account(ACCOUNT),
            root: [0x55; 32],
        },
        roster_hash: [0x44; 32],
        sealed_root: Box::new([0x5E; 1_200]),
    };
    let parts: [&[u8]; 4] = [&ACCOUNT, &[0x55; 32], &[0x44; 32], &[0x5E; 1_200]];
    known(&approval, &parts);
    assert_eq!(approval.encode().unwrap().len(), LinkApproval::MAX_BYTES);

    known_request(
        LinkOpen {
            link: link(),
            request: request.clone(),
            request_mac: MAC,
        },
        &[&[7], &LINK, &bytes, &MAC],
    );
    known_answer::<LinkOpen>((), &[]);
    known_request(LinkGet { link: link() }, &[&[8], &LINK]);
    known_answer::<LinkGet>(
        Link {
            request: request.clone(),
            request_mac: MAC,
            approved: None,
        },
        &[&bytes, &MAC, &[0]],
    );
    known_answer::<LinkGet>(
        Link {
            request,
            request_mac: MAC,
            approved: Some(ApprovedLink {
                approval,
                approval_mac: [0x3B; 32],
                roster: b"roster".to_vec(),
            }),
        },
        &[
            &bytes,
            &MAC,
            &[1],
            &parts.concat(),
            &[0x3B; 32],
            b"\x06roster",
        ],
    );
}

#[test]
fn requests_about_accounts() {
    known_request(
        GetRosters {
            accounts: vec![
                Known {
                    account: account(ACCOUNT),
                    known: 0,
                },
                Known {
                    account: account(OTHER),
                    known: 258,
                },
            ],
        },
        &[
            &[1, 48],
            &ACCOUNT,
            &[0; 8],
            &OTHER,
            &[0, 0, 0, 0, 0, 0, 1, 2],
        ],
    );
    known_answer::<GetRosters>(
        RosterEntries {
            entries: vec![
                RosterEntry::None,
                RosterEntry::Unchanged,
                RosterEntry::Roster(b"roster".to_vec()),
            ],
        },
        &[&[10], &[0], &[1], b"\x02\x06roster"],
    );
    known_request(
        PutRoster {
            roster: b"roster".to_vec(),
            replaces: 0x0102,
            approved: None,
        },
        &[&[2], b"\x06roster", &[0, 0, 0, 0, 0, 0, 1, 2], &[0]],
    );
    known_request(
        PutRoster {
            roster: b"roster".to_vec(),
            replaces: 0,
            approved: Some(LinkApproved {
                link: link(),
                sealed_root: Box::new([0x5E; 1_200]),
                approval_mac: MAC,
            }),
        },
        &[
            &[2],
            b"\x06roster",
            &[0; 8],
            // 1,248 bytes
            &[0x44, 0xE0],
            &LINK,
            &[0x5E; 1_200],
            &MAC,
        ],
    );
    known_answer::<PutRoster>((), &[]);
    known_request(
        DescribeAccounts {
            accounts: vec![account(OTHER), account(ACCOUNT)],
        },
        &[&[3, 32], &OTHER, &ACCOUNT],
    );
    known_answer::<DescribeAccounts>(
        Descriptions {
            descriptions: vec![
                Description {
                    label: "Ann".into(),
                    nickname: "ann".into(),
                },
                Description {
                    label: String::new(),
                    nickname: String::new(),
                },
            ],
        },
        &[&[10], b"\x03Ann\x03ann", &[0, 0]],
    );
    known_request(
        FindAccount {
            nickname: "bob".into(),
        },
        &[&[4], b"\x03bob"],
    );
    known_answer::<FindAccount>(
        FoundAccount {
            account: account(ACCOUNT),
        },
        &[&ACCOUNT],
    );
}

#[test]
fn requests_about_channels() {
    let info = |join| ChannelInfo {
        conversation: conversation(),
        name: "#lab".into(),
        topic: "tests".into(),
        join,
        accounts: 300,
    };
    known_request(
        FindChannel {
            name: "#lab".into(),
        },
        &[&[5], b"\x04#lab"],
    );
    let invited = [&CONVERSATION[..], b"\x04#lab\x05tests\x01", &[0, 0, 1, 44]].concat();
    known_answer::<FindChannel>(info(JoinRule::Invited), &[&invited]);
    known_request(
        ListChannels {
            after: String::new(),
        },
        &[&[6, 0]],
    );
    known_request(
        ListChannels {
            after: "#lab".into(),
        },
        &[&[6], b"\x04#lab"],
    );
    known_answer::<ListChannels>(
        ChannelList {
            channels: Vec::new(),
            more: false,
        },
        &[&[0, 0]],
    );
    known_answer::<ListChannels>(
        ChannelList {
            channels: vec![info(JoinRule::Open)],
            more: true,
        },
        &[
            &[48],
            &CONVERSATION,
            b"\x04#lab\x05tests\x02",
            &[0, 0, 1, 44],
            &[1],
        ],
    );
}

/// Writes and reads an answer. Both have the same result.
#[track_caller]
fn answers<O: Operation>(output: O::Output, list: &[&[u8]], after: &[u8]) -> bool
where
    O::Output: PartialEq + Debug,
{
    let bytes = [&[0], vector(&list.concat()).as_slice(), after].concat();
    let answer = Ok(output);
    match O::encode_answer(&answer) {
        Ok(written) => {
            assert_eq!(written, bytes);
            assert_eq!(O::decode_answer(&bytes), Ok(answer));
            true
        }
        Err(error) => {
            assert_eq!(error, EncodingError::Malformed);
            assert_eq!(O::decode_answer(&bytes), Err(error));
            false
        }
    }
}

/// The names are compared byte by byte, and each occurs once.
#[test]
fn listed_channels_are_sorted_by_name() {
    let info = |name: &str| ChannelInfo {
        conversation: conversation(),
        name: name.into(),
        topic: String::new(),
        join: JoinRule::Open,
        accounts: 0,
    };
    for (names, valid) in [
        ([""; 0].as_slice(), true),
        (&["#b"], true),
        (&["#a", "#b", "#c"], true),
        (&["#a", "#a+b", "#a.b", "#ab"], true),
        (&["#b", "#a"], false),
        (&["#a", "#a"], false),
        (&["#a", "#c", "#b"], false),
        (&["#ab", "#a"], false),
    ] {
        let list: Vec<_> = names
            .iter()
            .map(|name| {
                let name = vector(name.as_bytes());
                [&CONVERSATION[..], &name, &[0, 2], &[0; 4]].concat()
            })
            .collect();
        let list: Vec<_> = list.iter().map(Vec::as_slice).collect();
        let output = ChannelList {
            channels: names.iter().copied().map(info).collect(),
            more: false,
        };
        let is_valid = answers::<ListChannels>(output, &list, &[0]);
        assert_eq!(is_valid, valid, "{names:?}");
    }
}

#[test]
fn requests_about_key_packages() {
    known_request(
        PutPackages {
            last_resort: Vec::new(),
            one_time: vec![Package(b"one".to_vec()), Package(b"two".to_vec())],
        },
        &[&[9, 0, 8], b"\x03one\x03two"],
    );
    known_request(
        PutPackages {
            last_resort: b"last".to_vec(),
            one_time: Vec::new(),
        },
        &[&[9], b"\x04last", &[0]],
    );
    known_answer::<PutPackages>((), &[]);
    known_request(
        ClaimPackages {
            conversation: conversation(),
            account: account(ACCOUNT),
        },
        &[&[10], &CONVERSATION, &ACCOUNT],
    );
    known_answer::<ClaimPackages>(
        ClaimedPackages {
            packages: vec![Claimed {
                device: device(),
                package: Package(b"one".to_vec()),
            }],
        },
        &[&[20], &DEVICE, b"\x03one"],
    );
}

#[test]
fn the_state_of_a_device() {
    known_request(Sync {}, &[&[11]]);
    let state = |last: u8, standing| ConversationState {
        conversation: ConversationId::from_bytes([last; 32]),
        epoch: 1,
        head: 2,
        first: 3,
        frozen: last == 1,
        welcome: last == 2,
        standing,
    };
    let numbers: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3,
    ];
    known_answer::<Sync>(
        SyncResult {
            roster_number: 256,
            one_time: 32,
            last_resort: 1_900_000_000,
            conversations: vec![
                state(1, Standing::Member),
                state(2, Standing::Linked),
                state(3, Standing::Invited),
            ],
        },
        &[
            &[0, 0, 0, 0, 0, 0, 1, 0],
            &[0, 32],
            &[0, 0, 0, 0, 0x71, 0x3F, 0xB3, 0x00],
            // 177 bytes
            &[0x40, 0xB1],
            &[1; 32],
            numbers,
            &[1, 0, 1],
            &[2; 32],
            numbers,
            &[0, 1, 2],
            &[3; 32],
            numbers,
            &[0, 0, 3],
        ],
    );
    // The conversations are sorted, and each occurs once.
    for wrong in [[1, 1], [2, 1]] {
        let result = SyncResult {
            roster_number: 0,
            one_time: 0,
            last_resort: 0,
            conversations: wrong.map(|last| state(last, Standing::Member)).to_vec(),
        };
        assert_eq!(
            Sync::encode_answer(&Ok(result)),
            Err(EncodingError::Malformed)
        );
        let one = |last: u8| [&[last; 32][..], numbers, &[0, 0, 1]].concat();
        let bytes = [&[0; 19][..], &[0x40, 118], &one(wrong[0]), &one(wrong[1])].concat();
        assert_eq!(Sync::decode_answer(&bytes), Err(EncodingError::Malformed));
    }
}

#[test]
fn requests_about_a_conversation() {
    known_request(
        Create {
            group_info: b"info".to_vec(),
            ratchet_tree: b"tree".to_vec(),
        },
        &[&[12], b"\x04info\x04tree"],
    );
    known_answer::<Create>(
        Created {
            conversation: conversation(),
        },
        &[&CONVERSATION],
    );
    known_request(
        Commit {
            conversation: conversation(),
            after: 4,
            commit: b"commit".to_vec(),
            group_info: b"info".to_vec(),
            welcome: Vec::new(),
        },
        &[
            &[13],
            &CONVERSATION,
            &[0, 0, 0, 0, 0, 0, 0, 4],
            b"\x06commit\x04info",
            &[0],
        ],
    );
    let place = Accepted {
        sequence: 5,
        accepted_at: 1_900_000_000_123,
    };
    let bytes: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 1, 0xBA, 0x60, 0xD3, 0x38, 0x7B,
    ];
    known_answer::<Commit>(place, &[bytes]);
    known_request(
        Leave {
            conversation: conversation(),
        },
        &[&[14], &CONVERSATION],
    );
    known_answer::<Leave>((), &[]);
    known_request(
        Send {
            conversation: conversation(),
            message: b"message".to_vec(),
        },
        &[&[15], &CONVERSATION, b"\x07message"],
    );
    known_answer::<Send>(place, &[bytes]);
    known_request(
        Close {
            conversation: conversation(),
        },
        &[&[19], &CONVERSATION],
    );
    known_answer::<Close>((), &[]);
}

#[test]
fn reading_the_log() {
    known_request(
        Fetch {
            conversation: conversation(),
            after: 4,
        },
        &[&[16], &CONVERSATION, &[0, 0, 0, 0, 0, 0, 0, 4]],
    );
    let entry = |sequence, event| LogEntry {
        sequence,
        accepted_at: 9,
        event,
    };
    let entries = vec![
        entry(5, Event::Commit(b"commit".to_vec())),
        entry(6, Event::Left(account(ACCOUNT))),
        entry(7, Event::Message(b"message".to_vec())),
        entry(8, Event::Directory(account(OTHER))),
    ];
    let place = |sequence: u8| [0, 0, 0, 0, 0, 0, 0, sequence, 0, 0, 0, 0, 0, 0, 0, 9];
    let encoded = [
        [&place(5)[..], b"\x01\x06commit"].concat(),
        [&place(6)[..], &[2], &ACCOUNT].concat(),
        [&place(7)[..], b"\x03\x07message"].concat(),
        [&place(8)[..], &[4], &OTHER].concat(),
    ];
    for (entry, bytes) in entries.iter().zip(&encoded) {
        known(entry, &[bytes]);
    }
    known_answer::<Fetch>(
        Fetched { entries, head: 9 },
        &[
            // 24 + 33 + 25 + 33 bytes
            &[0x40, 115],
            &encoded.concat(),
            &[0, 0, 0, 0, 0, 0, 0, 9],
        ],
    );
    known_request(
        Acknowledge {
            positions: vec![Position {
                conversation: conversation(),
                sequence: 9,
            }],
        },
        &[&[18, 40], &CONVERSATION, &[0, 0, 0, 0, 0, 0, 0, 9]],
    );
    known_answer::<Acknowledge>((), &[]);
}

/// The entries of an answer follow one another.
#[test]
fn fetched_entries_have_no_gaps() {
    let entry = |sequence| LogEntry {
        sequence,
        accepted_at: 9,
        event: Event::Left(account(ACCOUNT)),
    };
    for (sequences, valid) in [
        ([0; 0].as_slice(), true),
        (&[7], true),
        (&[1, 2, 3], true),
        (&[u64::MAX - 1, u64::MAX], true),
        (&[1, 3], false),
        (&[1, 2, 2], false),
        (&[2, 1], false),
        (&[u64::MAX, 0], false),
    ] {
        let list: Vec<_> = sequences
            .iter()
            .map(|sequence| {
                let place = [sequence.to_be_bytes(), [0, 0, 0, 0, 0, 0, 0, 9]].concat();
                [&place[..], &[2], &ACCOUNT].concat()
            })
            .collect();
        let list: Vec<_> = list.iter().map(Vec::as_slice).collect();
        let output = Fetched {
            entries: sequences.iter().copied().map(entry).collect(),
            head: 0,
        };
        let is_valid = answers::<Fetch>(output, &list, &[0; 8]);
        assert_eq!(is_valid, valid, "{sequences:?}");
    }
}

#[test]
fn downloads() {
    for (item, number) in [(Item::Welcome, 1), (Item::Group, 2)] {
        known_request(
            Download {
                conversation: conversation(),
                item,
                offset: 262_144,
            },
            &[&[17], &CONVERSATION, &[number], &[0, 0, 0, 0, 0, 4, 0, 0]],
        );
    }
    known_answer::<Download>(
        DownloadPart {
            epoch: 3,
            total: 4,
            part: b"part".to_vec(),
        },
        &[&[0, 0, 0, 0, 0, 0, 0, 3], &[0, 0, 0, 4], b"\x04part"],
    );
    known(
        &WelcomeObject {
            sequence: 5,
            welcome: b"welcome".to_vec(),
            ratchet_tree: b"tree".to_vec(),
        },
        &[&[0, 0, 0, 0, 0, 0, 0, 5], b"\x07welcome\x04tree"],
    );
    known(
        &GroupObject {
            sequence: 0,
            group_info: b"info".to_vec(),
            ratchet_tree: b"tree".to_vec(),
        },
        &[&[0; 8], b"\x04info\x04tree"],
    );
}

#[test]
fn failures() {
    let cases: [(Failure, &[u8]); 10] = [
        (
            Failure::Invalid {
                reason: "why".into(),
            },
            b"\x01\x03why",
        ),
        (Failure::Forbidden, &[2]),
        (Failure::NotFound, &[3]),
        (
            Failure::Stale { epoch: 1, head: 2 },
            &[4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
        ),
        (Failure::Conflict, &[5]),
        (Failure::Busy { retry_after: 1_500 }, &[6, 0, 0, 5, 0xDC]),
        (Failure::Limit, &[7]),
        (Failure::Frozen, &[8]),
        (Failure::Trimmed { first: 3 }, &[9, 0, 0, 0, 0, 0, 0, 0, 3]),
        (Failure::Unavailable, &[10]),
    ];
    for (failure, bytes) in cases {
        known(&failure, &[bytes]);
        // It is the same for every operation.
        let answer = Err(failure.clone());
        assert_eq!(Close::encode_answer(&answer).unwrap(), bytes);
        assert_eq!(Close::decode_answer(bytes).unwrap(), answer);
        assert_eq!(Fetch::decode_answer(bytes).unwrap(), Err(failure));
    }
}

#[test]
fn notices() {
    known(
        &Notice::Entry {
            conversation: conversation(),
            entry: LogEntry {
                sequence: 1,
                accepted_at: 2,
                event: Event::Message(b"message".to_vec()),
            },
        },
        &[
            &[1],
            &CONVERSATION,
            &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
            b"\x03\x07message",
        ],
    );
    known(
        &Notice::Advanced {
            conversation: conversation(),
            head: 7,
        },
        &[&[2], &CONVERSATION, &[0, 0, 0, 0, 0, 0, 0, 7]],
    );
    known(&Notice::Changed, &[&[3]]);
}

#[test]
fn objects_between_servers() {
    let user = UserId::from_bytes([0x55; 16]);
    known(
        &Call {
            user,
            request: vec![11],
        },
        &[&[0x55; 16], &[1, 11]],
    );
    known(
        &Notify {
            users: vec![user, UserId::from_bytes([1; 16])],
            notice: vec![3],
        },
        &[&[32], &[0x55; 16], &[1; 16], &[1, 3]],
    );
    known(
        &Notify {
            users: Vec::new(),
            notice: vec![3],
        },
        &[&[0, 1, 3]],
    );
}

#[test]
fn contents() {
    let content = |kind, body: &str| {
        let seen = Seen {
            count: 258,
            head: [0x4E; 32],
        };
        Content::new(1_900_000_000_123, seen, kind, body.into())
    };
    for (kind, number) in [(ContentKind::Text, 1), (ContentKind::Action, 2)] {
        known(
            &content(kind, "grüß dich"),
            &[
                &[1],
                &[0, 0, 1, 0xBA, 0x60, 0xD3, 0x38, 0x7B],
                &[0, 0, 1, 2],
                &[0x4E; 32],
                &[number],
                b"\x0Bgr\xC3\xBC\xC3\x9F dich",
            ],
        );
    }
}

/// A list or a text of which a test chooses the length.
trait Resize {
    fn resize_to(&mut self, count: usize);
}

impl<T: Clone> Resize for Vec<T> {
    fn resize_to(&mut self, count: usize) {
        let element = self[0].clone();
        self.resize(count, element);
    }
}

impl Resize for String {
    fn resize_to(&mut self, count: usize) {
        *self = self[..1].repeat(count);
    }
}

/// A list or a text in a structure.
struct Field<'a> {
    /// The encoding of what stands before it.
    before: &'a [u8],
    /// The encoding of one element.
    element: &'a [u8],
    /// The encoding of what follows.
    after: &'a [u8],
    /// The shortest and the longest valid length.
    range: [usize; 2],
}

fn field<'a>(before: &'a [u8], element: &'a [u8], after: &'a [u8], range: [usize; 2]) -> Field<'a> {
    Field {
        before,
        element,
        after,
        range,
    }
}

/// Reads and writes the structure with the shortest and the longest valid vector, and refuses to
/// read and to write it with one element less or more.
#[track_caller]
fn edges<T: Serialize + Deserialize + Debug, V: Resize>(
    field: Field<'_>,
    access: impl Fn(&mut T) -> &mut V,
) {
    let [min, max] = field.range;
    let bytes = |count| {
        let list = vector(&field.element.repeat(count));
        [field.before, &list, field.after].concat()
    };
    let mut value = read::<T>(&bytes(max)).expect("the longest one is valid");
    assert_eq!(write(&value).unwrap(), bytes(max));
    access(&mut value).resize_to(max + 1);
    assert_eq!(write(&value), Err(EncodingError::Limit));
    assert_eq!(
        read::<T>(&bytes(max + 1)).unwrap_err(),
        EncodingError::Limit
    );
    access(&mut value).resize_to(min);
    assert_eq!(write(&value).unwrap(), bytes(min));
    read::<T>(&bytes(min)).expect("the shortest one is valid");
    if let Some(less) = min.checked_sub(1) {
        assert_eq!(
            read::<T>(&bytes(less)).unwrap_err(),
            EncodingError::Malformed
        );
        let mut value = read::<T>(&bytes(min)).unwrap();
        access(&mut value).resize_to(less);
        assert_eq!(write(&value), Err(EncodingError::Malformed));
    }
}

#[test]
fn the_lists_and_texts_of_requests_are_limited() {
    edges(
        field(&[], &[1; 24], &[], [1, 100]),
        |request: &mut GetRosters| &mut request.accounts,
    );
    edges(
        field(&[], &[1], &[0; 9], [1, 7_105]),
        |request: &mut PutRoster| &mut request.roster,
    );
    edges(
        field(&[], &[1; 16], &[], [1, 100]),
        |request: &mut DescribeAccounts| &mut request.accounts,
    );
    edges(
        field(&[], b"a", &[], [1, 32]),
        |request: &mut FindAccount| &mut request.nickname,
    );
    edges(
        field(&[], b"#", &[], [1, 64]),
        |request: &mut FindChannel| &mut request.name,
    );
    edges(
        field(&[], b"#", &[], [0, 64]),
        |request: &mut ListChannels| &mut request.after,
    );
    edges(
        field(&[], &[1], &[0], [0, 16_384]),
        |request: &mut PutPackages| &mut request.last_resort,
    );
    edges(
        field(&[0], &[1, 1], &[], [0, 32]),
        |request: &mut PutPackages| &mut request.one_time,
    );
    edges(
        field(&[], &[1], &[], [1, 16_384]),
        |package: &mut Package| &mut package.0,
    );
    edges(
        field(&CONVERSATION, &[1], &[], [1, 20_480]),
        |request: &mut Send| &mut request.message,
    );
    edges(
        field(&[], &[1], &[1, 1], [1, MAX_OBJECT_BYTES]),
        |request: &mut Create| &mut request.group_info,
    );
    edges(
        field(&[1, 1], &[1], &[], [1, MAX_OBJECT_BYTES]),
        |request: &mut Create| &mut request.ratchet_tree,
    );
    let start = [&CONVERSATION[..], &[0; 8], &[1, 1, 1, 1]].concat();
    edges(
        field(&start[..40], &[1], &[1, 1, 0], [1, MAX_OBJECT_BYTES]),
        |request: &mut Commit| &mut request.commit,
    );
    edges(
        field(&start[..42], &[1], &[0], [1, MAX_OBJECT_BYTES]),
        |request: &mut Commit| &mut request.group_info,
    );
    edges(
        field(&start, &[1], &[], [0, MAX_OBJECT_BYTES]),
        |request: &mut Commit| &mut request.welcome,
    );

    // At most one approved link comes with a roster.
    let approved = [1; 1_248];
    for (count, valid) in [(0, true), (1, true), (2, false)] {
        let bytes = [&[1, 1][..], &[0; 8], &vector(&approved.repeat(count))].concat();
        let expected = if valid {
            Ok(count)
        } else {
            Err(EncodingError::Limit)
        };
        let request = read::<PutRoster>(&bytes);
        assert_eq!(
            request.map(|request| request.approved.iter().count()),
            expected
        );
    }
}

#[test]
fn the_lists_and_texts_of_answers_are_limited() {
    edges(
        field(&[], &[0], &[], [0, 100]),
        |answer: &mut RosterEntries| &mut answer.entries,
    );
    edges(
        field(&[2], &[1], &[], [1, 7_105]),
        |entry: &mut RosterEntry| match entry {
            RosterEntry::Roster(roster) => roster,
            _ => panic!("not a roster"),
        },
    );
    edges(
        field(&[], &[0, 0], &[], [0, 100]),
        |answer: &mut Descriptions| &mut answer.descriptions,
    );
    edges(
        field(&[], b"a", &[0], [0, 32]),
        |answer: &mut Description| &mut answer.label,
    );
    edges(
        field(&[0], b"a", &[], [0, 32]),
        |answer: &mut Description| &mut answer.nickname,
    );
    // The channels of a list have different names.
    let list = |count: u16| ChannelList {
        channels: (0..count)
            .map(|number| ChannelInfo {
                conversation: conversation(),
                name: format!("#{number:03}"),
                topic: String::new(),
                join: JoinRule::Open,
                accounts: 0,
            })
            .collect(),
        more: false,
    };
    let bytes = |count: u16| {
        let info = |number| {
            let name = format!("\x04#{number:03}");
            [&CONVERSATION[..], name.as_bytes(), &[0, 2], &[0; 4]].concat()
        };
        let list: Vec<u8> = (0..count).flat_map(info).collect();
        [vector(&list), vec![0]].concat()
    };
    known(&list(2), &[&bytes(2)]);
    assert_eq!(write(&list(100)).unwrap(), bytes(100));
    assert_eq!(read::<ChannelList>(&bytes(100)).unwrap(), list(100));
    assert_eq!(write(&list(101)), Err(EncodingError::Limit));
    assert_eq!(read::<ChannelList>(&bytes(101)), Err(EncodingError::Limit));
    let info = [&CONVERSATION[..], b"\x01#\x00\x01", &[0; 4]].concat();
    edges(
        field(&info[..32], b"#", &info[34..], [1, 64]),
        |answer: &mut ChannelInfo| &mut answer.name,
    );
    edges(
        field(&info[..34], b"a", &info[35..], [0, 390]),
        |answer: &mut ChannelInfo| &mut answer.topic,
    );
    let (_, link) = link_request();
    let link = [&link[..], &MAC, &[1], &[1; 1_312]].concat();
    edges(field(&link, &[1], &[], [1, 7_105]), |answer: &mut Link| {
        &mut answer.approved.as_mut().unwrap().roster
    });
    let claimed = [&DEVICE[..], &[1, 1]].concat();
    edges(
        field(&[], &claimed, &[], [0, 16]),
        |answer: &mut ClaimedPackages| &mut answer.packages,
    );
    edges(
        field(&[0; 12], &[1], &[], [0, 262_144]),
        |answer: &mut DownloadPart| &mut answer.part,
    );
    edges(
        field(&[1], b"a", &[], [0, 255]),
        |answer: &mut Failure| match answer {
            Failure::Invalid { reason } => reason,
            _ => panic!("another failure"),
        },
    );
}

#[test]
fn the_lists_and_texts_of_other_structures_are_limited() {
    edges(
        field(&[1; 64], b"a", &[0; 8], [0, 32]),
        |device: &mut RosterDevice| &mut device.name,
    );
    let key = SigningKey::from_seed(&[1; 64]).public_key();
    let finish = [key.as_bytes().as_slice(), &[1; 3_373]].concat();
    edges(
        field(&finish, &[1], &[], [1, 7_105]),
        |finish: &mut DeviceLoginFinish| &mut finish.roster,
    );
    let entry = |kind| [&[0; 16][..], &[kind]].concat();
    edges(
        field(&entry(1), &[1], &[], [1, MAX_OBJECT_BYTES]),
        |entry: &mut LogEntry| match &mut entry.event {
            Event::Commit(commit) => commit,
            _ => panic!("another entry"),
        },
    );
    edges(
        field(&entry(3), &[1], &[], [1, 20_480]),
        |entry: &mut LogEntry| match &mut entry.event {
            Event::Message(message) => message,
            _ => panic!("another entry"),
        },
    );
    edges(
        field(&[0; 8], &[1], &[1, 1], [1, MAX_OBJECT_BYTES]),
        |object: &mut WelcomeObject| &mut object.welcome,
    );
    edges(
        field(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1], &[1], &[], [1, 4 << 20]),
        |object: &mut WelcomeObject| &mut object.ratchet_tree,
    );
    edges(
        field(&[0; 8], &[1], &[1, 1], [1, MAX_OBJECT_BYTES]),
        |object: &mut GroupObject| &mut object.group_info,
    );
    edges(
        field(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1], &[1], &[], [1, 4 << 20]),
        |object: &mut GroupObject| &mut object.ratchet_tree,
    );
    edges(
        field(&[1; 16], &[1], &[], [1, MAX_OBJECT_BYTES]),
        |call: &mut Call| &mut call.request,
    );
    edges(
        field(&[0], &[1], &[], [1, MAX_OBJECT_BYTES]),
        |object: &mut Notify| &mut object.notice,
    );
    let content = [&[1; 1][..], &[0; 44], &[1]].concat();
    edges(
        field(&content, b"a", &[], [1, 16_384]),
        |content: &mut Content| &mut *content.body,
    );
}

/// Bytes of a structure and which values one of them may have.
#[track_caller]
fn only<T: Deserialize>(bytes: &[u8], position: usize, valid: &[u8]) {
    for value in 0..=u8::MAX {
        let mut changed = bytes.to_vec();
        changed[position] = value;
        let result = read::<T>(&changed);
        assert_eq!(result.is_ok(), valid.contains(&value), "the value {value}");
    }
}

#[test]
fn unknown_values_are_refused() {
    // Versions.
    only::<DeviceLoginStart>(&[&[0, 1][..], &[7; 64]].concat(), 0, &[0]);
    only::<DeviceLoginStart>(&[&[0, 1][..], &[7; 64]].concat(), 1, &[1]);
    let (_, link) = link_request();
    only::<LinkRequest>(&link, 0, &[0]);
    only::<LinkRequest>(&link, 1, &[1]);
    let content = [&[1][..], &[0; 44], b"\x01\x01a"].concat();
    only::<Content>(&content, 0, &[1]);

    // Enumerations.
    only::<Content>(&content, 45, &[1, 2]);
    only::<RosterEntry>(&[0], 0, &[0, 1]);
    only::<RosterEntry>(&[2, 1, 1], 0, &[2]);
    let info = [&CONVERSATION[..], b"\x01#\x00\x01", &[0; 4]].concat();
    only::<ChannelInfo>(&info, 35, &[1, 2]);
    let state = [&CONVERSATION[..], &[0; 24], &[0, 0, 1]].concat();
    only::<ConversationState>(&state, 56, &[0, 1]);
    only::<ConversationState>(&state, 57, &[0, 1]);
    only::<ConversationState>(&state, 58, &[1, 2, 3]);
    only::<ChannelList>(&[0, 0], 1, &[0, 1]);
    let entry = [&[0; 16][..], &[2], &ACCOUNT].concat();
    only::<Event>(&entry[16..], 0, &[2, 4]);
    only::<Event>(&[3, 1, 1], 0, &[1, 3]);
    let download = [&CONVERSATION[..], &[1], &[0; 8]].concat();
    only::<Download>(&download, 32, &[1, 2]);
    only::<Notice>(&[&[2][..], &CONVERSATION, &[0; 8]].concat(), 0, &[2]);
    only::<Notice>(&[3], 0, &[3]);
    let link = [&link[..], &MAC, &[0]].concat();
    only::<Link>(&link, link.len() - 1, &[0]);

    // Operations: 11 is the only one without an argument.
    only::<Request>(&[11], 0, &[11]);
    let conversation = [&[14][..], &CONVERSATION].concat();
    only::<Request>(&conversation, 0, &[14, 19]);
    // Statuses: those without a value.
    only::<Failure>(&[2], 0, &[2, 3, 5, 7, 8, 10]);
    for status in 0..=u8::MAX {
        let answer = Close::decode_answer(&[status]);
        assert_eq!(answer.is_ok(), [0, 2, 3, 5, 7, 8, 10].contains(&status));
    }
}

#[test]
fn a_length_has_one_form() {
    // The nickname "bob" with its length in one, two, four and eight bytes.
    let nickname = |length: &[u8]| read::<FindAccount>(&[length, b"bob"].concat());
    assert_eq!(nickname(&[3]).unwrap().nickname, "bob");
    for length in [
        &[0x40, 3][..],
        &[0x80, 0, 0, 3],
        &[0xC0, 0, 0, 0, 0, 0, 0, 3],
        // Longer than what follows, up to the largest length there is.
        &[4],
        &[0xBF, 0xFF, 0xFF, 0xFF],
    ] {
        nickname(length).unwrap_err();
    }
    // 63 and 64 are the edges of the first form, 16,383 and 16,384 those of the second.
    for (count, start) in [
        (63, &[1, 63][..]),
        (64, &[1, 0x40, 64]),
        (16_383, &[1, 0x7F, 0xFF]),
        (16_384, &[1, 0x80, 0, 0x40, 0]),
    ] {
        let commit = Event::Commit(vec![9; count]);
        let bytes = write(&commit).unwrap();
        assert_eq!(bytes, [start, &vec![9; count]].concat());
        assert_eq!(read::<Event>(&bytes).unwrap(), commit);
    }
    // The elements of a list have to end where the list ends.
    let accounts = [&[31][..], &[1; 31]].concat();
    assert_eq!(
        read::<DescribeAccounts>(&accounts),
        Err(EncodingError::Malformed)
    );
    let entries = [&[2][..], &[2, 5], &[1; 5]].concat();
    assert_eq!(
        read::<RosterEntries>(&entries),
        Err(EncodingError::Malformed)
    );
}

#[test]
fn texts_have_the_right_characters() {
    let nickname = |text: &[u8]| read::<FindAccount>(&vector(text));
    nickname("Zoë".as_bytes()).unwrap();
    for text in [&[0xFF][..], b"\xC3", b"a\xC0\x80"] {
        assert_eq!(nickname(text), Err(EncodingError::Malformed));
    }
    // A reason is printable ASCII.
    let reason = |text: &str| Failure::Invalid {
        reason: text.into(),
    };
    for (text, valid) in [
        (" ~", true),
        ("", true),
        ("\u{7f}", false),
        ("a\nb", false),
        ("ü", false),
    ] {
        assert_eq!(reason(text).encode().is_ok(), valid);
        let bytes = [&[1][..], &vector(text.as_bytes())].concat();
        assert_eq!(Failure::decode(&bytes).is_ok(), valid);
    }
    assert_eq!(Failure::invalid("a\tü~"), reason("a??~"));
    let long = Failure::invalid("ü".repeat(300));
    assert_eq!(long, reason(&"?".repeat(255)));
    assert_eq!(long.encode().unwrap().len(), Failure::MAX_BYTES);
}

/// An object of a client connection has at most 512 KiB, one between two servers 64 KiB more.
#[test]
fn whole_objects_are_limited() {
    // The operation, the ID, a number, and two lengths of 4 bytes.
    let fields = 1 + 32 + 8 + 4 + 4 + 1;
    let commit = |length: usize| {
        Request::from(Commit {
            conversation: conversation(),
            after: 1,
            commit: vec![1; 100_000],
            group_info: vec![1; length - 100_000 - fields],
            welcome: Vec::new(),
        })
    };
    let bytes = commit(MAX_OBJECT_BYTES).encode().unwrap();
    assert_eq!(bytes.len(), MAX_OBJECT_BYTES);
    assert_eq!(Request::decode(&bytes).unwrap(), commit(MAX_OBJECT_BYTES));
    let long = commit(MAX_OBJECT_BYTES + 1);
    assert_eq!(long.encode(), Err(EncodingError::Limit));
    let bytes = write(&long).unwrap();
    assert_eq!(Request::decode(&bytes), Err(EncodingError::Limit));

    // The status, the epoch, the total and a length.
    let answer = |length: usize| {
        Ok(Fetched {
            entries: vec![LogEntry {
                sequence: 1,
                accepted_at: 1,
                event: Event::Commit(vec![1; length - 1 - 4 - 17 - 4 - 8]),
            }],
            head: 1,
        })
    };
    let bytes = Fetch::encode_answer(&answer(MAX_OBJECT_BYTES)).unwrap();
    assert_eq!(bytes.len(), MAX_OBJECT_BYTES);
    assert_eq!(
        Fetch::decode_answer(&bytes).unwrap(),
        answer(MAX_OBJECT_BYTES)
    );
    let long = answer(MAX_OBJECT_BYTES + 1);
    assert_eq!(Fetch::encode_answer(&long), Err(EncodingError::Limit));
    let bytes = [&[0], write(&long.unwrap()).unwrap().as_slice()].concat();
    assert_eq!(Fetch::decode_answer(&bytes), Err(EncodingError::Limit));

    // Between two servers there is always room for the longest request and notice.
    let user = UserId::from_bytes([1; 16]);
    let call = Call {
        user,
        request: vec![1; MAX_OBJECT_BYTES],
    };
    assert_eq!(Call::decode(&call.encode().unwrap()).unwrap(), call);
    let notify = |users, notice: usize| Notify {
        users: vec![user; users],
        notice: vec![1; notice],
    };
    let notice = MAX_LINK_OBJECT_BYTES - 4 - 4_096 * 16 - 4;
    let largest = notify(4_096, notice);
    let bytes = largest.encode().unwrap();
    assert_eq!(bytes.len(), MAX_LINK_OBJECT_BYTES);
    assert_eq!(Notify::decode(&bytes).unwrap(), largest);
    let long = notify(4_096, notice + 1);
    assert_eq!(long.encode(), Err(EncodingError::Limit));
    let bytes = write(&long).unwrap();
    assert_eq!(Notify::decode(&bytes), Err(EncodingError::Limit));
}
