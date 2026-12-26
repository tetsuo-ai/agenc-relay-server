#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Writes the seeds of the fuzz targets `conversation_*`:
//!
//! ```text
//! cargo run -p agenc-relay-conversations --example conversation-seeds -- test-data/fuzz-corpus
//! ```
//!
//! Signatures and MLS objects contain random numbers, so no two runs write the same bytes. The
//! test `fuzz_seeds` checks the seeds that are committed.

#[path = "../tests/common/mod.rs"]
mod common;

use std::any::type_name;
use std::fmt::Debug;
use std::fs;
use std::path::PathBuf;

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::framing::{Kind, Outgoing};
use agenc_relay_conversations::identity::{Device, Roster, RosterDevice};
use agenc_relay_conversations::link::{
    ApprovedLink, LinkApproval, LinkApproved, LinkId, LinkRequest, LinkSecret,
};
use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginFinish, DeviceLoginStart};
use agenc_relay_conversations::message::{Content, ContentKind, Seen};
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::service::*;
use agenc_relay_conversations::stored::*;
use agenc_relay_crypto::{SealingKey, SigningKey};
use agenc_relay_types::{RecoveryEpoch, ServerId, UserId};
use common::{
    CONVERSATION, NETWORK, NOW, Phone, Rosters, account, channel, direct, person, policy, root_key,
};

/// A name and the bytes.
type Seed = (String, Vec<u8>);

fn main() {
    let corpus = std::env::args_os().nth(1).expect("the corpus directory");
    for (target, seeds) in [
        ("conversation_lines", lines()),
        ("conversation_messages", messages()),
        ("conversation_documents", documents()),
        ("conversation_rows", rows()),
        ("conversation_checks", checks()),
    ] {
        let directory = PathBuf::from(&corpus).join(target);
        fs::create_dir_all(&directory).expect("cannot make the directory");
        for (name, bytes) in seeds {
            fs::write(directory.join(name), bytes).expect("cannot write a seed");
        }
    }
}

/// A seed whose first byte says what the target does with the rest.
fn selected(selector: u8, name: &str, content: &[u8]) -> Seed {
    (name.into(), [&[selector], content].concat())
}

fn encoded(selector: u8, name: &str, value: &impl Encoded) -> Seed {
    selected(selector, name, &value.encode().unwrap())
}

/// The first word of the debug format, which is the name of a variant.
fn variant(value: &impl Debug) -> String {
    let text = format!("{value:?}");
    let end = text.find(|character: char| !character.is_alphanumeric());
    text[..end.unwrap_or(text.len())].into()
}

fn lines() -> Vec<Seed> {
    let object = |length: usize| (0..=255).cycle().take(length).collect::<Vec<u8>>();
    let cut = |kind, id, length: usize| Outgoing::new(kind, id, object(length).into()).unwrap();
    let text = |outgoing: &mut dyn Iterator<Item = String>| {
        outgoing.collect::<Vec<_>>().join("\n").into_bytes()
    };
    // The client has no memory for its second object, and the edge has none for its first.
    vec![
        selected(
            3,
            "client",
            &text(&mut cut(Kind::Client, 1, 7_000).chain(cut(Kind::Client, 0, 40))),
        ),
        selected(4, "coordinator", &text(&mut cut(Kind::Call, 7, 300))),
        selected(
            2,
            "edge",
            &text(&mut cut(Kind::Return, 7, 300).chain(cut(Kind::Notify, 0, 100))),
        ),
    ]
}

fn messages() -> Vec<Seed> {
    let mut seeds = Vec::new();
    for request in requests() {
        let name = format!("request.{}", variant(&request));
        seeds.push(encoded(0, &name, &request));
    }
    for notice in [
        Notice::Entry {
            conversation: CONVERSATION,
            entry: entry(Event::Message(b"message".to_vec())),
        },
        Notice::Advanced {
            conversation: CONVERSATION,
            head: 7,
        },
        Notice::Changed,
    ] {
        let name = format!("notice.{}", variant(&notice));
        seeds.push(encoded(1, &name, &notice));
    }
    let user = UserId::from_bytes([5; 16]);
    let call = Call {
        user,
        request: b"request".to_vec(),
    };
    let notify = Notify {
        users: vec![user],
        notice: b"notice".to_vec(),
    };
    seeds.push(encoded(2, "Call", &call));
    seeds.push(encoded(3, "Notify", &notify));
    for failure in [
        Failure::invalid("a reason"),
        Failure::Stale { epoch: 1, head: 2 },
        Failure::Busy { retry_after: 500 },
        Failure::Trimmed { first: 3 },
    ] {
        let name = format!("failure.{}", variant(&failure));
        seeds.push(encoded(4, &name, &failure));
    }
    for event in [
        Event::Commit(b"commit".to_vec()),
        Event::Left(account(1)),
        Event::Message(b"message".to_vec()),
        Event::Directory(account(1)),
    ] {
        let name = format!("entry.{}", variant(&event));
        seeds.push(encoded(5, &name, &entry(event)));
    }
    let welcome = WelcomeObject {
        sequence: 1,
        welcome: b"welcome".to_vec(),
        ratchet_tree: b"tree".to_vec(),
    };
    let seen = Seen {
        count: 1,
        head: [6; 32],
    };
    seeds.push(encoded(6, "WelcomeObject", &welcome));
    seeds.push(encoded(7, "GroupObject", &group_object()));
    seeds.push(encoded(
        8,
        "Content",
        &Content::new(NOW, seen, ContentKind::Text, "Hello".into()),
    ));
    seeds.extend(answers());
    seeds
}

fn entry(event: Event) -> LogEntry {
    LogEntry {
        sequence: 1,
        accepted_at: NOW,
        event,
    }
}

fn group_object() -> GroupObject {
    GroupObject {
        sequence: 1,
        group_info: b"group".to_vec(),
        ratchet_tree: b"tree".to_vec(),
    }
}

fn requests() -> Vec<Request> {
    let conversation = CONVERSATION;
    let link = LinkId::from_bytes([8; 16]);
    let known = Known {
        account: account(1),
        known: 3,
    };
    let approved = LinkApproved {
        link,
        sealed_root: Box::new([9; 1_200]),
        approval_mac: [10; 32],
    };
    let position = Position {
        conversation,
        sequence: 4,
    };
    vec![
        GetRosters {
            accounts: vec![known],
        }
        .into(),
        PutRoster {
            roster: b"roster".to_vec(),
            replaces: 3,
            approved: Some(approved),
        }
        .into(),
        DescribeAccounts {
            accounts: vec![account(1), account(2)],
        }
        .into(),
        FindAccount {
            nickname: "ann".into(),
        }
        .into(),
        FindChannel {
            name: "#lab".into(),
        }
        .into(),
        ListChannels {
            after: "#lab".into(),
        }
        .into(),
        LinkOpen {
            link,
            request: link_request(),
            request_mac: [11; 32],
        }
        .into(),
        LinkGet { link }.into(),
        PutPackages {
            last_resort: b"last".to_vec(),
            one_time: vec![Package(b"one".to_vec())],
        }
        .into(),
        ClaimPackages {
            conversation,
            account: account(2),
        }
        .into(),
        Sync {}.into(),
        Create {
            group_info: b"group".to_vec(),
            ratchet_tree: b"tree".to_vec(),
        }
        .into(),
        Commit {
            conversation,
            after: 7,
            commit: b"commit".to_vec(),
            group_info: b"group".to_vec(),
            welcome: b"welcome".to_vec(),
        }
        .into(),
        Leave { conversation }.into(),
        Send {
            conversation,
            message: b"message".to_vec(),
        }
        .into(),
        Fetch {
            conversation,
            after: 4,
        }
        .into(),
        Download {
            conversation,
            item: Item::Group,
            offset: 0,
        }
        .into(),
        Acknowledge {
            positions: vec![position],
        }
        .into(),
        Close { conversation }.into(),
    ]
}

fn answer<O: Operation>(selector: u8, output: O::Output) -> Seed {
    let operation = type_name::<O>().rsplit("::").next().unwrap();
    let bytes = O::encode_answer(&Ok(output)).unwrap();
    selected(selector, &format!("answer.{operation}"), &bytes)
}

fn answers() -> Vec<Seed> {
    let channel = ChannelInfo {
        conversation: CONVERSATION,
        name: "#lab".into(),
        topic: "tests".into(),
        join: JoinRule::Open,
        accounts: 2,
    };
    let approval = ApprovedLink {
        approval: link_approval(),
        approval_mac: [10; 32],
        roster: b"roster".to_vec(),
    };
    let claimed = Claimed {
        device: Device::new(person(1), b"leaf key").id(),
        package: Package(b"one".to_vec()),
    };
    let state = ConversationState {
        conversation: CONVERSATION,
        epoch: 1,
        head: 2,
        first: 1,
        frozen: false,
        welcome: true,
        standing: Standing::Member,
    };
    let accounts = Descriptions {
        descriptions: vec![Description {
            label: "Ann".into(),
            nickname: "ann".into(),
        }],
    };
    vec![
        answer::<GetRosters>(
            9,
            RosterEntries {
                entries: vec![
                    RosterEntry::None,
                    RosterEntry::Unchanged,
                    RosterEntry::Roster(b"roster".to_vec()),
                ],
            },
        ),
        answer::<PutRoster>(10, ()),
        answer::<DescribeAccounts>(11, accounts),
        answer::<FindAccount>(
            12,
            FoundAccount {
                account: account(1),
            },
        ),
        answer::<FindChannel>(13, channel.clone()),
        answer::<ListChannels>(
            14,
            ChannelList {
                channels: vec![channel],
                more: true,
            },
        ),
        answer::<LinkGet>(
            15,
            Link {
                request: link_request(),
                request_mac: [11; 32],
                approved: Some(approval),
            },
        ),
        answer::<ClaimPackages>(
            16,
            ClaimedPackages {
                packages: vec![claimed],
            },
        ),
        answer::<Sync>(
            17,
            SyncResult {
                roster_number: 3,
                one_time: 32,
                last_resort: NOW / 1_000,
                conversations: vec![state],
            },
        ),
        answer::<Create>(
            18,
            Created {
                conversation: CONVERSATION,
            },
        ),
        answer::<Fetch>(
            19,
            Fetched {
                entries: vec![entry(Event::Message(b"message".to_vec()))],
                head: 1,
            },
        ),
        answer::<Download>(
            20,
            DownloadPart::cut(1, &group_object().encode().unwrap(), 0),
        ),
    ]
}

fn link_request() -> LinkRequest {
    let login_key = SigningKey::from_seed(&[12; 64]).public_key();
    let seal_key = SealingKey::from_bytes([13; 32]).public_key().unwrap();
    LinkRequest::new(NETWORK, login_key, Box::new([14; 1_312]), seal_key)
}

fn link_approval() -> LinkApproval {
    LinkApproval {
        principal: person(1),
        roster_hash: [15; 32],
        sealed_root: Box::new([9; 1_200]),
    }
}

fn documents() -> Vec<Seed> {
    let channel = policy(channel(&[person(1), person(2)], JoinRule::Open));
    let phone = Phone::new(person(1), &Rosters::default());
    let leaf_key = phone.client().leaf_key;
    let login_key = SigningKey::from_seed(&[12; 64]);
    let device = RosterDevice::new(leaf_key, &login_key.public_key(), "phone".into(), 1);
    let id = device.id();
    let roster = Roster::sign(&root_key(1, 0), NETWORK, account(1), 1, 1, vec![device]).unwrap();
    let challenge = DeviceLoginChallenge {
        server: ServerId::from_bytes([16; 16]),
        recovery_epoch: RecoveryEpoch::from_bytes([17; 16]),
        time: NOW,
        challenge: [18; 32],
    };
    let signature = common::sign_credential(&person(1), leaf_key);
    let finish = [
        login_key.public_key().as_bytes().as_slice(),
        &[19; 3_373],
        b"\x06roster",
    ]
    .concat();
    let finish = DeviceLoginFinish::decode(&finish).unwrap();
    let secret = LinkSecret::parse("000G-40R4-0M30-E209-185G-R38E-1YZ0").unwrap();
    // Number, time, and two devices with the names `!` and a longer one.
    let two_devices = [[1; 16].as_slice(), &[3; 73], &[4; 73]].concat();
    vec![
        selected(0, "policy.Channel", &channel.encode().unwrap()),
        selected(0, "policy.Direct", &direct(1, 2).encode().unwrap()),
        selected(1, "roster", roster.as_bytes()),
        selected(2, "devices", &two_devices),
        selected(
            3,
            "credential",
            &[leaf_key, &signature.encode().unwrap()].concat(),
        ),
        selected(4, "link-code", secret.code().as_bytes()),
        encoded(5, "LinkRequest", &link_request()),
        encoded(6, "LinkApproval", &link_approval()),
        encoded(
            7,
            "DeviceLoginStart",
            &DeviceLoginStart::new(NETWORK, account(1), id),
        ),
        encoded(8, "DeviceLoginChallenge", &challenge),
        encoded(9, "DeviceLoginFinish", &finish),
    ]
}

/// What a relay stores of a conversation and of the key packages of a device.
fn rows() -> Vec<Seed> {
    let named = [person(1), person(2)];
    let channel = policy(channel(&named, JoinRule::Open));
    let earlier = StoredConversation::new(channel.clone(), account(3), None);
    let mut conversation = StoredConversation::new(channel, account(1), Some(&earlier));
    conversation.leave(account(2), Some(4));
    let mut members = StoredMembers::default();
    let mut log = StoredLog::new(NOW, 2_000);
    let day = 86_400_000;
    for (number, person) in (0..).zip(named) {
        let device = Device::new(person, &[number]);
        members.devices.insert(device, Member::new(number.into()));
        let now = NOW + u64::from(number) * day;
        log.append(now, Event::Commit(vec![1; 500]), day).unwrap();
        log.advance(log.epoch() + 1, 2_000, 1_000);
        log.append(now, Event::Message(vec![1; 100]), day).unwrap();
    }
    log.trim(2);
    let mut packages = StoredPackages::default();
    packages.packages.push(PackageEntry {
        hash: package_hash(b"one"),
        expires_at: NOW / 1_000,
    });
    let last_resort = StoredLastResort::new(NOW / 1_000, b"last".to_vec());
    vec![
        encoded(0, "StoredConversation", &conversation),
        encoded(1, "StoredMembers", &members),
        encoded(2, "StoredLog", &log),
        encoded(2, "StoredLog.new", &StoredLog::new(NOW, 2_000)),
        encoded(3, "StoredLastResort", &last_resort),
        encoded(4, "StoredPackages", &packages),
    ]
}

/// What devices really send.
fn checks() -> Vec<Seed> {
    let rosters = Rosters::default();
    let mut ann = Phone::new(person(1), &rosters);
    let bob = Phone::new(person(2), &rosters);
    let open = policy(channel(&[person(1)], JoinRule::Open));
    let relay = ann.create(&open, &rosters);
    let group = &relay.group;
    let mut seeds = Vec::new();
    let mut add = |name: &str, sender: &Phone, request: Request| {
        seeds.push((name.into(), sent(&sender.device, group, &request)));
    };

    let packages = PutPackages {
        last_resort: Vec::new(),
        one_time: vec![bob.package().package],
    };
    add("PutPackages", &bob, packages.into());
    let create = Create {
        group_info: group.group_info.clone(),
        ratchet_tree: group.ratchet_tree.clone(),
    };
    add("Create", &ann, create.into());
    let refresh = ann.prepare(Edit::default()).unwrap();
    add("Commit.refresh", &ann, refresh.into());
    ann.discard();
    let edit = Edit {
        add: vec![ann.check(&relay, &bob)],
        ..Edit::default()
    };
    let addition = ann.prepare(edit).unwrap();
    add("Commit.add", &ann, addition.into());
    ann.discard();
    let (_, join) = bob.client().join(CONVERSATION, group, 0).unwrap();
    add("Commit.join", &bob, join.into());
    let message = ann.encrypt("Hello");
    add("Send", &ann, message.into());
    seeds
}

/// The input of `conversation_checks`: the device, the stored group and the request.
fn sent(sender: &Device, group: &GroupObject, request: &Request) -> Vec<u8> {
    let group = group.encode().unwrap();
    [
        sender.principal.account.random().as_bytes().as_slice(),
        &sender.principal.root,
        &sender.leaf_hash,
        &u16::try_from(group.len()).unwrap().to_be_bytes(),
        &group,
        &request.encode().unwrap(),
    ]
    .concat()
}
