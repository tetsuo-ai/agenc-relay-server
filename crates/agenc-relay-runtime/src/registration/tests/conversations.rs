//! Clients with devices use the encrypted chats over a whole node: what a connection may ask, who
//! gets which answer, and who hears of it.
#![forbid(unsafe_code)]

use agenc_relay_admin::{ShowTarget, StatsSelector};
use agenc_relay_auth::ACCOUNT_REQUEST_BYTES;
use agenc_relay_client_wire::split_payload;
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::limits::{MAX_GUEST_REQUEST_BYTES, MAX_OBJECT_BYTES};
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{
    Acknowledge, Create, Download, Event, Failure, FindChannel, GetRosters, GroupObject, Item,
    Known, LogEntry, Notice, Position, PutPackages, Request, Sync,
};
use agenc_relay_testkit::chats::{self, Heard, Person, Phone};
use agenc_relay_types::{ChannelName, NetworkId};

use super::support::{NODE, Node, TestResult, saw};
use super::*;
use crate::state_core::{AdminCoreFailure, Shown, ShownEncryptedChannel};
use crate::test_support::FrameSink;

pub(super) const CAPABILITIES: &str = "sasl batch agenc.ag/e2ee";
/// What the clock of the node shows, in Unix seconds. Real key packages are not valid in 1970.
pub(super) const NOW: u64 = 1_900_000_000;
const NOW_MILLIS: u64 = NOW * 1_000;
/// A little less than the time after which the relay looks for what it can delete.
const ALMOST_A_MINUTE: u64 = 59_900;

/// Somebody with one phone, which is connected.
pub(super) struct Member {
    person: Person,
    phone: Phone,
    /// The connection of the phone.
    pub(super) number: u64,
    sink: Arc<FrameSink>,
}

pub(super) fn node() -> TestResult<Node> {
    let mut node = Node::new()?;
    node.context()?.set_wall_for_test(NOW);
    Ok(node)
}

/// Creates an account and connects its phone.
pub(super) async fn add_member(
    node: &mut Node,
    seed: u8,
    capabilities: &str,
) -> TestResult<Member> {
    let number = u64::from(seed);
    let network = node.network();
    let anybody = agenc_relay_testkit::account_id(seed);
    let root = Person::new(network, anybody, number).root();
    let creation = number + 100;
    node.negotiate(creation, "sasl")?;
    let login_name = format!("person-{seed}");
    let account = node.create_account(creation, &login_name, root).await?;
    let mut person = Person::new(network, account, number);
    let phone = Phone::new(&person, NOW_MILLIS);
    let sink = connect(node, &mut person, &phone, number, capabilities).await?;
    Ok(Member {
        person,
        phone,
        number,
        sink,
    })
}

/// Connects a phone, which is the only one of its owner from now on.
async fn connect(
    node: &mut Node,
    person: &mut Person,
    phone: &Phone,
    number: u64,
    capabilities: &str,
) -> TestResult<Arc<FrameSink>> {
    let roster = person.sign_roster([phone], NOW_MILLIS);
    let sink = node.negotiate(number, capabilities)?;
    let codes = node.log_in_device(number, phone, &roster, [7; 32]).await?;
    assert_eq!(codes, ["903"]);
    node.enter(number, &format!("phone-{number}")).await?;
    Ok(sink)
}

/// A channel that everybody can find and enter.
fn open_channel(network: NetworkId, name: &str, admin: &Member) -> ConversationPolicy {
    let admins = [admin.person.principal()];
    ConversationPolicy::channel(network, chats::open_channel(name, &admins))
}

/// Has a member create an open channel.
pub(super) async fn create(
    node: &mut Node,
    member: &mut Member,
    name: &str,
) -> TestResult<ConversationId> {
    let policy = open_channel(node.network(), name, member);
    let (id, create) = member.phone.create(&policy, NOW_MILLIS);
    let created = node.request(member.number, &create).await??;
    assert_eq!(created.conversation, id);
    Ok(id)
}

/// Has another member enter an open channel by itself. The first one hears of it.
pub(super) async fn join(
    node: &mut Node,
    member: &mut Member,
    first: &mut Member,
    id: ConversationId,
) -> TestResult {
    let download = Download {
        conversation: id,
        item: Item::Group,
        offset: 0,
    };
    let part = node.request(member.number, &download).await??;
    assert_eq!(part.part.len(), usize::try_from(part.total)?);
    let commit = member.phone.join(id, &GroupObject::decode(&part.part)?)?;
    let accepted = node.request(member.number, &commit).await??;
    member.phone.start_after(id, accepted.sequence);
    let (conversation, entry) = only_entry(notices(&first.sink, 0)?)?;
    assert_eq!(conversation, id);
    assert_eq!(first.phone.read(id, &entry)?, Heard::Changed);
    Ok(())
}

/// The notices that a client has got after the first `known`.
fn notices(sink: &FrameSink, known: usize) -> TestResult<Vec<Notice>> {
    let all = sink.objects().notices;
    let new = all.iter().skip(known).map(|notice| Notice::decode(notice));
    Ok(new.collect::<Result<_, _>>()?)
}

/// The entry of a log that the only notice brings.
fn only_entry(notices: Vec<Notice>) -> TestResult<(ConversationId, LogEntry)> {
    match <[Notice; 1]>::try_from(notices) {
        Ok(
            [
                Notice::Entry {
                    conversation,
                    entry,
                },
            ],
        ) => Ok((conversation, entry)),
        other => Err(format!("not one entry: {other:?}").into()),
    }
}

#[tokio::test]
async fn how_much_a_client_may_ask_depends_on_its_login() -> TestResult {
    let mut node = node()?;
    let guest = node.negotiate(1, CAPABILITIES)?;
    assert_eq!(guest.objects().limit, 0);
    node.enter(1, "guest").await?;
    assert_eq!(guest.objects().limit, MAX_GUEST_REQUEST_BYTES);

    let owner = node.negotiate(2, CAPABILITIES)?;
    node.create_account(2, "owner", [5; 32]).await?;
    node.enter(2, "owner").await?;
    assert_eq!(owner.objects().limit, MAX_GUEST_REQUEST_BYTES);

    let ann = add_member(&mut node, 3, CAPABILITIES).await?;
    assert_eq!(ann.sink.objects().limit, MAX_OBJECT_BYTES);
    // Clients say at any time what they want to use.
    node.line(ann.number, "CAP REQ :-agenc.ag/e2ee")?;
    assert_eq!(ann.sink.objects().limit, 0);
    node.line(ann.number, "CAP REQ :agenc.ag/e2ee")?;
    assert_eq!(ann.sink.objects().limit, MAX_OBJECT_BYTES);

    let bob = add_member(&mut node, 4, "sasl batch").await?;
    assert_eq!(bob.sink.objects().limit, 0);
    Ok(())
}

#[tokio::test]
async fn the_members_of_a_channel_hear_of_each_message() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let mut bob = add_member(&mut node, 2, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    join(&mut node, &mut bob, &mut ann, id).await?;
    assert_eq!(notices(&bob.sink, 0)?, [], "it knows that it has joined");

    let message = ann.phone.say(id, "hello", NOW_MILLIS);
    let accepted = node.request(ann.number, &message).await??;
    let (_, entry) = only_entry(notices(&bob.sink, 0)?)?;
    assert_eq!(entry.sequence, accepted.sequence);
    assert!(matches!(entry.event, Event::Message { .. }));
    let heard = bob.phone.read(id, &entry)?;
    assert!(matches!(heard, Heard::Text(_, text, _) if text == "hello"));
    assert_eq!(notices(&ann.sink, 1)?, [], "it knows what it has written");

    // Without the capability the client could not read the lines of a notice.
    node.line(bob.number, "CAP REQ :-agenc.ag/e2ee")?;
    let message = ann.phone.say(id, "are you there?", NOW_MILLIS);
    assert!(node.request(ann.number, &message).await?.is_ok());
    assert_eq!(notices(&bob.sink, 1)?, []);
    Ok(())
}

#[tokio::test]
async fn every_request_of_a_session_is_answered_under_its_number() -> TestResult {
    let mut node = node()?;
    let ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let guest = node.negotiate(2, CAPABILITIES)?;
    node.enter(2, "guest").await?;

    let known = node.request(ann.number, &Sync {}).await??;
    assert_eq!(known.conversations, []);
    // This is no request at all.
    let number = node.post(ann.number, b"?")?;
    assert_eq!(number, 2);
    let (answered, answer) = ann.sink.objects().answers.pop().ok_or("no answer")?;
    assert_eq!(answered, number);
    let answer = <Sync as agenc_relay_conversations::service::Operation>::decode_answer(&answer)?;
    assert!(matches!(answer, Err(Failure::Invalid { .. })));

    let refused = node.request(2, &Sync {}).await?;
    assert_eq!(refused, Err(Failure::Forbidden));
    // A guest cannot find out what rosters there are.
    let rosters = GetRosters {
        accounts: vec![Known {
            account: ann.person.principal().account,
            known: 0,
        }],
    };
    let refused = node.request(2, &rosters).await?;
    assert_eq!(refused, Err(Failure::Forbidden));
    assert_eq!(guest.objects().answers.len(), 2);

    // Nobody waits for the answer to a request of a session that is over.
    node.line(2, "QUIT")?;
    assert!(!node.is_open(2)?);
    node.post(2, b"?")?;
    assert_eq!(guest.objects().answers.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_request_that_storage_refuses_is_repeated_later() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let policy = open_channel(node.network(), "#talk", &ann);
    let (id, create): (_, Create) = ann.phone.create(&policy, NOW_MILLIS);
    let request = agenc_relay_conversations::service::Request::from(create.clone()).encode()?;
    for (error, expected) in [
        (
            StorageError::QueueFull,
            Failure::Busy { retry_after: 1_000 },
        ),
        (StorageError::LimitExceeded, Failure::Limit),
    ] {
        node.post(ann.number, &request)?;
        node.finish_work().await?;
        node.refuse_batch(error)?;
        let (_, answer) = ann.sink.objects().answers.pop().ok_or("no answer")?;
        let answer =
            <Create as agenc_relay_conversations::service::Operation>::decode_answer(&answer)?;
        assert_eq!(answer, Err(expected));
    }
    let created = node.request(ann.number, &create).await??;
    assert_eq!(created.conversation, id);
    Ok(())
}

#[tokio::test]
async fn an_operator_sees_a_channel_and_closes_it() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let mut bob = add_member(&mut node, 2, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    join(&mut node, &mut bob, &mut ann, id).await?;
    let message = ann.phone.say(id, "hello", NOW_MILLIS);
    node.request(ann.number, &message).await??;

    let channel = ShowTarget::NamedChannel(ChannelName::parse("#Talk")?);
    let account = ShowTarget::Account(ann.person.principal().account);
    let shown = node.state()?.fixture_show(&channel);
    let Ok(Shown::EncryptedChannel(shown)) = shown else {
        return Err(format!("no channel: {shown:?}").into());
    };
    let bytes = shown.bytes;
    let expected = ShownEncryptedChannel {
        name: "#talk".to_owned(),
        is_frozen: false,
        accounts: 2,
        devices: 2,
        entries: 2,
        bytes,
    };
    assert_eq!(shown, expected);
    let conversations = |shown| match shown {
        Ok(Shown::Account(account)) => Ok((account.devices, account.conversations)),
        other => Err(format!("no account: {other:?}")),
    };
    let shown = node.state()?.fixture_show(&account);
    assert_eq!(conversations(shown), Ok((1, 1)));
    let figures = node.state()?.fixture_figures(StatsSelector::Conversations);
    let (limit, memory, memory_limit) = (figures[6], figures[7], figures[8]);
    let expected = [0, 1, 0, 0, 0, bytes, limit, memory, memory_limit, 0, 0];
    assert_eq!(figures, expected);
    assert!((4_096..8_192).contains(&memory), "{memory}");

    let closed = node.operate("CHANNEL CLOSE #TALK :spam").await?;
    assert_eq!(closed, Ok(()));
    for member in [&ann, &bob] {
        let last = notices(&member.sink, 1)?;
        assert_eq!(last, [Notice::Changed]);
        let known = node.request(member.number, &Sync {}).await??;
        assert_eq!(known.conversations, []);
        let find = FindChannel {
            name: "#talk".to_owned(),
        };
        let found = node.request(member.number, &find).await?;
        assert_eq!(found, Err(Failure::NotFound));
    }
    let shown = node.state()?.fixture_show(&channel);
    assert_eq!(shown, Err(AdminCoreFailure::InvalidTarget));
    let shown = node.state()?.fixture_show(&account);
    assert_eq!(conversations(shown), Ok((1, 0)));
    let again = node.operate("CHANNEL CLOSE #talk :spam").await?;
    assert_eq!(again, Err(AdminCoreFailure::InvalidTarget));

    // The rows of the channel are deleted, and somebody else can have its name.
    while node.go_on().await? {}
    let figures = node.state()?.fixture_figures(StatsSelector::Conversations);
    assert_eq!(figures, [0, 0, 0, 0, 0, 0, limit, 0, memory_limit, 0, 0]);
    let next = create(&mut node, &mut bob, "#talk").await?;
    assert_ne!(next, id);
    Ok(())
}

/// What a client reads after a line that it sends. That there is no such channel is told a little
/// later.
async fn reply(node: &mut Node, number: u64, sink: &FrameSink, line: &str) -> TestResult<String> {
    let known = sink.lines().len();
    node.line(number, line)?;
    for _ in 0..32 {
        let lines = sink.lines().split_off(known);
        if !lines.is_empty() {
            return Ok(lines.join("\n"));
        }
        let context = node.context()?;
        if context.crypto_mut().in_flight() > 0 {
            node.finish_work().await?;
        } else if context.is_storing() {
            node.settle().await?;
        } else {
            node.advance(50)?;
        }
    }
    Err(format!("no answer to {line}").into())
}

#[tokio::test]
async fn an_encrypted_channel_is_none_of_the_ordinary_chat() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    create(&mut node, &mut ann, "#talk").await?;
    let sam = node.register(2, "sam").await?;
    let amy = node.negotiate(3, "standard-replies")?;
    node.enter(3, "amy").await?;
    for (number, sink, refusal) in [
        (2, &sam, "403 sam #Talk"),
        (3, &amy, "FAIL JOIN E2EE_REQUIRED #Talk"),
    ] {
        for line in ["JOIN #Talk", "JOIN #Talk some-key"] {
            let reply = reply(&mut node, number, sink, line).await?;
            let expected = format!(":{NODE} {refusal} :The channel is encrypted");
            assert_eq!(reply, expected, "{line}");
        }
    }
    // For everything else there is no such channel.
    for line in [
        "TOPIC #talk",
        "NAMES #talk",
        "MODE #talk",
        "PRIVMSG #talk :hello",
        "PART #talk",
        "WHO #talk",
        "KICK #talk amy",
        "INVITE amy #talk",
    ] {
        let missing = reply(&mut node, 2, &sam, &line.replace("#talk", "#none")).await?;
        let reply = reply(&mut node, 2, &sam, line).await?;
        assert_eq!(reply, missing.replace("#none", "#talk"), "{line}");
    }

    // The name is free as soon as the channel is closed.
    let closed = node.operate("CHANNEL CLOSE #talk :spam").await?;
    assert_eq!(closed, Ok(()));
    let joined = reply(&mut node, 2, &sam, "JOIN #talk").await?;
    assert!(joined.contains(" JOIN #talk"), "{joined}");
    let policy = open_channel(node.network(), "#talk", &ann);
    let (_, create) = ann.phone.create(&policy, NOW_MILLIS);
    let refused = node.request(ann.number, &create).await?;
    assert_eq!(refused, Err(Failure::Conflict));
    Ok(())
}

#[tokio::test]
async fn a_closed_channel_stays_closed() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    let closed = node.operate("CHANNEL CLOSE #talk :spam").await?;
    assert_eq!(closed, Ok(()));

    // The relay starts again before it has deleted anything.
    node.restart()?;
    node.context()?.set_wall_for_test(NOW);
    let channel = ShowTarget::NamedChannel(ChannelName::parse("#talk")?);
    let shown = node.state()?.fixture_show(&channel);
    assert_eq!(shown, Err(AdminCoreFailure::InvalidTarget));
    let (person, phone) = (&mut ann.person, &ann.phone);
    connect(&mut node, person, phone, ann.number, CAPABILITIES).await?;
    while node.go_on().await? {}
    // Now nothing is left of it, so that its name and even its ID can be used again.
    ann.phone.forget(id);
    let policy = open_channel(node.network(), "#talk", &ann);
    let create = ann.phone.create_as(id, &policy, NOW_MILLIS);
    let created = node.request(ann.number, &create).await??;
    assert_eq!(created.conversation, id);
    Ok(())
}

#[tokio::test]
async fn an_operator_sees_which_channels_have_to_be_replaced() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    for name in ["#talk", "#news"] {
        create(&mut node, &mut ann, name).await?;
    }
    node.restore().await?;
    node.context()?.set_wall_for_test(NOW);
    connect(&mut node, &mut ann.person, &ann.phone, 1, CAPABILITIES).await?;
    create(&mut node, &mut ann, "#news").await?;
    for (name, is_frozen) in [("#talk", true), ("#news", false)] {
        let channel = ShowTarget::NamedChannel(ChannelName::parse(name)?);
        let Ok(Shown::EncryptedChannel(shown)) = node.state()?.fixture_show(&channel) else {
            return Err("no encrypted channel".into());
        };
        assert_eq!(shown.is_frozen, is_frozen, "{name}");
    }
    let figures = node.state()?.fixture_figures(StatsSelector::Conversations);
    assert_eq!(figures[..4], [0, 2, 1, 0]);
    Ok(())
}

#[tokio::test]
async fn what_everybody_has_read_is_deleted_after_a_while() -> TestResult {
    everybody_reads_the_first_message(false).await
}

#[tokio::test]
async fn what_everybody_has_read_is_deleted_when_the_database_is_full() -> TestResult {
    everybody_reads_the_first_message(true).await
}

/// Lets the only member of a channel read a message, and waits until the relay has deleted it.
async fn everybody_reads_the_first_message(is_full: bool) -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    let message = ann.phone.say(id, "to myself", NOW_MILLIS);
    let accepted = node.request(ann.number, &message).await??;
    let positions = vec![Position {
        conversation: id,
        sequence: accepted.sequence,
    }];
    let acknowledge = Acknowledge { positions };
    node.request(ann.number, &acknowledge).await??;
    if is_full {
        node.fill_database()?;
    }

    let entries = |node: &mut Node| -> TestResult<u64> {
        let channel = ShowTarget::NamedChannel(ChannelName::parse("#talk")?);
        match node.state()?.fixture_show(&channel) {
            Ok(Shown::EncryptedChannel(channel)) => Ok(channel.entries),
            other => Err(format!("no channel: {other:?}").into()),
        }
    };
    node.advance(ALMOST_A_MINUTE)?;
    while node.go_on().await? {}
    assert_eq!(entries(&mut node)?, 1);
    // The minute began when the node started, and that takes some time as well.
    node.advance(ALMOST_A_MINUTE)?;
    while node.go_on().await? {}
    assert_eq!(entries(&mut node)?, 0);
    Ok(())
}

/// Nobody has asked the service for anything here.
#[tokio::test]
async fn a_new_roster_is_told_to_the_other_members() -> TestResult {
    let mut node = node()?;
    let mut ann = add_member(&mut node, 1, CAPABILITIES).await?;
    let mut bob = add_member(&mut node, 2, CAPABILITIES).await?;
    let id = create(&mut node, &mut ann, "#talk").await?;
    join(&mut node, &mut bob, &mut ann, id).await?;

    // Bob has a new phone and logs in with it. The old one is not on his roster any more.
    let phone = Phone::new(&bob.person, NOW_MILLIS);
    let roster = bob.person.sign_roster([&phone], NOW_MILLIS);
    node.negotiate(3, CAPABILITIES)?;
    let codes = node.log_in_device(3, &phone, &roster, [3; 32]).await?;
    assert_eq!(codes, ["903"]);
    while node.go_on().await? {}
    assert!(!node.is_open(bob.number)?, "{:?}", bob.sink.lines());
    assert!(saw(&bob.sink, "ERROR"));
    let (_, entry) = only_entry(notices(&ann.sink, 1)?)?;
    let account = bob.person.principal().account;
    assert_eq!(ann.phone.read(id, &entry)?, Heard::Directory(account));
    let commit = ann.phone.commit(
        id,
        Edit {
            remove: vec![bob.phone.device()],
            ..Edit::default()
        },
        NOW_MILLIS,
    )?;
    assert!(node.request(ann.number, &commit).await?.is_ok());
    Ok(())
}

#[tokio::test]
async fn an_answer_does_not_wait_for_anything_else() -> TestResult {
    let mut node = node()?;
    let ann = add_member(&mut node, 1, CAPABILITIES).await?;
    node.line(ann.number, "JOIN #plain")?;
    node.settle().await?;

    // The key of a channel and somebody's login keep the only worker busy.
    node.line(ann.number, "MODE #plain +k secretkey")?;
    node.negotiate(2, "sasl")?;
    node.line(2, "AUTHENTICATE AGENC-PASSWORD")?;
    for chunk in split_payload(&[7; ACCOUNT_REQUEST_BYTES]) {
        node.line(2, &format!("AUTHENTICATE {}", chunk.as_str()))?;
    }
    assert_eq!(node.context()?.crypto_mut().in_flight(), 2);
    let packages = PutPackages {
        last_resort: b"not a key package".to_vec(),
        one_time: Vec::new(),
    };
    let rosters = GetRosters {
        accounts: vec![Known {
            account: ann.person.principal().account,
            known: 0,
        }],
    };
    for request in [Request::from(packages), rosters.into()] {
        let number = node.post(ann.number, &request.encode()?)?;
        while node.go_on().await? {}
        let is_answered = || {
            let answers = ann.sink.objects().answers;
            answers.iter().any(|(answered, _)| *answered == number)
        };
        assert!(!is_answered());
        // The result of its own work brings the answer. Two results that come at almost the same
        // time can change places.
        while !is_answered() {
            node.finish_work().await?;
        }
    }
    Ok(())
}
