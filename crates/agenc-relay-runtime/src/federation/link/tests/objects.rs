//! The objects of the encrypted chats on a link. The clock is the one of the tests, so the waits
//! take no time.

use agenc_relay_conversations::framing::{FramingError as ObjectError, Kind};
use agenc_relay_conversations::limits::UNFINISHED_OBJECT_SECONDS;
use agenc_relay_types::{EntropyError, FederationRole};
use tokio::io::{AsyncBufReadExt as _, BufReader, DuplexStream, WriteHalf, duplex};
use tokio::task::JoinHandle;

use super::*;
use crate::budget::{BackingReservationPort, MemoryBudget};
use crate::connection::{Joined, ServiceObject};
use crate::test_support::TestResult;

const PIPE_BYTES: usize = 1 << 16;
/// The bytes of an object in one line.
const LINE: usize = 6_144;
/// Enough memory for every object of these tests.
const PLENTY: u64 = 1 << 24;

const HUB: ServerId = ServerId::from_bytes([1; 16]);
const EDGE: ServerId = ServerId::from_bytes([2; 16]);

const fn name(role: FederationRole) -> &'static str {
    match role {
        FederationRole::Coordinator => "hub.example",
        FederationRole::Edge => "edge.example",
    }
}

const fn id(role: FederationRole) -> ServerId {
    match role {
        FederationRole::Coordinator => HUB,
        FederationRole::Edge => EDGE,
    }
}

const fn other(role: FederationRole) -> FederationRole {
    match role {
        FederationRole::Coordinator => FederationRole::Edge,
        FederationRole::Edge => FederationRole::Coordinator,
    }
}

struct Counter(u8);

impl EntropySource for Counter {
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        self.0 = self.0.wrapping_add(1);
        destination.fill(self.0);
        Ok(())
    }
}

/// One end of a running link.
struct End {
    handle: LinkHandle,
    inbound: mpsc::Receiver<FederationInbound>,
    budget: Arc<MemoryBudget>,
    task: JoinHandle<LinkCloseReason>,
}

impl End {
    /// The next thing that arrives, which has to be an object.
    async fn object(&mut self) -> TestResult<Joined> {
        match self.inbound.recv().await.ok_or("the link has ended")?.event {
            LinkEvent::Service(joined) => Ok(joined),
            _ => Err("this is no object".into()),
        }
    }
}

/// Runs the end of a relay with this role, which has so much memory for objects.
fn run_on(reader: FrameReader<DuplexStream>, role: FederationRole, memory: u64) -> End {
    let (reader, writer) = reader.split();
    let (handle, queue) = link_queue(1 << 20);
    let (sender, inbound) = mpsc::channel(16);
    let budget = Arc::new(MemoryBudget::new(memory));
    let port = BackingReservationPort::new(Arc::clone(&budget));
    let context = LinkContext {
        link: LinkId::new(1),
        peer: id(other(role)),
        local: id(role),
        local_name: name(role).to_owned(),
        inbound: sender,
        budget: ingress_budget(),
        objects: Some(objects_for(role, port)),
        token: CancellationToken::root(),
    };
    let task =
        tokio::spawn(
            async move { run_link(reader, writer, queue, context, &mut Counter(0)).await },
        );
    End {
        handle,
        inbound,
        budget,
        task,
    }
}

fn run(stream: DuplexStream, role: FederationRole, memory: u64) -> TestResult<End> {
    Ok(run_on(
        FrameReader::new(stream, name(other(role)))?,
        role,
        memory,
    ))
}

/// The two ends of a link: at the coordinator and at the edge.
fn link() -> TestResult<(End, End)> {
    let (at_hub, at_edge) = duplex(PIPE_BYTES);
    Ok((
        run(at_hub, FederationRole::Coordinator, PLENTY)?,
        run(at_edge, FederationRole::Edge, PLENTY)?,
    ))
}

/// The other end of a link, in the hands of the test.
struct Peer {
    name: &'static str,
    lines: tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
    writer: WriteHalf<DuplexStream>,
}

impl Peer {
    /// Runs a link to a relay with this role.
    fn of(role: FederationRole, memory: u64) -> TestResult<(End, Self)> {
        let (relay, stream) = duplex(PIPE_BYTES);
        let (reader, writer) = tokio::io::split(stream);
        let peer = Self {
            name: name(other(role)),
            lines: BufReader::new(reader).lines(),
            writer,
        };
        Ok((run(relay, role, memory)?, peer))
    }

    async fn say(&mut self, text: &str) -> TestResult {
        let line = format!(":{} {text}\r\n", self.name);
        Ok(self.writer.write_all(line.as_bytes()).await?)
    }

    /// Reads a line without the name of the relay. `None` at the end of the link.
    async fn hear(&mut self) -> TestResult<Option<String>> {
        let line = self.lines.next_line().await?;
        let text = |line: String| Some(line.split_once(' ')?.1.to_owned());
        Ok(line.and_then(text))
    }
}

/// The lines of an object.
fn lines(kind: Kind, id: u32, length: usize) -> TestResult<Vec<String>> {
    let object = agenc_relay_conversations::framing::Outgoing::new(kind, id, bytes(length).into())?;
    Ok(object.map(|line| format!("CONV {line}")).collect())
}

fn bytes(length: usize) -> Vec<u8> {
    let pattern = (0..=250).cycle();
    pattern.take(length).collect()
}

fn object(length: usize) -> ServiceObject {
    ServiceObject::new(bytes(length), None)
}

fn acknowledgement(delivery_sequence: u64) -> FederationFrame {
    FederationFrame::Ack {
        coordinator_server_id: HUB,
        delivery_sequence,
        event_id: agenc_relay_types::EventId::from_bytes([1; 16]),
    }
}

#[tokio::test(start_paused = true)]
async fn calls_answers_and_notices_pass_a_link() -> TestResult {
    let (mut hub, mut edge) = link()?;
    for (id, length) in [(1, 1), (7, 720_896), (u32::MAX, LINE)] {
        edge.handle.send_object(Kind::Call, id, object(length));
        let call = hub.object().await?;
        assert_eq!((call.kind, call.id), (Kind::Call, id));
        let call = call.object.ok_or("lost")?;
        assert_eq!(**call.bytes(), *bytes(length));

        let length = length.min(655_360);
        hub.handle.send_object(Kind::Return, id, object(length));
        hub.handle.notify(Some(object(length)));
        for (kind, id) in [(Kind::Return, id), (Kind::Notify, 0)] {
            let joined = edge.object().await?;
            assert_eq!((joined.kind, joined.id), (kind, id));
            let object = joined.object.ok_or("lost")?;
            assert_eq!(**object.bytes(), *bytes(length));
        }
    }
    assert_eq!((hub.budget.charged(), edge.budget.charged()), (0, 0));
    Ok(())
}

/// A long object does not hold up the frames, nor do they hold up an object.
#[tokio::test(start_paused = true)]
async fn frames_and_the_lines_of_objects_take_turns() -> TestResult {
    let (end, mut peer) = Peer::of(FederationRole::Edge, PLENTY)?;
    end.handle.send_object(Kind::Call, 1, object(3 * LINE));
    end.handle.send_object(Kind::Call, 2, object(3 * LINE));
    for sequence in 1..=4 {
        let sent = end.handle.send("edge.example", &acknowledgement(sequence));
        assert_eq!(sent, Ok(()));
    }
    let mut heard = Vec::new();
    for _ in 0..10 {
        let line = peer.hear().await?.ok_or("the link has ended")?;
        heard.push(line.split(' ').take(3).collect::<Vec<_>>().join(" "));
    }
    let objects = heard.iter().filter(|line| line.starts_with("CONV"));
    let calls = ["CONV CALL 1", "CONV CALL 2"].map(|call| [call; 3]);
    assert_eq!(objects.collect::<Vec<_>>(), calls.concat());
    let is_object = |line: &String| line.starts_with("CONV");
    let turns: Vec<bool> = heard.iter().take(8).map(is_object).collect();
    assert_eq!(turns, [false, true].repeat(4), "{heard:?}");
    Ok(())
}

/// The other relay asks whether this one is there while a long object is on its way.
#[tokio::test(start_paused = true)]
async fn the_keepalive_passes_between_the_lines_of_an_object() -> TestResult {
    let (end, mut peer) = Peer::of(FederationRole::Edge, PLENTY)?;
    let nonce = "A".repeat(43);
    // The pipe holds the first lines. The rest has to wait for this end to read.
    end.handle.send_object(Kind::Call, 1, object(100 * LINE));
    tokio::time::sleep(Duration::from_millis(1)).await;
    peer.say(&format!("FPING {} {nonce}", EDGE.to_base64url()))
        .await?;
    tokio::time::sleep(Duration::from_millis(1)).await;
    let answer = format!("FPONG {} {nonce}", HUB.to_base64url());
    let mut before = 0;
    while peer.hear().await?.ok_or("no answer")? != answer {
        before += 1;
    }
    assert!(before < 12, "{before} lines came first");
    Ok(())
}

/// An object for which there is no memory leaves only a gap.
#[tokio::test(start_paused = true)]
async fn a_relay_without_memory_loses_one_object_and_keeps_the_link() -> TestResult {
    let (mut hub, mut peer) = Peer::of(FederationRole::Coordinator, 100_000)?;
    for (id, length) in [(1, 1), (2, 200_000), (3, 1)] {
        for line in lines(Kind::Call, id, length)? {
            peer.say(&line).await?;
        }
        let joined = hub.object().await?;
        assert_eq!((joined.kind, joined.id), (Kind::Call, id));
        assert_eq!(joined.object.is_some(), length == 1);
    }
    assert_eq!(hub.budget.charged(), 0);
    Ok(())
}

/// What a coordinator keeps for edges does not come back when clients leave, so it leaves a fifth
/// of the memory to them. An edge gets the memory of answers back with the client.
#[tokio::test(start_paused = true)]
async fn a_coordinator_leaves_memory_to_others() -> TestResult {
    for (role, kind) in [
        (FederationRole::Coordinator, Kind::Call),
        (FederationRole::Edge, Kind::Return),
    ] {
        let (mut end, mut peer) = Peer::of(role, 1_000_000)?;
        let port = BackingReservationPort::new(Arc::clone(&end.budget));
        for (used, is_kept) in [
            (780_000, true),
            (795_000, role == FederationRole::Edge),
            (980_000, role == FederationRole::Edge),
            (996_000, false),
        ] {
            let _used = port.reserve(used)?;
            let line = lines(kind, 1, 1)?.concat();
            peer.say(&line).await?;
            let object = end.object().await?.object;
            assert_eq!(object.is_some(), is_kept, "{role:?}, {used}");
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_object_of_which_no_line_comes_for_a_minute_ends_the_link() -> TestResult {
    let (hub, mut edge) = link()?;
    let started = Instant::now();
    // The link itself is quiet and in order.
    let (mut other, mut peer) = Peer::of(FederationRole::Coordinator, PLENTY)?;
    let object = lines(Kind::Call, 1, 3 * LINE)?;
    let patience = Duration::from_secs(UNFINISHED_OBJECT_SECONDS);
    let hub_id = HUB.to_base64url();
    for line in object.iter().take(2) {
        peer.say(line).await?;
        // The peer is there all the time.
        for _ in 0..5 {
            tokio::time::sleep(patience / 6).await;
            peer.say(&format!("FPING {hub_id} {}", "A".repeat(43)))
                .await?;
            while !peer.hear().await?.ok_or("ended")?.starts_with("FPONG ") {}
        }
        assert!(!other.task.is_finished());
    }
    let reason = (&mut other.task).await?;
    assert_eq!(reason, LinkCloseReason::Assembly(AssemblyError::Timeout));
    assert_eq!(reason.label(), "broken_object");
    let last_line = started + 5 * patience / 6;
    assert_eq!(last_line.elapsed(), patience);
    assert!(other.inbound.recv().await.is_none(), "it is not complete");
    assert_eq!(other.budget.charged(), 0);
    assert!(!hub.task.is_finished() && !edge.task.is_finished());
    assert!(edge.inbound.try_recv().is_err());
    Ok(())
}

/// The state owner takes little for more than a minute, and the rest of an object has to wait.
#[tokio::test(start_paused = true)]
async fn the_time_in_which_this_relay_does_not_read_does_not_count_for_an_object() -> TestResult {
    let (mut hub, mut peer) = Peer::of(FederationRole::Coordinator, PLENTY)?;
    let object = lines(Kind::Call, 1, 2 * LINE)?;
    peer.say(&object[0]).await?;
    let frame = acknowledgement(1).render("edge.example")?;
    let held_up = 3;
    for _ in 0..hub.inbound.max_capacity() + held_up {
        peer.writer.write_all(frame.as_str().as_bytes()).await?;
    }
    for _ in 0..held_up {
        tokio::time::sleep(INGRESS_STALL_BUDGET - Duration::from_secs(1)).await;
        assert!(hub.inbound.recv().await.is_some());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!hub.task.is_finished());
    peer.say(&object[1]).await?;
    for _ in 0..hub.inbound.max_capacity() {
        assert!(hub.inbound.recv().await.is_some());
    }
    assert_eq!(hub.object().await?.id, 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_object_that_the_other_relay_may_not_send_ends_the_link() -> TestResult {
    use FederationRole::{Coordinator, Edge};
    use ObjectError::{Limit, Malformed, Order};
    for (role, line, error) in [
        (Coordinator, "CONV RETURN 1 1 0 :AA", Order),
        (Coordinator, "CONV NOTIFY 0 1 0 :AA", Order),
        (Coordinator, "CONV 1 1 0 :AA", Order),
        (Coordinator, "CONV CALL 0 1 0 :AA", Order),
        (Coordinator, "CONV CALL 1 2 1 :AA", Order),
        (Coordinator, "CONV CALL 1 720897 0 :AA", Limit),
        (Coordinator, "CONV CALL 1 1 0 AA", Malformed),
        (Coordinator, "CONV CALL one 1 0 :AA", Malformed),
        (Coordinator, "CONV CALL 1 1 0 :A=", Malformed),
        (Edge, "CONV CALL 1 1 0 :AA", Order),
        (Edge, "CONV 1 1 0 :AA", Order),
        (Edge, "CONV NOTIFY 1 1 0 :AA", Order),
        (Edge, "CONV RETURN 1 655361 0 :AA", Limit),
    ] {
        let (end, mut peer) = Peer::of(role, PLENTY)?;
        peer.say(line).await?;
        let reason = end.task.await?;
        assert_eq!(reason, LinkCloseReason::ServiceObject(error), "{line}");
        assert_eq!(reason.label(), "broken_object");
        assert!(reason.is_failure());
        assert_eq!(peer.hear().await?, None);
    }
    Ok(())
}

/// Only the relay at the other end speaks on a link, also if its name is the start of another one.
#[tokio::test(start_paused = true)]
async fn an_object_in_the_name_of_another_relay_ends_the_link() -> TestResult {
    for name in ["edge.example.org", "edge", "hub.example"] {
        let (end, mut peer) = Peer::of(FederationRole::Coordinator, PLENTY)?;
        peer.name = name;
        peer.say("CONV CALL 1 1 0 :AA").await?;
        assert_eq!(end.task.await?, LinkCloseReason::Framing, "{name}");
    }
    Ok(())
}

/// Nobody has shown who it is before the hellos are over.
#[tokio::test(start_paused = true)]
async fn an_object_has_no_place_in_the_hello() -> TestResult {
    let (relay, mut peer) = duplex(PIPE_BYTES);
    let mut reader = FrameReader::new(relay, "edge.example")?;
    peer.write_all(b":edge.example CONV CALL 1 1 0 :AA\r\n")
        .await?;
    let refused = reader.next_frame().await;
    assert!(matches!(refused, Err(ReadFailure::Framing)));
    Ok(())
}

/// The coordinator may have a notice right after its last word of the hello.
#[tokio::test(start_paused = true)]
async fn an_object_may_come_together_with_the_end_of_the_hello() -> TestResult {
    let (relay, mut peer) = duplex(PIPE_BYTES);
    let last = acknowledgement(1).render("hub.example")?;
    let text = [last.as_str(), ":hub.example CONV NOTIFY 0 1 0 :AA\r\n"].concat();
    peer.write_all(text.as_bytes()).await?;
    let mut reader = FrameReader::new(relay, "hub.example")?;
    let heard = reader.next_frame().await;
    assert!(matches!(heard, Ok(FederationFrame::Ack { .. })));
    let mut edge = run_on(reader, FederationRole::Edge, PLENTY);
    let joined = edge.object().await?;
    assert_eq!((joined.kind, joined.id), (Kind::Notify, 0));
    Ok(())
}

/// What a link has not written when it ends is gone, and so is what comes afterwards.
#[tokio::test(start_paused = true)]
async fn the_memory_of_objects_comes_back_when_a_link_ends() -> TestResult {
    // The peer does not read, so that most of the first object cannot be written.
    let (end, peer) = Peer::of(FederationRole::Coordinator, PLENTY)?;
    let budget = Arc::new(MemoryBudget::new(PLENTY));
    let port = BackingReservationPort::new(Arc::clone(&budget));
    let charged = |length: usize| -> TestResult<ServiceObject> {
        Ok(ServiceObject::new(
            bytes(length),
            Some(port.reserve(length)?),
        ))
    };
    end.handle.send_object(Kind::Return, 1, charged(600_000)?);
    end.handle.send_object(Kind::Return, 2, charged(600_000)?);
    end.handle.notify(Some(charged(10_000)?));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(budget.charged() > 1_200_000);
    drop(peer);
    let _reason = end.task.await?;
    assert_eq!(budget.charged(), 0);
    end.handle.send_object(Kind::Return, 3, charged(10_000)?);
    end.handle.notify(Some(charged(10_000)?));
    end.handle.notify(None);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

/// Without memory for a notice the edge hears that something has changed for all its clients.
#[tokio::test(start_paused = true)]
async fn lost_notices_become_one_for_everybody() -> TestResult {
    use agenc_relay_conversations::Encoded as _;
    use agenc_relay_conversations::service::{Notice, Notify};
    let (hub, mut edge) = link()?;
    hub.handle.notify(Some(object(10)));
    hub.handle.notify(None);
    let joined = edge.object().await?;
    assert_eq!((joined.kind, joined.id), (Kind::Notify, 0));
    let object = joined.object.ok_or("lost")?;
    let Notify { users, notice } = Notify::decode(object.bytes())?;
    assert_eq!(users, []);
    assert_eq!(Notice::decode(&notice)?, Notice::Changed);
    assert!(edge.inbound.try_recv().is_err(), "the others are gone");
    Ok(())
}

/// Nothing that cannot be framed is sent, and nobody waits for it in vain.
#[tokio::test(start_paused = true)]
async fn an_answer_that_cannot_be_sent_ends_the_link() -> TestResult {
    for (id, length) in [(1, 0), (0, 1), (1, 655_361)] {
        let (hub, _edge) = link()?;
        hub.handle.send_object(Kind::Return, id, object(length));
        let reason = LinkCloseReason::Violation(crate::federation::Violation::Ceiling);
        assert_eq!(hub.task.await?, reason);
    }
    Ok(())
}
