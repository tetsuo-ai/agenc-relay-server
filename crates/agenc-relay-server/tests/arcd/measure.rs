//! What one relay carries. A crowd of people talks to it over TLS on the same computer. The tests
//! print figures, so they only run when somebody asks for them, and one after the other:
//!
//! ```sh
//! TMPDIR=<a directory on the disk> env -u XDG_RUNTIME_DIR cargo test --release \
//!   -p agenc-relay-server --test arcd measure -- --ignored --nocapture --test-threads 1
//! ```
//!
//! With `XDG_RUNTIME_DIR` the relay would keep its data in memory.

// The crowd is as large as it is asked to be.
#![allow(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::mpsc::sync_channel;
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

use agenc_relay_auth::AccountCreationInvite;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{Acknowledge, Event, LogEntry, Notice, Position};
use agenc_relay_testkit::chats::open_channel;

use super::chats::hear;
use crate::support::{
    AdminClient, DaemonProcess, Friend, NodeFixture, OnlinePhone, TestResult,
    admit_many_connections, failure, invitation_text, invited_person, now, replace_once,
    start_node,
};

/// The people of the crowd. Each has an account, a phone and a connection.
const CROWD: usize = 240;
/// So many of them talk with each other.
const ROUND: usize = 5;
/// How long they talk, and how often each of them says something. The relay allows a little more.
const TALK: Duration = Duration::from_secs(10);
const PACE: Duration = Duration::from_millis(60);
/// How often somebody beside the crowd says something.
const PROBE_PACE: Duration = Duration::from_millis(100);
/// The relay takes 16 new connections in a second from one address.
const CONNECTION_PAUSE: Duration = Duration::from_millis(65);
/// A client says that it has read a conversation after so many entries.
const ENTRIES_PER_ACKNOWLEDGEMENT: u64 = 16;
const MESSAGE_RATES: &str = "\n[limits.rate.account_message]\nrefill_tokens = 20\nrefill_seconds = 1\nburst = 100\n\n[limits.rate.channel_message]\nrefill_tokens = 100\nrefill_seconds = 1\nburst = 400\n";

/// Raises the limits of a relay so far that a crowd can come from one address.
fn admit_a_crowd(config: &mut String) -> TestResult {
    admit_many_connections(config)?;
    let raised_rates = format!("{MESSAGE_RATES}\n[privacy]");
    for (old, new) in [
        ("max_connections = 32", "max_connections = 512"),
        (
            "connections_per_address = 32",
            "connections_per_address = 256",
        ),
        ("registration = \"open\"", "registration = \"invite\""),
        ("\n[privacy]", &raised_rates),
    ] {
        replace_once(config, old, new)?;
    }
    Ok(())
}

/// Brings so many people online, whose names begin alike.
fn assemble(node: &NodeFixture, kind: &str, count: usize) -> TestResult<Vec<Friend>> {
    let mut friends = Vec::new();
    for number in 0..count {
        let begun = Instant::now();
        let name = format!("{kind}{number}");
        let (invitation, _) = AccountCreationInvite::from_text(&invitation_text(node)?)?;
        let person = invited_person(node, &name, Some(invitation))?;
        let mut friend = Friend::new(&name, person);
        friend.add_phone(node)?;
        friends.push(friend);
        thread::sleep((CONNECTION_PAUSE * 2).saturating_sub(begun.elapsed()));
    }
    Ok(friends)
}

/// A relay with a crowd.
struct Scene {
    node: NodeFixture,
    daemon: DaemonProcess,
    crowd: Vec<Friend>,
}

impl Scene {
    fn new() -> TestResult<Self> {
        let node = NodeFixture::standalone()?;
        node.edit_config(admit_a_crowd)?;
        let daemon = start_node(&node)?;
        let crowd = assemble(&node, "person", CROWD)?;
        Ok(Self {
            node,
            daemon,
            crowd,
        })
    }
}

/// How long the middle one of these times is, and the one that only one of a hundred exceeds.
struct Times {
    middle: Duration,
    long: Duration,
}

impl From<Vec<Duration>> for Times {
    fn from(mut times: Vec<Duration>) -> Self {
        times.sort_unstable();
        let at = |percent| times.get(times.len() * percent / 100).copied();
        Self {
            middle: at(50).unwrap_or_default(),
            long: at(99).unwrap_or_default(),
        }
    }
}

impl std::fmt::Display for Times {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let millis = |time: Duration| time.as_secs_f64() * 1_000.0;
        let (middle, long) = (millis(self.middle), millis(self.long));
        write!(formatter, "{middle:.1} ms, 1 of 100 more than {long:.1} ms")
    }
}

/// Has everybody of the crowd say something at regular times until `until`. Returns how long each
/// message took until its author had the answer.
fn talk(
    crowd: &mut [Friend],
    until: Instant,
    say: impl Fn(usize, &mut OnlinePhone, &mut Talk) -> TestResult<Duration> + Sync,
) -> TestResult<Vec<Duration>> {
    let size = u32::try_from(crowd.len())?;
    let start = Instant::now();
    thread::scope(|scope| {
        let mut speakers = Vec::new();
        for (number, friend) in crowd.iter_mut().enumerate() {
            let say = &say;
            let first = start + PACE * u32::try_from(number)? / size;
            speakers.push(scope.spawn(move || -> TestResult<Vec<Duration>> {
                let mut talk = Talk::default();
                let (mut next, mut times) = (first, Vec::new());
                while next < until {
                    thread::sleep(next.saturating_duration_since(Instant::now()));
                    times.push(say(number, &mut friend.phones[0], &mut talk)?);
                    next += PACE;
                }
                Ok(times)
            }));
        }
        let mut times = Vec::new();
        for speaker in speakers {
            let said = speaker.join().map_err(|_| failure("somebody panicked"))?;
            times.extend(said?);
        }
        Ok(times)
    })
}

/// Waits for these threads.
fn all_of(threads: Vec<ScopedJoinHandle<'_, TestResult>>) -> TestResult {
    for thread in threads {
        thread.join().map_err(|_| failure("somebody panicked"))??;
    }
    Ok(())
}

/// What a phone has not read yet, and up to where the relay knows that it has read.
#[derive(Default)]
struct Talk {
    early: BTreeMap<u64, LogEntry>,
    acknowledged: u64,
}

/// Says something and waits until the relay repeats it.
fn say_in_clear(author: usize, online: &mut OnlinePhone, channel: &str) -> TestResult<Duration> {
    let text = format!("{channel} :{} at {}", author, now()?);
    let said = Instant::now();
    online.client.send(&format!("PRIVMSG {text}"))?;
    online.client.read_until(|line| line.ends_with(&text))?;
    Ok(said.elapsed())
}

/// Says something and reads what the others have said, as the usual client does.
fn say_in_secret(
    online: &mut OnlinePhone,
    id: ConversationId,
    talk: &mut Talk,
) -> TestResult<Duration> {
    let message = online.phone.say(id, "How are you?", now()?);
    let said = Instant::now();
    let accepted = online.ask(&message)??;
    let took = said.elapsed();
    let own = LogEntry {
        sequence: accepted.sequence,
        accepted_at: accepted.accepted_at,
        event: Event::Message(message.message),
    };
    talk.early.insert(own.sequence, own);
    while let Some(notice) = online.waiting_notice() {
        if let Notice::Entry { entry, .. } = notice {
            talk.early.insert(entry.sequence, entry);
        }
    }
    while let Some(entry) = talk.early.remove(&(online.phone.position(id) + 1)) {
        online.phone.read(id, &entry)?;
    }
    let sequence = online.phone.position(id);
    if sequence >= talk.acknowledged + ENTRIES_PER_ACKNOWLEDGEMENT {
        let position = Position {
            conversation: id,
            sequence,
        };
        let positions = vec![position];
        online.ask(&Acknowledge { positions })??;
        talk.acknowledged = sequence;
    }
    Ok(took)
}

/// Measures how long it takes until `hear` has what somebody has said with `say` at regular times.
fn probe(
    until: Instant,
    mut say: impl FnMut() -> TestResult + Send,
    mut hear: impl FnMut() -> TestResult,
) -> TestResult<Times> {
    let (speaker, said) = sync_channel::<Instant>(1_024);
    thread::scope(|scope| {
        let speaker = scope.spawn(move || -> TestResult {
            while Instant::now() < until {
                speaker.send(Instant::now())?;
                say()?;
                thread::sleep(PROBE_PACE);
            }
            Ok(())
        });
        let mut times = Vec::new();
        for said in said {
            hear()?;
            times.push(said.elapsed());
        }
        speaker
            .join()
            .map_err(|_| failure("the probe panicked"))??;
        Ok(times.into())
    })
}

/// Four people beside the crowd: two talk in clear, two in secret.
struct Beside {
    friends: Vec<Friend>,
    secret: ConversationId,
}

impl Beside {
    const CHANNEL: &'static str = "#beside";

    fn new(node: &NodeFixture) -> TestResult<Self> {
        let mut friends = assemble(node, "beside", 4)?;
        for friend in &mut friends[..2] {
            friend.phones[0].client.join(Self::CHANNEL)?;
        }
        let (me, you) = (friends[2].principal(), friends[3].principal());
        let talk = ConversationPolicy::direct(node.network_id, me, you);
        let speaker = &mut friends[2].phones[0];
        let secret = speaker.create(&talk)?;
        speaker.add(secret, you)?;
        friends[3].phones[0].catch_up(secret)?;
        Ok(Self { friends, secret })
    }

    /// Has them talk until `until`. Returns how long it takes until the other one has a message,
    /// in clear and in secret.
    fn talk(&mut self, until: Instant) -> TestResult<(Times, Times)> {
        let secret = self.secret;
        let [one, two, three, four] = self.friends.as_mut_slice() else {
            return Err(failure("somebody is missing"));
        };
        let line = format!("PRIVMSG {} :Hello", Self::CHANNEL);
        thread::scope(|scope| {
            let in_clear = scope.spawn(|| {
                let speaker = &mut one.phones[0].client;
                let listener = &mut two.phones[0].client;
                let say = || speaker.send(&line);
                let hear = || {
                    listener
                        .read_until(|heard| heard.ends_with(&line))
                        .map(drop)
                };
                probe(until, say, hear)
            });
            let (speaker, listener) = (&mut three.phones[0], &mut four.phones[0]);
            let say = || speaker.say(secret, "Hello").map(drop);
            let in_secret = probe(until, say, || hear(listener).map(drop))?;
            let in_clear = in_clear.join().map_err(|_| failure("a probe panicked"))??;
            Ok((in_clear, in_secret))
        })
    }
}

/// Has the crowd talk while the others talk beside it, and prints what that is like.
fn measure(
    what: &str,
    scene: &mut Scene,
    beside: &mut Beside,
    say: impl Fn(usize, &mut OnlinePhone, &mut Talk) -> TestResult<Duration> + Sync,
) -> TestResult {
    let until = Instant::now() + TALK;
    let crowd = &mut scene.crowd;
    let (said, (clear, secret)) = thread::scope(|scope| {
        let beside = scope.spawn(|| beside.talk(until));
        let said = talk(crowd, until, say)?;
        let beside = beside.join().map_err(|_| failure("a probe panicked"))??;
        TestResult::Ok((said, beside))
    })?;
    let rate = said.len() / usize::try_from(TALK.as_secs())?;
    println!("{CROWD} people say {rate} messages in a second {what}");
    println!("    the answer to one takes {}", Times::from(said));
    println!("    beside them a message in clear takes {clear}");
    println!("    beside them a message in secret takes {secret}");
    Ok(())
}

#[test]
#[ignore = "a measurement: run it alone, with a release build"]
fn a_crowd_talks_in_clear_and_in_secret() -> TestResult {
    let mut scene = Scene::new()?;
    let mut beside = Beside::new(&scene.node)?;
    let room = |number: usize| format!("#clear-{}", number / ROUND);
    for (number, friend) in scene.crowd.iter_mut().enumerate() {
        let client = &mut friend.phones[0].client;
        client.request_capabilities("echo-message")?;
        client.join(&room(number))?;
    }
    let in_clear = |number: usize, online: &mut OnlinePhone, _: &mut Talk| {
        say_in_clear(number, online, &room(number))
    };
    measure("in clear", &mut scene, &mut beside, in_clear)?;

    let network = scene.node.network_id;
    let mut secrets = Vec::new();
    for (number, round) in scene.crowd.chunks_mut(ROUND).enumerate() {
        let [first, others @ ..] = round else {
            return Err(failure("nobody talks here"));
        };
        let channel = open_channel(&format!("#secret-{number}"), &[first.principal()]);
        let id = first.phones[0].create(&ConversationPolicy::channel(network, channel))?;
        for friend in others {
            friend.phones[0].join(id)?;
        }
        for friend in round {
            friend.phones[0].catch_up(id)?;
        }
        secrets.push(id);
    }
    let in_secret = |number: usize, online: &mut OnlinePhone, talk: &mut Talk| {
        say_in_secret(online, secrets[number / ROUND], talk)
    };
    measure("in secret", &mut scene, &mut beside, in_secret)?;
    for (round, id) in scene.crowd.chunks_mut(ROUND).zip(secrets) {
        let mut positions = Vec::new();
        for friend in round {
            friend.phones[0].catch_up(id)?;
            positions.push(friend.phones[0].phone.position(id));
        }
        // Everybody has read everything.
        positions.dedup();
        assert_eq!(positions.len(), 1);
    }

    let mut operator = AdminClient::connect(&scene.node)?;
    let begun = Instant::now();
    scene.crowd.clear();
    let is_over = |(name, value): &(String, u64)| name == "registered_sessions" && *value == 4;
    while !operator.stats("RUNTIME")?.iter().any(is_over) {
        thread::sleep(Duration::from_millis(1));
    }
    let took = begun.elapsed();
    println!("{CROWD} connections break at once: their sessions are over after {took:.0?}");
    scene.daemon.shut_down(&scene.node, "measured")
}

/// Reads the entries of a conversation as they come, up to this one.
fn read_up_to(online: &mut OnlinePhone, id: ConversationId, sequence: u64) -> TestResult {
    while online.phone.position(id) < sequence {
        hear(online)?;
    }
    Ok(())
}

/// Every message has to reach all others of a large group.
#[test]
#[ignore = "a measurement: run it alone, with a release build"]
fn a_crowd_is_in_one_group() -> TestResult {
    const MESSAGES: usize = 100;
    let mut scene = Scene::new()?;
    let network = scene.node.network_id;
    let [first, others @ ..] = scene.crowd.as_mut_slice() else {
        return Err(failure("there is no crowd"));
    };
    let policy = open_channel("#crowd", &[first.principal()]);
    let policy = ConversationPolicy::channel(network, policy);
    let first = &mut first.phones[0];
    let id = first.create(&policy)?;

    let last_change = u64::try_from(others.len())?;
    thread::scope(|scope| {
        let mut readers = vec![scope.spawn(|| read_up_to(first, id, last_change))];
        for (number, friend) in others.iter_mut().enumerate() {
            let online = &mut friend.phones[0];
            let (begun, members) = (Instant::now(), number + 2);
            online.join(id)?;
            if members.is_multiple_of(40) {
                let took = begun.elapsed();
                println!("the member number {members} is in the group after {took:.0?}");
            }
            readers.push(scope.spawn(move || read_up_to(online, id, last_change)));
        }
        all_of(readers)
    })?;

    let (heard, has_heard) = sync_channel(MESSAGES * CROWD);
    let times = thread::scope(|scope| {
        let mut readers = Vec::new();
        for friend in others.iter_mut() {
            let heard = heard.clone();
            readers.push(scope.spawn(move || -> TestResult {
                for message in 0..MESSAGES {
                    hear(&mut friend.phones[0])?;
                    heard.send((message, Instant::now()))?;
                }
                Ok(())
            }));
        }
        drop(heard);
        let mut said = Vec::new();
        for _ in 0..MESSAGES {
            said.push(Instant::now());
            first.say(id, "How are you?")?;
            thread::sleep(PACE);
        }
        all_of(readers)?;
        let mut last = said.clone();
        for (message, at) in has_heard {
            last[message] = last[message].max(at);
        }
        let times = said.iter().zip(last).map(|(said, last)| last - *said);
        TestResult::Ok(Times::from(times.collect::<Vec<_>>()))
    })?;
    println!("a message is with all {last_change} others after {times}");
    scene.daemon.shut_down(&scene.node, "measured")
}
