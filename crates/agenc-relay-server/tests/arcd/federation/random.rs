//! Random lives of a network. People on all three nodes come and go, talk in one room, change it
//! and read its history, while links are cut and nodes are stopped, killed and locked out. Nobody
//! may miss a message or read one twice, and in the end all nodes have to say the same.

// The dice show no number behind the end of a list.
#![allow(clippy::indexing_slicing)]

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use agenc_relay_testkit::chats::Dice;
use agenc_relay_types::AccountId;

use super::relay::{Relay, run_relayed_on};
use crate::support::{
    ACCOUNT_PASSWORD, AdminClient, ArcClient, Member, Network, NodeFixture, RunningNetwork,
    TestError, TestResult, authenticate, failure, negotiated, provision_account, replace_once,
    start_node, transient_transport, wait_until,
};

/// The owner opens the room, and everybody reads its history.
const CAPS: &str = "sasl message-tags message-ids server-time batch labeled-response standard-replies agenc.ag/channel-controls draft/chathistory";
/// The highest rates of messages that a node allows.
const RATES: &str = "\n[limits.rate.guest_message]\nrefill_tokens = 5\nrefill_seconds = 1\nburst = 20\n\n[limits.rate.account_message]\nrefill_tokens = 20\nrefill_seconds = 1\nburst = 100\n\n[limits.rate.channel_message]\nrefill_tokens = 100\nrefill_seconds = 1\nburst = 400\n";
/// Two of them with an account and a guest are on each node.
const PEOPLE: usize = 9;
const ACCOUNTS: usize = 6;
/// So many things the people do before the next trouble.
const PACE: usize = 60;
/// The longest page of the history.
const PAGE: usize = 100;

/// The room can keep its messages, and people may say a lot.
fn configure(node: &NodeFixture) -> TestResult {
    node.edit_config(|config| {
        replace_once(config, "history_enabled = false", "history_enabled = true")?;
        replace_once(config, "\n[privacy]", &format!("{RATES}\n[privacy]"))
    })
}

/// What all threads of a life share.
#[derive(Default)]
struct Life {
    /// The people do nothing more, but stay.
    is_quiet: AtomicBool,
    is_over: AtomicBool,
    /// How many things the people have done.
    done: AtomicUsize,
}

impl Life {
    /// Waits until the people have done `more` things.
    fn goes_on(&self, more: usize) -> TestResult {
        let until = self.done.load(Ordering::SeqCst) + more;
        wait_until("the people have done something", || {
            Ok(self.done.load(Ordering::SeqCst) >= until)
        })
    }
}

/// What a person has seen of the room.
#[derive(Default)]
struct Memory {
    /// The messages that the relay has accepted.
    accepted: Vec<String>,
    /// The messages that the relay has refused.
    refused: Vec<String>,
    /// The messages of others between coming in and leaving, once for each time.
    stays: Vec<Stay>,
    /// The answers from the history.
    pages: Vec<Vec<String>>,
}

struct Stay {
    nickname: String,
    messages: Vec<String>,
}

struct Person<'a> {
    number: usize,
    home: &'a NodeFixture,
    /// The person is a guest without it.
    account: Option<AccountId>,
}

impl Person<'_> {
    fn login(&self) -> String {
        format!("person{}", self.number)
    }

    fn enter(&self, nickname: &str) -> TestResult<ArcClient> {
        let mut client = negotiated(self.home, CAPS)?;
        if let Some(account) = self.account {
            authenticate(
                &mut client,
                self.home,
                &self.login(),
                ACCOUNT_PASSWORD,
                account,
            )?;
        }
        client.complete_registration(nickname)?;
        Ok(client)
    }

    /// Comes back whenever the connection has ended, until the life is over.
    fn live(&self, life: &Life, mut dice: Dice) -> TestResult<Memory> {
        let mut memory = Memory::default();
        let mut visits = 0;
        while !life.is_over.load(Ordering::SeqCst) {
            visits += 1;
            let nickname = format!("p{}v{visits}", self.number);
            // The node or its link can be away. Whether people can come in shows in the end.
            if let Ok(client) = self.enter(&nickname) {
                let mut visit = Visit {
                    client,
                    nickname,
                    said: 0,
                    stay: None,
                    memory: &mut memory,
                };
                let ended = visit.act(life, &mut dice);
                visit.leave_room();
                ended.or_else(|error| if is_end(&error) { Ok(()) } else { Err(error) })?;
            }
            thread::sleep(Duration::from_millis(100 + dice.roll(400) as u64));
        }
        Ok(memory)
    }
}

/// Whether the connection has ended, and nothing else is wrong.
fn is_end(error: &TestError) -> bool {
    let text = error.to_string();
    transient_transport(error)
        || ["the connection is closed", "close_notify"]
            .iter()
            .any(|end| text.contains(end))
}

/// One connection of a person.
struct Visit<'a> {
    client: ArcClient,
    nickname: String,
    said: usize,
    /// The messages of others since the person has come into the room.
    stay: Option<Vec<String>>,
    memory: &'a mut Memory,
}

impl Visit<'_> {
    fn act(&mut self, life: &Life, dice: &mut Dice) -> TestResult {
        while !life.is_over.load(Ordering::SeqCst) {
            if life.is_quiet.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            match (&self.stay, dice.roll(50)) {
                // Leaves without a word.
                (_, 0) => return Ok(()),
                (None, _) => self.ask("JOIN #room")?,
                (_, 1..=5) => self.read_back(1 + dice.roll(PAGE))?,
                (_, 6..=7) => self.ask("PART #room")?,
                (_, 8..=18) => self.ask(&change(dice))?,
                _ => self.say(dice.roll(400))?,
            }
            life.done.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(dice.roll(60) as u64));
        }
        // Reads the last messages of the others.
        self.ask("TIME")
    }

    /// Asks for something, and notes what the person reads until it has the answer.
    fn ask(&mut self, line: &str) -> TestResult {
        self.answer(line).map(|_| ())
    }

    fn answer(&mut self, line: &str) -> TestResult<Vec<String>> {
        let answers = self.client.exchange("asked", line)?;
        let answer = answers.to("asked")?;
        if answer.contains(" JOIN #room") {
            self.stay = Some(Vec::new());
        }
        for other in &answers.others {
            self.hear(other)?;
        }
        if answer.contains(" PART #room") {
            self.leave_room();
        }
        Ok(answer.lines.clone())
    }

    /// Takes in a line that is no answer. If the link broke while a command of this person was on
    /// its way, the line that others read of it comes here too.
    fn hear(&mut self, line: &str) -> TestResult {
        let is_own = line.contains(&format!(":{}!", self.nickname));
        if let Some(text) = message(line) {
            let stay = self.stay.as_mut();
            let stay = stay.ok_or_else(|| failure(format!("not in the room: {line}")))?;
            stay.push(text);
        } else if is_own && line.contains(" JOIN #room") {
            self.stay = Some(Vec::new());
        } else if is_own && line.contains(" PART #room")
            || line.contains(&format!(" KICK #room {} ", self.nickname))
        {
            self.leave_room();
        }
        Ok(())
    }

    fn leave_room(&mut self) {
        if let Some(messages) = self.stay.take() {
            self.memory.stays.push(Stay {
                nickname: self.nickname.clone(),
                messages,
            });
        }
    }

    fn say(&mut self, length: usize) -> TestResult {
        self.said += 1;
        let text = format!("{} {} {}.", self.nickname, self.said, "x".repeat(length));
        let answer = self.answer(&format!("PRIVMSG #room :{text}"))?;
        match answer.first() {
            Some(line) if line.ends_with(" ACK") => self.memory.accepted.push(text),
            // Nobody knows whether the others have read it.
            Some(line) if line.contains(" FAIL PRIVMSG UNAVAILABLE ") => {}
            _ => self.memory.refused.push(text),
        }
        Ok(())
    }

    fn read_back(&mut self, count: usize) -> TestResult {
        let lines = self.answer(&format!("CHATHISTORY LATEST #room * {count}"))?;
        self.memory
            .pages
            .push(lines.iter().filter_map(|line| message(line)).collect());
        Ok(())
    }
}

/// The text of a message to the room.
fn message(line: &str) -> Option<String> {
    let (_, text) = line.split_once(" PRIVMSG #room :")?;
    Some(text.to_owned())
}

/// A command that changes the room, if the person is allowed to.
fn change(dice: &mut Dice) -> String {
    let other = format!("p{}v{}", dice.roll(PEOPLE), 1 + dice.roll(8));
    let sign = ["+", "-"][dice.roll(2)];
    match dice.roll(6) {
        0 => format!("KICK #room {other} :out"),
        1 => format!("MODE #room {sign}b $n:nobody{}", dice.roll(4)),
        2 => format!("TOPIC #room :topic {}", dice.roll(1_000)),
        3 => format!("MODE #room {sign}t"),
        _ => format!("MODE #room {sign}{} {other}", ["o", "v"][dice.roll(2)]),
    }
}

/// Lets both edges connect at once. After many links that did not last an edge waits for up to a
/// minute.
fn connect(network: &Network) -> TestResult {
    let coordinator = network.coordinator.server_id.to_base64url();
    for edge in [&network.edge_a, &network.edge_b] {
        AdminClient::connect(edge)?.command(&format!("CONNECT {coordinator} :random"))?;
    }
    Ok(())
}

/// The time for which something is away.
fn pause(dice: &mut Dice) {
    thread::sleep(Duration::from_millis(dice.roll(1_000) as u64));
}

/// Something goes wrong. The next trouble comes when the people go on, and not all of them may be
/// back by then.
fn trouble(
    network: &Network,
    relay: &Relay,
    nodes: &mut RunningNetwork,
    life: &Life,
    dice: &mut Dice,
) -> TestResult {
    let member = Member::ALL[dice.roll(3)];
    let kind = dice.roll(6);
    match kind {
        0 | 1 => {
            relay.sever();
            pause(dice);
            relay.reconnect();
        }
        2 | 3 => {
            let daemon = nodes.daemon(member);
            if kind == 2 {
                daemon.kill()?;
            } else if !daemon.stop()?.success() {
                return Err(failure(format!("{member:?} did not stop well")));
            }
            pause(dice);
            *nodes.daemon(member) = start_node(network.node(member))?;
        }
        _ => {
            let edge = [&network.edge_a, &network.edge_b][dice.roll(2)];
            let id = edge.server_id.to_base64url();
            for command in ["QUARANTINE", "RESTORE"] {
                let mut operator = AdminClient::connect(&network.coordinator)?;
                operator.run(&format!("PEER {command} {id} :random"))?;
                pause(dice);
            }
        }
    }
    // A node that has not started yet could not stop well.
    AdminClient::connect(network.node(member))?;
    connect(network)?;
    life.goes_on(PACE)
}

/// What the node says to this question, without its own name and that of who asks. The members of a
/// room have another order on every node.
fn view(node: &NodeFixture, client: &mut ArcClient, question: &str) -> TestResult<Vec<String>> {
    let answers = client.exchange("asked", question)?;
    let mut words = Vec::new();
    for line in &answers.to("asked")?.lines {
        let line = line.replace(node.name, "node");
        let rest = line.splitn(4, ' ').nth(3).unwrap_or_default();
        words.extend(rest.split([' ', ':']).map(str::to_owned));
    }
    words.sort_unstable();
    Ok(words)
}

/// Somebody who comes when the others are quiet, and asks this node.
type Witness<'a> = (&'a NodeFixture, ArcClient);

/// Comes in as soon as the node and its link are there.
fn come_in(network: &Network, node: &NodeFixture, nickname: &str) -> TestResult<ArcClient> {
    let mut entered = Err(failure("nobody has tried yet"));
    wait_until("a witness has come in", || {
        connect(network)?;
        entered = negotiated(node, CAPS).and_then(|mut client| {
            client.complete_registration(nickname)?;
            Ok(client)
        });
        if entered.is_err() {
            // One address may not come again and again.
            thread::sleep(Duration::from_millis(500));
        }
        Ok(entered.is_ok())
    })?;
    entered
}

/// One witness on each node, in the room.
fn witnesses(network: &Network) -> TestResult<Vec<Witness<'_>>> {
    let mut witnesses = Vec::new();
    for member in Member::ALL {
        let node = network.node(member);
        let mut client = come_in(network, node, &format!("witness{}", witnesses.len()))?;
        client.join("#room")?;
        witnesses.push((node, client));
    }
    Ok(witnesses)
}

/// Waits until every witness gets the same answer to `question`, and `is_right` says that it is
/// the right one.
fn agree(
    witnesses: &mut [Witness<'_>],
    question: &str,
    is_right: impl Fn(&[String]) -> bool,
) -> TestResult {
    let mut views = Vec::new();
    let agreed = wait_until("all nodes agree", || {
        // The rate of long questions is low.
        thread::sleep(Duration::from_millis(500));
        views.clear();
        for (node, client) in witnesses.iter_mut() {
            views.push(view(node, client, question)?);
        }
        let is_answer = !views.iter().flatten().any(|word| word == "SERVER_BUSY");
        let is_same = views.windows(2).all(|two| two[0] == two[1]);
        Ok(is_answer && is_same && is_right(&views[0]))
    });
    agreed.map_err(|error| failure(format!("{question}: {error}: {views:?}")))
}

/// Whether an answer to `NAMES` has nobody but the witnesses. Only nicknames have a digit.
fn has_only_witnesses(words: &[String]) -> bool {
    let has_digit = |word: &&String| word.contains(|sign: char| sign.is_ascii_digit());
    words.iter().filter(has_digit).count() == Member::ALL.len()
}

/// All messages that the room keeps.
fn history(client: &mut ArcClient) -> TestResult<Vec<String>> {
    let mut messages: Vec<String> = Vec::new();
    let mut question = format!("CHATHISTORY LATEST #room * {PAGE}");
    loop {
        let answers = client.exchange("asked", &question)?;
        let answer = answers.to("asked")?;
        if answer.contains(" FAIL CHATHISTORY SERVER_BUSY ") {
            thread::sleep(Duration::from_millis(500));
            continue;
        }
        let page: Vec<_> = answer
            .lines
            .iter()
            .filter_map(|line| message(line))
            .collect();
        let first = answer.lines.first();
        let id = first.and_then(|line| line.split_once("msgid="));
        let Some((_, id)) = id else {
            return Ok(messages);
        };
        let id = id.split([';', ' ']).next().unwrap_or_default();
        question = format!("CHATHISTORY BEFORE #room msgid={id} {PAGE}");
        messages.splice(0..0, page);
    }
}

/// Whether `part` stands in `whole` without a gap.
fn is_piece(part: &[String], whole: &[&String]) -> bool {
    let Some(first) = part.first() else {
        return true;
    };
    let start = whole.iter().position(|message| *message == first);
    let piece = start.and_then(|start| whole.get(start..start + part.len()));
    piece.is_some_and(|piece| piece.iter().zip(part).all(|(one, other)| *one == other))
}

/// The room keeps what was accepted and nothing else, and the person has read it so.
fn compare(memory: &Memory, history: &[String]) {
    let whole: Vec<_> = history.iter().collect();
    for text in &memory.accepted {
        assert_eq!(
            history.iter().filter(|kept| *kept == text).count(),
            1,
            "{text}"
        );
    }
    for text in &memory.refused {
        assert!(!history.contains(text), "{text}");
    }
    for page in &memory.pages {
        assert!(
            is_piece(page, &whole),
            "an answer from the history: {page:?}"
        );
    }
    for stay in &memory.stays {
        let own = format!("{} ", stay.nickname);
        let others = whole.iter().copied().filter(|text| !text.starts_with(&own));
        let others: Vec<_> = others.collect();
        assert!(
            is_piece(&stay.messages, &others),
            "{} has read {:?}",
            stay.nickname,
            stay.messages
        );
    }
}

/// The people of a life. The first one makes the room.
fn settle(network: &Network) -> TestResult<Vec<Person<'_>>> {
    let mut people = Vec::new();
    for number in 0..PEOPLE {
        let mut person = Person {
            number,
            home: network.node(Member::ALL[number % 3]),
            account: None,
        };
        if number < ACCOUNTS {
            person.account = Some(provision_account(person.home, &person.login())?);
        }
        people.push(person);
    }
    let owner = people.first().ok_or("nobody is there")?;
    let mut client = owner.enter("owner")?;
    client.join("#room")?;
    for command in ["CHANCTL REGISTER #room", "CHANCTL HISTORY #room ON"] {
        client.send_until(command, " NOTE CHANCTL UPDATED ")?;
    }
    client.quit("made")?;
    Ok(people)
}

/// The people live, and one trouble comes after the other. When they are quiet, all nodes have to
/// say the same.
fn live_together<'a>(
    network: &'a Network,
    relay: &Relay,
    nodes: &mut RunningNetwork,
    seed: u64,
    steps: usize,
) -> TestResult<(Vec<Memory>, Vec<Witness<'a>>)> {
    let people = settle(network)?;
    let life = &Life::default();
    let mut dice = Dice(seed);
    thread::scope(|scope| {
        let mut threads = Vec::new();
        for person in &people {
            let dice = Dice(dice.roll(usize::MAX) as u64);
            threads.push(scope.spawn(move || person.live(life, dice)));
        }
        let troubled = (0..steps).try_for_each(|_| trouble(network, relay, nodes, life, &mut dice));
        life.is_quiet.store(true, Ordering::SeqCst);
        let agreed = troubled.and_then(|()| {
            let mut witnesses = witnesses(network)?;
            let last = format!("CHATHISTORY LATEST #room * {PAGE}");
            let questions = ["NAMES #room", "MODE #room", "MODE #room b", "TOPIC #room"];
            for question in questions.into_iter().chain([last.as_str()]) {
                agree(&mut witnesses, question, |_| true)?;
            }
            Ok(witnesses)
        });
        life.is_over.store(true, Ordering::SeqCst);
        // What a person has met says more than that a trouble has waited in vain.
        let memories = threads.into_iter().map(|thread| {
            let lived = thread.join();
            lived.map_err(|_| failure("the thread of a person has ended"))?
        });
        Ok((memories.collect::<TestResult<_>>()?, agreed?))
    })
}

fn live(seed: u64, steps: usize) -> TestResult {
    run_relayed_on(configure, |network, relay, nodes| {
        let (memories, mut witnesses) = live_together(network, relay, nodes, seed, steps)?;
        agree(&mut witnesses, "NAMES #room", has_only_witnesses)?;
        let history = history(&mut witnesses[0].1)?;
        println!("seed {seed}: {} messages", history.len());
        for memory in &memories {
            compare(memory, &history);
        }
        Ok(())
    })
    .map_err(|error| failure(format!("seed {seed}: {error}")))
}

/// Lives with these seeds, eight of them at the same time.
fn lives(seeds: Range<u64>, steps: usize) -> TestResult {
    let next = AtomicU64::new(seeds.start);
    let live_on = || {
        loop {
            let seed = next.fetch_add(1, Ordering::SeqCst);
            if !seeds.contains(&seed) {
                return Ok(());
            }
            live(seed, steps)?;
        }
    };
    thread::scope(|scope| {
        let threads: Vec<_> = (0..8).map(|_| scope.spawn(live_on)).collect();
        threads.into_iter().try_for_each(|thread| {
            let lived = thread.join();
            lived.map_err(|_| failure("a life has ended in the middle"))?
        })
    })
}

#[test]
fn nobody_misses_a_message_and_all_nodes_agree_in_the_end() -> TestResult {
    lives(0..1, 5)
}

/// `FROM`, `LIVES` and `STEPS` say how many and how long.
#[test]
#[ignore = "takes as long as you like"]
fn the_same_for_longer() -> TestResult {
    let number = |name, otherwise: u64| {
        let value = std::env::var(name).ok();
        value.map_or(Ok(otherwise), |value| value.parse())
    };
    let from = number("FROM", 1_000)?;
    let steps = usize::try_from(number("STEPS", 60)?)?;
    lives(from..from + number("LIVES", 8)?, steps)
}
