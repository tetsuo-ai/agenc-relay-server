#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Devices that each work alone, over a network that loses requests and answers.
//!
//! The devices follow section 10 of the specification. Their programs crash in the middle of a
//! step, lose their state, or stay away for too long, and between any two requests somebody else
//! may change the group. All of them always end up in the same group, and every text is in the log
//! at most once. If one is not, its device knows that the outcome is unknown.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::client::{Applied, CheckedPackage, Edit, Error, Message};
use agenc_relay_conversations::identity::{Device, Principal};
use agenc_relay_conversations::message::{
    Comparison, Content, ContentKind, History, Seen, message_hash,
};
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, JoinRule, Kind, Participant, Role,
};
use agenc_relay_conversations::rules::policy_of;
use agenc_relay_conversations::service::{
    Acknowledge, Answer, Commit, Download, Event, Failure, Fetch, GroupObject, Item, Leave,
    LogEntry, Operation, PartJoiner, Position, Request, Send, Standing, Sync, WelcomeObject,
};
use agenc_relay_types::AccountId;
use common::kit::{Backend, Rows};
use common::*;

const PEOPLE: u16 = 5;

/// How often something happened, to see that a schedule does what it should.
#[derive(Debug, Default)]
struct Count {
    lost_requests: usize,
    lost_answers: usize,
    crashes: usize,
    stale: usize,
    trimmed: usize,
    joins: usize,
    recognized_joins: usize,
    welcomes: usize,
    repeated_messages: usize,
    written_again: usize,
    unknown: usize,
    commits: usize,
    texts: usize,
}

/// The relay and what is between it and the devices.
struct Network {
    relay: Relay,
    dice: Dice,
    count: Count,
    /// How many of 100 requests, and how many of 100 answers, are lost. Of those that change
    /// something it is three times as many, because they are the interesting ones.
    loss: usize,
    /// How many of 100 steps end with a crash before their result is stored.
    crashes: usize,
    /// Before how many of 100 requests the neighbour is faster.
    races: usize,
    /// A device that is always online and never makes a mistake.
    neighbour: Phone,
    /// The text of each message in the log, as the devices have read it.
    texts: BTreeMap<u64, String>,
}

impl Network {
    fn happens(&mut self, percent: usize) -> bool {
        self.dice.roll(100) < percent
    }

    /// Sends a request and waits for the answer. There is none if one of the two is lost.
    fn ask<O: Operation>(&mut self, caller: &Device, request: O) -> Option<Answer<O::Output>> {
        if self.happens(self.races) {
            self.race();
        }
        let request = request.into();
        let is_change = matches!(
            request,
            Request::Commit(_) | Request::Send(_) | Request::Leave(_)
        );
        let loss = if is_change { 3 * self.loss } else { self.loss };
        if self.happens(loss) {
            self.count.lost_requests += 1;
            return None;
        }
        let answer = self.relay.answer(caller, &request.encode().unwrap());
        if self.happens(loss) {
            self.count.lost_answers += 1;
            return None;
        }
        let answer = O::decode_answer(&answer).unwrap();
        if matches!(answer, Err(Failure::Stale { .. })) {
            self.count.stale += 1;
        }
        Some(answer)
    }

    fn race(&mut self) {
        if self.dice.roll(2) == 0 {
            self.neighbour.refresh(&mut self.relay);
        } else {
            let text = format!("the neighbour's text {}", self.relay.head());
            self.neighbour.say(&mut self.relay, &text);
            self.record(self.relay.head(), text);
        }
    }

    /// Everybody reads the same text at the same place, and no text at two places.
    fn record(&mut self, sequence: u64, text: String) {
        if let Some(known) = self.texts.get(&sequence) {
            assert_eq!(*known, text);
        } else {
            assert!(!self.texts.values().any(|known| *known == text), "{text}");
            self.texts.insert(sequence, text);
        }
    }
}

/// What a person wants to change.
#[derive(Clone)]
enum Goal {
    FreshKeys,
    Add(Box<CheckedPackage>),
    Policy(fn(&mut Channel, Principal), Principal),
}

#[derive(Clone)]
struct Sending {
    text: String,
    message: Send,
    hash: [u8; 32],
}

/// What a device stores besides the MLS state of the group.
#[derive(Clone, Default)]
struct Stored {
    /// The last processed entry.
    position: u64,
    /// The highest epoch that the device was in.
    epoch: u64,
    /// The running hash at the start of the epoch and after each message.
    heads: Vec<Seen>,
    /// The external commit of the device until its outcome is known.
    joining: Option<Vec<u8>>,
    /// A commit until its outcome is known, and whether it is for the goal.
    committing: Option<(Commit, bool)>,
    /// A message until its outcome is known.
    sending: Option<Sending>,
    /// Texts that are not encrypted yet.
    outbox: VecDeque<String>,
    /// Texts of which the device cannot say whether they are in the log.
    unknown: Vec<String>,
    /// The accounts that have left and whose leaves have to go.
    left: BTreeSet<AccountId>,
    goal: Option<Goal>,
}

struct Member {
    phone: Phone,
    stored: Stored,
    /// All texts that the person has written on this device.
    written: Vec<String>,
    /// Somebody else is going to add the device, so it does not join by itself.
    waits: bool,
}

impl Member {
    fn new(principal: Principal, network: &mut Network) -> Self {
        let backend = [Backend::Libcrux, Backend::Rust][network.dice.roll(2)];
        Self {
            phone: Phone::with(backend, principal, &network.relay.rosters),
            stored: Stored::default(),
            written: Vec::new(),
            waits: false,
        }
    }

    /// A step whose result is stored completely or not at all.
    fn transaction<T>(
        &mut self,
        network: &mut Network,
        step: impl FnOnce(&mut Self) -> T,
    ) -> Option<T> {
        if !network.happens(network.crashes) {
            return Some(step(self));
        }
        network.count.crashes += 1;
        let (rows, stored) = (self.phone.kit.snapshot(), self.stored.clone());
        step(self);
        self.phone.kit.restore(rows);
        self.stored = stored;
        self.restart();
        None
    }

    /// A step that can fail. If it does, it leaves no trace.
    fn attempt<T>(&mut self, step: impl FnOnce(&mut Self) -> Result<T, Error>) -> Option<T> {
        let rows = self.phone.kit.snapshot();
        let result = step(self).ok();
        if result.is_none() {
            self.phone.kit.restore(rows);
            self.restart();
        }
        result
    }

    /// The program starts again and has only what was stored.
    fn restart(&mut self) {
        self.phone.load();
        let heads = self.stored.heads.iter().copied();
        self.phone.history = History::restore(heads).unwrap_or(History::new(&[]));
    }

    /// The device has a new state of the group.
    fn new_epoch(&mut self) {
        let group = self.phone.group();
        self.stored.epoch = group.epoch().as_u64();
        self.phone.history = History::new(group.epoch_authenticator().as_slice());
        self.stored.heads = vec![self.phone.history.newest()];
    }

    /// The device is in the group since this entry.
    fn start(&mut self, sequence: u64) {
        self.stored.joining = None;
        self.stored.position = sequence;
        self.new_epoch();
    }

    /// The state of the group is of no use any more. Nobody can say then whether the last message
    /// was accepted.
    fn give_up(&mut self) {
        if let Some(mut group) = self.phone.group.take() {
            self.phone.client().forget(&mut group).unwrap();
        }
        let old = std::mem::take(&mut self.stored);
        self.stored = Stored {
            epoch: old.epoch,
            outbox: old.outbox,
            unknown: old.unknown,
            goal: old.goal,
            ..Stored::default()
        };
        let open = old.sending.map(|sending| sending.text);
        self.stored.unknown.extend(open);
    }

    /// One round of the client. It ends early when an answer is lost or the program crashes.
    fn turn(&mut self, network: &mut Network) -> Option<()> {
        let device = self.phone.device;
        let synced = network.ask(&device, Sync {})?.unwrap();
        let Some(state) = synced.conversations.first() else {
            return self.transaction(network, Self::give_up);
        };
        if state.standing != Standing::Member {
            return self.join(network);
        }
        if let Some(own) = self.stored.joining.clone() {
            // The first entry tells whether the relay has accepted the external commit.
            let fetch = Fetch {
                conversation: CONVERSATION,
                after: state.first - 1,
            };
            let entries = match network.ask(&device, fetch)? {
                Ok(fetched) => fetched.entries,
                Err(failure) => panic!("{failure}"),
            };
            if entries.first().map(|entry| &entry.event) != Some(&Event::Commit(own)) {
                return self.join(network);
            }
            network.count.recognized_joins += 1;
            self.transaction(network, |member| member.start(state.first))?;
        } else if self.phone.group.is_none() {
            if !state.welcome {
                return self.join(network);
            }
            self.enter(network)?;
        }
        self.read(network)?;
        self.write(network)
    }

    fn download<T: Encoded>(&self, network: &mut Network, item: Item) -> Option<Answer<T>> {
        let mut parts = PartJoiner::default();
        loop {
            let download = Download {
                conversation: CONVERSATION,
                item,
                offset: parts.offset(),
            };
            let part = match network.ask(&self.phone.device, download)? {
                Ok(part) => part,
                Err(failure) => return Some(Err(failure)),
            };
            if let Some((_, object)) = parts.push(part).unwrap() {
                return Some(Ok(T::decode(&object).unwrap()));
            }
        }
    }

    /// Joins with the Welcome, or by external commit if the device cannot open it.
    fn enter(&mut self, network: &mut Network) -> Option<()> {
        let object: WelcomeObject = self.download(network, Item::Welcome)?.unwrap();
        let entered = self.transaction(network, |member| {
            let entered = member.attempt(|member| {
                let client = member.phone.client();
                client.enter(CONVERSATION, &object, &[], member.stored.epoch)
            })?;
            member.phone.group = Some(entered.group);
            member.start(object.sequence);
            Some(())
        })?;
        if entered.is_some() {
            network.count.welcomes += 1;
            return entered;
        }
        self.join(network)?;
        self.phone.group.is_some().then_some(())
    }

    /// Joins by external commit.
    fn join(&mut self, network: &mut Network) -> Option<()> {
        self.transaction(network, Self::give_up)?;
        let object: GroupObject = match self.download(network, Item::Group)? {
            Ok(object) => object,
            Err(failure) => {
                // The policy no longer admits the person.
                assert_eq!(failure, Failure::NotFound);
                return None;
            }
        };
        let commit = self.transaction(network, |member| {
            let client = member.phone.client();
            let joined = client.join(CONVERSATION, &object, member.stored.epoch);
            let (group, commit) = joined.expect("cannot join");
            member.phone.group = Some(group);
            member.stored.joining = Some(commit.commit.clone());
            commit
        })?;
        match network.ask(&self.phone.device, commit)? {
            Ok(accepted) => {
                network.count.joins += 1;
                self.transaction(network, |member| member.start(accepted.sequence))
            }
            Err(Failure::Stale { .. }) => {
                self.transaction(network, Self::give_up)?;
                None
            }
            Err(failure) => panic!("{failure}"),
        }
    }

    /// Reads the log to its end.
    fn read(&mut self, network: &mut Network) -> Option<()> {
        loop {
            let fetch = Fetch {
                conversation: CONVERSATION,
                after: self.stored.position,
            };
            let fetched = match network.ask(&self.phone.device, fetch)? {
                Ok(fetched) => fetched,
                Err(Failure::Trimmed { .. }) => {
                    // In the next round the device enters like one that has no state.
                    network.count.trimmed += 1;
                    self.transaction(network, Self::give_up)?;
                    return None;
                }
                Err(failure) => panic!("{failure}"),
            };
            if fetched.entries.is_empty() {
                assert_eq!(self.stored.position, fetched.head);
                let position = Position {
                    conversation: CONVERSATION,
                    sequence: fetched.head,
                };
                let positions = vec![position];
                // It does not matter if this is lost.
                let _ = network.ask(&self.phone.device, Acknowledge { positions });
                return Some(());
            }
            for entry in fetched.entries {
                let again = self.stored.outbox.len();
                let text = self.transaction(network, |member| member.process(&entry))?;
                network.count.written_again += self.stored.outbox.len() - again;
                if let Some(text) = text {
                    network.record(entry.sequence, text);
                }
            }
        }
    }

    /// Processes the next entry. Returns the text if it is a message.
    fn process(&mut self, entry: &LogEntry) -> Option<String> {
        assert_eq!(entry.sequence, self.stored.position + 1);
        self.stored.position = entry.sequence;
        match &entry.event {
            Event::Commit(commit) => {
                let (client, group) = self.phone.both();
                let applied = client.read_commit(group, commit).expect("a bad commit");
                let Applied::Changed(change) = applied else {
                    panic!("the relay delivers nothing to a removed device");
                };
                // If this is not the own commit, that one never will be in the log.
                if let Some((_, true)) = self.stored.committing.take()
                    && change.committer == self.phone.device
                {
                    self.stored.goal = None;
                }
                let joined = change.joined.then_some(&change.committer);
                let back = change.added.iter().chain(joined);
                let back = back.map(|device| &device.principal.account);
                for account in back.chain(&change.newcomers) {
                    self.stored.left.remove(account);
                }
                // The epoch of the message is over, so it never will be in the log either.
                if let Some(sending) = self.stored.sending.take() {
                    self.stored.outbox.push_front(sending.text);
                }
                self.new_epoch();
                None
            }
            Event::Message(message) => {
                let hash = message_hash(message);
                let own = self.stored.sending.take_if(|sending| sending.hash == hash);
                let text = own.map_or_else(|| self.decrypt(message), |sending| sending.text);
                self.phone.history.push(&hash);
                self.stored.heads.push(self.phone.history.newest());
                Some(text)
            }
            Event::Left(account) => {
                self.stored.left.insert(*account);
                None
            }
            Event::Directory(_) => None,
        }
    }

    fn decrypt(&mut self, message: &[u8]) -> String {
        let (client, group) = self.phone.both();
        let read = client.read_message(group, message).expect("a bad message");
        let Message::From {
            content: Some(content),
            ..
        } = read
        else {
            panic!("{read:?}");
        };
        let compared = self.phone.history.compare(&content.seen);
        assert_eq!(compared, Comparison::Same, "a warning without a reason");
        content.body.to_string()
    }

    /// The device has read the log to its end. It repeats a request of which the outcome is still
    /// open, or does the next thing.
    fn write(&mut self, network: &mut Network) -> Option<()> {
        let device = self.phone.device;
        if let Some((commit, _)) = self.stored.committing.clone() {
            return self.submit(network, commit);
        }
        if let Some(sending) = self.stored.sending.clone() {
            network.count.repeated_messages += 1;
            return match network.ask(&device, sending.message)? {
                Ok(_) | Err(Failure::Stale { .. }) => Some(()),
                Err(failure) => panic!("{failure}"),
            };
        }
        if let Some((edit, is_goal)) = self.next_edit(&network.relay.rosters) {
            let commit = self.transaction(network, |member| {
                let commit = member.attempt(|member| {
                    let commit = member.phone.prepare(edit)?;
                    let after = member.stored.position;
                    Ok(Commit { after, ..commit })
                });
                // The goal is out of reach, for example because the person was banned.
                if commit.is_none() {
                    assert!(is_goal);
                    member.stored.goal = None;
                }
                member.stored.committing = commit.clone().map(|commit| (commit, is_goal));
                commit
            })??;
            return self.submit(network, commit);
        }
        let text = self.stored.outbox.front()?.clone();
        let message = self.transaction(network, |member| {
            let seen = member.phone.history.newest();
            let content = Content::new(NOW, seen, ContentKind::Text, text.clone());
            let (client, group) = member.phone.both();
            let message = client.send(group, &content).unwrap();
            member.stored.outbox.pop_front();
            member.stored.sending = Some(Sending {
                text,
                hash: message_hash(&message.message),
                message: message.clone(),
            });
            message
        })?;
        match network.ask(&device, message)? {
            Ok(_) | Err(Failure::Stale { .. }) => Some(()),
            Err(failure) => panic!("{failure}"),
        }
    }

    /// Whatever the relay answers, the device waits for the commit in the log. Only if the relay
    /// refuses a commit of the current epoch, because a device that it adds is no longer certified
    /// or somebody has left in the meantime, the device drops it.
    fn submit(&mut self, network: &mut Network, commit: Commit) -> Option<()> {
        match network.ask(&self.phone.device, commit)? {
            Ok(_) => network.count.commits += 1,
            Err(Failure::Stale { epoch, .. }) if epoch != self.phone.epoch() => {}
            Err(Failure::Stale { .. }) => {
                self.transaction(network, |member| {
                    member.phone.discard();
                    member.stored.committing = None;
                    member.stored.goal = None;
                })?;
            }
            Err(failure) => panic!("{failure}"),
        }
        Some(())
    }

    /// What the device has to change, and whether that is what the person wants. Leaves that have
    /// to go come first.
    fn next_edit(&mut self, rosters: &Rosters) -> Option<(Edit, bool)> {
        let leaves = self.phone.leaves();
        let has_to_go = |device: &&Device| {
            !rosters.certifies(device) || self.stored.left.contains(&device.principal.account)
        };
        let remove: Vec<Device> = leaves.values().filter(has_to_go).copied().collect();
        if !remove.is_empty() {
            let edit = Edit {
                remove,
                ..Edit::default()
            };
            return Some((edit, false));
        }
        let edit = match self.stored.goal.clone()? {
            Goal::FreshKeys => Edit::default(),
            Goal::Add(package) => {
                if leaves.values().any(|device| device == package.device()) {
                    self.stored.goal = None;
                    return None;
                }
                Edit {
                    add: vec![*package],
                    ..Edit::default()
                }
            }
            Goal::Policy(change, principal) => {
                let context = self.phone.group().public_group().group_context();
                let Kind::Channel(mut channel) = policy_of(context).unwrap().kind else {
                    panic!("not a channel");
                };
                change(&mut channel, principal);
                Edit {
                    policy: Some(ConversationPolicy::channel(NETWORK, channel)),
                    ..Edit::default()
                }
            }
        };
        Some((edit, true))
    }

    fn is_done(&self) -> bool {
        let stored = &self.stored;
        stored.outbox.is_empty()
            && stored.sending.is_none()
            && stored.committing.is_none()
            && stored.goal.is_none()
    }
}

fn ban(channel: &mut Channel, principal: Principal) {
    channel.participants.retain(|p| p.principal != principal);
    if !channel.banned.contains(&principal.account) {
        channel.banned.push(principal.account);
    }
}

fn invite(channel: &mut Channel, principal: Principal) {
    channel
        .banned
        .retain(|account| *account != principal.account);
    if channel.participant(principal.account).is_none() {
        channel.participants.push(Participant {
            principal,
            role: Role::Member,
        });
        channel.participants.sort_by_key(|p| p.principal);
    }
}

/// Something happens to a device or a person.
fn event(network: &mut Network, members: &mut Vec<Member>, step: usize) {
    let who = network.dice.roll(members.len());
    let somebody = person(2 + network.dice.roll(usize::from(PEOPLE) - 1) as u16);
    match network.dice.roll(50) {
        0..16 => {
            let text = format!("text {step}");
            members[who].written.push(text.clone());
            members[who].stored.outbox.push_back(text);
        }
        16..20 => members[who].stored.goal = Some(Goal::FreshKeys),
        20..25 => {
            // The first person is the only admin.
            let admins = members
                .iter_mut()
                .filter(|member| member.phone.device.principal == person(1));
            let change = [
                ban,
                invite,
                |channel: &mut Channel, principal: Principal| {
                    channel.topic = format!("{:?}", principal.root);
                },
            ][network.dice.roll(3)];
            for admin in admins {
                admin.stored.goal = Some(Goal::Policy(change, somebody));
            }
        }
        // A new device. Somebody adds it, or it joins by itself.
        25..29 if members.len() < 10 => {
            let mut new = Member::new(somebody, network);
            if network.dice.roll(4) > 0 {
                let package = members[who].phone.check(&network.relay, &new.phone);
                members[who].stored.goal = Some(Goal::Add(Box::new(package)));
                new.waits = true;
            }
            members.push(new);
        }
        // A device is unlinked. One device of the admin stays.
        29..32 if members.len() > 5 && who > 0 => {
            let gone = members.remove(who);
            network.relay.unlink(&gone.phone.device);
        }
        // The program loses the state of the group, or starts again.
        32..34 => {
            members[who].phone.kit.restore(Rows::default());
            members[who].phone.group = None;
            members[who].give_up();
        }
        34..39 => members[who].restart(),
        // The relay deletes old entries.
        39..42 => {
            let head = network.relay.head();
            let keep = network.dice.roll(30) as u64;
            network.relay.trim(head.saturating_sub(keep));
        }
        // A person leaves with all devices, or comes back.
        42..45 => {
            let device = members[who].phone.device;
            let leave = Leave {
                conversation: CONVERSATION,
            };
            // The admin and those who are not in the group are refused.
            if network.relay.members.contains_key(&device) {
                let _ = network.ask(&device, leave);
            }
        }
        _ => {
            if network.relay.member(&members[who].phone.device).is_none() {
                members[who].join(network);
            }
        }
    }
}

fn schedule(seed: u64, steps: usize) -> Count {
    let rosters = Rosters::default();
    let people: Vec<_> = (1..=PEOPLE).map(person).collect();
    let mut neighbour = Phone::new(people[0], &rosters);
    let relay = neighbour.create(&policy(channel(&people, JoinRule::Open)), &rosters);
    let mut network = Network {
        relay,
        dice: Dice(seed),
        count: Count::default(),
        loss: 7,
        crashes: 3,
        races: 8,
        neighbour,
        texts: BTreeMap::new(),
    };
    let mut members: Vec<Member> = people
        .iter()
        .map(|principal| Member::new(*principal, &mut network))
        .collect();
    for step in 0..steps {
        if network.happens(30) {
            event(&mut network, &mut members, step);
        }
        let who = network.dice.roll(members.len());
        let member = &mut members[who];
        if !member.waits || network.relay.members.contains_key(&member.phone.device) {
            member.turn(&mut network);
        }
    }

    // The network gets better, and everybody finishes.
    (network.loss, network.crashes, network.races) = (0, 0, 0);
    let mut rounds = 0;
    loop {
        let head = network.relay.head();
        for member in &mut members {
            member.turn(&mut network);
        }
        let inside = |member: &&Member| network.relay.member(&member.phone.device).is_some();
        let is_done = members.iter().filter(inside).all(Member::is_done);
        if is_done && network.relay.head() == head {
            break;
        }
        rounds += 1;
        assert!(rounds < 100, "the devices do not finish");
    }

    // Everybody who may be in the group is in it and has the same state.
    network.neighbour.sync(&network.relay);
    let mut phones = vec![&mut network.neighbour];
    for member in &mut members {
        let device = member.phone.device;
        let relay = &network.relay;
        let is_out = relay.left.contains(&device.principal.account)
            || !relay.policy.admits(&device.principal)
            || relay.policy.named(device.principal.account).is_none();
        assert!(relay.member(&device).is_some() || is_out);
        if relay.member(&device).is_none() {
            assert!(member.phone.group.is_none());
            continue;
        }
        // Every text of the person is in the log, unless the device says that it does not know.
        for text in &member.written {
            let is_there = network.texts.values().any(|known| known == text);
            assert!(is_there || member.stored.unknown.contains(text), "{text}");
        }
        network.count.unknown += member.stored.unknown.len();
        assert_eq!(member.stored.position, relay.head());
        member.phone.position = member.stored.position;
        phones.push(&mut member.phone);
    }
    assert!(phones.len() > 1);
    for phone in &phones {
        assert_eq!(phone.epoch(), network.relay.epoch);
        assert_eq!(phone.tree(), network.relay.group.ratchet_tree);
    }
    network.count.texts = network.texts.len();
    assert_talk(&mut network.relay, &mut phones);
    network.count
}

#[test]
fn everybody_ends_up_in_the_same_group() {
    let counts = in_parallel(0..4, |seed| schedule(seed, 400));
    println!("{counts:#?}");
    // Everything that can go wrong has gone wrong.
    type Number = fn(&Count) -> usize;
    let numbers: [Number; 13] = [
        |count| count.lost_requests,
        |count| count.lost_answers,
        |count| count.crashes,
        |count| count.stale,
        |count| count.trimmed,
        |count| count.joins,
        |count| count.recognized_joins,
        |count| count.welcomes,
        |count| count.repeated_messages,
        |count| count.written_again,
        |count| count.unknown,
        |count| count.commits,
        |count| count.texts,
    ];
    for (position, number) in numbers.iter().enumerate() {
        let sum: usize = counts.iter().map(number).sum();
        assert!(sum > 0, "number {position} is always 0");
    }
}

#[test]
#[ignore = "takes minutes"]
fn the_same_for_longer() {
    for count in in_parallel(100..140, |seed| schedule(seed, 1_000)) {
        println!("{count:?}");
    }
}
