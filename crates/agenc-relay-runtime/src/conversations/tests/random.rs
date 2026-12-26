//! Random lives of a relay.
//!
//! Every request goes to the service and to its model. The devices have real keys and real groups,
//! so everything that they read has to make sense, too.
#![forbid(unsafe_code)]

mod answers;
mod errands;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agenc_relay_conversations::client::{CheckedPackage, Edit};
use agenc_relay_conversations::identity::{ConversationId, Device};
use agenc_relay_conversations::message::{Comparison, message_hash};
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, JoinRule, Kind, Participant, PostingRule, Role, Visibility,
};
use agenc_relay_conversations::service::{
    Acknowledge, ClaimPackages, ClaimedPackages, Close, Commit, Create, DescribeAccounts, Download,
    Event, Fetch, FindAccount, FindChannel, GetRosters, Item, Known, Leave, ListChannels, Notice,
    Operation as _, Position, PutRoster, Send, Standing, Sync,
};
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::{Dice, Heard, Person, Phone};
use agenc_relay_types::AccountId;

use super::compared::{Compared, show};
use super::desk::TestResult;
use super::people::name_as;
use super::*;
use crate::conversations::state::KeepLimits;
use crate::test_support::{FIXTURE_NETWORK, TEST_CONVERSATION_LIMITS};

const NAMES: [&str; 3] = ["#lab", "#news", "#garden"];
const HOUR: u64 = 60 * 60;

/// A request on its way.
struct Errand {
    device: Device,
    request: Vec<u8>,
    purpose: Purpose,
}

/// What the device does with the answer.
enum Purpose {
    /// Nothing.
    Any,
    Create(ConversationId),
    Commit(ConversationId),
    Join(ConversationId),
    Read(ConversationId),
    Claim(ConversationId, AccountId),
    Sync,
}

/// What follows from an answer.
enum Todo {
    Join(ConversationId),
    Add(ConversationId, AccountId, Vec<CheckedPackage>),
}

struct Handset {
    phone: Phone,
    /// The index of its person.
    owner: usize,
}

/// How often something has happened.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    requests: usize,
    refusals: usize,
    busy: usize,
    commits: usize,
    messages: usize,
    read: usize,
    joined: usize,
    entered: usize,
    trimmed: usize,
    restarts: usize,
    crashes: usize,
}

struct World {
    relays: Compared,
    dice: Dice,
    people: Vec<Person>,
    handsets: Vec<Handset>,
    /// Every conversation that there ever was.
    rooms: Vec<ConversationId>,
    /// Requests that somebody may make once more.
    earlier: VecDeque<Vec<u8>>,
    /// Who made each commit.
    committers: BTreeMap<(ConversationId, u64), Device>,
    /// Who sent each message, by its hash. It need not be the device that made it.
    senders: BTreeMap<[u8; 32], Device>,
    /// The messages that were sent twice.
    repeated: BTreeSet<[u8; 32]>,
    todo: VecDeque<(Device, Todo)>,
    accounts: u8,
    roots: u64,
    counts: Counts,
}

impl World {
    async fn new(seed: u64) -> TestResult<Self> {
        let mut relays = Compared::new()?;
        if seed % 4 == 3 {
            // The relay keeps so few entries that it often deletes one that somebody needs.
            let limits = KeepLimits {
                conversation: 100_000,
                ..TEST_CONVERSATION_LIMITS
            };
            relays.desk.set_limits(limits)?;
        }
        let mut world = Self {
            relays,
            dice: Dice(seed),
            people: Vec::new(),
            handsets: Vec::new(),
            rooms: Vec::new(),
            earlier: VecDeque::new(),
            committers: BTreeMap::new(),
            senders: BTreeMap::new(),
            repeated: BTreeSet::new(),
            todo: VecDeque::new(),
            accounts: 0,
            roots: 1_000,
            counts: Counts::default(),
        };
        for _ in 0..4 {
            world.add_person().await?;
        }
        Ok(world)
    }

    // People and devices.

    async fn add_person(&mut self) -> TestResult {
        self.accounts += 1;
        let person = self.relays.add_person(self.accounts).await?;
        self.people.push(person);
        self.add_devices(self.people.len() - 1).await
    }

    /// Gives a person without devices one or two of them.
    async fn add_devices(&mut self, owner: usize) -> TestResult {
        let now = self.relays.now();
        for _ in 0..=self.dice.roll(2) {
            let phone = Phone::new(&self.people[owner], now);
            self.handsets.push(Handset { phone, owner });
        }
        let phones = self.handsets.iter().filter(|one| one.owner == owner);
        let phones = phones.map(|one| &one.phone);
        let roster = self.people[owner].sign_roster(phones, now);
        self.relays.install(&roster).await
    }

    /// A person gets a new root key. It may take a while until there are devices again.
    async fn renew(&mut self, owner: usize) -> TestResult {
        self.roots += 1;
        self.people[owner].renew(self.roots);
        self.relays.renew(&self.people[owner]).await?;
        self.handsets.retain(|one| one.owner != owner);
        match self.dice.roll(2) {
            0 => self.add_devices(owner).await,
            _ => Ok(()),
        }
    }

    /// Somebody who has no device.
    fn person_without_devices(&self) -> Option<usize> {
        let has_none = |owner: &usize| self.handsets.iter().all(|one| one.owner != *owner);
        (0..self.people.len()).find(has_none)
    }

    async fn delete(&mut self, owner: usize) -> TestResult {
        let account = self.people[owner].principal().account;
        self.relays.delete_account(account).await?;
        self.people.remove(owner);
        self.handsets.retain(|one| one.owner != owner);
        for handset in &mut self.handsets {
            handset.owner -= usize::from(handset.owner > owner);
        }
        self.add_person().await
    }

    fn phone(&mut self, device: &Device) -> Option<&mut Phone> {
        let mut handsets = self.handsets.iter_mut();
        let handset = handsets.find(|one| one.phone.device() == *device);
        handset.map(|handset| &mut handset.phone)
    }

    fn account(&mut self) -> AccountId {
        let index = self.dice.roll(self.people.len());
        self.people[index].principal().account
    }

    /// A conversation in whose group a device believes to be, or any.
    fn room(&mut self, who: Option<usize>) -> Option<ConversationId> {
        let phone = who.map(|who| &self.handsets[who].phone);
        let is_in = |id: &&ConversationId| phone.is_none_or(|phone| phone.is_in(**id));
        let rooms: Vec<_> = self.rooms.iter().filter(is_in).copied().collect();
        match rooms.len() {
            0 => None,
            count => Some(rooms[self.dice.roll(count)]),
        }
    }

    // Time.

    /// One step of a life.
    async fn step(&mut self) -> TestResult {
        let seconds = 60 + u64::try_from(self.dice.roll(60))?;
        self.relays.wait(seconds)?;
        if let Some(owner) = self.person_without_devices()
            && self.dice.roll(10) == 0
        {
            return self.add_devices(owner).await;
        }
        match self.dice.roll(400) {
            0..=39 => self.relays.sweep().await,
            40..=43 => self.relays.sweep_all().await,
            44..=47 => {
                let hours = u64::try_from(1 + self.dice.roll(60))?;
                self.relays.wait(hours * HOUR)?;
                self.relays.sweep_all().await
            }
            48 => {
                self.relays.wait(85 * 24 * HOUR)?;
                self.relays.sweep_all().await
            }
            49 | 50 => {
                self.counts.restarts += 1;
                self.relays.restart().await
            }
            51 => {
                self.counts.restarts += 1;
                self.relays.restore().await
            }
            52..=54 => {
                let owner = self.dice.roll(self.people.len());
                self.renew(owner).await
            }
            55 | 56 => {
                let owner = self.dice.roll(self.people.len());
                self.delete(owner).await
            }
            57..=64 => {
                let who = self.somebody().await?;
                let device = self.handsets[who].phone.device();
                let is_shy = self.dice.roll(3) == 0;
                self.relays.set_shy(&device, is_shy).await
            }
            65..=74 => {
                let who = self.somebody().await?;
                let device = self.handsets[who].phone.device();
                self.relays.log_out(&device).await
            }
            75..=114 => {
                let mut errands: Vec<Errand> = Vec::new();
                for _ in 0..2 + self.dice.roll(8) {
                    let who = self.somebody().await?;
                    // A device does one thing after the other in a conversation.
                    let device = self.handsets[who].phone.device();
                    if !errands.iter().any(|errand| errand.device == device) {
                        errands.extend(self.errand(who));
                    }
                }
                self.run(errands).await?;
                self.go_on().await
            }
            _ => {
                let mut errand = None;
                for _ in 0..5 {
                    let who = self.somebody().await?;
                    errand = errand
                        .or_else(|| self.react(who))
                        .or_else(|| self.errand(who));
                }
                if let Some(errand) = errand {
                    self.run(vec![errand]).await?;
                }
                self.go_on().await
            }
        }
    }

    /// What a device does because of the things that the relay has told it.
    fn react(&mut self, who: usize) -> Option<Errand> {
        let phone = &mut self.handsets[who].phone;
        let device = phone.device();
        let account = &self.relays.model.accounts[&device.principal.account];
        let packages = account.packages.get(&device.id());
        let has_packages = packages.is_some_and(|packages| packages.last_resort.is_some());
        if !has_packages && self.dice.roll(2) == 0 {
            // Others need them to add the device.
            let packages = phone.packages(2, true, self.relays.now());
            return Some(self.request(who, packages, Purpose::Any));
        }
        let mut notices = self.relays.take_notices(phone);
        let last = notices.pop()?;
        let after = |id| phone.is_in(id).then(|| phone.position(id));
        let notice = match notices.contains(&Notice::Changed) {
            true => Notice::Changed,
            false => last,
        };
        match notice {
            Notice::Changed => Some(self.request(who, Sync {}, Purpose::Sync)),
            Notice::Entry { conversation, .. } | Notice::Advanced { conversation, .. } => {
                let read = Fetch {
                    conversation,
                    after: after(conversation)?,
                };
                Some(self.request(who, read, Purpose::Read(conversation)))
            }
        }
    }

    /// Any device. It is logged in.
    async fn somebody(&mut self) -> TestResult<usize> {
        let model = &self.relays.model;
        let devices = self.handsets.iter().map(|one| one.phone.device());
        let devices: Vec<_> = devices
            .enumerate()
            .filter(|(_, device)| model.certifies(device))
            .collect();
        let (who, device) = devices[self.dice.roll(devices.len())];
        if !self.relays.is_logged_in(&device) {
            self.relays.log_in(&device).await?;
        }
        Ok(who)
    }
}

/// Says in which step a life has failed.
struct Report {
    seed: u64,
    step: usize,
}

impl Drop for Report {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("seed {}, step {}", self.seed, self.step);
        }
    }
}

async fn live(seed: u64, steps: usize) -> TestResult<Counts> {
    let mut report = Report { seed, step: 0 };
    let mut world = World::new(seed).await?;
    for step in 0..steps {
        report.step = step;
        world
            .step()
            .await
            .map_err(|error| format!("seed {seed}, step {step}: {error}"))?;
    }
    // The pause after a refusal has to be over.
    world.relays.wait(1)?;
    world.relays.sweep_all().await?;
    world.relays.desk.check(false)?;
    Ok(world.counts)
}

/// Lives with these seeds, each in a thread of its own.
fn lives(seeds: std::ops::Range<u64>, steps: usize) {
    let all = std::thread::scope(|scope| {
        let threads: Vec<_> = seeds
            .map(|seed| {
                scope.spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let counts = runtime.block_on(live(seed, steps));
                    counts.unwrap()
                })
            })
            .collect();
        let counts = threads.into_iter().map(|thread| thread.join().unwrap());
        counts.collect::<Vec<_>>()
    });
    for counts in all {
        println!("{counts:?}");
    }
}

#[test]
fn the_service_does_what_its_model_does() {
    lives(0..8, 400);
}

/// `FROM`, `LIVES` and `STEPS` say how many and how long. With `TRACE` every answer is printed.
#[test]
#[ignore = "takes as long as you like"]
fn the_same_for_longer() {
    let number = |name, otherwise: u64| {
        let value = std::env::var(name).ok();
        value.map_or(otherwise, |value| value.parse().unwrap())
    };
    let from = number("FROM", 1_000);
    let steps = usize::try_from(number("STEPS", 2_000)).unwrap();
    lives(from..from + number("LIVES", 16), steps);
}
