//! Random lives of a conversation whose devices use one library or the other. After every step
//! everybody who is awake knows the same.

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Mutex;
use std::thread;

use agenc_relay_conversations::identity::{ConversationId, Device, Principal};
use agenc_relay_conversations::policy::{
    ConversationPolicy, JoinRule, Kind, PostingRule, Role, Visibility,
};
use agenc_relay_conversations::service::{Failure, Leave};
use agenc_relay_interop::Plan;
use agenc_relay_testkit::chats::{Dice, Moment, name_as, open_channel};

use crate::town::{LIBRARIES, NETWORK, TestResult, Town};

const MOST_PEOPLE: usize = 6;
const MOST_DEVICES: usize = 12;
/// All leaves and key packages have expired after this time.
const HUNDRED_DAYS: u64 = 100 * 24 * 60 * 60 * 1_000;

struct Life {
    town: Town,
    dice: Dice,
    /// The conversation: of two people, or a channel. The device with the number 0 created it, and
    /// its person remains an admin.
    id: ConversationId,
    /// Devices that do not read for a while.
    asleep: BTreeSet<usize>,
}

impl Life {
    fn new(seed: u64) -> TestResult<Self> {
        let mut dice = Dice(seed);
        let mut town = Town::new()?;
        for _ in 0..2 {
            let person = town.add_person()?;
            town.add_device(person, LIBRARIES[dice.roll(2)])?;
        }
        let ann = town.principal(0);
        let policy = if dice.roll(4) == 0 {
            ConversationPolicy::direct(NETWORK, ann, town.principal(1))
        } else {
            ConversationPolicy::channel(NETWORK, open_channel("#life", &[ann]))
        };
        let id = town.create(0, &policy)?;
        Ok(Self {
            town,
            dice,
            id,
            asleep: BTreeSet::new(),
        })
    }

    fn policy(&self) -> &ConversationPolicy {
        &self.town.relay.conversations[&self.id].policy
    }

    fn is_channel(&self) -> bool {
        matches!(self.policy().kind, Kind::Channel(_))
    }

    /// A device in the group that is awake.
    fn somebody(&mut self) -> usize {
        let mut awake = self.town.members(self.id);
        awake.retain(|device| !self.asleep.contains(device));
        awake[self.dice.roll(awake.len())]
    }

    fn step(&mut self) -> TestResult {
        let who = self.somebody();
        match self.dice.roll(18) {
            0..=2 => self.speak(who),
            3..=7 => self.change(who),
            8 => self.enter(),
            9 | 10 => self.link(),
            11 => self.unlink(),
            12 => self.leave(who),
            13 => self.lose_state(who),
            14 => self.come_too_late(who),
            15 => self.keep_to_oneself(who),
            16 => {
                self.sleep(who);
                Ok(())
            }
            _ => self.pass_time(),
        }?;
        for device in self.town.members(self.id) {
            if !self.asleep.contains(&device) {
                self.town.catch_up(device, self.id)?;
            }
        }
        self.town.assert_agreement(self.id)
    }

    fn speak(&mut self, who: usize) -> TestResult {
        let principal = self.town.device(who).principal;
        if self.policy().may_post(&principal) {
            let text = "a".repeat(1 << self.dice.roll(12));
            self.town.say(who, self.id, &text)?;
        }
        Ok(())
    }

    /// One commit that does several things, or only renews the keys.
    fn change(&mut self, who: usize) -> TestResult {
        let old = self.policy().clone();
        let own = self.town.device(who).principal;
        let policy =
            (old.is_admin(&own) && self.dice.roll(2) == 0).then(|| self.another_policy(&old, &own));
        let current = policy.as_ref().unwrap_or(&old);

        let cleans = self.dice.roll(2) == 0;
        let mut remove = self.town.party(who).devices(self.id);
        remove.retain(|device| {
            !current.admits(&device.principal) || (cleans && self.has_to_go(device))
        });

        let outside = self.outside(current);
        let newcomer = outside.get(self.dice.roll(2 * outside.len() + 1));
        let person = newcomer.map_or(0, |device| self.town.owner(*device));
        let roster = self.town.roster(person)?;
        let claimed = if newcomer.is_some() {
            self.town.claim(who, self.id, person)?
        } else {
            Vec::new()
        };
        let plan = Plan {
            add: claimed.iter().map(|package| (package, &roster)).collect(),
            policy,
            remove,
        };
        self.town.commit(who, self.id, &plan)
    }

    /// The devices that are not in the group although a policy admits them.
    fn outside(&self, policy: &ConversationPolicy) -> Vec<usize> {
        let members = self.town.members(self.id);
        let mut outside = self.town.linked();
        outside.retain(|device| {
            !members.contains(device) && policy.admits(&self.town.device(*device).principal)
        });
        outside
    }

    /// Whether its person has unlinked the device or left.
    fn has_to_go(&self, device: &Device) -> bool {
        let relay = &self.town.relay;
        let left = &relay.conversations[&self.id].left;
        !relay.certifies(device) || left.contains(&device.principal.account)
    }

    fn another_policy(&mut self, old: &ConversationPolicy, own: &Principal) -> ConversationPolicy {
        let Kind::Channel(mut channel) = old.kind.clone() else {
            return old.clone();
        };
        let other = self.dice.roll(self.town.people());
        let other = self.town.principal(other);
        let is_free = other != *own && other != self.town.principal(0);
        match self.dice.roll(8) {
            0 => channel.topic = format!("Number {}", self.dice.roll(1_000)),
            1 => channel.visibility = Visibility::Listed,
            2 => channel.visibility = Visibility::Unlisted,
            3 => channel.join = JoinRule::Open,
            4 => channel.join = JoinRule::Invited,
            5 => channel.posting = [PostingRule::Members, PostingRule::Admins][self.dice.roll(2)],
            6 if is_free => {
                let role = [Role::Member, Role::Admin][self.dice.roll(2)];
                channel.banned.retain(|account| *account != other.account);
                name_as(&mut channel, other, role);
            }
            7 if is_free => {
                let participants = &mut channel.participants;
                participants.retain(|one| one.principal != other);
                channel.banned.retain(|account| *account != other.account);
                channel.banned.push(other.account);
            }
            _ => {}
        }
        ConversationPolicy::channel(NETWORK, channel)
    }

    fn enter(&mut self) -> TestResult {
        let outside = self.outside(self.policy());
        if !outside.is_empty() {
            let device = outside[self.dice.roll(outside.len())];
            self.asleep.remove(&device);
            self.town.join(device, self.id)?;
        }
        Ok(())
    }

    /// Somebody gets a new device, perhaps the first one.
    fn link(&mut self) -> TestResult {
        if self.town.linked().len() < MOST_DEVICES {
            let mut person = self.dice.roll(self.town.people() + 1);
            if person == self.town.people() {
                person = if self.is_channel() && person < MOST_PEOPLE {
                    self.town.add_person()?
                } else {
                    0
                };
            }
            let library = LIBRARIES[self.dice.roll(2)];
            self.town.add_device(person, library)?;
        }
        Ok(())
    }

    /// Somebody unlinks a device, but never the last one.
    fn unlink(&mut self) -> TestResult {
        let linked = self.town.linked();
        let device = linked[self.dice.roll(linked.len())];
        let owner = self.town.owner(device);
        let own = linked.iter().filter(|one| self.town.owner(**one) == owner);
        if device > 0 && own.count() > 1 {
            self.town.unlink(device)?;
        }
        Ok(())
    }

    fn leave(&mut self, who: usize) -> TestResult {
        if self.is_channel() && self.town.owner(who) > 0 {
            let leave = Leave {
                conversation: self.id,
            };
            self.town.ask(who, &leave)??;
        }
        Ok(())
    }

    fn lose_state(&mut self, who: usize) -> TestResult {
        self.town.party(who).forget(self.id);
        self.town.join(who, self.id)
    }

    /// Two devices make a commit for the same epoch.
    fn come_too_late(&mut self, who: usize) -> TestResult {
        let first = self.somebody();
        if first != who {
            let now = self.town.relay.now;
            let late = self
                .town
                .party(who)
                .commit(self.id, &Plan::default(), now)?;
            self.town.commit(first, self.id, &Plan::default())?;
            let answer = self.town.ask(who, &late)?;
            assert!(matches!(answer, Err(Failure::Stale { .. })), "{answer:?}");
            if self.dice.roll(2) == 0 {
                self.town.party(who).discard(self.id);
            }
        }
        Ok(())
    }

    /// Messages and a commit that never reach the relay.
    fn keep_to_oneself(&mut self, who: usize) -> TestResult {
        let now = self.town.relay.now;
        for _ in 0..self.dice.roll(5) {
            self.town.party(who).say(self.id, "lost", now)?;
        }
        self.town
            .party(who)
            .commit(self.id, &Plan::default(), now)?;
        self.town.party(who).discard(self.id);
        Ok(())
    }

    /// Everybody wakes up, or somebody falls asleep. The creator is always awake.
    fn sleep(&mut self, who: usize) {
        if self.dice.roll(3) == 0 {
            self.asleep.clear();
        } else if who > 0 {
            self.asleep.insert(who);
        }
    }

    /// The relay deletes what everybody has read, or even more, or a long time passes.
    fn pass_time(&mut self) -> TestResult {
        match self.dice.roll(3) {
            0 => self.town.relay.tidy(),
            1 => {
                let head = self.town.relay.conversations[&self.id].head();
                self.town.relay.trim(self.id, head);
            }
            _ => {
                self.town.relay.now += HUNDRED_DAYS;
                for device in self.town.linked() {
                    self.town.publish(device, 1)?;
                }
            }
        }
        Ok(())
    }
}

/// Says in which step a life has failed.
struct Report {
    seed: u64,
    step: usize,
}

impl Drop for Report {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("seed {}, step {}", self.seed, self.step);
        }
    }
}

fn live(seed: u64, steps: usize) {
    let mut report = Report { seed, step: 0 };
    let mut life = Life::new(seed).expect("a conversation");
    for step in 0..steps {
        report.step = step;
        life.step().expect("everybody can go on");
    }
    life.town.talk(life.id).expect("everybody wakes up");
    let relay = &life.town.relay;
    let count = |kind| relay.memories.iter().filter(|one| one.3 == kind).count();
    println!(
        "seed {seed}: epoch {}, {} added, {} joined, {} gone, {} messages",
        relay.conversations[&life.id].epoch,
        count(Moment::Added),
        count(Moment::Joined),
        count(Moment::Gone),
        count(Moment::Spoke)
    );
}

/// Lives with these seeds, 16 of them at the same time.
fn lives(seeds: Range<u64>, steps: usize) {
    let seeds = Mutex::new(seeds);
    let next = || seeds.lock().expect("the lock is held for a moment").next();
    let live_on = || {
        while let Some(seed) = next() {
            live(seed, steps);
        }
    };
    thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(live_on);
        }
    });
}

#[test]
fn everybody_agrees_after_every_step_of_a_random_life() {
    lives(0..32, 60);
}

/// `FROM`, `LIVES` and `STEPS` say how many and how long.
#[test]
#[ignore = "takes as long as you like"]
fn the_same_for_longer() {
    let number = |name, otherwise: u64| {
        let value = std::env::var(name).ok();
        value.map_or(otherwise, |value| value.parse().expect("a number"))
    };
    let from = number("FROM", 1_000);
    let steps = usize::try_from(number("STEPS", 200)).expect("a small number");
    lives(from..from + number("LIVES", 1_000), steps);
}
