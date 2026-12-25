//! A group with as many devices as there may be, 256, and how long everything takes in it.
//!
//! The times of the usual client contain the writing of its whole group to the storage in memory
//! that the test kit has for it. The second client keeps its group as it is.

use std::time::Instant;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::Checker;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{Event, GroupObject, Item, Leave, LogEntry};
use agenc_relay_interop::{Plan, Violation};
use agenc_relay_testkit::chats::open_channel;

use crate::cheater::{Cheater, Trick};
use crate::town::{LIBRARIES, NETWORK, TestResult, Town};
use crate::trap::{assert_refused, joining, person, verdict, verdict_of_relay};

/// Every person has as many devices as an account may have, which is also how many one commit may
/// add. The devices with even numbers have the usual client.
const DEVICES: usize = 16;
const PEOPLE: usize = 16;

/// The devices that read and write: two of the first person, and two of the last one, who comes
/// and goes.
const ACTIVE: [usize; 4] = [0, 1, 240, 241];
const LAST: usize = PEOPLE - 1;

/// Does something and prints how long it took.
fn timed<T>(what: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    let milliseconds = start.elapsed().as_secs_f64() * 1_000.0;
    println!("{milliseconds:>8.1} ms  {what}");
    result
}

struct Crowd {
    town: Town,
    id: ConversationId,
}

impl Crowd {
    /// The devices of all people but the last one.
    fn new() -> TestResult<Self> {
        let mut town = Town::new()?;
        for person in 0..PEOPLE {
            town.add_person()?;
            for number in 0..DEVICES {
                town.add_device(person, LIBRARIES[number % 2])?;
            }
        }
        let channel = open_channel("#large", &[town.principal(0)]);
        let id = town.create(0, &ConversationPolicy::channel(NETWORK, channel))?;
        for person in 0..LAST {
            town.add(0, id, person)?;
        }
        town.catch_up(1, id)?;
        Ok(Self { town, id })
    }

    /// Makes a commit, hands it in and shows it to all who read.
    fn commit(&mut self, author: usize, what: &str, plan: &Plan<'_>) -> TestResult {
        let (town, id) = (&mut self.town, self.id);
        let now = town.relay.now;
        let library = LIBRARIES[author % 2];
        let commit = timed(&format!("{library:?} {what}"), || {
            town.party(author).commit(id, plan, now)
        })?;
        timed("the relay checks it", || town.ask(author, &commit))??;
        self.read()
    }

    fn read(&mut self) -> TestResult {
        let (town, id) = (&mut self.town, self.id);
        let members = town.members(id);
        for reader in ACTIVE.into_iter().filter(|one| members.contains(one)) {
            let library = LIBRARIES[reader % 2];
            timed(&format!("{library:?} reads it"), || {
                town.catch_up(reader, id)
            })?;
        }
        town.assert_agreement(id)
    }

    /// Adds the devices of the last person, who then renew their keys.
    fn add_the_last(&mut self, adder: usize) -> TestResult {
        let claimed = self.town.claim(adder, self.id, LAST)?;
        let roster = self.town.roster(LAST)?;
        let plan = Plan {
            add: claimed.iter().map(|package| (package, &roster)).collect(),
            ..Plan::default()
        };
        self.commit(adder, "adds 16 devices", &plan)?;
        assert_eq!(self.town.members(self.id).len(), 256);
        for device in ACTIVE {
            self.commit(device, "renews its keys", &Plan::default())?;
        }
        Ok(())
    }

    fn remove_the_last(&mut self, remover: usize) -> TestResult {
        let leave = Leave {
            conversation: self.id,
        };
        self.town.ask(ACTIVE[2], &leave)??;
        self.town.catch_up(remover, self.id)?;
        let last = self.town.principal(LAST);
        let mut remove = self.town.party(remover).devices(self.id);
        remove.retain(|device| device.principal == last);
        let plan = Plan {
            remove,
            ..Plan::default()
        };
        self.commit(remover, "removes 16 devices", &plan)?;
        assert_eq!(self.town.members(self.id).len(), 240);
        Ok(())
    }

    /// A device that has lost its state takes its own place.
    fn return_to_the_group(&mut self, device: usize) -> TestResult {
        let (town, id) = (&mut self.town, self.id);
        town.party(device).forget(id);
        let library = LIBRARIES[device % 2];
        timed(&format!("{library:?} returns by itself"), || {
            town.join(device, id)
        })?;
        assert_eq!(town.members(id).len(), 256);
        self.read()
    }

    /// Nobody lets one more device in, not even one whose client does not count.
    fn refuse_one_more(&mut self) -> TestResult {
        let (town, id) = (&mut self.town, self.id);
        let group = GroupObject::decode(&town.download(0, id, Item::Group)??)?;
        for library in LIBRARIES {
            let person = town.add_person()?;
            let device = town.add_device(person, library)?;
            let joined = verdict(town.party(device).join(id, &group));
            assert_eq!(joined, Err(Some(Violation::Form)), "{library:?}");
        }

        let cheater = Cheater::new(&person(200), Trick::Nothing)?;
        let commit = joining(&cheater, id, &group, |commit| commit)?;
        let now = town.relay.now;
        let judged = Checker::new(NETWORK)?.commit(&group, &commit, &cheater.device, now);
        let [usual, second] = [0, 1].map(|reader| {
            let entry = LogEntry {
                sequence: town.party(reader).position(id) + 1,
                accepted_at: now,
                event: Event::Commit(commit.commit.clone()),
            };
            verdict(town.party(reader).read(id, &entry))
        });
        let verdicts = [verdict_of_relay(judged), usual, second];
        assert_refused("one more device", Violation::Form, verdicts);
        Ok(())
    }
}

/// ```text
/// cargo nextest run --release -p agenc-relay-interop --run-ignored only --no-capture 256
/// ```
#[test]
#[ignore = "takes half a minute"]
fn both_libraries_work_in_a_group_of_256_devices() -> TestResult {
    let mut crowd = Crowd::new()?;
    crowd.add_the_last(0)?;
    crowd.remove_the_last(1)?;
    crowd.add_the_last(1)?;
    crowd.return_to_the_group(240)?;
    crowd.return_to_the_group(241)?;
    crowd.refuse_one_more()?;
    crowd.remove_the_last(0)
}
