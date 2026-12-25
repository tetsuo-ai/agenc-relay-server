//! People whose devices use one library or the other, and a relay in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{
    ConversationId, Device, Principal, Roster, RosterDevice,
};
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::{Channel, ConversationPolicy, Kind, Role};
use agenc_relay_conversations::service::{
    Acknowledge, Answer, ClaimPackages, Claimed, Download, Failure, Fetch, GroupObject, Item,
    Operation, PartJoiner, Position, Request, Sync, WelcomeObject,
};
use agenc_relay_interop::{Member, Party, Plan};
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::{Heard, Person, Phone, Relay, name_as};
use agenc_relay_types::NetworkId;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) const NETWORK: NetworkId = NetworkId::from_bytes([7; 32]);

/// The MLS library of a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Library {
    /// OpenMLS, in the usual client.
    Usual,
    /// mls-rs, in the second client.
    Second,
}

use Library::{Second, Usual};

pub(crate) const LIBRARIES: [Library; 2] = [Usual, Second];

/// A person with an account.
struct Neighbour {
    person: Person,
    /// The newest list of devices.
    roster: Option<Roster>,
}

/// Somebody's device.
struct Handset {
    /// The number of its person.
    owner: usize,
    party: Box<dyn Party>,
}

/// People and devices are known by their numbers, in the order in which they came.
pub(crate) struct Town {
    pub(crate) relay: Relay,
    people: Vec<Neighbour>,
    handsets: Vec<Handset>,
    /// Who said what, by the numbers of the entries. Everybody has to hear the same.
    said: BTreeMap<(ConversationId, u64), (usize, String)>,
}

impl Town {
    pub(crate) fn new() -> TestResult<Self> {
        Ok(Self {
            relay: Relay::new(NETWORK, 1_800_000_000_000)?,
            people: Vec::new(),
            handsets: Vec::new(),
            said: BTreeMap::new(),
        })
    }

    /// People with one device each.
    pub(crate) fn with_devices(libraries: &[Library]) -> TestResult<Self> {
        let mut town = Self::new()?;
        for library in libraries {
            let person = town.add_person()?;
            town.add_device(person, *library)?;
        }
        Ok(town)
    }

    /// Somebody new without a device. Returns the number of the person.
    pub(crate) fn add_person(&mut self) -> TestResult<usize> {
        let number = self.people.len();
        let account = account_id(u8::try_from(number)?);
        let person = Person::new(NETWORK, account, u64::try_from(number)?);
        self.relay.add_account(account, person.root());
        self.people.push(Neighbour {
            person,
            roster: None,
        });
        Ok(number)
    }

    /// Gives a person one more device, which publishes key packages. Returns its number.
    pub(crate) fn add_device(&mut self, owner: usize, library: Library) -> TestResult<usize> {
        let person = &self.people[owner].person;
        let party: Box<dyn Party> = match library {
            Usual => Box::new(<Phone as Party>::new(person, self.relay.now)?),
            Second => Box::new(Member::new(person, self.relay.now)?),
        };
        let mut entries = self.entries(owner);
        entries.push(party.entry());
        self.sign_roster(owner, entries)?;
        self.handsets.push(Handset { owner, party });
        let device = self.handsets.len() - 1;
        self.publish(device, 2)?;
        Ok(device)
    }

    /// What the list of a person's devices says.
    fn entries(&self, owner: usize) -> Vec<RosterDevice> {
        let roster = self.people[owner].roster.as_ref();
        roster.map_or(Vec::new(), |roster| roster.devices().to_vec())
    }

    fn sign_roster(&mut self, owner: usize, entries: Vec<RosterDevice>) -> TestResult {
        let neighbour = &mut self.people[owner];
        let roster = neighbour.person.sign_entries(entries, self.relay.now);
        neighbour.roster = Some(roster.clone());
        self.relay.install(roster, 0)?;
        Ok(())
    }

    /// A device puts key packages on the relay: so many for one use, and one as the last resort.
    pub(crate) fn publish(&mut self, device: usize, one_time: usize) -> TestResult {
        let now = self.relay.now;
        let packages = self.party(device).packages(one_time, true, now)?;
        self.ask(device, &packages)??;
        Ok(())
    }

    /// Takes a device from its person's list. What it knows stays with it.
    pub(crate) fn unlink(&mut self, device: usize) -> TestResult {
        let owner = self.owner(device);
        let gone = self.handsets[device].party.entry();
        let mut entries = self.entries(owner);
        entries.retain(|entry| *entry != gone);
        self.sign_roster(owner, entries)
    }

    pub(crate) fn party(&mut self, device: usize) -> &mut dyn Party {
        self.handsets[device].party.as_mut()
    }

    pub(crate) fn device(&self, device: usize) -> Device {
        self.handsets[device].party.device()
    }

    /// The number of the person who has the device.
    pub(crate) fn owner(&self, device: usize) -> usize {
        self.handsets[device].owner
    }

    /// The devices that are on the list of their person.
    pub(crate) fn linked(&self) -> Vec<usize> {
        let numbers = 0..self.handsets.len();
        let is_linked = |number: &usize| self.relay.certifies(&self.device(*number));
        numbers.filter(is_linked).collect()
    }

    /// How many people there are.
    pub(crate) fn people(&self) -> usize {
        self.people.len()
    }

    /// The newest list of the devices of a person.
    pub(crate) fn roster(&self, person: usize) -> TestResult<Roster> {
        let roster = self.people[person].roster.clone();
        Ok(roster.ok_or("the person has no device")?)
    }

    pub(crate) fn principal(&self, person: usize) -> Principal {
        self.people[person].person.principal()
    }

    // Requests.

    pub(crate) fn ask<O: Operation + Clone>(
        &mut self,
        device: usize,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        let caller = self.device(device);
        let request: Request = request.clone().into();
        let answer = self.relay.answer(&caller, &request.encode()?);
        Ok(O::decode_answer(&answer)?)
    }

    pub(crate) fn download(
        &mut self,
        device: usize,
        id: ConversationId,
        item: Item,
    ) -> TestResult<Answer<Vec<u8>>> {
        let mut joiner = PartJoiner::default();
        loop {
            let download = Download {
                conversation: id,
                item,
                offset: joiner.offset(),
            };
            match self.ask(device, &download)? {
                Ok(part) => {
                    if let Some((_, object)) = joiner.push(part)? {
                        return Ok(Ok(object));
                    }
                }
                Err(failure) => return Ok(Err(failure)),
            }
        }
    }

    // Conversations.

    pub(crate) fn create(
        &mut self,
        device: usize,
        policy: &ConversationPolicy,
    ) -> TestResult<ConversationId> {
        let now = self.relay.now;
        let (id, create) = self.party(device).create(policy, now)?;
        assert_eq!(self.ask(device, &create)??.conversation, id);
        Ok(id)
    }

    /// Key packages for the devices of a person that are not in the group yet.
    pub(crate) fn claim(
        &mut self,
        device: usize,
        id: ConversationId,
        person: usize,
    ) -> TestResult<Vec<Claimed>> {
        let claim = ClaimPackages {
            conversation: id,
            account: self.principal(person).account,
        };
        Ok(self.ask(device, &claim)??.packages)
    }

    /// Adds the devices of a person that are not in the group yet. An admin of a channel names the
    /// person, if the policy does not yet.
    pub(crate) fn add(&mut self, device: usize, id: ConversationId, person: usize) -> TestResult {
        self.catch_up(device, id)?;
        let claimed = self.claim(device, id, person)?;
        let principal = self.principal(person);
        let policy = self.party(device).policy(id).ok_or("no policy")?;
        let is_new = policy.named(principal.account).is_none();
        let policy = match policy.kind {
            Kind::Channel(mut channel) if is_new => {
                name_as(&mut channel, principal, Role::Member);
                Some(ConversationPolicy::channel(NETWORK, channel))
            }
            _ => None,
        };
        let own = self.device(device).principal;
        let roster = self.roster(person)?;
        let plan = Plan {
            policy: policy.filter(|policy| policy.is_admin(&own)),
            add: claimed.iter().map(|package| (package, &roster)).collect(),
            remove: Vec::new(),
        };
        self.commit(device, id, &plan)
    }

    /// Changes what a channel is, and removes the devices of everybody who may no longer be there.
    pub(crate) fn change(
        &mut self,
        device: usize,
        id: ConversationId,
        change: impl FnOnce(&mut Channel),
    ) -> TestResult {
        let policy = self.party(device).policy(id);
        let Some(Kind::Channel(mut channel)) = policy.map(|policy| policy.kind) else {
            return Err("only a channel changes".into());
        };
        change(&mut channel);
        let policy = ConversationPolicy::channel(NETWORK, channel);
        let mut remove = self.party(device).devices(id);
        remove.retain(|device| !policy.admits(&device.principal));
        let plan = Plan {
            policy: Some(policy),
            remove,
            ..Plan::default()
        };
        self.commit(device, id, &plan)
    }

    /// Changes a group: the device reads the log to its end, makes a commit, and reads it there.
    pub(crate) fn commit(
        &mut self,
        device: usize,
        id: ConversationId,
        plan: &Plan<'_>,
    ) -> TestResult {
        self.catch_up(device, id)?;
        let now = self.relay.now;
        let commit = self.party(device).commit(id, plan, now)?;
        self.ask(device, &commit)??;
        self.catch_up(device, id)?;
        Ok(())
    }

    /// Enters a group by itself.
    pub(crate) fn join(&mut self, device: usize, id: ConversationId) -> TestResult {
        let group = self.download(device, id, Item::Group)??;
        let commit = self.party(device).join(id, &GroupObject::decode(&group)?)?;
        let accepted = self.ask(device, &commit)??;
        self.party(device).start_after(id, accepted.sequence);
        self.acknowledge(device, id)
    }

    /// Reads everything that is new. If a Welcome waits for the device, it enters the group first.
    /// If the relay has deleted something that it has not read, it enters by itself.
    pub(crate) fn catch_up(&mut self, device: usize, id: ConversationId) -> TestResult<Vec<Heard>> {
        let known = self.ask(device, &Sync {})??.conversations;
        let known = known.iter().find(|known| known.conversation == id);
        if known.ok_or("the device is not in the group")?.welcome {
            let welcome = self.download(device, id, Item::Welcome)??;
            let welcome = WelcomeObject::decode(&welcome)?;
            self.party(device).enter(id, &welcome)?;
        }
        let mut all = Vec::new();
        while self.party(device).is_in(id) {
            let fetch = Fetch {
                conversation: id,
                after: self.party(device).position(id),
            };
            let fetched = match self.ask(device, &fetch)? {
                Err(Failure::Trimmed { .. }) => {
                    self.join(device, id)?;
                    break;
                }
                fetched => fetched?,
            };
            if fetched.entries.is_empty() {
                assert_eq!(self.party(device).position(id), fetched.head);
                break;
            }
            for entry in &fetched.entries {
                let heard = self.party(device).read(id, entry)?;
                if let Some((author, text)) = self.said.get(&(id, entry.sequence)) {
                    let expected = if *author == device {
                        Heard::Own
                    } else {
                        Heard::Text(self.device(*author), text.clone(), Comparison::Same)
                    };
                    assert_eq!(heard, expected, "{device}");
                }
                all.push(heard);
            }
        }
        self.acknowledge(device, id)?;
        Ok(all)
    }

    /// Says how far a device has read. The relay may delete what everybody has.
    fn acknowledge(&mut self, device: usize, id: ConversationId) -> TestResult {
        let position = Position {
            conversation: id,
            sequence: self.party(device).position(id),
        };
        let positions = vec![position];
        self.ask(device, &Acknowledge { positions })??;
        Ok(())
    }

    pub(crate) fn say(&mut self, device: usize, id: ConversationId, text: &str) -> TestResult {
        self.catch_up(device, id)?;
        let now = self.relay.now;
        let message = self.party(device).say(id, text, now)?;
        let accepted = self.ask(device, &message)??;
        let said = (device, text.to_owned());
        self.said.insert((id, accepted.sequence), said);
        Ok(())
    }

    /// The devices that the relay has in the group, by their numbers.
    pub(crate) fn members(&self, id: ConversationId) -> Vec<usize> {
        let readers = self.relay.readers(id);
        let numbers = 0..self.handsets.len();
        let is_reader = |number: &usize| readers.contains(&self.device(*number));
        numbers.filter(is_reader).collect()
    }

    /// Everybody in the group reads the log, and says something that the others hear. In the end
    /// all of them and the relay know the same.
    pub(crate) fn talk(&mut self, id: ConversationId) -> TestResult {
        let members = self.members(id);
        for member in &members {
            self.catch_up(*member, id)?;
        }
        for speaker in &members {
            let principal = self.device(*speaker).principal;
            if !self.relay.conversations[&id].policy.may_post(&principal) {
                continue;
            }
            self.say(*speaker, id, &format!("I am number {speaker}."))?;
            for member in &members {
                self.catch_up(*member, id)?;
            }
        }
        self.assert_agreement(id)
    }

    /// The members that have read everything know the same as the relay and as each other.
    pub(crate) fn assert_agreement(&mut self, id: ConversationId) -> TestResult {
        let conversation = self.relay.conversations.get(&id);
        let conversation = conversation.ok_or("there is no such conversation")?.clone();
        let present: BTreeSet<_> = conversation.members.keys().copied().collect();
        let mut seen = BTreeSet::new();
        for member in self.members(id) {
            let party = self.party(member);
            if party.position(id) < conversation.head() {
                continue;
            }
            assert_eq!(party.epoch(id), Some(conversation.epoch), "{member}");
            assert_eq!(party.policy(id).as_ref(), Some(&conversation.policy));
            assert_eq!(BTreeSet::from_iter(party.devices(id)), present, "{member}");
            seen.extend(party.seen(id).map(|seen| (seen.count, seen.head)));
        }
        assert!(seen.len() <= 1, "the histories differ: {seen:?}");
        Ok(())
    }
}
