//! People who use the encrypted chats with their phones, each over a connection of its own.

use std::collections::VecDeque;
use std::thread;
use std::time::Duration;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::{Incoming, Kind, Line, Outgoing};
use agenc_relay_conversations::identity::{ConversationId, Principal, Roster};
use agenc_relay_conversations::limits::MAX_OBJECT_BYTES;
use agenc_relay_conversations::policy::{self, ConversationPolicy, Role};
use agenc_relay_conversations::service::{
    Accepted, Answer, ClaimPackages, ConversationState, Download, Failure, Fetch, GetRosters,
    GroupObject, Item, Known, Notice, Operation, PartJoiner, Request, RosterEntry, Sync,
    WelcomeObject,
};
use agenc_relay_interop::{Party, Plan};
use agenc_relay_testkit::chats::{Heard, Person, Phone, name_as};
use agenc_relay_types::NetworkId;

use super::{ArcClient, NodeFixture, TestResult, command, failure, negotiated, new_person, now};

/// The capabilities of a client that uses the encrypted chats.
const CAPABILITIES: &str = "sasl standard-replies agenc.ag/e2ee";

/// Somebody with an account and phones. All of them have the usual client, if nothing else is said.
pub(crate) struct Friend<P = Phone> {
    name: String,
    person: Person,
    roster: Option<Roster>,
    pub(crate) phones: Vec<OnlinePhone<P>>,
}

impl Friend {
    /// Creates an account and brings its first phones online.
    pub(crate) fn with_phones(fixture: &NodeFixture, name: &str, count: usize) -> TestResult<Self> {
        Self::with_devices(fixture, name, count)
    }
}

impl<P: Party> Friend<P> {
    /// Creates an account and brings its first devices online, with any client.
    pub(crate) fn with_devices(
        fixture: &NodeFixture,
        name: &str,
        count: usize,
    ) -> TestResult<Self> {
        let mut friend = Self::new(name, new_person(fixture, name)?);
        for _ in 0..count {
            friend.add_phone(fixture)?;
        }
        Ok(friend)
    }

    /// Somebody who has an account and no phone yet.
    pub(crate) fn new(name: &str, person: Person) -> Self {
        Self {
            name: name.to_owned(),
            person,
            roster: None,
            phones: Vec::new(),
        }
    }

    /// Brings a new phone online. The relay learns the longer list of devices from its login.
    pub(crate) fn add_phone(&mut self, fixture: &NodeFixture) -> TestResult {
        let now = now()?;
        let mut phone = P::new(&self.person, now)?;
        let packages = phone.packages(2, true, now)?;
        let phones = self.phones.iter().map(|online| &online.phone);
        let entries = phones.chain([&phone]).map(P::entry).collect();
        self.roster = Some(self.person.sign_entries(entries, now));
        self.connect(fixture, phone)?.ask(&packages)??;
        Ok(())
    }

    /// Brings a phone online that is on the list. It knows what it knew before.
    pub(crate) fn connect(
        &mut self,
        fixture: &NodeFixture,
        phone: P,
    ) -> TestResult<&mut OnlinePhone<P>> {
        let roster = self.roster.as_ref();
        let roster = roster.ok_or_else(|| failure("the person has no phone"))?;
        let nickname = format!("{}-{}", self.name, self.phones.len());
        let online = OnlinePhone::connect(fixture, phone, roster, &nickname)?;
        Ok(self.phones.push_mut(online))
    }

    /// Connects all phones again.
    pub(crate) fn reconnect(&mut self, fixture: &NodeFixture) -> TestResult {
        for online in std::mem::take(&mut self.phones) {
            self.connect(fixture, online.phone)?;
        }
        Ok(())
    }

    /// The account and its root key.
    pub(crate) fn principal(&self) -> Principal {
        self.person.principal()
    }
}

/// A phone and its connection.
pub(crate) struct OnlinePhone<P = Phone> {
    pub(crate) phone: P,
    pub(crate) client: ArcClient,
    network: NetworkId,
    /// The number of the last request on this connection.
    request: u32,
    incoming: Incoming,
    /// The notices that came while the phone waited for something else.
    notices: VecDeque<Notice>,
}

impl<P: Party> OnlinePhone<P> {
    fn connect(
        fixture: &NodeFixture,
        phone: P,
        roster: &Roster,
        nickname: &str,
    ) -> TestResult<Self> {
        let mut client = negotiated(fixture, CAPABILITIES)?;
        client.prove_device(fixture, &phone, roster)?;
        client.complete_registration(nickname)?;
        Ok(Self {
            phone,
            client,
            network: fixture.network_id,
            request: 0,
            incoming: Incoming::new(&[Kind::Client]),
            notices: VecDeque::new(),
        })
    }

    // Requests, answers and notices.

    /// Sends a request.
    pub(crate) fn post(&mut self, request: impl Into<Request>) -> TestResult {
        self.request += 1;
        let request: Request = request.into();
        let request = request.encode()?.into();
        for line in Outgoing::new(Kind::Client, self.request, request)? {
            self.client.send(&format!("CONV {line}"))?;
        }
        Ok(())
    }

    /// Makes a request and waits for the answer. When the relay is busy, it asks again as the
    /// relay says.
    pub(crate) fn ask<O: Operation + Clone>(
        &mut self,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        loop {
            self.post(request.clone())?;
            match O::decode_answer(&self.answer()?)? {
                Err(Failure::Busy { retry_after }) => {
                    thread::sleep(Duration::from_millis(retry_after.into()));
                }
                answer => return Ok(answer),
            }
        }
    }

    /// Reads the answer to the last request.
    pub(crate) fn answer(&mut self) -> TestResult<Vec<u8>> {
        loop {
            let (id, bytes) = self.object()?;
            if id == self.request {
                return Ok(bytes);
            }
            self.keep(id, &bytes)?;
        }
    }

    /// The next notice that came or comes.
    pub(crate) fn notice(&mut self) -> TestResult<Notice> {
        loop {
            if let Some(notice) = self.notices.pop_front() {
                return Ok(notice);
            }
            let (id, bytes) = self.object()?;
            self.keep(id, &bytes)?;
        }
    }

    /// The next notice that came while the phone waited for something else.
    pub(crate) fn waiting_notice(&mut self) -> Option<Notice> {
        self.notices.pop_front()
    }

    fn keep(&mut self, id: u32, notice: &[u8]) -> TestResult {
        if id != 0 {
            return Err(failure(format!("an answer to nothing: {id}")));
        }
        self.notices.push_back(Notice::decode(notice)?);
        Ok(())
    }

    /// Reads until an object is complete and gives its number and its bytes. The lines of the base
    /// chat between them are skipped.
    fn object(&mut self) -> TestResult<(u32, Vec<u8>)> {
        loop {
            let line = self.client.read_reply("an object")?;
            if let Some((_, token)) = line.split_once(" PING :") {
                self.client.send(&format!("PONG :{token}"))?;
            }
            if command(&line) != "CONV" {
                continue;
            }
            let (_, text) = line
                .split_once(" CONV ")
                .ok_or_else(|| failure("a line without an object"))?;
            let line = Line::parse(text)?;
            if let Some(object) = self.incoming.push(&line, MAX_OBJECT_BYTES, |_| true)? {
                let bytes = object.bytes.ok_or_else(|| failure("a lost object"))?;
                return Ok((object.id, bytes));
            }
        }
    }

    // Conversations.

    /// Creates a conversation.
    pub(crate) fn create(&mut self, policy: &ConversationPolicy) -> TestResult<ConversationId> {
        let (id, create) = self.phone.create(policy, now()?)?;
        assert_eq!(self.ask(&create)??.conversation, id);
        Ok(id)
    }

    /// Adds the devices of an account that are not in the group yet. An admin of a channel names
    /// the account as a member, unless the channel names it already.
    pub(crate) fn add(&mut self, id: ConversationId, principal: Principal) -> TestResult<Accepted> {
        let account = principal.account;
        let accounts = vec![Known { account, known: 0 }];
        let rosters = self.ask(&GetRosters { accounts })??;
        let Some(RosterEntry::Roster(roster)) = rosters.entries.first() else {
            return Err(failure("the relay does not show the list of devices"));
        };
        let roster = Roster::open(roster, self.network)?;
        assert_eq!(roster.principal(), principal);
        let claim = ClaimPackages {
            conversation: id,
            account,
        };
        let claimed = self.ask(&claim)??.packages;
        let own = self.phone.device().principal;
        let policy = self.phone.policy(id);
        let policy = policy.filter(|one| one.is_admin(&own) && one.named(account).is_none());
        let policy = match policy.map(|policy| policy.kind) {
            Some(policy::Kind::Channel(mut channel)) => {
                name_as(&mut channel, principal, Role::Member);
                Some(ConversationPolicy::channel(self.network, channel))
            }
            _ => None,
        };
        let plan = Plan {
            policy,
            add: claimed.iter().map(|package| (package, &roster)).collect(),
            remove: Vec::new(),
        };
        self.commit(id, &plan)
    }

    /// Changes a group and reads the change in the log.
    pub(crate) fn commit(&mut self, id: ConversationId, plan: &Plan<'_>) -> TestResult<Accepted> {
        let commit = self.phone.commit(id, plan, now()?)?;
        let accepted = self.ask(&commit)??;
        self.catch_up(id)?;
        Ok(accepted)
    }

    /// Enters a group by itself.
    pub(crate) fn join(&mut self, id: ConversationId) -> TestResult {
        let group = self.download(id, Item::Group)?;
        let commit = self.phone.join(id, &GroupObject::decode(&group)?)?;
        let accepted = self.ask(&commit)??;
        self.phone.start_after(id, accepted.sequence);
        Ok(())
    }

    /// Says something. Returns the number that the relay gave it.
    pub(crate) fn say(&mut self, id: ConversationId, text: &str) -> TestResult<u64> {
        let message = self.phone.say(id, text, now()?)?;
        Ok(self.ask(&message)??.sequence)
    }

    /// Reads everything that is new. If a Welcome waits for the phone, it enters the group first.
    pub(crate) fn catch_up(&mut self, id: ConversationId) -> TestResult<Vec<Heard>> {
        if !self.phone.is_in(id) {
            let welcome = self.download(id, Item::Welcome)?;
            self.phone.enter(id, &WelcomeObject::decode(&welcome)?)?;
        }
        let mut heard = Vec::new();
        while self.phone.is_in(id) {
            let next = self.read_next(id)?;
            if next.is_empty() {
                break;
            }
            heard.extend(next);
        }
        Ok(heard)
    }

    /// Reads the next part of a log, as much as the relay sends at once.
    pub(crate) fn read_next(&mut self, id: ConversationId) -> TestResult<Vec<Heard>> {
        let fetch = Fetch {
            conversation: id,
            after: self.phone.position(id),
        };
        let fetched = self.ask(&fetch)??;
        let entries = fetched.entries.iter();
        let heard = entries.map(|entry| self.phone.read(id, entry));
        Ok(heard.collect::<Result<_, _>>()?)
    }

    /// What the relay tells the phone about one of its conversations.
    pub(crate) fn state(&mut self, id: ConversationId) -> TestResult<Option<ConversationState>> {
        let known = self.ask(&Sync {})??;
        let mut conversations = known.conversations.into_iter();
        Ok(conversations.find(|one| one.conversation == id))
    }

    fn download(&mut self, id: ConversationId, item: Item) -> TestResult<Vec<u8>> {
        let mut joiner = PartJoiner::default();
        loop {
            let download = Download {
                conversation: id,
                item,
                offset: joiner.offset(),
            };
            let part = self.ask(&download)??;
            if let Some((_, object)) = joiner.push(part)? {
                return Ok(object);
            }
        }
    }
}
