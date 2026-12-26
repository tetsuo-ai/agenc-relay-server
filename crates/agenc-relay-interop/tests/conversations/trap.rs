//! A group of somebody who cheats, with a device of each library, and what everybody says to what
//! the cheater makes.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::{Checker, Refusal, message_epoch};
use agenc_relay_conversations::client;
use agenc_relay_conversations::identity::{ConversationId, Device, Principal, Roster};
use agenc_relay_conversations::message::{Comparison, Content, ContentKind};
use agenc_relay_conversations::policy::{Channel, ConversationPolicy};
use agenc_relay_conversations::service::{
    Claimed, Commit, Event, GroupObject, LogEntry, Send, WelcomeObject,
};
use agenc_relay_interop::{Error, Member, Party, Plan, Violation};
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::{Heard, Person, Phone, open_channel};
use mls_rs::error::MlsError;
use mls_rs::group::external_commit::ExternalCommitBuilder;
use mls_rs::group::{CommitBuilder, CommitOutput, ExportedTree};
use mls_rs::time::MlsTime;
use mls_rs::{ExtensionList, Group, MlsMessage};

use crate::cheater::{Cheater, Config, Trick, extensions};
use crate::town::{NETWORK, TestResult};

pub(crate) const NOW: u64 = 1_800_000_000_000;

/// People, by the numbers of their accounts. Ann has a device with the usual client in the group
/// and Bob one with the second client. Eve is banned, and Dan is not there yet.
pub(crate) const CHEATER: u8 = 0;
pub(crate) const ANN: u8 = 1;
pub(crate) const BOB: u8 = 2;
pub(crate) const EVE: u8 = 3;
pub(crate) const DAN: u8 = 4;

pub(crate) fn person(number: u8) -> Person {
    Person::new(NETWORK, account_id(number), number.into())
}

pub(crate) fn principal(number: u8) -> Principal {
    person(number).principal()
}

pub(crate) fn seconds() -> MlsTime {
    MlsTime::from(NOW / 1_000)
}

/// The context of the group: an open channel with one admin.
pub(crate) fn channel(admin: u8, change: impl FnOnce(&mut Channel)) -> TestResult<ExtensionList> {
    let mut channel = open_channel("#trap", &[principal(admin)]);
    channel.banned = vec![principal(EVE).account];
    change(&mut channel);
    extensions(&ConversationPolicy::channel(NETWORK, channel))
}

/// What somebody says to a request: yes, or no because of a rule. Without a rule it is MLS itself
/// that does not allow it.
pub(crate) type Verdict = Result<(), Option<Violation>>;

pub(crate) fn verdict<T>(result: Result<T, Error>) -> Verdict {
    result.map(drop).map_err(broken_rule)
}

pub(crate) fn verdict_of_relay<T>(result: Result<T, Refusal>) -> Verdict {
    result.map(drop).map_err(|refusal| match refusal {
        Refusal::Rule(violation) => broken_rule(client::Error::Rule(violation).into()),
        _ => None,
    })
}

fn broken_rule(error: Error) -> Option<Violation> {
    match error {
        Error::Rule(rule) => Some(rule),
        _ => None,
    }
}

/// All refuse, and the second client for this rule. MLS itself may stop the others before they come
/// to the rule, but they never name another one.
pub(crate) fn assert_refused(name: &str, rule: Violation, [relay, usual, second]: [Verdict; 3]) {
    assert_eq!(second, Err(Some(rule)), "{name}: the second client");
    for (judge, verdict) in [("the relay", relay), ("the usual client", usual)] {
        let is_refused = [Err(Some(rule)), Err(None)].contains(&verdict);
        assert!(is_refused, "{name}: {judge} says {verdict:?}");
    }
}

pub(crate) struct Trap {
    pub(crate) id: ConversationId,
    pub(crate) checker: Checker,
    pub(crate) cheater: Cheater,
    /// The group as the cheater has it.
    pub(crate) group: Group<Config>,
    /// The group as the relay has it.
    pub(crate) object: GroupObject,
    /// Ann's device and Bob's.
    pub(crate) victims: [Box<dyn Party>; 2],
}

impl Trap {
    /// An open channel that the victims have entered.
    pub(crate) fn new(admin: u8, trick: Trick) -> TestResult<Self> {
        let cheater = Cheater::new(&person(CHEATER), trick)?;
        let context = channel(admin, |_| ())?;
        let mut trap = Self::with_group(cheater, context)?;
        let welcome = trap.add_victims()?;
        for victim in &mut trap.victims {
            victim.enter(trap.id, &welcome)?;
        }
        Ok(trap)
    }

    /// The group as the cheater creates it.
    pub(crate) fn with_group(cheater: Cheater, context: ExtensionList) -> TestResult<Self> {
        let id = ConversationId::generate()?;
        let name = id.as_bytes().to_vec();
        let group = cheater.client.create_group_with_id(
            name,
            context,
            ExtensionList::new(),
            Some(seconds()),
        )?;
        Ok(Self {
            id,
            checker: Checker::new(NETWORK)?,
            cheater,
            object: object_of(&group, 0)?,
            group,
            victims: [
                Box::new(<Phone as Party>::new(&person(ANN), NOW)?),
                Box::new(Member::new(&person(BOB), NOW)?),
            ],
        })
    }

    /// Adds the victims to the group. Returns the Welcome for them, which they can use more than
    /// once.
    pub(crate) fn add_victims(&mut self) -> TestResult<WelcomeObject> {
        let mut commit = self.group.commit_builder().commit_time(seconds());
        for victim in &mut self.victims {
            let package = victim.packages(0, true, NOW)?.last_resort;
            commit = commit.add_member(MlsMessage::from_bytes(&package)?)?;
        }
        let commit = request(self.id, &commit.build()?)?;
        self.accept()?;
        Ok(WelcomeObject {
            sequence: 1,
            welcome: commit.welcome,
            ratchet_tree: self.object.ratchet_tree.clone(),
        })
    }

    /// The last commit of the cheater counts.
    fn accept(&mut self) -> TestResult {
        self.group.apply_pending_commit()?;
        self.object = object_of(&self.group, self.object.sequence + 1)?;
        Ok(())
    }

    /// Shows the victims an entry of the log.
    pub(crate) fn read(&mut self, event: &Event) -> [Result<Heard, Error>; 2] {
        self.victims.each_mut().map(|victim| {
            let entry = LogEntry {
                sequence: victim.position(self.id) + 1,
                accepted_at: NOW,
                event: event.clone(),
            };
            victim.read(self.id, &entry)
        })
    }

    /// What the relay, the usual client and the second one say to a commit.
    pub(crate) fn judge(&mut self, commit: &Commit, author: &Device) -> [Verdict; 3] {
        let relay = self.checker.commit(&self.object, commit, author, NOW);
        let [usual, second] = self.read(&Event::Commit(commit.commit.clone()));
        [verdict_of_relay(relay), verdict(usual), verdict(second)]
    }

    /// A commit of the cheater, which waits in a copy of the group.
    pub(crate) fn commit(
        &self,
        change: impl FnOnce(CommitBuilder<'_, Config>) -> Result<CommitBuilder<'_, Config>, MlsError>,
    ) -> TestResult<Commit> {
        let mut group = self.group.clone();
        let commit = change(group.commit_builder().commit_time(seconds()))?;
        request(self.id, &commit.build()?)
    }

    /// Nobody takes this commit of the cheater, because of this rule.
    pub(crate) fn refuse(
        &mut self,
        name: &str,
        rule: Violation,
        change: impl FnOnce(CommitBuilder<'_, Config>) -> Result<CommitBuilder<'_, Config>, MlsError>,
    ) -> TestResult {
        let commit = self.commit(change);
        let commit = commit.map_err(|error| format!("{name}: {error}"))?;
        let author = self.cheater.device;
        assert_refused(name, rule, self.judge(&commit, &author));
        Ok(())
    }

    /// Nobody lets somebody join like this, because of this rule.
    pub(crate) fn refuse_to_join(
        &mut self,
        name: &str,
        rule: Violation,
        newcomer: &Cheater,
        change: impl FnOnce(ExternalCommitBuilder<Config>) -> ExternalCommitBuilder<Config>,
    ) -> TestResult {
        let commit = joining(newcomer, self.id, &self.object, change);
        let commit = commit.map_err(|error| format!("{name}: {error}"))?;
        assert_refused(name, rule, self.judge(&commit, &newcomer.device));
        Ok(())
    }

    /// Whether the relay stores a key package of this device, and whether the usual client and the
    /// second one add the device with it.
    pub(crate) fn takes(
        &mut self,
        claimed: &Claimed,
        owner: &Device,
        roster: &Roster,
    ) -> [bool; 3] {
        let stored = self.checker.key_package(&claimed.package.0, owner, NOW);
        let plan = Plan {
            add: vec![(claimed, roster)],
            ..Plan::default()
        };
        let [usual, second] = self.victims.each_mut().map(|victim| {
            let commit = victim.commit(self.id, &plan, NOW);
            victim.discard(self.id);
            commit.is_ok()
        });
        [stored.is_ok(), usual, second]
    }

    /// What the cheater writes, with so many letters.
    pub(crate) fn text(&self, letters: usize) -> TestResult<Vec<u8>> {
        let seen = self.victims[0].seen(self.id);
        let seen = seen.ok_or("the victim is not there")?;
        let content = Content::new(NOW, seen, ContentKind::Text, "a".repeat(letters));
        Ok(content.encode()?)
    }

    pub(crate) fn encrypt(&mut self, content: &[u8], data: Vec<u8>) -> TestResult<Vec<u8>> {
        let message = self.group.encrypt_application_message(content, data)?;
        Ok(message.to_bytes()?)
    }

    /// A good message. The client of the cheater does not pad, so that it takes the right number of
    /// letters, which is returned too.
    pub(crate) fn message(&mut self) -> TestResult<(Vec<u8>, usize)> {
        for letters in 1..=256 {
            let send = Send {
                conversation: self.id,
                message: self.encrypt(&self.text(letters)?, Vec::new())?,
            };
            if message_epoch(&send).is_ok() {
                return Ok((send.message, letters));
            }
        }
        Err("no number of letters is right".into())
    }

    /// Everybody still takes a good commit and a good message: nothing has changed with what they
    /// refused.
    pub(crate) fn assert_undisturbed(&mut self) -> TestResult {
        let commit = self.group.commit_builder().commit_time(seconds()).build()?;
        let commit = request(self.id, &commit)?;
        let author = self.cheater.device;
        assert_eq!(self.judge(&commit, &author), [Ok(()); 3]);
        self.accept()?;
        self.assert_heard()?;
        Ok(())
    }

    /// Everybody reads a good message, and has read the same before it.
    pub(crate) fn assert_heard(&mut self) -> TestResult<Vec<u8>> {
        assert_eq!(self.victims[1].seen(self.id), self.victims[0].seen(self.id));
        let (message, letters) = self.message()?;
        let author = self.cheater.device;
        let expected = Heard::Text(author, "a".repeat(letters), Comparison::Same);
        for heard in self.read(&Event::Message(message.clone())) {
            assert_eq!(heard?, expected);
        }
        Ok(message)
    }
}

/// An external commit with which somebody joins a group.
pub(crate) fn joining(
    newcomer: &Cheater,
    id: ConversationId,
    object: &GroupObject,
    change: impl FnOnce(ExternalCommitBuilder<Config>) -> ExternalCommitBuilder<Config>,
) -> TestResult<Commit> {
    let tree = ExportedTree::from_bytes(&object.ratchet_tree)?;
    let commit = newcomer.client.external_commit_builder()?;
    let commit = change(commit.with_tree_data(tree));
    let (group, commit) = commit.build(MlsMessage::from_bytes(&object.group_info)?)?;
    Ok(Commit {
        conversation: id,
        after: object.sequence,
        commit: commit.to_bytes()?,
        group_info: object_of(&group, 0)?.group_info,
        welcome: Vec::new(),
    })
}

/// The group as the relay hands it out.
fn object_of(group: &Group<Config>, sequence: u64) -> TestResult<GroupObject> {
    let group_info = group.group_info_message_allowing_ext_commit(false)?;
    Ok(GroupObject {
        sequence,
        group_info: group_info.to_bytes()?,
        ratchet_tree: group.export_tree().to_bytes()?,
    })
}

fn request(id: ConversationId, commit: &CommitOutput) -> TestResult<Commit> {
    let group_info = commit.external_commit_group_info();
    let welcome = commit.welcome_messages().first();
    Ok(Commit {
        conversation: id,
        after: 0,
        commit: commit.commit_message().to_bytes()?,
        group_info: group_info.ok_or("no group information")?.to_bytes()?,
        welcome: welcome.map_or(Ok(Vec::new()), MlsMessage::to_bytes)?,
    })
}
