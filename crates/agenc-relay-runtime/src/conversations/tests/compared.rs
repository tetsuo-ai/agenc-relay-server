//! The service beside its model.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use agenc_relay_conversations::identity::{Device, Roster};
use agenc_relay_conversations::service::{Answer, Notice, Operation};
use agenc_relay_conversations::stored::StoredLog;
use agenc_relay_domain::{AccountCommand, DirectMessagePolicy};
use agenc_relay_testkit::chats::{Person, Phone, Relay};
use agenc_relay_types::AccountId;

use super::desk::{Desk, TestResult};
use super::people::Member;
use super::*;
use crate::test_support::{FIXTURE_NETWORK, TEST_CONVERSATION_LIMITS};

/// The service beside its [model](Relay). Every request goes to both, and their answers have to be
/// the same.
pub(super) struct Compared {
    pub(super) desk: Desk,
    pub(super) model: Relay,
    /// Sessions that were opened so far.
    opened: usize,
    /// Every session with its nickname, and which of them belong to devices.
    sessions: BTreeMap<UserId, (Option<AccountId>, String)>,
    users: BTreeMap<Device, UserId>,
    /// What the relay has told the devices.
    heard: BTreeMap<Device, Vec<Notice>>,
    /// The relay has crashed or could not store something, and since then it has not looked at the
    /// conversations.
    pub(super) is_untidy: bool,
}

impl Compared {
    pub(super) fn new() -> TestResult<Self> {
        let desk = Desk::new()?;
        Ok(Self {
            model: Relay::new(FIXTURE_NETWORK, desk.now())?,
            desk,
            opened: 0,
            sessions: BTreeMap::new(),
            users: BTreeMap::new(),
            heard: BTreeMap::new(),
            is_untidy: false,
        })
    }

    /// The time in Unix milliseconds.
    pub(super) const fn now(&self) -> u64 {
        self.desk.now()
    }

    pub(super) fn wait(&mut self, seconds: u64) -> TestResult {
        self.desk.wait(seconds)?;
        self.model.now = self.now();
        Ok(())
    }

    // Accounts and sessions.

    pub(super) async fn add_person(&mut self, seed: u8) -> TestResult<Person> {
        let person = self.desk.add_person(seed).await?;
        self.model
            .add_account(person.principal().account, person.root());
        self.finish().await?;
        Ok(person)
    }

    /// Installs a roster, as the login of a device does.
    pub(super) async fn install(&mut self, roster: &Roster) -> TestResult {
        self.desk.install(roster).await?;
        let answer = self.model.install(roster.clone(), 0);
        assert_eq!(answer, Ok(()));
        self.finish().await
    }

    /// Gives an account the root key that its person has now.
    pub(super) async fn renew(&mut self, person: &Person) -> TestResult {
        self.desk.renew(person).await?;
        self.model
            .replace_root(person.principal().account, person.root());
        self.finish().await
    }

    pub(super) async fn delete_account(&mut self, account: AccountId) -> TestResult {
        self.desk.delete_account(account).await?;
        self.model.delete_account(account);
        self.finish().await
    }

    /// Says whether an account accepts nobody but itself. One of its devices has to be logged in.
    pub(super) async fn set_shy(&mut self, device: &Device, is_shy: bool) -> TestResult {
        let policy = match is_shy {
            true => DirectMessagePolicy::Deny,
            false => DirectMessagePolicy::Allow,
        };
        let user = self.user(device)?;
        self.desk
            .set(user, || AccountCommand::DirectMessages(policy))
            .await?;
        if let Some(account) = self.model.accounts.get_mut(&device.principal.account) {
            account.is_shy = is_shy;
        }
        self.finish().await
    }

    pub(super) async fn log_in(&mut self, device: &Device) -> TestResult {
        self.opened += 1;
        let nickname = format!("device-{}", self.opened);
        let user = self.desk.log_in(device, &nickname).await?;
        let account = Some(device.principal.account);
        self.sessions.insert(user, (account, nickname));
        self.users.insert(*device, user);
        self.finish().await
    }

    pub(super) async fn log_out(&mut self, device: &Device) -> TestResult {
        let user = self.user(device)?;
        self.desk.log_out(user).await?;
        self.finish().await
    }

    pub(super) fn is_logged_in(&self, device: &Device) -> bool {
        self.users.contains_key(device)
    }

    fn user(&self, device: &Device) -> TestResult<UserId> {
        let user = self.users.get(device);
        user.copied().ok_or_else(|| "not logged in".into())
    }

    /// Creates an account with so many devices, logs them in and publishes key packages.
    pub(super) async fn add_member(&mut self, seed: u8, devices: usize) -> TestResult<Member> {
        let mut person = self.add_person(seed).await?;
        let now = self.now();
        let mut phones: Vec<_> = (0..devices).map(|_| Phone::new(&person, now)).collect();
        self.install(&person.sign_roster(&phones, now)).await?;
        for phone in &mut phones {
            self.log_in(&phone.device()).await?;
            let packages = phone.packages(1, true, now);
            self.ask(phone, &packages).await??;
        }
        Ok(Member { person, phones })
    }

    // Requests.

    /// Makes a request of a device. The service and the model have to give the same answer.
    pub(super) async fn ask_bytes(
        &mut self,
        device: &Device,
        request: &[u8],
    ) -> TestResult<Vec<u8>> {
        let user = self.user(device)?;
        let answer = self.desk.ask_bytes(user, request).await?;
        let expected = self.model.answer(device, request);
        assert!(answer == expected, "{}", show(request, &answer, &expected));
        self.finish().await?;
        Ok(answer)
    }

    /// Makes a request of a device. The service and the model have to give the same answer.
    pub(super) async fn ask<O: Operation + Clone>(
        &mut self,
        phone: &Phone,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        let request: Request = request.clone().into();
        let answer = self.ask_bytes(&phone.device(), &request.encode()?).await?;
        Ok(O::decode_answer(&answer)?)
    }

    /// Hands over the request of a device without waiting for the answer.
    pub(super) fn post(&mut self, device: &Device, request: &[u8]) -> TestResult<u32> {
        let user = self.user(device)?;
        self.desk.post(user, request)
    }

    /// What the relay has told a device since the last call.
    pub(super) fn take_notices(&mut self, phone: &Phone) -> Vec<Notice> {
        self.heard.remove(&phone.device()).unwrap_or_default()
    }

    // Upkeep.

    /// Lets the relay look at everything, as it does every hour.
    pub(super) async fn sweep_all(&mut self) -> TestResult {
        self.desk.sweep_all().await?;
        self.is_untidy = false;
        self.follow_upkeep(true)
    }

    /// Lets the relay look at what has changed, as it does every minute.
    pub(super) async fn sweep(&mut self) -> TestResult {
        self.desk.sweep().await?;
        self.is_untidy = false;
        self.follow_upkeep(false)
    }

    /// The relay stops without warning and starts again. Whatever it has not answered it has not
    /// done, and it may have forgotten some of what the devices have acknowledged.
    pub(super) async fn crash(&mut self) -> TestResult {
        self.desk.restart().await?;
        let known = self.desk.context()?.conversations();
        for (id, conversation) in &mut self.model.conversations {
            let group = known.get(*id).and_then(|one| one.group.as_ref());
            for (device, member) in &mut conversation.members {
                let stored = group.and_then(|group| group.members.devices.get(device));
                let stored = stored.map_or(0, |stored| stored.acknowledged);
                assert!(stored <= member.acknowledged);
                member.acknowledged = stored;
            }
        }
        self.is_untidy = true;
        self.forget_connections().await?;
        self.follow_upkeep(false)
    }

    /// Stops the relay and starts it again.
    pub(super) async fn restart(&mut self) -> TestResult {
        self.sweep_all().await?;
        self.desk.check(false)?;
        let before = self.desk.snapshot()?;
        self.desk.restart().await?;
        assert_eq!(self.desk.snapshot()?, before);
        self.forget_connections().await
    }

    /// Restores the relay from a backup that was made right now.
    pub(super) async fn restore(&mut self) -> TestResult {
        self.sweep_all().await?;
        self.desk.lose_bulk_rows().await?;
        self.desk.restart().await?;
        self.model.lose_logs();
        self.forget_connections().await?;
        self.follow_upkeep(true)?;
        self.desk.check(false)
    }

    async fn forget_connections(&mut self) -> TestResult {
        self.model.links.clear();
        self.model.notices.clear();
        self.finish().await
    }

    /// The relay deletes entries in its own time. The model follows, if the relay was allowed to
    /// delete them. `is_complete`: the relay has looked at everything, so nothing is left that
    /// nobody needs.
    pub(super) fn follow_upkeep(&mut self, is_complete: bool) -> TestResult {
        let now = self.now();
        let known = self.desk.context()?.conversations();
        let limits = known.limits;
        let mut tidy = self.model.clone();
        tidy.tidy();
        let ids: Vec<_> = self.model.conversations.keys().copied().collect();
        for id in ids {
            let readers = self.model.readers(id);
            let Some(old) = self.model.conversations.get(&id) else {
                continue;
            };
            let end = old.head() + 1;
            let log = known.get(id).and_then(|one| one.log());
            let first = log.map_or(end, StoredLog::first);
            let read_by_all = tidy.conversations.get(&id);
            let read_by_all = read_by_all.map_or(end, |one| one.trimmed + 1);
            let kept_for = |time: u64| {
                let mut entries = old.log.iter();
                let young = entries.find(|entry| entry.accepted_at + time >= now);
                read_by_all.max(young.map_or(end, |entry| entry.sequence))
            };
            let is_too_large = limits.conversation < TEST_CONVERSATION_LIMITS.conversation;
            assert!(
                first <= kept_for(limits.retention) || is_too_large,
                "the relay deleted too much: {first}"
            );
            if is_complete {
                let least = kept_for(limits.retention + limits.retention / 32);
                assert!(
                    first >= least,
                    "the relay kept too much: {first} of {least}"
                );
            }
            let size = log.map_or(0, StoredLog::bytes);
            assert!(size <= limits.conversation || first == end || self.is_untidy);
            self.model.trim(id, first);
            let Some(conversation) = self.model.conversations.get_mut(&id) else {
                continue;
            };
            let is_there = |sequence: u64| {
                let mut epochs = log.into_iter().flat_map(StoredLog::epochs);
                epochs.any(|epoch| epoch.sequence == sequence && epoch.welcome > 0)
            };
            let mut needed = BTreeSet::new();
            for (device, member) in &mut conversation.members {
                let Some((_, welcome)) = &member.welcome else {
                    continue;
                };
                let sequence = welcome.sequence;
                if readers.contains(device) && member.waiting().is_some() {
                    assert!(is_there(sequence), "a device needs the Welcome");
                    needed.insert(sequence);
                } else if !is_there(sequence) {
                    member.welcome = None;
                }
            }
            if is_complete {
                let epochs = log.into_iter().flat_map(StoredLog::epochs);
                let mut welcomes = epochs.filter(|epoch| epoch.welcome > 0);
                assert!(welcomes.all(|epoch| needed.contains(&epoch.sequence)));
            }
        }
        assert!(
            known
                .iter()
                .map(|(id, _)| id)
                .eq(self.model.conversations.keys().copied())
        );
        Ok(())
    }

    /// Compares what the devices hear, and notes which sessions are over.
    pub(super) async fn finish(&mut self) -> TestResult {
        self.desk.settle().await?;
        self.follow_upkeep(false)?;
        let domain = self.desk.context()?.domain();
        self.sessions
            .retain(|user, _| domain.session(*user).is_some());
        let sessions = &self.sessions;
        self.users.retain(|_, user| sessions.contains_key(user));
        for (id, account) in &mut self.model.accounts {
            let own = sessions
                .iter()
                .filter(|(_, (owner, _))| *owner == Some(*id));
            let mut own: Vec<_> = own.map(|(user, (_, nickname))| (user, nickname)).collect();
            own.sort_by_key(|(user, _)| domain.session(**user).map(|one| one.created_at_utc()));
            account.nicknames = own.into_iter().map(|(_, one)| one.clone()).collect();
        }
        let mut told = self.desk.take_notices();
        told.retain(|user, _| sessions.contains_key(user));
        let mut expected: BTreeMap<UserId, Vec<Notice>> = BTreeMap::new();
        for (device, notice) in self.model.notices.drain(..) {
            if let Some(user) = self.users.get(&device) {
                expected.entry(*user).or_default().push(notice.clone());
                self.heard.entry(device).or_default().push(notice);
            }
        }
        let [heard, model] = [&told, &expected].map(|told| short(format!("{told:?}")));
        assert!(
            told == expected,
            "the devices hear\n{heard}\nand not\n{model}"
        );
        Ok(())
    }
}

/// Both answers to a request, for the message of a failed test.
pub(super) fn show(request: &[u8], answer: &[u8], expected: &[u8]) -> String {
    fn read<O: Operation<Output: Debug>>(_: &O, answers: [&[u8]; 2]) -> [String; 2] {
        answers.map(|answer| short(format!("{:?}", O::decode_answer(answer))))
    }
    let answers = [answer, expected];
    let Ok(request) = Request::decode(request) else {
        return format!("a malformed request\nanswer: {answer:?}\nexpected: {expected:?}");
    };
    let [answer, expected] = match &request {
        Request::GetRosters(one) => read(one, answers),
        Request::PutRoster(one) => read(one, answers),
        Request::DescribeAccounts(one) => read(one, answers),
        Request::FindAccount(one) => read(one, answers),
        Request::FindChannel(one) => read(one, answers),
        Request::ListChannels(one) => read(one, answers),
        Request::LinkOpen(one) => read(one, answers),
        Request::LinkGet(one) => read(one, answers),
        Request::PutPackages(one) => read(one, answers),
        Request::ClaimPackages(one) => read(one, answers),
        Request::Sync(one) => read(one, answers),
        Request::Create(one) => read(one, answers),
        Request::Commit(one) => read(one, answers),
        Request::Leave(one) => read(one, answers),
        Request::Send(one) => read(one, answers),
        Request::Fetch(one) => read(one, answers),
        Request::Download(one) => read(one, answers),
        Request::Acknowledge(one) => read(one, answers),
        Request::Close(one) => read(one, answers),
    };
    let request = short(format!("{request:?}"));
    format!("{request}\nanswer: {answer}\nexpected: {expected}")
}

/// Replaces long lists of bytes by their length and a hash.
fn short(text: String) -> String {
    let mut shorter = String::new();
    for (index, part) in text.split('[').enumerate() {
        if index > 0 {
            shorter.push('[');
        }
        let (list, rest) = part.split_once(']').unwrap_or(("", part));
        let is_list = |character: char| character.is_ascii_digit() || ", ".contains(character);
        if list.len() > 64 && list.chars().all(is_list) {
            let mut hash = DefaultHasher::new();
            list.hash(&mut hash);
            let bytes = list.split(',').count();
            shorter.push_str(&format!("{bytes} bytes, {:x}]{rest}", hash.finish()));
        } else {
            shorter.push_str(part);
        }
    }
    shorter
}
