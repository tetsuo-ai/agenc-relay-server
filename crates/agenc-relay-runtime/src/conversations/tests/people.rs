//! People who use the service with their devices.
#![forbid(unsafe_code)]

use agenc_relay_conversations::client::{CheckedPackage, Edit};
use agenc_relay_conversations::identity::{ConversationId, Principal};
use agenc_relay_conversations::policy::{Channel, ConversationPolicy, Kind, Role};
use agenc_relay_conversations::service::{
    Accepted, Answer, ClaimPackages, Commit, Download, Event, Fetch, GroupObject, Item, Operation,
    PartJoiner, WelcomeObject,
};
use agenc_relay_storage::{BulkWrite, TableId};
use agenc_relay_testkit::chats::{Heard, Person, Phone};
pub(super) use agenc_relay_testkit::chats::{name_as, open_channel};
use agenc_relay_types::AccountId;

use super::desk::{Desk, TestResult};
use super::*;
use crate::conversations::rows::{DataKind, data_key};
use crate::conversations::update::Audience;
use crate::test_support::FIXTURE_NETWORK;

/// A person with devices.
pub(super) struct Member {
    pub(super) person: Person,
    pub(super) phones: Vec<Phone>,
}

impl Member {
    pub(super) fn principal(&self) -> Principal {
        self.person.principal()
    }

    pub(super) fn account(&self) -> AccountId {
        self.principal().account
    }
}

/// The policy of a direct conversation.
pub(super) fn direct(one: &Member, other: &Member) -> ConversationPolicy {
    ConversationPolicy::direct(FIXTURE_NETWORK, one.principal(), other.principal())
}

/// The policy with this channel.
pub(super) fn policy(channel: Channel) -> ConversationPolicy {
    ConversationPolicy::channel(FIXTURE_NETWORK, channel)
}

impl Desk {
    /// Creates an account with so many devices, logs them in and publishes key packages.
    pub(super) async fn add_member(&mut self, seed: u8, devices: usize) -> TestResult<Member> {
        let mut person = self.add_person(seed).await?;
        let now = self.now();
        let mut phones: Vec<_> = (0..devices).map(|_| Phone::new(&person, now)).collect();
        self.install(&person.sign_roster(&phones, now)).await?;
        for (number, phone) in phones.iter_mut().enumerate() {
            self.start_phone(phone, &format!("phone-{seed}-{number}"))
                .await?;
        }
        Ok(Member { person, phones })
    }

    /// Gives a person another device.
    pub(super) async fn add_phone(&mut self, member: &mut Member) -> TestResult {
        let now = self.now();
        let phone = Phone::new(&member.person, now);
        member.phones.push(phone);
        let roster = member.person.sign_roster(&member.phones, now);
        self.install(&roster).await?;
        let seed = member.account().random().as_bytes()[0];
        let number = member.phones.len();
        let phone = member.phones.last_mut().ok_or("no phone")?;
        self.start_phone(phone, &format!("phone-{seed}-new-{number}"))
            .await
    }

    /// Gives a person a new root key and one new device. The old ones are worth nothing any more.
    pub(super) async fn renew_member(&mut self, member: &mut Member, seed: u64) -> TestResult {
        member.person.renew(seed);
        self.renew(&member.person).await?;
        member.phones.clear();
        self.add_phone(member).await
    }

    /// Logs a device in, which then publishes key packages.
    async fn start_phone(&mut self, phone: &mut Phone, nickname: &str) -> TestResult {
        self.log_in(&phone.device(), nickname).await?;
        let packages = phone.packages(1, true, self.now());
        self.ask_as(phone, &packages).await??;
        Ok(())
    }

    /// The session of a device.
    pub(super) fn user_of(&mut self, phone: &Phone) -> TestResult<UserId> {
        let device = phone.device();
        let domain = self.context()?.domain();
        let user = domain.session_of_device(device.principal.account, device.id());
        Ok(user.ok_or("the device is not logged in")?)
    }

    /// Makes a request of a device.
    pub(super) async fn ask_as<O: Operation + Clone>(
        &mut self,
        phone: &Phone,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        let user = self.user_of(phone)?;
        self.ask(user, request).await
    }

    /// Hands over a request of a device without waiting for the answer.
    pub(super) fn post_as(
        &mut self,
        phone: &Phone,
        request: impl Into<Request>,
    ) -> TestResult<u32> {
        let user = self.user_of(phone)?;
        let request: Request = request.into();
        self.post(user, &request.encode()?)
    }

    /// Has a device create a conversation.
    pub(super) async fn create(
        &mut self,
        phone: &mut Phone,
        policy: &ConversationPolicy,
    ) -> TestResult<ConversationId> {
        let (id, create) = phone.create(policy, self.now());
        assert_eq!(self.ask_as(phone, &create).await??.conversation, id);
        Ok(id)
    }

    /// Has a device make a commit and read it in the log.
    pub(super) async fn commit_as(
        &mut self,
        phone: &mut Phone,
        id: ConversationId,
        edit: Edit,
    ) -> TestResult<Accepted> {
        let commit = phone.commit(id, edit, self.now())?;
        let accepted = self.ask_as(phone, &commit).await??;
        self.catch_up(phone, id).await?;
        Ok(accepted)
    }

    /// Has a device add those devices of an account that are not in the group yet. In a channel it
    /// names the account as a member.
    pub(super) async fn add_to(
        &mut self,
        phone: &mut Phone,
        id: ConversationId,
        member: &mut Member,
    ) -> TestResult {
        let add = self.claim(phone, id, member).await?;
        let mut edit = Edit {
            add,
            ..Edit::default()
        };
        if let Some(Kind::Channel(mut channel)) = phone.policy(id).map(|policy| policy.kind) {
            name_as(&mut channel, member.principal(), Role::Member);
            edit.policy = Some(policy(channel));
        }
        self.commit_as(phone, id, edit).await?;
        for phone in &mut member.phones {
            self.catch_up(phone, id).await?;
        }
        Ok(())
    }

    /// Has a device claim the key packages with which it can add an account.
    pub(super) async fn claim(
        &mut self,
        phone: &Phone,
        id: ConversationId,
        member: &mut Member,
    ) -> TestResult<Vec<CheckedPackage>> {
        let now = self.now();
        let claim = ClaimPackages {
            conversation: id,
            account: member.account(),
        };
        let claimed = self.ask_as(phone, &claim).await??;
        let roster = member.person.sign_roster(&member.phones, now);
        let packages = claimed.packages.iter();
        let checked = packages.map(|package| phone.check(package, &roster, now));
        Ok(checked.collect::<Result<_, _>>()?)
    }

    /// Has a device join by itself.
    pub(super) async fn join(&mut self, phone: &mut Phone, id: ConversationId) -> TestResult {
        let commit = self.prepare_join(phone, id).await?;
        let accepted = self.ask_as(phone, &commit).await??;
        phone.start_after(id, accepted.sequence);
        Ok(())
    }

    /// Has a device download the group and prepare the commit with which it joins.
    pub(super) async fn prepare_join(
        &mut self,
        phone: &mut Phone,
        id: ConversationId,
    ) -> TestResult<Commit> {
        let group = self.download(phone, id, Item::Group).await??;
        Ok(phone.join(id, &GroupObject::decode(&group)?)?)
    }

    /// Has a device read everything that is new to it. If a Welcome waits for it, it joins first.
    pub(super) async fn catch_up(
        &mut self,
        phone: &mut Phone,
        id: ConversationId,
    ) -> TestResult<Vec<Heard>> {
        if !phone.is_in(id) {
            let welcome = self.download(phone, id, Item::Welcome).await??;
            phone.enter(id, &WelcomeObject::decode(&welcome)?)?;
        }
        let mut heard = Vec::new();
        while phone.is_in(id) {
            let fetch = Fetch {
                conversation: id,
                after: phone.position(id),
            };
            let fetched = self.ask_as(phone, &fetch).await??;
            if fetched.entries.is_empty() {
                break;
            }
            for entry in &fetched.entries {
                heard.push(phone.read(id, entry)?);
            }
        }
        Ok(heard)
    }

    /// Downloads a group or a Welcome.
    pub(super) async fn download(
        &mut self,
        phone: &Phone,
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
            let part = match self.ask_as(phone, &download).await? {
                Ok(part) => part,
                Err(failure) => return Ok(Err(failure)),
            };
            if let Some((_, object)) = joiner.push(part)? {
                return Ok(Ok(object));
            }
        }
    }

    /// Adds entries to a log that no device has sent.
    pub(super) async fn write_entries(
        &mut self,
        id: ConversationId,
        count: usize,
        bytes: usize,
    ) -> TestResult {
        let now = self.now();
        for part in (0..count).collect::<Vec<_>>().chunks(1_000) {
            let context = self.context()?;
            let mut update = Update::default();
            for _ in part {
                let event = Event::Message(vec![7; bytes]);
                let known = context.conversations();
                update.append(known, id, now, event, Audience::default())?;
            }
            let change = Change {
                update,
                ..Change::default()
            };
            let staged = stage(context, change);
            staged.map_err(|refused| format!("refused: {refused:?}"))?;
            self.commit().await?;
        }
        Ok(())
    }

    /// Loses one of the larger rows of a conversation. For the relay that is the same as a row that
    /// it cannot open.
    pub(super) async fn lose(
        &mut self,
        id: ConversationId,
        kind: DataKind,
        sequence: u64,
    ) -> TestResult {
        let key = data_key(id, kind, sequence)?;
        self.write_row(BulkWrite::delete(TableId::ConversationData, key)?)
            .await
    }
}
