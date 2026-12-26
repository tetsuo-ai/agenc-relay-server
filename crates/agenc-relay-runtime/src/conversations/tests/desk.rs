//! The service with its state core and real storage. The test takes the place of the router.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_conversations::identity::{ConversationId, Device, Roster};
use agenc_relay_conversations::service::{Answer, Notice, Operation};
use agenc_relay_conversations::stored::{StoredConversation, StoredLog, StoredMembers};
use agenc_relay_domain::{
    AccountCommand, AccountState, CanonicalCommand, DirectMessagePolicy, DisplayNameValue,
    GuestDirectMessagePolicy, MutationPlan, NicknameValue, PlanDecision, PresencePolicy,
    SessionSeed,
};
use agenc_relay_storage::{BulkWrite, StoredKey, TableId};
use agenc_relay_testkit::chats::Person;
use agenc_relay_testkit::{DomainTestIdentity, account_id};
use agenc_relay_types::{AccountId, Generation, PublicCloak, ServerId, SessionId};

use super::*;
use crate::connection::ConnectionGeneration;
use crate::conversations::rows::{
    DataKind, DeviceKey, StateKey, conversation_key, data_key, last_resort_key, one_time_key,
};
use crate::conversations::state::{DevicePackages, KeepLimits};
use crate::observe::adapter::RuntimeObserver;
use crate::rosters;
use crate::state_core::durable::{KeyDeriver, RecordWrite};
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{
    BULK_TABLES, FIXTURE_NETWORK, FinishedWork, Observed, StateCoreFixture,
    TEST_CONVERSATION_LIMITS, login_deletion, login_rows, observer, plan_live, varied_entropy,
};

pub(super) use crate::test_support::TestResult;

/// What the clock of a new desk shows, in Unix seconds. It is far from the real time, so that
/// nothing depends on the clock of the machine.
const START: u64 = 1_900_000_000;
/// Within so many sweeps the relay looks at everything.
const SWEEPS_PER_PASS: usize = 60;

/// The service with its state core. The test takes the place of the router.
pub(super) struct Desk {
    pub(super) fixture: StateCoreFixture,
    pub(super) service: ConversationService,
    limits: KeepLimits,
    second: u64,
    ticks: u64,
    /// Sessions that were opened so far, and which of them since the last start.
    opened: u64,
    sessions: Vec<UserId>,
    /// Requests that were made so far.
    requests: u32,
    /// The answers that nobody has taken yet, in the order in which they came.
    answers: Vec<(u32, Vec<u8>)>,
    notices: BTreeMap<UserId, Vec<Notice>>,
    /// Results that the service does not have yet.
    held: Vec<FinishedWork>,
    /// Storage refuses every batch that changes this.
    pub(super) stuck: Option<Stuck>,
    observer: Arc<RuntimeObserver>,
    observed: Observed,
}

/// Something whose rows are in a damaged page.
#[derive(Clone, Copy)]
pub(super) enum Stuck {
    /// The end of the log of a conversation, to which its messages are added.
    End(ConversationId),
    /// What the upkeep changes of a conversation.
    Conversation(ConversationId),
    /// The key packages of a device.
    Packages(DeviceKey),
}

/// Everything that the relay knows of its conversations and key packages.
type Snapshot = (
    Vec<(
        ConversationId,
        StoredConversation,
        Option<(StoredMembers, StoredLog)>,
    )>,
    Vec<(DeviceKey, DevicePackages)>,
);

impl Desk {
    pub(super) fn new() -> TestResult<Self> {
        let (observer, observed) = observer();
        let mut desk = Self {
            fixture: StateCoreFixture::new(varied_entropy())?,
            service: ConversationService::new(FIXTURE_NETWORK)?,
            limits: TEST_CONVERSATION_LIMITS,
            second: START,
            ticks: 10,
            opened: 0,
            sessions: Vec::new(),
            requests: 0,
            answers: Vec::new(),
            notices: BTreeMap::new(),
            held: Vec::new(),
            stuck: None,
            observer,
            observed,
        };
        desk.start()?;
        Ok(desk)
    }

    fn start(&mut self) -> TestResult {
        let observer = Arc::clone(&self.observer);
        self.fixture.state_mut()?.install_observer(observer);
        self.set_clocks()?;
        self.set_limits(self.limits)?;
        self.service.startup(self.fixture.context_mut()?);
        Ok(())
    }

    /// Ends the relay. Returns the lines of its log about this event.
    pub(super) async fn log_of(self, event: &str) -> Vec<String> {
        drop((self.fixture, self.observer));
        let mut lines = self.observed.log().await;
        lines.retain(|line| line.contains(&format!("event={event} ")));
        lines
    }

    /// Changes how much the relay keeps.
    pub(super) fn set_limits(&mut self, limits: KeepLimits) -> TestResult {
        self.limits = limits;
        self.context()?.conversations_mut().set_limits(limits);
        Ok(())
    }

    /// Stops the relay and starts it again. All sessions are over. What the relay has not stored
    /// yet is lost.
    pub(super) async fn restart(&mut self) -> TestResult {
        self.context()?.discard_pending_for_test();
        for user in std::mem::take(&mut self.sessions) {
            if self.context()?.domain().session(user).is_some() {
                self.log_out(user).await?;
            }
        }
        self.fixture.restart_storage(varied_entropy(), false)?;
        self.service = ConversationService::new(FIXTURE_NETWORK)?;
        self.answers.clear();
        self.notices.clear();
        self.held.clear();
        self.start()
    }

    /// Deletes everything that a backup does not contain. The relay notices it when it starts
    /// again.
    pub(super) async fn lose_bulk_rows(&mut self) -> TestResult {
        self.fixture.lose_bulk_rows().await
    }

    /// Writes one of the larger rows behind the back of the relay.
    pub(super) async fn write_row(&mut self, row: BulkWrite) -> TestResult {
        self.fixture.write_bulk_row(row).await
    }

    pub(super) fn context(&mut self) -> TestResult<&mut StateCoreContext> {
        Ok(self.fixture.context_mut()?)
    }

    // Time.

    /// The time in Unix milliseconds.
    pub(super) const fn now(&self) -> u64 {
        self.second * 1_000 + 250
    }

    /// Moves both clocks.
    pub(super) fn wait(&mut self, seconds: u64) -> TestResult {
        self.second += seconds;
        self.ticks += seconds * 1_000;
        self.set_clocks()?;
        self.fixture.state_mut()?.step_wake();
        Ok(())
    }

    fn set_clocks(&mut self) -> TestResult {
        let (now, ticks) = (self.now(), self.ticks);
        let context = self.context()?;
        context.set_monotonic_for_test(ticks);
        context.set_wall_milliseconds_for_test(now);
        Ok(())
    }

    // Accounts.

    /// Creates an account that accepts everybody.
    pub(super) async fn add_person(&mut self, seed: u8) -> TestResult<Person> {
        let person = Person::new(FIXTURE_NETWORK, account_id(seed), seed.into());
        let domain = self.context()?.domain();
        let (id, first) = (account_id(seed), Generation::new(1));
        let account = AccountState::with_policies(
            id,
            person.root(),
            first,
            domain.revision(),
            PresencePolicy::Private,
            GuestDirectMessagePolicy::Allow,
            DirectMessagePolicy::Allow,
        );
        let plan = domain.plan_account_created(account)?;
        let rows = login_rows(id, plan.resulting_revision(), first, seed)?;
        self.change(plan, rows).await?;
        Ok(person)
    }

    /// Installs a roster, as the login of a device does.
    pub(super) async fn install(&mut self, roster: &Roster) -> TestResult {
        let (plan, row) = rosters::install(self.context()?.domain(), roster)?;
        self.change(plan, vec![row]).await
    }

    /// Gives an account the root key that its person has now.
    pub(super) async fn renew(&mut self, person: &Person) -> TestResult {
        let context = self.context()?;
        let account = person.principal().account;
        let generation = generation(context, account)?;
        let plan = context
            .domain()
            .plan_root_replaced(account, generation, person.root())?;
        let rows = deletions(context, account, &[TableId::Roster])?;
        self.change(plan.ok_or("the same root key")?, rows).await
    }

    pub(super) async fn delete_account(&mut self, account: AccountId) -> TestResult {
        let context = self.context()?;
        let generation = generation(context, account)?;
        let plan = context.domain().plan_account_deleted(account, generation)?;
        let mut rows = deletions(context, account, &[TableId::OpaqueRecord, TableId::Roster])?;
        let seed = account.random().as_bytes()[0];
        rows.push(login_deletion(seed)?);
        self.change(plan, rows).await
    }

    /// Changes a setting of the account to which this session belongs.
    pub(super) async fn set(
        &mut self,
        user: UserId,
        command: impl Fn() -> AccountCommand,
    ) -> TestResult {
        let context = self.context()?;
        let session = context.domain().session(user).ok_or("no session")?;
        let identity = DomainTestIdentity {
            session_id: session.session_id(),
            user_id: user,
            account_id: session.account_id(),
        };
        let command = || Ok(CanonicalCommand::account(command()));
        let PlanDecision::Mutation(plan) = plan_live(context, identity, &command)? else {
            return Err("the setting is refused".into());
        };
        self.change(plan, Vec::new()).await
    }

    // Sessions.

    /// Opens a session for a device. An older one of the device is over.
    pub(super) async fn log_in(&mut self, device: &Device, nickname: &str) -> TestResult<UserId> {
        let account = device.principal.account;
        self.open_session(Some((account, Some(device))), nickname)
            .await
    }

    /// Opens a session without a device: for an account that logged in with a password, or for a
    /// guest.
    pub(super) async fn log_in_without(
        &mut self,
        account: Option<AccountId>,
        nickname: &str,
    ) -> TestResult<UserId> {
        let account = account.map(|account| (account, None));
        self.open_session(account, nickname).await
    }

    async fn open_session(
        &mut self,
        account: Option<(AccountId, Option<&Device>)>,
        nickname: &str,
    ) -> TestResult<UserId> {
        self.opened += 1;
        // The identifiers are not in the order of the sessions.
        let number =
            u128::from(self.opened).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835);
        let number = number.to_be_bytes();
        let public_cloak = cloak(self.opened)?;
        let user = UserId::from_bytes(number);
        self.sessions.push(user);
        let context = self.context()?;
        let generation = match account {
            Some((account, _)) => generation(context, account)?,
            None => Generation::new(0),
        };
        let device = account.and_then(|(_, device)| device);
        let plan = context.domain().plan_session_opened(SessionSeed {
            session_id: SessionId::from_bytes(number),
            user_id: user,
            home_server_id: ServerId::from_bytes([32; 16]),
            account_id: account.map(|(account, _)| account),
            device: device.map(Device::id),
            account_session_generation: generation,
            nickname: NicknameValue::parse(nickname)?,
            display_name: DisplayNameValue::prepare(nickname)?,
            public_cloak,
            created_at_utc: context.utc_now()?,
            revision: context.domain().revision(),
        })?;
        self.change(plan, Vec::new()).await?;
        Ok(user)
    }

    pub(super) async fn log_out(&mut self, user: UserId) -> TestResult {
        let plan = self.context()?.domain().plan_session_disconnected(user)?;
        self.change(plan, Vec::new()).await
    }

    /// Has a change of the ordinary chat stored.
    async fn change(&mut self, plan: MutationPlan, rows: Vec<RecordWrite>) -> TestResult {
        let request = FanoutRequest::empty();
        let context = self.context()?;
        let staged = context.stage_durable_with_records(plan, request, None, rows);
        match staged.map_err(|refused| format!("refused: {refused:?}"))? {
            StageAccepted::Staged => self.commit().await,
            StageAccepted::AppliedInStep(_) => self.collect(),
        }
    }

    // Requests.

    /// Hands a request to the service. The result is the number under which its answer comes.
    pub(super) fn post(&mut self, user: UserId, request: &[u8]) -> TestResult<u32> {
        let generation = ConnectionGeneration::new(1);
        let asker = |number| Asker::Client(ClientRequest { generation, number });
        self.post_from(asker, user, request)
    }

    /// Hands a request to the service as if the session was one of an edge.
    pub(super) fn post_from_edge(&mut self, user: UserId, request: &[u8]) -> TestResult<u32> {
        let link = LinkId::new(1);
        self.post_from(|call| Asker::Edge { link, call }, user, request)
    }

    fn post_from(
        &mut self,
        asker: impl FnOnce(u32) -> Asker,
        user: UserId,
        request: &[u8],
    ) -> TestResult<u32> {
        self.requests += 1;
        let request = ServiceObject::new(request, None);
        let context = self.fixture.context_mut()?;
        self.service
            .ask(context, asker(self.requests), user, request);
        self.collect()?;
        Ok(self.requests)
    }

    /// The answers since the last call, in the order in which the requests were carried out.
    pub(super) fn take_answers(&mut self) -> Vec<(u32, Vec<u8>)> {
        std::mem::take(&mut self.answers)
    }

    /// The notices since the last call.
    pub(super) fn take_notices(&mut self) -> BTreeMap<UserId, Vec<Notice>> {
        std::mem::take(&mut self.notices)
    }

    /// Makes a request and waits for the answer.
    pub(super) async fn ask_bytes(&mut self, user: UserId, request: &[u8]) -> TestResult<Vec<u8>> {
        let request = self.post(user, request)?;
        self.settle().await?;
        let index = self
            .answers
            .iter()
            .position(|(number, _)| *number == request);
        Ok(self.answers.remove(index.ok_or("no answer")?).1)
    }

    /// Makes a request and waits for the answer.
    pub(super) async fn ask<O: Operation + Clone>(
        &mut self,
        user: UserId,
        request: &O,
    ) -> TestResult<Answer<O::Output>> {
        let request: Request = request.clone().into();
        let answer = self.ask_bytes(user, &request.encode()?).await?;
        Ok(O::decode_answer(&answer)?)
    }

    /// Lets everything happen that can happen now.
    pub(super) async fn settle(&mut self) -> TestResult {
        while self.step().await? {}
        Ok(())
    }

    /// Lets the next thing happen, if there is one.
    pub(super) async fn step(&mut self) -> TestResult<bool> {
        if self.is_storing()? {
            if self.is_stuck()? {
                self.reject(StorageError::DatabaseRejected)?;
            } else {
                self.commit().await?;
            }
        } else if self.has_work()? {
            self.work()?;
        } else if self.is_waiting() {
            self.finish_work().await?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn is_stuck(&mut self) -> TestResult<bool> {
        let is_upkeep = matches!(self.service.staged, Some(Staged::Upkeep));
        let Some((update, stuck)) = self.fixture.state_mut()?.fixture_update().zip(self.stuck)
        else {
            return Ok(false);
        };
        Ok(match stuck {
            Stuck::End(id) => !is_upkeep && update.conversations().any(|one| one == id),
            Stuck::Conversation(id) => is_upkeep && update.conversations().any(|one| one == id),
            Stuck::Packages(device) => is_upkeep && update.packages.contains_key(&device),
        })
    }

    /// Whether a batch is pending. Then nothing else happens.
    pub(super) fn is_storing(&mut self) -> TestResult<bool> {
        Ok(self.context()?.is_storing())
    }

    pub(super) fn has_work(&mut self) -> TestResult<bool> {
        Ok(self.service.has_work(self.fixture.context_mut()?))
    }

    pub(super) fn work(&mut self) -> TestResult {
        self.service.work(self.fixture.context_mut()?);
        self.collect()
    }

    /// Whether workers or storage do something for the service.
    pub(super) fn is_waiting(&self) -> bool {
        self.service.jobs.len() + self.service.reads.len() > self.held.len()
    }

    /// Waits until a worker or storage has done something for the service.
    pub(super) async fn finish_work(&mut self) -> TestResult {
        let work = self.fixture.next_finished_work().await?;
        self.hand_over(work)
    }

    /// Waits until a worker or storage has done something for the service, and does not tell it.
    pub(super) async fn hold(&mut self) -> TestResult {
        self.held.push(self.fixture.next_finished_work().await?);
        Ok(())
    }

    /// Hands over what was held back.
    pub(super) fn release(&mut self) -> TestResult {
        for work in std::mem::take(&mut self.held) {
            self.hand_over(work)?;
        }
        Ok(())
    }

    pub(super) fn hand_over(&mut self, work: FinishedWork) -> TestResult {
        let context = self.fixture.context_mut()?;
        match work {
            FinishedWork::Crypto(message) => {
                assert!(self.service.owns_job(message.job_id));
                self.service.crypto_completed(context, message);
            }
            FinishedWork::Read(message) => {
                assert!(self.service.owns_read(message.read_id));
                self.service.storage_read_completed(context, message);
            }
        }
        self.collect()
    }

    /// Has the staged batch stored.
    pub(super) async fn commit(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        self.service.batch_applied(self.fixture.context_mut()?);
        self.collect()
    }

    /// Has the staged batch refused.
    pub(super) fn reject(&mut self, error: StorageError) -> TestResult {
        let state = self.fixture.state_mut()?;
        state.reject_fixture_batch_before_submission(error)?;
        self.service
            .batch_rejected(self.fixture.context_mut()?, error);
        self.collect()
    }

    /// Lets the relay look at what has changed, as it does every minute.
    pub(super) async fn sweep(&mut self) -> TestResult {
        self.service.timer_fired(self.fixture.context_mut()?);
        self.settle().await
    }

    /// Lets the relay look at everything, as it does every hour.
    pub(super) async fn sweep_all(&mut self) -> TestResult {
        for _ in 0..SWEEPS_PER_PASS {
            self.sweep().await?;
        }
        Ok(())
    }

    fn collect(&mut self) -> TestResult {
        let context = self.fixture.context_mut()?;
        for (users, notice) in context.take_conversation_notices() {
            // Between relays nobody would mean everybody.
            assert!(!users.is_empty(), "a notice for nobody");
            let notice = Notice::decode(&notice)?;
            for user in users {
                self.notices.entry(user).or_default().push(notice.clone());
            }
        }
        for (asker, answer) in self.service.take_answers() {
            let (Asker::Client(ClientRequest { number, .. }) | Asker::Edge { call: number, .. }) =
                asker;
            let mut others = self.answers.iter();
            assert!(!others.any(|(other, _)| *other == number), "two answers");
            self.answers.push((number, answer.bytes().to_vec()));
        }
        Ok(())
    }

    // Looking into the relay.

    pub(super) fn snapshot(&mut self) -> TestResult<Snapshot> {
        let known = self.context()?.conversations();
        let conversations = known.iter().map(|(id, one)| {
            let group = one.group.as_ref();
            let group = group.map(|group| (group.members.clone(), group.log.clone()));
            (id, one.record.clone(), group)
        });
        let packages = known.packages_after(None);
        let packages = packages.map(|(device, packages)| (device, packages.clone()));
        Ok((conversations.collect(), packages.collect()))
    }

    /// Panics if the lookups do not fit the conversations, or if storage does not have the rows that
    /// it should have. It may have others only if there is something `left` to delete.
    pub(super) fn check(&mut self, something_is_left: bool) -> TestResult {
        let known = self.context()?.conversations();
        known.check_lookups();
        let mut rows: BTreeMap<TableId, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut expect = |table, key: Result<StoredKey, RuntimeError>| -> TestResult {
            let key = key?.as_bytes().to_vec();
            rows.entry(table).or_default().insert(key);
            Ok(())
        };
        for (id, conversation) in known.iter() {
            expect(TableId::Conversation, conversation_key(id))?;
            let Some(group) = &conversation.group else {
                continue;
            };
            expect(StateKey::TABLE, StateKey::Log(id).stored())?;
            expect(StateKey::TABLE, StateKey::Members(id).stored())?;
            let mut data =
                |kind, sequence| expect(TableId::ConversationData, data_key(id, kind, sequence));
            for sequence in group.log.oldest..=group.log.head() {
                data(DataKind::Entry, sequence)?;
            }
            for epoch in group.log.epochs() {
                data(DataKind::Group, epoch.sequence)?;
                if epoch.welcome > 0 {
                    data(DataKind::Welcome, epoch.sequence)?;
                }
            }
        }
        for (device, packages) in known.packages_after(None) {
            if packages.last_resort.is_some() {
                expect(TableId::KeyPackage, last_resort_key(device))?;
            }
            if !packages.one_time.packages.is_empty() {
                expect(StateKey::TABLE, StateKey::Packages(device).stored())?;
            }
            for package in &packages.one_time.packages {
                let key = one_time_key(device, &package.hash);
                expect(TableId::OneTimeKeyPackage, key)?;
            }
        }
        let tables = [TableId::Conversation, TableId::KeyPackage];
        for table in tables.into_iter().chain(BULK_TABLES) {
            let expected = rows.remove(&table).unwrap_or_default();
            let found = self.keys(table)?;
            let left: Vec<_> = found.difference(&expected).collect();
            let missing: Vec<_> = expected.difference(&found).collect();
            assert!(
                (left.is_empty() || something_is_left) && missing.is_empty(),
                "{table:?}: too many: {left:?}, missing: {missing:?}"
            );
        }
        Ok(())
    }

    /// The keys of all rows of a table.
    pub(super) fn keys(&self, table: TableId) -> TestResult<BTreeSet<Vec<u8>>> {
        self.fixture.keys(table)
    }
}

fn generation(context: &StateCoreContext, account: AccountId) -> TestResult<Generation> {
    let account = context.domain().account(account).ok_or("no account")?;
    Ok(account.session_generation())
}

/// Deletes the rows that these tables have for an account.
fn deletions(
    context: &StateCoreContext,
    account: AccountId,
    tables: &[TableId],
) -> TestResult<Vec<RecordWrite>> {
    let key = KeyDeriver::account_key(account)?;
    let tables = tables
        .iter()
        .filter(|table| context.index().holds(**table, &key));
    let rows = tables.map(|table| RecordWrite::delete(*table, key.clone()));
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A cloak that no other session has.
fn cloak(number: u64) -> TestResult<PublicCloak> {
    let digits = number.to_be_bytes();
    let digits = digits.iter().flat_map(|byte| [byte / 16, byte % 16]);
    let digits: String = digits.map(|digit| char::from(b'a' + digit)).collect();
    Ok(PublicCloak::parse(&digits[6..], "bbbbbbbbbbbbbbbb")?)
}
