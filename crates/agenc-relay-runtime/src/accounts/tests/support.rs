//! An account service that a test talks to.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountCreationInvite, CreationRefusal, LoginAction, RootFingerprint};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Roster;
use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginStart};
use agenc_relay_storage::{
    InitialStorageRecord, MAX_RANGE_READ_BYTES, ReadPlan, StorageError, StoredKey, TableId,
};

use super::*;
use crate::state_core::durable::KeyDeriver;
use crate::test_support::{
    AccountClient, Asked, FinishedWork, LoginDevice as _, StateCoreFixture, TestDevice,
    open_policy, varied_entropy,
};

pub(super) use crate::test_support::TestResult;

/// The password of every account that a test creates.
pub(super) const PASSWORD: &str = "correct horse battery staple";
/// What the clock of a new desk shows.
pub(super) const NOW: u64 = 1_000;
/// The connection of the client that a test plays.
pub(super) const CONNECTION: ChannelBinding = [1; 32];
/// The node that holds the connection.
pub(super) const NODE: ServerId = ServerId::from_bytes([8; 16]);

const CLIENT: Asker = Asker::Client {
    generation: ConnectionGeneration::new(7),
    attempt: 1,
};

/// What had to be done for an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    Crypto,
    Read,
    Commit,
}

/// The account service with its state core.
pub(super) struct Desk {
    pub(super) fixture: StateCoreFixture,
    pub(super) service: AccountService,
    pub(super) client: AccountClient,
    /// Everything that was done since the test looked last.
    steps: Vec<Step>,
}

impl Desk {
    pub(super) fn new(registration: RegistrationPolicy) -> TestResult<Self> {
        Self::with_records(registration, Vec::new())
    }

    /// Starts over storage that holds these rows.
    pub(super) fn with_records(
        registration: RegistrationPolicy,
        records: Vec<InitialStorageRecord>,
    ) -> TestResult<Self> {
        let mut fixture = StateCoreFixture::with_records(varied_entropy(), records)?;
        let network = fixture.identity.network_id;
        let config = fixture.account_service_config()?;
        let policy = AccountRuntimePolicy {
            registration,
            ..open_policy()
        };
        Ok(Self {
            fixture,
            service: AccountService::new(network, policy, config)?,
            client: AccountClient::new(network)?,
            steps: Vec::new(),
        })
    }

    /// Stops the relay and starts it again.
    pub(super) fn restart(&mut self) -> TestResult {
        self.fixture.restart_storage(varied_entropy(), false)?;
        let config = self.fixture.account_service_config()?;
        self.service = AccountService::new(self.network(), self.service.policy, config)?;
        Ok(())
    }

    pub(super) const fn network(&self) -> NetworkId {
        self.service.network
    }

    pub(super) fn context(&mut self) -> TestResult<&mut StateCoreContext> {
        Ok(self.fixture.context_mut()?)
    }

    /// Moves both clocks.
    pub(super) fn advance(&mut self, seconds: u64) -> TestResult {
        let context = self.context()?;
        let second = context.utc_now()?.get() + seconds;
        let tick = context.now().get() + seconds * 1_000;
        context.set_monotonic_for_test(tick);
        context.set_wall_for_test(second);
        Ok(())
    }

    pub(super) fn take_steps(&mut self) -> Vec<Step> {
        std::mem::take(&mut self.steps)
    }

    /// Hands one message to the service.
    pub(super) fn say(
        &mut self,
        mechanism: LoginMechanism,
        first: bool,
        message: Vec<u8>,
        channel_binding: Option<ChannelBinding>,
    ) -> TestResult {
        let question = Question {
            mechanism,
            first,
            message: Zeroizing::new(message),
            server: NODE,
            channel_binding,
        };
        let context = self.fixture.context_mut()?;
        self.service.ask(context, CLIENT, question);
        Ok(())
    }

    /// Lets the workers work until there is an answer. Without one a batch waits for storage.
    pub(super) async fn work(&mut self) -> TestResult<Option<LoginReply>> {
        loop {
            if let Some((asker, reply)) = self.service.take_replies().pop() {
                assert_eq!(asker, CLIENT);
                return Ok(Some(reply));
            }
            if self.context()?.is_storing() {
                return Ok(None);
            }
            let work = self.fixture.next_finished_work().await?;
            let context = self.fixture.context_mut()?;
            match work {
                FinishedWork::Crypto(message) => {
                    assert!(self.service.owns_job(message.job_id));
                    self.service.crypto_completed(context, message);
                    self.steps.push(Step::Crypto);
                }
                FinishedWork::Read(message) => {
                    assert!(self.service.owns_read(message.read_id));
                    self.service.storage_read_completed(context, message);
                    self.steps.push(Step::Read);
                }
            }
        }
    }

    /// Has the staged batch stored.
    pub(super) async fn commit(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        self.service.batch_applied();
        self.steps.push(Step::Commit);
        Ok(())
    }

    /// Has the staged batch refused.
    pub(super) fn reject(&mut self, error: StorageError) -> TestResult {
        let state = self.fixture.state_mut()?;
        state.reject_fixture_batch_before_submission(error)?;
        let context = self.fixture.context_mut()?;
        self.service.batch_rejected(context);
        Ok(())
    }

    /// Lets the service delete the rows whose time is over. The result is how many batches that
    /// took.
    pub(super) async fn sweep(&mut self) -> TestResult<usize> {
        let context = self.fixture.context_mut()?;
        self.service.timer_fired(context);
        self.commit_sweeps().await
    }

    /// Has the batches of a sweep stored.
    pub(super) async fn commit_sweeps(&mut self) -> TestResult<usize> {
        let mut batches = 0;
        while self.context()?.is_storing() {
            self.commit().await?;
            let context = self.fixture.context_mut()?;
            self.service.sweep(context);
            batches += 1;
        }
        Ok(batches)
    }

    /// One message and the answer to it.
    pub(super) async fn ask(
        &mut self,
        mechanism: LoginMechanism,
        first: bool,
        message: Vec<u8>,
        channel_binding: Option<ChannelBinding>,
    ) -> TestResult<LoginReply> {
        self.say(mechanism, first, message, channel_binding)?;
        loop {
            match self.work().await? {
                Some(reply) => return Ok(reply),
                None => self.commit().await?,
            }
        }
    }

    /// The first message of a sealed exchange and the challenge that comes back.
    pub(super) async fn challenge(
        &mut self,
        mechanism: LoginMechanism,
        mut asked: Asked,
    ) -> TestResult<AccountAnswer> {
        let message = std::mem::take(&mut asked.message);
        match self.ask(mechanism, true, message, None).await? {
            LoginReply::Continue(sealed) => asked.open(&sealed),
            other => Err(format!("no challenge: {other:?}").into()),
        }
    }

    /// The second message of a sealed exchange, with what the client and the router hear.
    pub(super) async fn finish(
        &mut self,
        mechanism: LoginMechanism,
        mut asked: Asked,
    ) -> TestResult<(AccountAnswer, Option<AcceptedLogin>)> {
        let message = std::mem::take(&mut asked.message);
        let (login, sealed) = match self.ask(mechanism, false, message, None).await? {
            LoginReply::Accepted(login, sealed) => (Some(login), sealed),
            LoginReply::Refused(sealed) => (None, sealed),
            other => return Err(format!("no decision: {other:?}").into()),
        };
        Ok((asked.open(&sealed)?, login))
    }

    /// Logs in with a password.
    pub(super) async fn log_in(
        &mut self,
        login: &str,
        password: &str,
        action: LoginAction,
    ) -> TestResult<(AccountAnswer, Option<AcceptedLogin>)> {
        let (asked, proof) = self.client.start_login(login, password)?;
        let challenge = self.challenge(LoginMechanism::Password, asked).await?;
        let asked = self.client.finish_login(proof, challenge, action)?;
        self.finish(LoginMechanism::Password, asked).await
    }

    /// Whether the relay takes this password for this login.
    pub(super) async fn is_password(&mut self, login: &str, password: &str) -> TestResult<bool> {
        let (asked, proof) = self.client.start_login(login, password)?;
        let challenge = self.challenge(LoginMechanism::Password, asked).await?;
        // A client that has the wrong password notices it before the relay does.
        let action = LoginAction::OpenSession;
        let Ok(asked) = self.client.finish_login(proof, challenge, action) else {
            return Ok(false);
        };
        let (_, login) = self.finish(LoginMechanism::Password, asked).await?;
        Ok(login.is_some())
    }

    /// Asks for an account.
    pub(super) async fn create(
        &mut self,
        login: &str,
        invitation: Option<AccountCreationInvite>,
        root: RootFingerprint,
    ) -> TestResult<Result<AccountId, CreationRefusal>> {
        let (asked, registration) = self.client.start_creation(login, PASSWORD, invitation)?;
        let challenge = self.challenge(LoginMechanism::Create, asked).await?;
        let asked = self.client.finish_creation(registration, challenge, root)?;
        let (answer, login) = self.finish(LoginMechanism::Create, asked).await?;
        match (answer, login) {
            (AccountAnswer::Created(account_id), Some(login)) => {
                let expected = AcceptedLogin {
                    account_id,
                    device: None,
                    generation: Generation::new(1)?,
                };
                assert_eq!(login, expected);
                Ok(Ok(account_id))
            }
            (AccountAnswer::CreationRefused(refusal), None) => Ok(Err(refusal)),
            _ => Err("an answer to something else".into()),
        }
    }

    /// Creates an account in a network where anybody may.
    pub(super) async fn new_account(
        &mut self,
        login: &str,
        root: RootFingerprint,
    ) -> TestResult<AccountId> {
        let created = self.create(login, None, root).await?;
        created.map_err(|refusal| format!("{login}: {refusal:?}").into())
    }

    /// The first message of a device and the challenge that comes back.
    pub(super) async fn challenge_device(
        &mut self,
        start: &DeviceLoginStart,
        binding: ChannelBinding,
    ) -> TestResult<DeviceLoginChallenge> {
        let message = start.encode()?;
        let device = LoginMechanism::Device;
        match self.ask(device, true, message, Some(binding)).await? {
            LoginReply::Continue(message) => Ok(DeviceLoginChallenge::decode(&message)?),
            other => Err(format!("no challenge: {other:?}").into()),
        }
    }

    /// Logs a device in. It sends this list.
    pub(super) async fn log_in_device(
        &mut self,
        device: &TestDevice,
        roster: &Roster,
    ) -> TestResult<Option<AcceptedLogin>> {
        let start = device.start_login(roster);
        self.log_in_from(device, &start, roster).await
    }

    /// Logs a device in with any first message.
    pub(super) async fn log_in_from(
        &mut self,
        device: &TestDevice,
        start: &DeviceLoginStart,
        roster: &Roster,
    ) -> TestResult<Option<AcceptedLogin>> {
        let challenge = self.challenge_device(start, CONNECTION).await?;
        let message = device.finish_login(start, &challenge, &CONNECTION, roster)?;
        self.finish_device(message, CONNECTION).await
    }

    /// The second message of a device. A device is not told why it is refused.
    pub(super) async fn finish_device(
        &mut self,
        message: Vec<u8>,
        binding: ChannelBinding,
    ) -> TestResult<Option<AcceptedLogin>> {
        let device = LoginMechanism::Device;
        match self.ask(device, false, message, Some(binding)).await? {
            LoginReply::Accepted(login, message) if message.is_empty() => Ok(Some(login)),
            LoginReply::Refused(message) if message.is_empty() => Ok(None),
            other => Err(format!("no decision: {other:?}").into()),
        }
    }

    /// The keys of all rows that a table holds, for a table with few rows.
    pub(super) fn keys(&self, table: TableId) -> TestResult<Vec<Vec<u8>>> {
        let (first, last) = (StoredKey::new(vec![0])?, StoredKey::new(vec![255; 40])?);
        let all = ReadPlan::range(table, first, last, 4_096, MAX_RANGE_READ_BYTES)?;
        let rows = self.fixture.read_rows(all)?.records;
        Ok(rows.iter().map(|row| row.key.as_bytes().to_vec()).collect())
    }

    /// The row that a table holds for an account.
    pub(super) fn row_of(
        &mut self,
        table: TableId,
        account: AccountId,
    ) -> TestResult<Option<Vec<u8>>> {
        self.row(table, KeyDeriver::account_key(account)?)
    }

    /// A row as storage has it now.
    pub(super) fn row(&mut self, table: TableId, key: StoredKey) -> TestResult<Option<Vec<u8>>> {
        let result = self.fixture.read_rows(ReadPlan::exact(table, key))?;
        let Some(row) = result.records.first() else {
            return Ok(None);
        };
        let context = self.context()?;
        let opened = context.open_storage_plaintext(table, &row.key, &row.sealed_record)?;
        Ok(Some(opened.expose_for_storage_codec().to_vec()))
    }
}
