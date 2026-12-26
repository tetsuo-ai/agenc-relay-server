//! People with devices, which log in with keys of their own.

use std::time::{SystemTime, UNIX_EPOCH};

use agenc_relay_auth::{AccountAnswer, AccountCreationInvite};
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Roster;
use agenc_relay_conversations::login::{DeviceLogin, DeviceLoginChallenge, DeviceLoginStart};
use agenc_relay_crypto::OsEntropy;
use agenc_relay_interop::Party;
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::{Person, Phone};
use agenc_relay_types::{AccountId, LoginMechanism, RecoveryEpoch};

use super::{ArcClient, NewAccount, NodeFixture, TestResult, failure, negotiated};

/// The time in Unix milliseconds.
pub(crate) fn now() -> TestResult<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(u64::try_from(now.as_millis())?)
}

/// Creates an account with a new root key, where everybody can have one.
pub(crate) fn new_person(fixture: &NodeFixture, login: &str) -> TestResult<Person> {
    invited_person(fixture, login, None)
}

/// Creates an account with a new root key.
pub(crate) fn invited_person(
    fixture: &NodeFixture,
    login: &str,
    invitation: Option<AccountCreationInvite>,
) -> TestResult<Person> {
    let mut seed = [0; 8];
    OsEntropy::fill(&mut seed)?;
    let seed = u64::from_be_bytes(seed);
    let person = |account| Person::new(fixture.network_id, account, seed);
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    let account = NewAccount {
        login,
        // The key does not depend on the account.
        root: person(account_id(0)).root(),
        invitation,
    };
    let AccountAnswer::Created(account) = client.request_account(fixture, account)? else {
        return Err(failure("the account of the person was not created"));
    };
    client.quit("created")?;
    Ok(person(account))
}

impl ArcClient {
    /// Logs the client, which has negotiated `sasl`, in with the key of a phone. The relay learns
    /// a new list of devices from the login. Returns the recovery epoch of the coordinator that
    /// the challenge names.
    pub(crate) fn prove_device(
        &mut self,
        fixture: &NodeFixture,
        phone: &impl Party,
        roster: &Roster,
    ) -> TestResult<RecoveryEpoch> {
        self.choose_mechanism(LoginMechanism::Device)?;
        let device = phone.device();
        let start =
            DeviceLoginStart::new(fixture.network_id, device.principal.account, device.id());
        let (challenge, _) = self.exchange_login_message(&start.encode()?, false)?;
        let challenge = DeviceLoginChallenge::decode(&challenge)?;
        assert_eq!(challenge.server, fixture.server_id);
        let login = DeviceLogin {
            start: &start,
            challenge: &challenge,
            channel_binding: &self.channel_binding,
        };
        let finish = login.finish(phone.login_key(), roster)?.encode()?;
        self.finish_device_login(&finish)?;
        Ok(challenge.recovery_epoch)
    }
}

/// The only device of an account.
pub(crate) struct TestDevice {
    phone: Phone,
    roster: Roster,
}

impl TestDevice {
    /// Creates an account and signs the list with its first device. The relay learns it from the
    /// first login.
    pub(crate) fn with_account(fixture: &NodeFixture, login: &str) -> TestResult<Self> {
        let mut person = new_person(fixture, login)?;
        let now = now()?;
        let phone = Phone::new(&person, now);
        let roster = person.sign_roster([&phone], now);
        Ok(Self { phone, roster })
    }

    /// The account that the device belongs to.
    pub(crate) fn account(&self) -> AccountId {
        self.phone.device().principal.account
    }

    /// Logs `client`, which has negotiated `sasl`, in with the key of the device. Returns the
    /// recovery epoch of the coordinator that the challenge names.
    pub(crate) fn prove(
        &self,
        fixture: &NodeFixture,
        client: &mut ArcClient,
    ) -> TestResult<RecoveryEpoch> {
        client.prove_device(fixture, &self.phone, &self.roster)
    }

    /// Opens a session of the device as `nickname`.
    pub(crate) fn session(&self, fixture: &NodeFixture, nickname: &str) -> TestResult<ArcClient> {
        let mut client = negotiated(fixture, "sasl standard-replies")?;
        self.prove(fixture, &mut client)?;
        client.complete_registration(nickname)?;
        Ok(client)
    }
}
