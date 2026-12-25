//! Accounts deleted on a running network, and what the coordinator keeps of
//! them.

use agenc_relay_auth::AccountAnswer;
use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_runtime::state_core::durable::KeyDeriver;
use agenc_relay_storage::{
    AccountRecordBody, LIVE_RECORD_KIND, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, TableId,
};
use agenc_relay_types::{AccountId, Generation, NormalizedLogin, Revision};

use super::restore::{RestoreKind, restore_node, write_backup};
use super::{LOGIN, login_works, seed_state};
use crate::support::{
    ACCOUNT_PASSWORD, AUTHORITY_UNAVAILABLE, ArcClient, Member, NodeDatabase, NodeFixture,
    PasswordAction, REPLACEMENT_PASSWORD, RunningNetwork, TestResult, assert_contains,
    authenticate, failure, provision_account, retry_transient, run_network,
    wait_for_account_authority,
};

/// The login of the account each test deletes.
const DELETED_LOGIN: &str = "deleted-account";
/// `ACCT` answers with standard replies, so a session that uses it
/// negotiates both capabilities.
const CONTROL_CAPS: &str = "standard-replies agenc.ag/account-controls";

/// One attempt at a session of the deleted account with `caps`.
fn open_session(
    fixture: &NodeFixture,
    account: AccountId,
    nickname: &str,
    caps: &str,
) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    client.request_capabilities(caps)?;
    authenticate(
        &mut client,
        fixture,
        DELETED_LOGIN,
        ACCOUNT_PASSWORD,
        account,
    )?;
    client.complete_registration(nickname)?;
    Ok(client)
}

fn session(
    fixture: &NodeFixture,
    account: AccountId,
    nickname: &str,
    caps: &str,
) -> TestResult<ArcClient> {
    retry_transient(fixture, || open_session(fixture, account, nickname, caps))
}

/// Sends one `ACCT` line and returns the reply it draws, whichever it is.
fn acct_reply(client: &mut ArcClient, command: &str) -> TestResult<String> {
    client.send(command)?;
    client.read_reply(command)
}

/// Proves a password on a new connection and does `action` then.
fn prove(
    fixture: &NodeFixture,
    login: &str,
    password: &str,
    action: PasswordAction<'_>,
) -> TestResult<AccountAnswer> {
    wait_for_account_authority(fixture)?;
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    client.prove(fixture, (login, password), action)
}

/// Requires that the deleted account's password no longer logs in.
fn login_is_refused(fixture: &NodeFixture) -> TestResult {
    let open = PasswordAction::OpenSession;
    match prove(fixture, DELETED_LOGIN, ACCOUNT_PASSWORD, open)? {
        AccountAnswer::LoginRefused => Ok(()),
        _ => Err(failure("a deleted account logged in")),
    }
}

/// What the coordinator stores of one account.
#[derive(Debug, PartialEq)]
struct StoredAccount {
    account: Option<Vec<u8>>,
    credential: Option<Vec<u8>>,
    login_key: Vec<u8>,
    login: Vec<u8>,
}

impl StoredAccount {
    fn read(fixture: &NodeFixture, account_id: AccountId, login: &str) -> TestResult<Self> {
        let database = NodeDatabase::open(fixture)?;
        let account_key = KeyDeriver::account_key(account_id)?;
        let digest = derive_login_index(
            &LoginIndexKey::from_bytes(fixture.configured_key("login_index_key_file")?),
            fixture.network_id,
            &NormalizedLogin::prepare(login)?,
        )?;
        let login_key = LoginIndexStoredKey::new(1, digest)?;
        let stored = Self {
            account: database.row(TableId::Account, &account_key)?,
            credential: database.row(TableId::OpaqueRecord, &account_key)?,
            login: database
                .row(TableId::LoginIndex, &login_key.encode()?)?
                .ok_or_else(|| failure("the login index lost the account"))?,
            login_key: login_key.encode()?.as_bytes().to_vec(),
        };
        database.close()?;
        Ok(stored)
    }

    fn login(&self) -> TestResult<LoginIndexValue> {
        let key = LoginIndexStoredKey::decode(&self.login_key)?;
        Ok(LoginIndexValue::decode(&self.login, &key)?)
    }

    /// The account's own fields and credential, without the counters its
    /// logins advance; an account that is not live has none.
    fn live(&self, account_id: AccountId) -> TestResult<(Vec<u8>, Vec<u8>)> {
        let row = self
            .account
            .as_ref()
            .ok_or_else(|| failure("no account row"))?;
        let row = PersistentRecordValue::decode(TableId::Account, row)?;
        let mut account = AccountRecordBody::decode(row.body())?;
        let credential = self
            .credential
            .as_ref()
            .ok_or_else(|| failure("a live account has no credential"))?;
        let credential = PersistentRecordValue::decode(TableId::OpaqueRecord, credential)?;
        assert_eq!(row.record_kind(), LIVE_RECORD_KIND);
        assert_eq!(credential.record_kind(), LIVE_RECORD_KIND);
        assert_eq!(account.account_id, account_id);
        let login = self.login()?;
        assert!(matches!(
            login.kind(),
            LoginIndexValueKind::Live { account_id: indexed, .. } if *indexed == account_id
        ));
        account.session_generation = Generation::new(1)?;
        account.revision = Revision::new(1)?;
        Ok((
            AccountRecordBody::encode(&account)?,
            credential.body().to_vec(),
        ))
    }

    /// Requires that only the login is left, which nobody else can take for a time.
    fn expect_deleted(&self) -> TestResult {
        assert!(self.account.is_none() && self.credential.is_none());
        assert!(matches!(
            self.login()?.kind(),
            LoginIndexValueKind::Deleted { .. }
        ));
        Ok(())
    }
}

/// The tables in which the coordinator names the account, without two that forget by themselves:
/// a connection of an edge a day after its end, and a manifest with the next checkpoint.
fn tables_naming(fixture: &NodeFixture, account_id: AccountId) -> TestResult<Vec<TableId>> {
    let text = account_id.to_text().into_bytes();
    let random = account_id.random();
    let names = |bytes: &[u8]| {
        let has = |id: &[u8]| bytes.windows(id.len()).any(|part| part == id);
        has(&text) || has(random.as_bytes())
    };
    let database = NodeDatabase::open(fixture)?;
    let mut tables = Vec::new();
    for table in TableId::ALL {
        let forgets = matches!(
            table,
            TableId::FederationOrigin | TableId::IntegrityManifest
        );
        let rows = database.rows(table)?;
        if !forgets && rows.iter().any(|(key, row)| names(key) || names(row)) {
            tables.push(table);
        }
    }
    database.close()?;
    Ok(tables)
}

/// Neither a wrong password nor the owner of a channel deletes an account.
/// The deletion that follows ends the account's sessions, leaves only its
/// login, which a restore under new keys keeps, and touches no other account.
#[test]
fn a_deleted_account_stays_deleted_after_a_restore_under_new_keys() -> TestResult {
    run_network(|network, nodes| {
        let coordinator = &network.coordinator;
        let edge = &network.edge_a;
        let survivor = seed_state(network)?;
        let account = provision_account(edge, DELETED_LOGIN)?;
        let stored = |nodes: &mut RunningNetwork| -> TestResult<[StoredAccount; 2]> {
            nodes.stop_member(network, Member::Coordinator, "read stored accounts")?;
            Ok([
                StoredAccount::read(coordinator, account, DELETED_LOGIN)?,
                StoredAccount::read(coordinator, survivor, LOGIN)?,
            ])
        };
        let created = stored(nodes)?;
        nodes.start_member(network, Member::Coordinator)?;

        let delete = |login, password| prove(edge, login, password, PasswordAction::DeleteAccount);
        assert!(matches!(
            delete(DELETED_LOGIN, REPLACEMENT_PASSWORD)?,
            AccountAnswer::LoginRefused
        ));
        assert!(matches!(
            delete(LOGIN, ACCOUNT_PASSWORD)?,
            AccountAnswer::OwnsChannel
        ));
        let refused = stored(nodes)?;
        for ((before, after), id) in created.iter().zip(&refused).zip([account, survivor]) {
            assert_eq!(before.live(id)?, after.live(id)?);
            assert_eq!(before.login, after.login);
        }
        nodes.start_member(network, Member::Coordinator)?;

        let mut open = session(&network.edge_b, account, "leaving", CONTROL_CAPS)?;
        for command in ["ACCT LABEL leaving-soon", "ACCT PRESENCE PUBLIC"] {
            let reply = acct_reply(&mut open, command)?;
            assert!(reply.contains(" NOTE ACCT UPDATED "), "{reply}");
        }
        assert!(matches!(
            delete(DELETED_LOGIN, ACCOUNT_PASSWORD)?,
            AccountAnswer::Deleted
        ));
        assert_contains(&open.shutdown_lines()?, "ERROR :")?;
        login_is_refused(edge)?;
        login_works(&network.edge_b, survivor, "unaffected")?;

        let [target, other] = stored(nodes)?;
        let [_, before] = &created;
        target.expect_deleted()?;
        assert_eq!(tables_naming(coordinator, account)?, []);
        assert_eq!(
            tables_naming(coordinator, survivor)?,
            [
                TableId::Account,
                TableId::LoginIndex,
                TableId::OpaqueRecord,
                TableId::Channel,
            ]
        );
        assert_eq!(other.live(survivor)?, before.live(survivor)?);
        let backup = write_backup(coordinator, "deleted.backup")?;
        restore_node(coordinator, &backup, RestoreKind::Rekey)?;
        assert_eq!(
            StoredAccount::read(coordinator, account, DELETED_LOGIN)?,
            target
        );
        assert_eq!(
            StoredAccount::read(coordinator, survivor, LOGIN)?.live(survivor)?,
            before.live(survivor)?
        );
        nodes.start_member(network, Member::Coordinator)?;
        login_is_refused(&network.edge_b)?;
        login_works(&network.edge_b, survivor, "surviving")
    })
}

/// `ACCT` needs its own capability, and a login the coordinator: while that
/// is stopped an edge gives no answer to a login, and a restarted network
/// serves accounts again on both edges.
#[test]
fn account_controls_need_their_capability_and_the_coordinator() -> TestResult {
    const LABEL: &str = "ACCT LABEL control-check";
    run_network(|network, nodes| {
        let account = provision_account(&network.edge_a, DELETED_LOGIN)?;
        let mut without = session(&network.edge_a, account, "without", "standard-replies")?;
        let refused = acct_reply(&mut without, LABEL)?;
        assert!(
            refused.contains(" 421 without ACCT :A capability "),
            "{refused}"
        );
        without.quit("refused")?;
        let mut with = session(&network.edge_a, account, "with", CONTROL_CAPS)?;
        let accepted = acct_reply(&mut with, LABEL)?;
        assert!(accepted.contains(" NOTE ACCT UPDATED "), "{accepted}");
        with.quit("accepted")?;

        nodes.stop_member(network, Member::Coordinator, "authority outage")?;
        let unreachable = open_session(&network.edge_a, account, "outage", CONTROL_CAPS)
            .err()
            .ok_or_else(|| failure("a login succeeded without its authority"))?;
        assert!(
            unreachable.to_string().contains(AUTHORITY_UNAVAILABLE),
            "{unreachable}"
        );
        nodes.start_member(network, Member::Coordinator)?;
        let mut served = session(&network.edge_b, account, "served", CONTROL_CAPS)?;
        let accepted = acct_reply(&mut served, LABEL)?;
        assert!(accepted.contains(" NOTE ACCT UPDATED "), "{accepted}");
        Ok(())
    })
}
