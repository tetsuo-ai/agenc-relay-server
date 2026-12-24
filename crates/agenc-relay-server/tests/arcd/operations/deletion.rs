//! Accounts deleted on a running network, and what the coordinator keeps of
//! them.

use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_admin::encode_base64url;
use agenc_relay_auth::DELETION_CONFIRMATION_TIMEOUT_TICKS;
use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_runtime::state_core::durable::{KeyDeriver, TOMBSTONE_RECORD_KIND};
use agenc_relay_storage::{
    AccountRecordBody, LIVE_RECORD_KIND, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, TableId,
};
use agenc_relay_types::{AccountId, Generation, NormalizedLogin, Revision};

use super::restore::{RestoreKind, restore_node, write_backup};
use super::{LOGIN, login_works, seed_state};
use crate::support::{
    ACCOUNT_PASSWORD, AUTHORITY_UNAVAILABLE, ArcClient, Member, NodeDatabase, NodeFixture,
    RunningNetwork, TestResult, authenticate, expect_committed_deletion, failure,
    provision_account, require_deleted_login_refusal, retry_transient, run_network,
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

/// Requires that the deleted account's password no longer logs in.
fn login_is_refused(fixture: &NodeFixture, account: AccountId) -> TestResult {
    wait_for_account_authority(fixture)?;
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    require_deleted_login_refusal(authenticate(
        &mut client,
        fixture,
        DELETED_LOGIN,
        ACCOUNT_PASSWORD,
        account,
    ))
}

/// What the coordinator stores of one account.
#[derive(Debug, PartialEq)]
struct StoredAccount {
    account: Vec<u8>,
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
            account: database
                .row(TableId::Account, &account_key)?
                .ok_or_else(|| failure("no account row"))?,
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
        let row = PersistentRecordValue::decode(TableId::Account, &self.account)?;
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

    /// Requires the tombstones of a deleted account and no credential.
    fn expect_deleted(&self, account_id: AccountId) -> TestResult {
        let row = PersistentRecordValue::decode(TableId::Account, &self.account)?;
        assert_eq!(row.record_kind(), TOMBSTONE_RECORD_KIND);
        assert!(row.body().is_empty());
        let login = self.login()?;
        assert!(self.credential.is_none());
        assert!(matches!(
            login.kind(),
            LoginIndexValueKind::DeletionTombstone { deleted_account_id, expires_at }
                if *deleted_account_id == account_id && *expires_at != 0
        ));
        Ok(())
    }
}

/// A confirmation the server never issued changes nothing. The deletion that
/// follows removes the account's credential and leaves tombstones, which a
/// restore under new keys keeps, and touches no other account.
#[test]
fn a_deleted_account_stays_deleted_after_a_restore_under_new_keys() -> TestResult {
    run_network(|network, nodes| {
        let coordinator = &network.coordinator;
        let survivor = seed_state(network)?;
        let account = provision_account(&network.edge_a, DELETED_LOGIN)?;
        let stored = |nodes: &mut RunningNetwork| -> TestResult<[StoredAccount; 2]> {
            nodes.stop_member(network, Member::Coordinator, "read stored accounts")?;
            Ok([
                StoredAccount::read(coordinator, account, DELETED_LOGIN)?,
                StoredAccount::read(coordinator, survivor, LOGIN)?,
            ])
        };
        let created = stored(nodes)?;
        nodes.start_member(network, Member::Coordinator)?;

        let mut probe = session(&network.edge_a, account, "probe", CONTROL_CAPS)?;
        let unissued = format!("ACCT DELETE CONFIRM {}", encode_base64url(&[0x5a; 16]));
        let refusal = acct_reply(&mut probe, &unissued)?;
        assert!(refusal.contains(" FAIL ACCT BAD_STATE "), "{refusal}");
        probe.quit("refused")?;
        let refused = stored(nodes)?;
        for ((before, after), id) in created.iter().zip(&refused).zip([account, survivor]) {
            assert_eq!(before.live(id)?, after.live(id)?);
            assert_eq!(before.login, after.login);
        }
        nodes.start_member(network, Member::Coordinator)?;

        let mut client = session(&network.edge_a, account, "leaving", CONTROL_CAPS)?;
        for command in ["ACCT LABEL leaving-soon", "ACCT PRESENCE PUBLIC"] {
            let reply = acct_reply(&mut client, command)?;
            assert!(reply.contains(" NOTE ACCT UPDATED "), "{reply}");
        }
        let token = client.deletion_challenge(&network.edge_a)?;
        // A session change after the challenge does not invalidate it.
        client.send_until("AWAY :deletion pending", " 306 ")?;
        client.send(&format!("ACCT DELETE CONFIRM {token}"))?;
        expect_committed_deletion(&mut client.reader, network.edge_a.name)?;
        login_is_refused(&network.edge_a, account)?;
        login_works(&network.edge_b, survivor, "unaffected")?;

        let [target, other] = stored(nodes)?;
        let [_, before] = &created;
        target.expect_deleted(account)?;
        assert_eq!(other.live(survivor)?, before.live(survivor)?);
        let backup = write_backup(coordinator, "deleted.backup")?;
        let restored = restore_node(coordinator, &backup, RestoreKind::Rekey)?;
        assert_eq!(
            StoredAccount::read(coordinator, account, DELETED_LOGIN)?,
            target
        );
        assert_eq!(
            StoredAccount::read(coordinator, survivor, LOGIN)?.live(survivor)?,
            before.live(survivor)?
        );
        network.repin_coordinator_epoch(&restored.epoch)?;
        nodes.restart_all(network)?;
        login_is_refused(&network.edge_b, account)?;
        login_works(&network.edge_b, survivor, "surviving")
    })
}

/// `ACCT` needs its own capability, and a login its account authority: with
/// the coordinator stopped an edge names the authority as unavailable, and a
/// restarted network serves accounts again on both edges.
#[test]
fn account_controls_need_their_capability_and_the_coordinator() -> TestResult {
    const LABEL: &str = "ACCT LABEL control-check";
    run_network(|network, nodes| {
        let account = provision_account(&network.edge_a, DELETED_LOGIN)?;
        let mut without = session(&network.edge_a, account, "without", "standard-replies")?;
        let refused = acct_reply(&mut without, LABEL)?;
        assert!(
            refused.contains(" 481 ") && refused.contains("Permission denied"),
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

/// The node that issued a deletion challenge refuses its confirmation once
/// the challenge has expired; a new login gets a new challenge.
fn challenge_expires_on(member: Member) -> TestResult {
    run_network(|network, _nodes| {
        let fixture = network.node(member);
        let account = provision_account(fixture, DELETED_LOGIN)?;
        let mut original = open_session(fixture, account, "original", CONTROL_CAPS)?;
        let expired = original.deletion_challenge(fixture)?;
        let issued = Instant::now();
        let lifetime = Duration::from_millis(DELETION_CONFIRMATION_TIMEOUT_TICKS);
        while let Some(remaining) = lifetime.checked_sub(issued.elapsed()) {
            thread::sleep(remaining.min(Duration::from_secs(15)));
            original.drain()?;
        }
        let refused = acct_reply(&mut original, &format!("ACCT DELETE CONFIRM {expired}"))?;
        assert!(refused.contains(" FAIL ACCT BAD_STATE "), "{refused}");
        original.quit("expired")?;

        let mut fresh = open_session(fixture, account, "fresh", CONTROL_CAPS)?;
        let current = fresh.deletion_challenge(fixture)?;
        assert_ne!(current, expired);
        fresh.send(&format!("ACCT DELETE CONFIRM {current}"))?;
        expect_committed_deletion(&mut fresh.reader, fixture.name)
    })
}

#[test]
fn a_deletion_challenge_expires_on_the_coordinator() -> TestResult {
    challenge_expires_on(Member::Coordinator)
}

#[test]
fn a_deletion_challenge_expires_on_an_edge() -> TestResult {
    challenge_expires_on(Member::EdgeA)
}
