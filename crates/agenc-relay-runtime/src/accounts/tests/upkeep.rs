//! What the service puts in order by itself: rows whose time is over, and logins under an old key.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use agenc_relay_auth::{AccountCreationInvite, CreationRefusal, LoginAction};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_storage::{
    InitialStorageRecord, LIVE_RECORD_KIND, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState,
    LoginIndexStoredKey, PersistentRecordValue, StorageError, StoredKey, TableId,
};
use agenc_relay_types::{InviteId, UtcSecond};

use super::support::{Desk, NOW, PASSWORD, TestResult};
use super::*;
use crate::state_core::durable::DOMAIN_RECORD_SCHEMA;
use crate::state_core::timers::TimerKind;
use crate::test_support::{
    AccountOwner, FIXTURE_NETWORK, TestDevice, invitation_key, login_index_key,
};

const ROOT: [u8; 32] = [5; 32];
const HOUR: u64 = 60 * 60;
const MONTH: u64 = 30 * 24 * HOUR;

/// A used invitation that is remembered until a certain second.
fn spent(number: u32, until: u64) -> TestResult<InitialStorageRecord> {
    let mut key = vec![0; 16];
    key[..4].copy_from_slice(&number.to_be_bytes());
    let table = TableId::SpentInvite;
    let until = Some(until);
    let row = (Vec::new(), Vec::new());
    let row = PersistentRecordValue::new(table, LIVE_RECORD_KIND, 1, 0, until, row.0, row.1)?;
    let (key, row) = (StoredKey::new(key)?, row.encode()?);
    Ok(InitialStorageRecord::new(
        table,
        key,
        DOMAIN_RECORD_SCHEMA,
        row,
    )?)
}

#[tokio::test]
async fn rows_whose_time_is_over_go_in_batches() -> TestResult {
    let mut rows = Vec::new();
    for number in 0..300 {
        rows.push(spent(number, NOW)?);
    }
    rows.push(spent(300, NOW + 1)?);
    let mut desk = Desk::with_records(RegistrationPolicy::Open, rows)?;
    let context = desk.fixture.context_mut()?;
    desk.service.startup(context);
    assert_eq!(desk.commit_sweeps().await?, 2);
    assert_eq!(desk.keys(TableId::SpentInvite)?.len(), 1);

    // The next look is in an hour.
    let context = desk.context()?;
    let next = context.now().checked_add(HOUR * 1_000)?;
    let before = context.now().checked_add(HOUR * 1_000 - 1)?;
    assert!(context.timers_mut().pop_due(before).is_none());
    let timer = context.timers_mut().pop_due(next).ok_or("no timer")?;
    assert_eq!(timer.kind, TimerKind::ExpiredRows);
    desk.advance(HOUR)?;
    assert_eq!(desk.sweep().await?, 1);
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    assert_eq!(desk.sweep().await?, 0);
    Ok(())
}

#[tokio::test]
async fn rows_whose_time_is_over_go_when_the_database_is_full() -> TestResult {
    let rows = vec![spent(1, NOW)?];
    let mut desk = Desk::with_records(RegistrationPolicy::Open, rows)?;
    desk.fixture.state_mut()?.fill_fixture_database();
    assert_eq!(desk.sweep().await?, 1);
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_sweep_that_storage_refuses_goes_on_after_a_pause() -> TestResult {
    for (count, batches) in [(1, 1), (300, 2)] {
        let mut rows = Vec::new();
        for number in 0..count {
            rows.push(spent(number, NOW)?);
        }
        let mut desk = Desk::with_records(RegistrationPolicy::Open, rows)?;
        let context = desk.fixture.context_mut()?;
        desk.service.startup(context);
        desk.reject(StorageError::LimitExceeded)?;
        let context = desk.fixture.context_mut()?;
        desk.service.sweep(context);
        assert!(!context.is_storing(), "others have their turn");

        desk.advance(1)?;
        desk.fixture.state_mut()?.step_wake();
        let context = desk.fixture.context_mut()?;
        desk.service.sweep(context);
        assert_eq!(desk.commit_sweeps().await?, batches, "{count} rows");
        assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_clock_that_jumped_deletes_nothing() -> TestResult {
    let rows = vec![spent(1, NOW + HOUR)?];
    let mut desk = Desk::with_records(RegistrationPolicy::Open, rows)?;
    for wall in [Some(NOW + MONTH), None] {
        desk.context()?.set_untrusted_wall_for_test(wall);
        assert_eq!(desk.sweep().await?, 0);
    }
    assert_eq!(desk.keys(TableId::SpentInvite)?.len(), 1);
    desk.context()?.set_wall_for_test(NOW + HOUR);
    assert_eq!(desk.sweep().await?, 1);
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_sweep_waits_while_storage_is_busy() -> TestResult {
    let rows = vec![spent(1, NOW)?];
    let mut desk = Desk::with_records(RegistrationPolicy::Open, rows)?;
    let create = LoginMechanism::Create;
    let (asked, registration) = desk.client.start_creation("quinn", PASSWORD, None)?;
    let challenge = desk.challenge(create, asked).await?;
    let asked = desk.client.finish_creation(registration, challenge, ROOT)?;
    desk.say(create, false, asked.message, None)?;
    assert_eq!(desk.work().await?, None);

    let context = desk.fixture.context_mut()?;
    desk.service.timer_fired(context);
    assert!(context.is_storing(), "only the new account");
    desk.commit().await?;
    assert_eq!(desk.keys(TableId::SpentInvite)?.len(), 1);
    let context = desk.fixture.context_mut()?;
    desk.service.sweep(context);
    assert_eq!(desk.commit_sweeps().await?, 1);
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    assert!(matches!(desk.work().await?, Some(LoginReply::Accepted(..))));
    Ok(())
}

/// The operator has given the login index a new key and started the relay again.
fn replace_key(desk: &mut Desk, rows: u64) -> TestResult {
    let network = desk.network();
    let key = LoginIndexKey::from_bytes([92; 32]);
    let previous = login_index_key().key_id(network);
    let state = LoginIndexKeyState::transition(1, previous, key.key_id(network), rows)?;
    let mut config = desk.fixture.account_service_config()?;
    config.stored.login_index_key_state = state;
    config.stored.logins = std::mem::take(&mut desk.service.index.owners);
    config.stored.row_ends = std::mem::take(&mut desk.service.ends);
    config.login_index_key = key;
    config.previous_login_index_key = Some(login_index_key());
    desk.service = AccountService::new(network, desk.service.policy, config)?;
    Ok(())
}

/// How many logins lie under each generation of the key.
fn logins(desk: &mut Desk) -> TestResult<BTreeMap<u32, u64>> {
    let mut logins = BTreeMap::new();
    for key in desk.keys(TableId::LoginIndex)? {
        let generation = LoginIndexStoredKey::decode(&key)?.generation();
        *logins.entry(generation).or_default() += 1;
    }
    Ok(logins)
}

/// How many logins still lie under the previous key, as storage has noted it.
fn noted(desk: &mut Desk) -> TestResult<u64> {
    let key = StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let row = desk.row(TableId::LoginIndexKeyState, key)?;
    let state = LoginIndexKeyState::decode(&row.ok_or("no state")?)?;
    let (_, count) = state.previous().ok_or("no key is being replaced")?;
    Ok(count)
}

#[tokio::test]
async fn a_login_moves_to_the_new_key_when_it_is_used() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    for login in ["quinn", "ada", "max", "zoe"] {
        desk.new_account(login, ROOT).await?;
    }
    desk.log_in("zoe", PASSWORD, LoginAction::DeleteAccount)
        .await?;
    replace_key(&mut desk, 4)?;

    let actions = [
        ("quinn", LoginAction::OpenSession),
        ("ada", LoginAction::ReplaceRoot([6; 32])),
        ("max", LoginAction::DeleteAccount),
    ];
    for (moved, (login, action)) in (1..).zip(actions) {
        desk.log_in(login, PASSWORD, action).await?;
        let rows = BTreeMap::from([(1, 4 - moved), (2, moved)]);
        assert_eq!(logins(&mut desk)?, rows, "{login}");
        assert_eq!(noted(&mut desk)?, 4 - moved, "{login}");
        desk.take_steps();
        let has_account = desk.is_password(login, PASSWORD).await?;
        assert_eq!(has_account, login != "max");
        assert!(!desk.take_steps().contains(&Step::Commit));
    }
    // The login of a deleted account is found under both keys.
    for login in ["zoe", "max", "ada"] {
        let created = desk.create(login, None, ROOT).await?;
        assert_eq!(created, Err(CreationRefusal::LoginTaken), "{login}");
    }
    desk.advance(MONTH)?;
    assert_eq!(desk.sweep().await?, 1);
    assert_eq!(logins(&mut desk)?, BTreeMap::from([(2, 2)]));
    assert_eq!(noted(&mut desk)?, 0);
    desk.new_account("zoe", ROOT).await?;
    assert_eq!(logins(&mut desk)?, BTreeMap::from([(2, 3)]));
    Ok(())
}

/// The start checks every row, and the service goes on where it was.
#[tokio::test]
async fn everything_that_was_stored_counts_after_a_restart() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    let key = invitation_key();
    let mut accounts = Vec::new();
    for (number, login) in (1..).zip(["quinn", "ada", "max", "zoe"]) {
        let [from, until] = [NOW, NOW + HOUR].map(UtcSecond::from_unix_seconds);
        let id = InviteId::from_bytes([number; 16]);
        let invitation = AccountCreationInvite::issue(FIXTURE_NETWORK, id, from, until, &key)?;
        let owner = AccountOwner::new(FIXTURE_NETWORK, number);
        let created = desk.create(login, Some(invitation), owner.root()).await?;
        let account = created.map_err(|refusal| format!("{refusal:?}"))?;
        accounts.push((owner, account));
    }
    let phone = TestDevice::new(1);
    let mut lists = Vec::new();
    for (owner, account) in &accounts {
        let list = owner.roster(*account, 7, &[&phone])?;
        assert!(desk.log_in_device(&phone, &list).await?.is_some());
        lists.push(list);
    }
    let (asked, proof, new) =
        desk.client
            .start_password_change("ada", PASSWORD, "staple battery horse correct")?;
    let challenge = desk.challenge(LoginMechanism::Password, asked).await?;
    let asked = desk.client.finish_password_change(proof, new, challenge)?;
    desk.finish(LoginMechanism::Password, asked).await?;
    for (login, action) in [
        ("max", LoginAction::DeleteAccount),
        ("zoe", LoginAction::ReplaceRoot([6; 32])),
    ] {
        desk.log_in(login, PASSWORD, action).await?;
    }

    desk.restart()?;
    for (login, password) in [
        ("quinn", PASSWORD),
        ("ada", "staple battery horse correct"),
        ("zoe", PASSWORD),
    ] {
        assert!(desk.is_password(login, password).await?, "{login}");
    }
    assert!(!desk.is_password("ada", PASSWORD).await?);
    assert!(!desk.is_password("max", PASSWORD).await?);
    for (list, is_known) in lists.iter().zip([true, true, false, false]) {
        let login = desk.log_in_device(&phone, list).await?;
        assert_eq!(login.is_some(), is_known);
    }
    assert_eq!(desk.sweep().await?, 0);
    desk.advance(MONTH)?;
    assert_eq!(desk.sweep().await?, 1);
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    assert_eq!(desk.keys(TableId::LoginIndex)?.len(), 3);
    Ok(())
}

#[test]
fn a_key_that_did_not_write_the_logins_is_refused() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let mut config = desk.fixture.account_service_config()?;
    config.login_index_key = LoginIndexKey::from_bytes([92; 32]);
    let service = AccountService::new(desk.network(), desk.service.policy, config);
    assert!(service.is_err());
    Ok(())
}
