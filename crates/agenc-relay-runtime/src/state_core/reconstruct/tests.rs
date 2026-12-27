//! Which rows the relay accepts when it starts.

use agenc_relay_crypto::{DatabaseBinding, LoginIndexKeyId, StorageMasterKey};
use agenc_relay_domain::{
    AccountState, ChannelModes, DirectMessagePolicy, DurableWrite, GuestDirectMessagePolicy,
    HistoryPolicy, PersistencePolicy, PresencePolicy, Principal, Role, Visibility,
};
use agenc_relay_storage::{RecordReference, StorageSealContext, restored_record};
use agenc_relay_testkit::{account_id, deterministic_cloak};
use agenc_relay_types::{
    AccountDevice, ChannelName, DatabaseId, DeviceList, DisplayName, Generation, InviteId,
    NetworkId, Nickname, OpaqueCredentialId, ServerId, ServerIncarnation, UserId,
};

use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{
    StateCoreFixture, TestResult, login_key, login_rows, opaque_record, varied_entropy,
};

const MASTER_BYTES: [u8; 32] = [7; 32];

fn stale<T>(result: Result<T, RuntimeError>) -> bool {
    matches!(result, Err(RuntimeError::Storage(StorageError::StaleState)))
}

fn binding() -> DatabaseBinding {
    DatabaseBinding::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([2; 16]),
        ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    )
}

fn keys() -> Result<KeyDeriver, RuntimeError> {
    KeyDeriver::new(StorageMasterKey::from_bytes(MASTER_BYTES), binding(), 1)
}

/// A row as it is in the database.
fn seal(
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<Vec<u8>, RuntimeError> {
    seal_raw(table, key, &value.encode()?)
}

/// The same for the tables whose rows have a format of their own.
fn seal_raw(table: TableId, key: &StoredKey, value: &[u8]) -> Result<Vec<u8>, RuntimeError> {
    seal_with_schema(table, key, value, DOMAIN_RECORD_SCHEMA)
}

fn seal_with_schema(
    table: TableId,
    key: &StoredKey,
    value: &[u8],
    record_schema: u32,
) -> Result<Vec<u8>, RuntimeError> {
    let master = StorageMasterKey::from_bytes(MASTER_BYTES);
    let context = StorageSealContext::new(&master, binding(), 1)?;
    Ok(context
        .seal(table, record_schema, [9; 24], key, value)?
        .encode()?)
}

/// Lets the start read a row.
fn admit_sealed(
    scan: &mut Scan,
    keys: &KeyDeriver,
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    scan.admit(keys, table, key.clone(), &seal(table, key, value)?)
}

fn scan_with_account(keys: &KeyDeriver, account: &DurableAccount) -> Result<Scan, RuntimeError> {
    let mut scan = Scan::default();
    let key = KeyDeriver::account_key(account.account_id)?;
    admit_sealed(
        &mut scan,
        keys,
        TableId::Account,
        &key,
        &account_value(account)?,
    )?;
    Ok(scan)
}

fn account_seeded(seed: u8) -> DurableAccount {
    let mut account = account(None);
    account.account_id = account_id(seed);
    account
}

fn channel(seed: u8, name: &str) -> Result<DurableChannel, RuntimeError> {
    Ok(DurableChannel {
        channel_id: ChannelInstanceId::from_bytes([seed; 16]),
        name: ChannelName::parse(name).map_err(|_| RuntimeError::InvalidValue)?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(account_id(seed)),
        created_at: UtcSecond::from_unix_seconds(1),
        revision: Revision::new(1),
        modes: ChannelModes::default(),
        key_verifier: None,
        member_limit: None,
        topic: None,
        memberships: Vec::new(),
        role_grants: vec![(account_id(seed), Role::Owner)],
        bans: Vec::new(),
        exceptions: Vec::new(),
        invite_exceptions: Vec::new(),
        invites: Vec::new(),
        history: HistoryPolicy::Off,
        admin_quarantined: false,
    })
}

fn channel_value(
    channel: &DurableChannel,
    revision: u64,
) -> Result<PersistentRecordValue, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::Channel,
        LIVE_RECORD_KIND,
        revision,
        0,
        None,
        Vec::new(),
        ChannelRecordBody::encode(channel)?,
    )?)
}

fn account(nickname: Option<Nickname>) -> DurableAccount {
    DurableAccount {
        account_id: account_id(1),
        root: [11; 32],
        roster_number: 0,
        devices: DeviceList::default(),
        label: None,
        presence: PresencePolicy::Private,
        guest_direct_messages: GuestDirectMessagePolicy::Allow,
        direct_messages: DirectMessagePolicy::Allow,
        contacts: Vec::new(),
        reserved_nicknames: nickname.into_iter().collect(),
        session_generation: Generation::new(1),
        revision: Revision::new(1),
        admin_suspension_expires_at: None,
    }
}

fn account_value(account: &DurableAccount) -> Result<PersistentRecordValue, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::Account,
        LIVE_RECORD_KIND,
        account.revision.get(),
        account.session_generation.get(),
        None,
        Vec::new(),
        AccountRecordBody::encode(account)?,
    )?)
}

fn session(joined_channels: Vec<ChannelInstanceId>) -> Result<DurableSession, RuntimeError> {
    Ok(DurableSession {
        session_id: SessionId::from_bytes([41; 16]),
        user_id: UserId::from_bytes([42; 16]),
        home_server_id: ServerId::from_bytes([43; 16]),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0),
        nickname: Nickname::parse("Restarted").map_err(|_| RuntimeError::InvalidValue)?,
        display_name: DisplayName::prepare("Restarted").map_err(|_| RuntimeError::InvalidValue)?,
        public_cloak: deterministic_cloak(44).map_err(|_| RuntimeError::InvalidValue)?,
        away: Some("back soon".to_owned()),
        joined_channels,
        created_at_utc: UtcSecond::from_unix_seconds(900),
        revision: Revision::new(2),
    })
}

fn session_value(
    session: &DurableSession,
    references: Vec<RecordReference>,
) -> Result<PersistentRecordValue, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::Session,
        LIVE_RECORD_KIND,
        session.revision.get(),
        0,
        None,
        references,
        SessionRecordBody::encode(session)?,
    )?)
}

#[test]
fn a_session_from_before_the_start_can_be_ended() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let session = session(Vec::new())?;
    let key = KeyDeriver::session_key(session.session_id)?;
    let value = session_value(&session, Vec::new())?;
    let mut scan = Scan::default();
    admit_sealed(&mut scan, &keys, TableId::Session, &key, &value)?;
    let mut domain = DomainState::restore(
        Revision::new(2),
        Vec::new(),
        scan.sessions.into_values().collect(),
        Vec::new(),
        MonotonicTick::from_ticks(50),
        UtcSecond::from_unix_seconds(1_000),
    )
    .map_err(|_| RuntimeError::InvalidValue)?;
    let plan = domain
        .plan_session_disconnected(session.user_id)
        .map_err(|_| RuntimeError::InvalidValue)?;
    assert!(matches!(
        plan.durable_writes(),
        [DurableWrite::DeleteSession(session_id)] if *session_id == session.session_id
    ));
    domain.apply(plan).map_err(|_| RuntimeError::InvalidValue)?;
    assert_eq!(domain.session_count(), 0);
    Ok(())
}

/// The rows of the account service, with the state of the key and nothing else.
fn account_service_scan() -> Result<AccountServiceScan, RuntimeError> {
    let state = LoginIndexKeyState::stable(3, LoginIndexKeyId::from_bytes([12; 32]))?;
    Ok(AccountServiceScan {
        login_index_key_state: Some(state),
        ..AccountServiceScan::default()
    })
}

#[test]
fn the_login_of_a_deleted_account_has_an_end_and_no_owner() -> Result<(), RuntimeError> {
    let login_key = login_key(3, 23)?;
    let deleted = LoginIndexValueKind::Deleted {
        expires_at: 2_592_100,
    };
    let (key, row) = login_row(&login_key, deleted)?;
    let mut scan = Scan {
        account_service: account_service_scan()?,
        ..Scan::default()
    };
    scan.admit(
        &keys()?,
        TableId::LoginIndex,
        key.clone(),
        &seal_raw(TableId::LoginIndex, &key, &row)?,
    )?;
    let reconstruction = scan.account_service.finish()?;
    let end = RowEnd {
        second: 2_592_100,
        table: TableId::LoginIndex,
        key,
    };
    assert!(reconstruction.row_ends == BTreeSet::from([end]));
    assert!(reconstruction.logins.is_empty());
    assert_eq!(reconstruction.current_login_entries, 1);
    Ok(())
}

#[test]
fn a_login_leads_to_its_account_and_its_password() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let live = LoginIndexValueKind::Live {
        account_id: account.account_id,
        opaque_credential_id: OpaqueCredentialId::from_bytes([32; 32]),
    };
    let (login, row) = login_row(&login_key(3, 31)?, live)?;
    let password = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        account.revision.get(),
        account.session_generation.get(),
        None,
        vec![RecordReference::new(TableId::Account, account_key.clone())?],
        opaque_record(),
    )?;

    let mut scan = scan_with_account(&keys, &account)?;
    let sealed = seal_raw(TableId::LoginIndex, &login, &row)?;
    scan.admit(&keys, TableId::LoginIndex, login.clone(), &sealed)?;
    admit_sealed(
        &mut scan,
        &keys,
        TableId::OpaqueRecord,
        &account_key,
        &password,
    )?;
    scan.account_service.login_index_key_state = account_service_scan()?.login_index_key_state;
    let found = scan.account_service.finish()?;
    let owner = found.logins.get(&login).ok_or(RuntimeError::InvalidValue)?;
    assert_eq!(owner.account_id, account.account_id);
    assert_eq!(owner.credential_id.expose_for_account_service(), &[32; 32]);
    assert_eq!(found.current_login_entries, 1);
    Ok(())
}

/// The rows of one account that is complete.
fn complete_account() -> Result<AccountServiceScan, RuntimeError> {
    let login_key = login_key(3, 50)?;
    let owner = LoginOwner {
        account_id: account_id(1),
        credential_id: OpaqueCredentialId::from_bytes([51; 32]),
    };
    let mut scan = account_service_scan()?;
    scan.live_accounts.insert(account_id(1));
    scan.logins.insert(login_key.encode()?, owner);
    scan.opaque_accounts.insert(account_id(1));
    Ok(scan)
}

#[test]
fn an_account_needs_its_login_its_password_and_its_devices() -> Result<(), RuntimeError> {
    assert_eq!(complete_account()?.finish()?.logins.len(), 1);

    let mut no_password = complete_account()?;
    no_password.opaque_accounts.clear();
    assert!(stale(no_password.finish()));

    let mut no_login = complete_account()?;
    no_login.logins.clear();
    assert!(stale(no_login.finish()));

    let mut foreign_rows = complete_account()?;
    foreign_rows.live_accounts = BTreeSet::from([account_id(2)]);
    assert!(stale(foreign_rows.finish()));

    let mut foreign_password = complete_account()?;
    foreign_password.opaque_accounts = BTreeSet::from([account_id(2)]);
    assert!(stale(foreign_password.finish()));

    let mut devices = complete_account()?;
    devices.accounts_with_devices.insert(account_id(1));
    assert!(stale(devices.finish()), "nobody could check the devices");

    let mut listed = complete_account()?;
    listed.accounts_with_devices.insert(account_id(1));
    listed.accounts_with_roster.insert(account_id(1));
    assert!(listed.finish().is_ok());

    Ok(())
}

/// The list of devices is what the account signed. The relay keeps it for the clients and checks
/// only that it belongs to an account that has published one.
#[test]
fn a_device_list_belongs_to_an_account_that_published_one() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let mut account = account(None);
    account.roster_number = 7;
    let device = AccountDevice {
        leaf_hash: [60; 32],
        login_hash: [61; 32],
    };
    account.devices = DeviceList::new(vec![device]).map_err(|_| RuntimeError::InvalidValue)?;
    let key = KeyDeriver::account_key(account.account_id)?;
    let admit = |scan: &mut Scan, key: &StoredKey, signed: &[u8]| {
        let sealed = seal_raw(TableId::Roster, key, signed)?;
        scan.admit(&keys, TableId::Roster, key.clone(), &sealed)
    };

    let mut scan = scan_with_account(&keys, &account)?;
    assert_eq!(scan.account_service.accounts_with_devices.len(), 1);
    admit(&mut scan, &key, b"what the account signed")?;
    assert!(scan.index.holds(TableId::Roster, &key));
    assert_eq!(scan.account_service.accounts_with_roster.len(), 1);

    let mut empty = scan_with_account(&keys, &account)?;
    assert!(stale(admit(&mut empty, &key, b"")));

    let mut of_nobody = Scan::default();
    assert!(stale(admit(&mut of_nobody, &key, b"signed")));

    account.roster_number = 0;
    account.devices = DeviceList::default();
    let mut unpublished = scan_with_account(&keys, &account)?;
    assert!(stale(admit(&mut unpublished, &key, b"signed")));
    Ok(())
}

#[test]
fn the_logins_have_the_generation_of_the_key() -> Result<(), RuntimeError> {
    let stable = LoginIndexKeyState::stable(1, LoginIndexKeyId::from_bytes([51; 32]))?;
    validate_login_index_generations(stable, &BTreeMap::from([(1, 3)]))?;
    validate_login_index_generations(stable, &BTreeMap::new())?;
    assert!(stale(validate_login_index_generations(
        stable,
        &BTreeMap::from([(2, 1)])
    )));

    let transition = LoginIndexKeyState::transition(
        1,
        LoginIndexKeyId::from_bytes([52; 32]),
        LoginIndexKeyId::from_bytes([53; 32]),
        2,
    )?;
    validate_login_index_generations(transition, &BTreeMap::from([(1, 2), (2, 1)]))?;
    assert!(stale(validate_login_index_generations(
        transition,
        &BTreeMap::from([(1, 2), (5, 1)]),
    )));
    assert!(stale(validate_login_index_generations(
        transition,
        &BTreeMap::from([(1, 1)])
    )));
    assert!(stale(validate_login_index_generations(
        transition,
        &BTreeMap::new(),
    )));
    Ok(())
}

#[test]
fn a_row_of_another_format_is_refused() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let key = KeyDeriver::account_key(account.account_id)?;
    let sealed = seal_with_schema(
        TableId::Account,
        &key,
        &account_value(&account)?.encode()?,
        2,
    )?;
    let mut scan = Scan::default();
    assert!(matches!(
        scan.admit(&keys, TableId::Account, key, &sealed),
        Err(RuntimeError::Storage(StorageError::UnsupportedVersion))
    ));
    assert_eq!(scan.index.len(), 0);
    Ok(())
}

fn sealed_key_state(key: &StoredKey, state: LoginIndexKeyState) -> Result<Vec<u8>, RuntimeError> {
    seal_raw(TableId::LoginIndexKeyState, key, &state.encode()?)
}

#[test]
fn the_state_of_the_login_key_has_one_row_in_its_place() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let state = LoginIndexKeyState::stable(1, LoginIndexKeyId::from_bytes([72; 32]))?;
    let wrong_key = StoredKey::new(vec![73; 8])?;
    let mut wrong = Scan::default();
    assert!(stale(wrong.admit(
        &keys,
        TableId::LoginIndexKeyState,
        wrong_key.clone(),
        &sealed_key_state(&wrong_key, state)?,
    )));
    assert!(wrong.account_service.login_index_key_state.is_none());

    let fixed_key = StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let mut duplicate = Scan::default();
    duplicate.admit(
        &keys,
        TableId::LoginIndexKeyState,
        fixed_key.clone(),
        &sealed_key_state(&fixed_key, state)?,
    )?;
    assert!(stale(duplicate.admit(
        &keys,
        TableId::LoginIndexKeyState,
        fixed_key.clone(),
        &sealed_key_state(&fixed_key, state)?,
    )));
    assert_eq!(duplicate.account_service.login_index_key_state, Some(state));
    Ok(())
}

fn login_row(
    key: &LoginIndexStoredKey,
    kind: LoginIndexValueKind,
) -> Result<(StoredKey, Vec<u8>), RuntimeError> {
    Ok((key.encode()?, LoginIndexValue::new(key, kind)?.encode()?))
}

#[test]
fn an_account_has_only_one_login() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let mut scan = scan_with_account(&keys, &account)?;
    let admit_login = |scan: &mut Scan, row: &(StoredKey, Vec<u8>)| {
        scan.admit(
            &keys,
            TableId::LoginIndex,
            row.0.clone(),
            &seal_raw(TableId::LoginIndex, &row.0, &row.1)?,
        )
    };
    let live = |digest: u8| {
        login_row(
            &login_key(1, digest)?,
            LoginIndexValueKind::Live {
                account_id: account.account_id,
                opaque_credential_id: OpaqueCredentialId::from_bytes([digest; 32]),
            },
        )
    };
    admit_login(&mut scan, &live(86)?)?;
    admit_login(&mut scan, &live(87)?)?;
    assert_eq!(scan.account_service.login_entry_counts.get(&1), Some(&2));

    let mut two_logins = account_service_scan()?;
    two_logins.live_accounts.insert(account.account_id);
    two_logins.opaque_accounts.insert(account.account_id);
    two_logins.logins = scan.account_service.logins;
    assert_eq!(two_logins.logins.len(), 2);
    assert!(stale(two_logins.finish()), "an account has one login");
    Ok(())
}

/// A spent invitation without an end, with a reference or with a body is not one.
#[test]
fn spent_invitations_are_bare_rows_with_an_end() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let key = StoredKey::new(vec![117; 16])?;
    let reference =
        RecordReference::new(TableId::Account, KeyDeriver::account_key(account_id(119))?)?;
    let row = |generation: u64, expires_at: Option<u64>, references: Vec<_>, body: Vec<u8>| {
        PersistentRecordValue::new(
            TableId::SpentInvite,
            LIVE_RECORD_KIND,
            1,
            generation,
            expires_at,
            references,
            body,
        )
    };
    let mut scan = Scan::default();
    let spent = row(0, Some(918), Vec::new(), Vec::new())?;
    admit_sealed(&mut scan, &keys, TableId::SpentInvite, &key, &spent)?;
    assert!(scan.index.holds(TableId::SpentInvite, &key));
    let end = RowEnd {
        second: 918,
        table: TableId::SpentInvite,
        key: key.clone(),
    };
    assert!(scan.account_service.row_ends == BTreeSet::from([end]));
    for value in [
        row(0, None, Vec::new(), Vec::new())?,
        row(1, Some(918), Vec::new(), Vec::new())?,
        row(0, Some(918), vec![reference], Vec::new())?,
        row(0, Some(918), Vec::new(), vec![1])?,
    ] {
        let mut scan = Scan::default();
        assert!(stale(admit_sealed(
            &mut scan,
            &keys,
            TableId::SpentInvite,
            &key,
            &value
        )));
        assert!(scan.account_service.row_ends.is_empty());
    }
    Ok(())
}

#[test]
fn a_password_is_one_row_that_names_its_account_and_is_not_newer() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let row = |generation: u64, expires_at: Option<u64>, references: Vec<_>, body: Vec<u8>| {
        PersistentRecordValue::new(
            TableId::OpaqueRecord,
            LIVE_RECORD_KIND,
            1,
            generation,
            expires_at,
            references,
            body,
        )
    };
    let own = vec![RecordReference::new(TableId::Account, account_key.clone())?];
    let other_reference =
        RecordReference::new(TableId::Account, KeyDeriver::account_key(account_id(2))?)?;
    let channel_reference = RecordReference::new(
        TableId::Channel,
        KeyDeriver::channel_key(ChannelInstanceId::from_bytes([124; 16]))?,
    )?;
    let generation = account.session_generation.get();
    for value in [
        row(0, None, own.clone(), opaque_record())?,
        row(2, None, own.clone(), opaque_record())?,
        row(generation, Some(920), own.clone(), opaque_record())?,
        row(generation, None, Vec::new(), opaque_record())?,
        row(generation, None, vec![channel_reference], opaque_record())?,
        row(generation, None, vec![other_reference], opaque_record())?,
    ] {
        let mut scan = scan_with_account(&keys, &account)?;
        assert!(stale(admit_sealed(
            &mut scan,
            &keys,
            TableId::OpaqueRecord,
            &account_key,
            &value
        )));
        assert!(scan.account_service.opaque_accounts.is_empty());
    }

    let admit = |scan: &mut Scan, value: &PersistentRecordValue| {
        admit_sealed(scan, &keys, TableId::OpaqueRecord, &account_key, value)
    };
    let mut scan = scan_with_account(&keys, &account)?;
    let no_password = row(generation, None, own.clone(), vec![0; OpaqueRecord::BYTES])?;
    assert!(matches!(
        admit(&mut scan, &no_password),
        Err(RuntimeError::Storage(StorageError::InvalidEncoding))
    ));
    let password = row(generation, None, own, opaque_record())?;
    admit(&mut scan, &password)?;
    assert!(
        scan.account_service
            .opaque_accounts
            .contains(&account.account_id)
    );
    assert!(stale(admit(&mut scan, &password)));
    Ok(())
}

/// What a restore from a backup makes of a row.
fn restored(
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<PersistentRecordValue, RuntimeError> {
    let row = restored_record(table, key, &value.encode()?)?.ok_or(RuntimeError::InvalidValue)?;
    Ok(PersistentRecordValue::decode(table, &row)?)
}

#[test]
fn a_restored_account_keeps_its_password() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let mut original = account(None);
    original.revision = Revision::new(9);
    let key = KeyDeriver::account_key(original.account_id)?;
    let password = |generation: u64, revision: u64| {
        PersistentRecordValue::new(
            TableId::OpaqueRecord,
            LIVE_RECORD_KIND,
            revision,
            generation,
            None,
            vec![RecordReference::new(TableId::Account, key.clone())?],
            opaque_record(),
        )
    };
    let account = restored(TableId::Account, &key, &account_value(&original)?)?;
    assert_eq!((account.generation(), account.revision()), (2, 10));

    let set_before = restored(TableId::OpaqueRecord, &key, &password(1, 8)?)?;
    assert_eq!((set_before.generation(), set_before.revision()), (1, 8));
    // Whatever the revision was before, the generation is an earlier one.
    for (password, is_accepted) in [
        (set_before, true),
        (password(1, 5_000)?, true),
        (password(2, 10)?, true),
        (password(2, 11)?, false),
        (password(3, 1)?, false),
    ] {
        let mut scan = Scan::default();
        admit_sealed(&mut scan, &keys, TableId::Account, &key, &account)?;
        let admitted = admit_sealed(&mut scan, &keys, TableId::OpaqueRecord, &key, &password);
        assert_eq!(admitted.is_ok(), is_accepted);
    }
    Ok(())
}

/// The domain counts every change, storage only those that it stores. After a start, too, a
/// change is newer than all rows.
#[tokio::test]
async fn revisions_do_not_go_back_when_the_relay_starts_again() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    for _ in 0..5 {
        let plan = context.domain().plan_account_service_checkpoint()?;
        let applied = context.apply_unstored(plan);
        assert!(applied.is_ok());
    }
    let (id, generation) = (account_id(1), Generation::new(1));
    let account = AccountState::new(id, [1; 32], generation, context.domain().revision());
    let plan = context.domain().plan_account_created(account)?;
    let created_at = plan.resulting_revision();
    let rows = login_rows(id, created_at, generation, 1)?;
    let request = FanoutRequest::empty();
    let staged = context.stage_durable_with_records(plan, request, None, rows);
    staged.map_err(|refused| format!("{refused:?}"))?;
    fixture.commit_staged_batch().await?;

    fixture.restart_storage(varied_entropy(), false)?;
    let context = fixture.context_mut()?;
    assert_eq!(context.domain().revision(), created_at);
    assert!(context.head().state_generation < created_at.get());
    let plan = context
        .domain()
        .plan_root_replaced(id, generation, [2; 32])?;
    let request = FanoutRequest::empty();
    let staged = context.stage_durable(plan.ok_or("the same key")?, request, None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    fixture.commit_staged_batch().await?;

    // The password is older than the root key, and the relay does not mind.
    fixture.restart_storage(varied_entropy(), false)?;
    let context = fixture.context_mut()?;
    assert!(context.domain().revision() > created_at);
    let account = context.domain().account(id).ok_or("no account")?;
    assert_eq!(account.root(), &[2; 32]);
    Ok(())
}

#[test]
fn a_restored_channel_comes_back_without_members_and_invitations() -> Result<(), RuntimeError> {
    let owner = account_seeded(171);
    let user_id = UserId::from_bytes([172; 16]);
    let mut original = channel(171, "#restore-memberships")?;
    original
        .memberships
        .push(agenc_relay_domain::DurableMembership {
            user_id,
            account_id: Some(owner.account_id),
            session_role: Role::Member,
            effective_role: Role::Owner,
            membership_revision: original.revision,
            joined_at: original.created_at,
        });
    original.invites.push(agenc_relay_domain::DurableInvite {
        invite_id: InviteId::from_bytes([173; 16]),
        target: Principal::Account(owner.account_id),
        inviter: user_id,
        creation_revision: original.revision,
        expires_at_utc: UtcSecond::from_unix_seconds(600),
    });
    let key = KeyDeriver::channel_key(original.channel_id)?;
    let row = restored(
        TableId::Channel,
        &key,
        &channel_value(&original, original.revision.get())?,
    )?;
    let channel = ChannelRecordBody::decode(row.body())?;
    assert_eq!(channel.revision.get(), original.revision.get() + 1);
    assert_eq!(channel.role_grants, original.role_grants);
    let restored = DomainState::restore(
        Revision::new(0),
        vec![owner],
        Vec::new(),
        vec![channel],
        MonotonicTick::from_ticks(0),
        UtcSecond::from_unix_seconds(1),
    )
    .map_err(|_| RuntimeError::InvalidValue)?;
    let channel = restored
        .durable_channel(original.channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    assert!(channel.memberships.is_empty());
    assert!(channel.invites.is_empty());
    Ok(())
}

#[test]
fn an_account_is_one_row_with_its_own_key_and_counters() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let account_key = KeyDeriver::account_key(account.account_id)?;

    let foreign_key = KeyDeriver::account_key(account_id(2))?;
    let mut foreign = Scan::default();
    assert!(stale(admit_sealed(
        &mut foreign,
        &keys,
        TableId::Account,
        &foreign_key,
        &account_value(&account)?
    )));
    assert!(foreign.accounts.is_empty());

    for (revision, generation) in [(1, 2), (2, 1)] {
        let row = PersistentRecordValue::new(
            TableId::Account,
            LIVE_RECORD_KIND,
            revision,
            generation,
            None,
            Vec::new(),
            AccountRecordBody::encode(&account)?,
        )?;
        let mut scan = Scan::default();
        let admitted = admit_sealed(&mut scan, &keys, TableId::Account, &account_key, &row);
        assert!(stale(admitted), "{revision}, {generation}");
        assert!(scan.accounts.is_empty());
    }

    let mut duplicate = scan_with_account(&keys, &account)?;
    assert!(stale(admit_sealed(
        &mut duplicate,
        &keys,
        TableId::Account,
        &account_key,
        &account_value(&account)?
    )));
    assert_eq!(duplicate.accounts.len(), 1);
    Ok(())
}

#[test]
fn a_channel_is_one_row_with_its_own_key_and_revision() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let channel = channel(133, "#fixture")?;
    let channel_key = KeyDeriver::channel_key(channel.channel_id)?;

    let mut valid = Scan::default();
    admit_sealed(
        &mut valid,
        &keys,
        TableId::Channel,
        &channel_key,
        &channel_value(&channel, 1)?,
    )?;
    assert!(valid.channel_keys.get(&channel_key) == Some(&channel.channel_id));
    assert!(stale(admit_sealed(
        &mut valid,
        &keys,
        TableId::Channel,
        &channel_key,
        &channel_value(&channel, 1)?
    )));
    assert_eq!(valid.channels.len(), 1);

    let foreign_key = KeyDeriver::channel_key(ChannelInstanceId::from_bytes([135; 16]))?;
    let mut foreign = Scan::default();
    assert!(stale(admit_sealed(
        &mut foreign,
        &keys,
        TableId::Channel,
        &foreign_key,
        &channel_value(&channel, 1)?
    )));
    assert!(foreign.channels.is_empty());

    let mut revision = Scan::default();
    assert!(stale(admit_sealed(
        &mut revision,
        &keys,
        TableId::Channel,
        &channel_key,
        &channel_value(&channel, 2)?
    )));
    assert!(revision.channels.is_empty());
    Ok(())
}

#[test]
fn a_session_is_one_row_with_its_own_key_and_counters() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let session = session(Vec::new())?;
    let session_key = KeyDeriver::session_key(session.session_id)?;
    let body = SessionRecordBody::encode(&session)?;
    let value = |generation: u64, revision: u64, expires_at: Option<u64>| {
        PersistentRecordValue::new(
            TableId::Session,
            LIVE_RECORD_KIND,
            revision,
            generation,
            expires_at,
            Vec::new(),
            body.clone(),
        )
    };

    let foreign_key = KeyDeriver::session_key(SessionId::from_bytes([137; 16]))?;
    let mut foreign = Scan::default();
    assert!(stale(admit_sealed(
        &mut foreign,
        &keys,
        TableId::Session,
        &foreign_key,
        &value(0, 2, None)?
    )));
    assert!(foreign.sessions.is_empty());

    for row in [
        value(1, 2, None)?,
        value(0, 3, None)?,
        value(0, 2, Some(921))?,
    ] {
        let mut scan = Scan::default();
        assert!(stale(admit_sealed(
            &mut scan,
            &keys,
            TableId::Session,
            &session_key,
            &row
        )));
        assert!(scan.sessions.is_empty());
    }

    let mut duplicate = Scan::default();
    admit_sealed(
        &mut duplicate,
        &keys,
        TableId::Session,
        &session_key,
        &value(0, 2, None)?,
    )?;
    assert!(stale(admit_sealed(
        &mut duplicate,
        &keys,
        TableId::Session,
        &session_key,
        &value(0, 2, None)?
    )));
    assert_eq!(duplicate.sessions.len(), 1);
    Ok(())
}

#[test]
fn a_session_names_the_rows_of_its_account_and_its_channels() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None);
    let channel = channel(143, "#fixture")?;
    let channel_key = KeyDeriver::channel_key(channel.channel_id)?;
    let other_channel = KeyDeriver::channel_key(ChannelInstanceId::from_bytes([147; 16]))?;
    let own_account = RecordReference::new(
        TableId::Account,
        KeyDeriver::account_key(account.account_id)?,
    )?;
    let other_account =
        RecordReference::new(TableId::Account, KeyDeriver::account_key(account_id(2))?)?;
    let own_channel = RecordReference::new(TableId::Channel, channel_key.clone())?;
    let other_channel = RecordReference::new(TableId::Channel, other_channel)?;

    let mut member = session(vec![channel.channel_id])?;
    member.account_id = Some(account.account_id);
    member.account_session_generation = account.session_generation;
    let guest = session(Vec::new())?;
    let key = KeyDeriver::session_key(member.session_id)?;
    let admit = |session: &DurableSession, references: Vec<RecordReference>| {
        let mut scan = scan_with_account(&keys, &account)?;
        let row = channel_value(&channel, 1)?;
        admit_sealed(&mut scan, &keys, TableId::Channel, &channel_key, &row)?;
        let row = session_value(session, references)?;
        admit_sealed(&mut scan, &keys, TableId::Session, &key, &row)?;
        Ok(scan.sessions.len())
    };
    assert_eq!(
        admit(&member, vec![own_account.clone(), own_channel.clone()]),
        Ok(1)
    );
    assert_eq!(admit(&guest, Vec::new()), Ok(1));
    for references in [
        vec![],
        vec![own_account.clone()],
        vec![own_channel.clone()],
        vec![other_account, own_channel.clone()],
        vec![own_account.clone(), other_channel.clone()],
        vec![own_account.clone(), own_channel, other_channel],
    ] {
        assert!(stale(admit(&member, references)));
    }
    assert!(stale(admit(&guest, vec![own_account])));
    Ok(())
}

#[test]
fn a_reserved_nickname_has_one_row_that_names_its_account() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let nickname = Nickname::parse("Alice").map_err(|_| RuntimeError::InvalidValue)?;
    let other_nickname = Nickname::parse("Bob").map_err(|_| RuntimeError::InvalidValue)?;
    let owner = account(Some(nickname.clone()));
    let account_key = KeyDeriver::account_key(owner.account_id)?;
    let key = keys.nickname_key(&nickname)?;
    let other_key = StoredKey::new(vec![9; 32])?;
    let row = |references: Vec<RecordReference>| {
        PersistentRecordValue::new(
            TableId::NicknameReservation,
            LIVE_RECORD_KIND,
            1,
            0,
            None,
            references,
            nickname.presentation().as_bytes().to_vec(),
        )
    };
    let reserved = row(vec![RecordReference::new(TableId::Account, account_key)?])?;
    let of_nobody = row(Vec::new())?;
    let bind = |account: &DurableAccount, rows: &[(&StoredKey, &PersistentRecordValue)]| {
        let mut scan = scan_with_account(&keys, account)?;
        for (key, row) in rows {
            admit_sealed(&mut scan, &keys, TableId::NicknameReservation, key, row)?;
        }
        scan.bind_nicknames(&keys)?;
        Ok(scan.index)
    };
    let index = bind(&owner, &[(&key, &reserved)])?;
    assert!(index.nickname_rows(owner.account_id).get("alice") == Some(&key));
    assert!(stale(bind(&owner, &[])));
    assert!(stale(bind(&owner, &[(&other_key, &reserved)])));
    assert!(stale(bind(&owner, &[(&key, &of_nobody)])));
    assert!(stale(bind(&owner, &[(&key, &reserved), (&key, &reserved)])));
    for reserves in [None, Some(other_nickname)] {
        assert!(stale(bind(&account(reserves), &[(&key, &reserved)])));
    }
    Ok(())
}

#[test]
fn a_channel_has_one_row_with_its_name() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let channel = channel(161, "#fixture")?;
    let channel_key = KeyDeriver::channel_key(channel.channel_id)?;
    let other_name = ChannelName::parse("#other").map_err(|_| RuntimeError::InvalidValue)?;
    let other_id = ChannelInstanceId::from_bytes([170; 16]);
    let key = keys.channel_name_key(&channel.name)?;
    let other_key = keys.channel_name_key(&other_name)?;
    let row = |id: ChannelInstanceId, name: &ChannelName, references: Vec<RecordReference>| {
        Ok::<_, RuntimeError>(PersistentRecordValue::new(
            TableId::ChannelName,
            LIVE_RECORD_KIND,
            1,
            0,
            None,
            references,
            ChannelNameRecordBody::encode(id, name)?,
        )?)
    };
    let own = vec![RecordReference::new(TableId::Channel, channel_key.clone())?];
    let named = row(channel.channel_id, &channel.name, own.clone())?;
    let of_nobody = row(channel.channel_id, &channel.name, Vec::new())?;
    let of_other = row(other_id, &channel.name, own.clone())?;
    let renamed = row(channel.channel_id, &other_name, own)?;
    let bind = |has_channel: bool, rows: &[(&StoredKey, &PersistentRecordValue)]| {
        let mut scan = Scan::default();
        if has_channel {
            let row = channel_value(&channel, 1)?;
            admit_sealed(&mut scan, &keys, TableId::Channel, &channel_key, &row)?;
        }
        for (key, row) in rows {
            admit_sealed(&mut scan, &keys, TableId::ChannelName, key, row)?;
        }
        scan.bind_channel_names(&keys)?;
        Ok(scan.index)
    };
    let index = bind(true, &[(&key, &named)])?;
    assert!(index.channel_name_row(channel.channel_id) == Some(&key));
    assert!(stale(bind(true, &[])));
    assert!(stale(bind(false, &[(&key, &named)])));
    assert!(stale(bind(true, &[(&other_key, &named)])));
    assert!(stale(bind(true, &[(&key, &of_nobody)])));
    assert!(stale(bind(true, &[(&key, &of_other)])));
    assert!(stale(bind(true, &[(&other_key, &renamed)])));
    assert!(stale(bind(true, &[(&key, &named), (&key, &named)])));
    Ok(())
}
