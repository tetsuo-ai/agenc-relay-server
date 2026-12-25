//! What the scan accepts and refuses, row by row.

use agenc_relay_crypto::{DatabaseBinding, LoginIndexDigest, LoginIndexKeyId, StorageMasterKey};
use agenc_relay_domain::{
    AccountState, ChannelModes, ChannelNameValue, DirectMessagePolicy, DisplayNameValue,
    DurableWrite, GuestDirectMessagePolicy, HistoryPolicy, NicknameValue, PersistencePolicy,
    PresencePolicy, Principal, Role, Visibility,
};
use agenc_relay_storage::{RecordReference, StorageSealContext, restored_record};
use agenc_relay_testkit::{account_id, deterministic_cloak};
use agenc_relay_types::{
    AccountDevice, DatabaseId, DeviceList, Generation, InviteId, NetworkId, OpaqueCredentialId,
    ServerId, ServerIncarnation, UserId,
};

use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{
    StateCoreFixture, TestResult, login_rows, opaque_record, varied_entropy,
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

fn seal(
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
    nonce: u8,
) -> Result<Vec<u8>, RuntimeError> {
    let master = StorageMasterKey::from_bytes(MASTER_BYTES);
    let context = StorageSealContext::new(&master, binding(), 1)?;
    Ok(context
        .seal(
            table,
            DOMAIN_RECORD_SCHEMA,
            [nonce; 24],
            key,
            &value.encode()?,
        )?
        .encode()?)
}

fn seal_raw(
    table: TableId,
    key: &StoredKey,
    value: &[u8],
    nonce: u8,
) -> Result<Vec<u8>, RuntimeError> {
    seal_with_schema(table, key, value, nonce, DOMAIN_RECORD_SCHEMA)
}

fn seal_with_schema(
    table: TableId,
    key: &StoredKey,
    value: &[u8],
    nonce: u8,
    record_schema: u32,
) -> Result<Vec<u8>, RuntimeError> {
    let master = StorageMasterKey::from_bytes(MASTER_BYTES);
    let context = StorageSealContext::new(&master, binding(), 1)?;
    Ok(context
        .seal(table, record_schema, [nonce; 24], key, value)?
        .encode()?)
}

fn admit_sealed(
    scan: &mut Scan,
    keys: &KeyDeriver,
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
    nonce: u8,
) -> Result<(), RuntimeError> {
    scan.admit(keys, table, key.clone(), &seal(table, key, value, nonce)?)
}

fn scan_with_account(
    keys: &KeyDeriver,
    account: &DurableAccount,
    nonce: u8,
) -> Result<Scan, RuntimeError> {
    let mut scan = Scan::default();
    let key = KeyDeriver::account_key(account.account_id)?;
    admit_sealed(
        &mut scan,
        keys,
        TableId::Account,
        &key,
        &account_value(account)?,
        nonce,
    )?;
    Ok(scan)
}

fn account_seeded(seed: u8) -> Result<DurableAccount, RuntimeError> {
    let mut account = account(None)?;
    account.account_id = account_id(seed);
    Ok(account)
}

fn channel(seed: u8, name: &str) -> Result<DurableChannel, RuntimeError> {
    Ok(DurableChannel {
        channel_id: ChannelInstanceId::from_bytes([seed; 16]),
        name: ChannelNameValue::parse(name).map_err(|_| RuntimeError::InvalidValue)?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(account_id(seed)),
        created_at: UtcSecond::from_unix_seconds(1),
        revision: Revision::new(1).map_err(|_| RuntimeError::InvalidValue)?,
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

fn channel_name_row(
    channel_key: &StoredKey,
    body: Vec<u8>,
) -> Result<PersistentRecordValue, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::ChannelName,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        vec![RecordReference::new(TableId::Channel, channel_key.clone())?],
        body,
    )?)
}

fn account(nickname: Option<NicknameValue>) -> Result<DurableAccount, RuntimeError> {
    Ok(DurableAccount {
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
        session_generation: Generation::new(1).map_err(|_| RuntimeError::InvalidValue)?,
        revision: Revision::new(1).map_err(|_| RuntimeError::InvalidValue)?,
        admin_suspension_expires_at: None,
    })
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
        account_session_generation: Generation::new(0).map_err(|_| RuntimeError::InvalidValue)?,
        nickname: NicknameValue::parse("Restarted").map_err(|_| RuntimeError::InvalidValue)?,
        display_name: DisplayNameValue::prepare("Restarted")
            .map_err(|_| RuntimeError::InvalidValue)?,
        public_cloak: deterministic_cloak(44).map_err(|_| RuntimeError::InvalidValue)?,
        away: Some("back soon".to_owned()),
        joined_channels,
        created_at_utc: UtcSecond::from_unix_seconds(900),
        revision: Revision::new(2).map_err(|_| RuntimeError::InvalidValue)?,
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

fn reservation_value(
    account_key: &StoredKey,
    nickname: &NicknameValue,
) -> Result<PersistentRecordValue, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::NicknameReservation,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        vec![RecordReference::new(TableId::Account, account_key.clone())?],
        nickname.presentation().as_bytes().to_vec(),
    )?)
}

#[test]
fn live_account_and_reservation_bind_to_their_keyed_rows() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let nickname = NicknameValue::parse("Alice").map_err(|_| RuntimeError::InvalidValue)?;
    let account = account(Some(nickname.clone()))?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let nickname_key = keys.nickname_key(&nickname)?;
    let mut scan = Scan::default();
    scan.admit(
        &keys,
        TableId::Account,
        account_key.clone(),
        &seal(TableId::Account, &account_key, &account_value(&account)?, 1)?,
    )?;
    scan.admit(
        &keys,
        TableId::NicknameReservation,
        nickname_key.clone(),
        &seal(
            TableId::NicknameReservation,
            &nickname_key,
            &reservation_value(&account_key, &nickname)?,
            2,
        )?,
    )?;
    scan.bind_nicknames(&keys)?;
    assert!(scan.index.nickname_rows(account.account_id).get("alice") == Some(&nickname_key));
    Ok(())
}

#[test]
fn semantic_secondary_key_and_dangling_reference_are_rejected() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let nickname = NicknameValue::parse("Alice").map_err(|_| RuntimeError::InvalidValue)?;
    let account = account(Some(nickname.clone()))?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let wrong_key = StoredKey::new(vec![9; 32])?;
    let mut nickname_scan = Scan::default();
    nickname_scan.admit(
        &keys,
        TableId::Account,
        account_key.clone(),
        &seal(TableId::Account, &account_key, &account_value(&account)?, 3)?,
    )?;
    nickname_scan.admit(
        &keys,
        TableId::NicknameReservation,
        wrong_key.clone(),
        &seal(
            TableId::NicknameReservation,
            &wrong_key,
            &reservation_value(&account_key, &nickname)?,
            4,
        )?,
    )?;
    assert!(matches!(
        nickname_scan.bind_nicknames(&keys),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));

    let channel_id = ChannelInstanceId::from_bytes([5; 16]);
    let channel_key = KeyDeriver::channel_key(channel_id)?;
    let name = agenc_relay_domain::ChannelNameValue::parse("#missing")
        .map_err(|_| RuntimeError::InvalidValue)?;
    let name_key = keys.channel_name_key(&name)?;
    let name_value = PersistentRecordValue::new(
        TableId::ChannelName,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        vec![RecordReference::new(TableId::Channel, channel_key)?],
        ChannelNameRecordBody::encode(channel_id, &name)?,
    )?;
    let mut channel_scan = Scan::default();
    channel_scan.admit(
        &keys,
        TableId::ChannelName,
        name_key.clone(),
        &seal(TableId::ChannelName, &name_key, &name_value, 5)?,
    )?;
    assert!(matches!(
        channel_scan.bind_channel_names(&keys),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));
    Ok(())
}

#[test]
fn the_revision_of_the_envelope_must_match_the_body() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let mismatched = PersistentRecordValue::new(
        TableId::Account,
        LIVE_RECORD_KIND,
        2,
        account.session_generation.get(),
        None,
        Vec::new(),
        AccountRecordBody::encode(&account)?,
    )?;
    let mut scan = Scan::default();
    assert!(matches!(
        scan.admit(
            &keys,
            TableId::Account,
            account_key.clone(),
            &seal(TableId::Account, &account_key, &mismatched, 6)?,
        ),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));
    Ok(())
}

#[test]
fn live_sessions_restore_and_plan_one_durable_restart_cleanup() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let session = session(Vec::new())?;
    let key = KeyDeriver::session_key(session.session_id)?;
    let value = session_value(&session, Vec::new())?;
    let mut scan = Scan::default();
    scan.admit(
        &keys,
        TableId::Session,
        key.clone(),
        &seal(TableId::Session, &key, &value, 40)?,
    )?;
    let mut domain = DomainState::restore(
        Revision::new(2).map_err(|_| RuntimeError::InvalidValue)?,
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

#[test]
fn session_rows_require_exact_live_channel_references() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let channel_id = ChannelInstanceId::from_bytes([47; 16]);
    let channel_key = KeyDeriver::channel_key(channel_id)?;
    let session = session(vec![channel_id])?;
    let session_key = KeyDeriver::session_key(session.session_id)?;

    let mut missing = Scan::default();
    let missing_value = session_value(&session, Vec::new())?;
    assert!(matches!(
        missing.admit(
            &keys,
            TableId::Session,
            session_key.clone(),
            &seal(TableId::Session, &session_key, &missing_value, 41)?,
        ),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));

    let mut exact = Scan::default();
    exact.channel_keys.insert(channel_key.clone(), channel_id);
    let exact_value = session_value(
        &session,
        vec![RecordReference::new(TableId::Channel, channel_key)?],
    )?;
    exact.admit(
        &keys,
        TableId::Session,
        session_key.clone(),
        &seal(TableId::Session, &session_key, &exact_value, 42)?,
    )?;
    assert_eq!(exact.sessions.len(), 1);
    Ok(())
}

fn account_service_scan() -> Result<AccountServiceScan, RuntimeError> {
    Ok(AccountServiceScan {
        login_index_key_state: Some(LoginIndexKeyState::stable(
            3,
            LoginIndexKeyId::from_bytes([12; 32]),
        )?),
        ..AccountServiceScan::default()
    })
}

#[test]
fn the_login_of_a_deleted_account_has_an_end_and_no_owner() -> Result<(), RuntimeError> {
    let login_key = LoginIndexStoredKey::new(3, LoginIndexDigest::from_storage_key([23; 32]))?;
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
        &seal_raw(TableId::LoginIndex, &key, &row, 15)?,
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
fn live_login_and_opaque_rows_restore_one_cross_bound_account_key() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let login_key = LoginIndexStoredKey::new(1, LoginIndexDigest::from_storage_key([31; 32]))?;
    let stored_login_key = login_key.encode()?;
    let login_value = LoginIndexValue::new(
        &login_key,
        LoginIndexValueKind::Live {
            account_id: account.account_id,
            opaque_credential_id: OpaqueCredentialId::from_bytes([32; 32]),
        },
    )?;
    let opaque_value = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        account.revision.get(),
        account.session_generation.get(),
        None,
        vec![RecordReference::new(TableId::Account, account_key.clone())?],
        opaque_record(),
    )?;

    let mut valid = Scan::default();
    valid.admit(
        &keys,
        TableId::Account,
        account_key.clone(),
        &seal(
            TableId::Account,
            &account_key,
            &account_value(&account)?,
            32,
        )?,
    )?;
    valid.admit(
        &keys,
        TableId::LoginIndex,
        stored_login_key.clone(),
        &seal_raw(
            TableId::LoginIndex,
            &stored_login_key,
            &login_value.encode()?,
            33,
        )?,
    )?;
    valid.admit(
        &keys,
        TableId::OpaqueRecord,
        account_key.clone(),
        &seal(TableId::OpaqueRecord, &account_key, &opaque_value, 34)?,
    )?;
    valid.account_service.login_index_key_state = Some(LoginIndexKeyState::stable(
        1,
        LoginIndexKeyId::from_bytes([35; 32]),
    )?);
    let reconstructed = valid.account_service.finish()?;
    let owner = reconstructed.logins.get(&stored_login_key);
    let owner = owner.ok_or(RuntimeError::InvalidValue)?;
    assert_eq!(owner.account_id, account.account_id);
    assert_eq!(owner.credential_id.expose_for_account_service(), &[32; 32]);
    assert_eq!(reconstructed.current_login_entries, 1);

    let mut orphan_account = Scan::default();
    orphan_account.admit(
        &keys,
        TableId::Account,
        account_key.clone(),
        &seal(
            TableId::Account,
            &account_key,
            &account_value(&account)?,
            35,
        )?,
    )?;
    orphan_account.account_service.login_index_key_state = Some(LoginIndexKeyState::stable(
        1,
        LoginIndexKeyId::from_bytes([36; 32]),
    )?);
    assert!(stale(orphan_account.account_service.finish()));

    let mut missing_account = Scan::default();
    missing_account.admit(
        &keys,
        TableId::LoginIndex,
        stored_login_key.clone(),
        &seal_raw(
            TableId::LoginIndex,
            &stored_login_key,
            &login_value.encode()?,
            37,
        )?,
    )?;
    missing_account.account_service.login_index_key_state = Some(LoginIndexKeyState::stable(
        1,
        LoginIndexKeyId::from_bytes([37; 32]),
    )?);
    assert!(stale(missing_account.account_service.finish()));

    let mut missing_reference = Scan::default();
    missing_reference.admit(
        &keys,
        TableId::Account,
        account_key.clone(),
        &seal(
            TableId::Account,
            &account_key,
            &account_value(&account)?,
            38,
        )?,
    )?;
    let opaque_without_reference = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        account.revision.get(),
        account.session_generation.get(),
        None,
        Vec::new(),
        opaque_record(),
    )?;
    assert!(matches!(
        missing_reference.admit(
            &keys,
            TableId::OpaqueRecord,
            account_key.clone(),
            &seal(
                TableId::OpaqueRecord,
                &account_key,
                &opaque_without_reference,
                39,
            )?,
        ),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));
    let stable = LoginIndexKeyState::stable(1, LoginIndexKeyId::from_bytes([40; 32]))?;
    assert!(matches!(
        validate_login_index_generations(stable, &BTreeMap::from([(2, 1)])),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));
    let transition = LoginIndexKeyState::transition(
        1,
        LoginIndexKeyId::from_bytes([41; 32]),
        LoginIndexKeyId::from_bytes([42; 32]),
        2,
    )?;
    assert!(matches!(
        validate_login_index_generations(transition, &BTreeMap::from([(1, 1)])),
        Err(RuntimeError::Storage(StorageError::StaleState))
    ));
    Ok(())
}

/// The rows of one account that is complete.
fn complete_account() -> Result<AccountServiceScan, RuntimeError> {
    let login_key = LoginIndexStoredKey::new(3, LoginIndexDigest::from_storage_key([50; 32]))?;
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
    let mut account = account(None)?;
    account.roster_number = 7;
    let device = AccountDevice {
        leaf_hash: [60; 32],
        login_hash: [61; 32],
    };
    account.devices = DeviceList::new(vec![device]).map_err(|_| RuntimeError::InvalidValue)?;
    let key = KeyDeriver::account_key(account.account_id)?;
    let admit = |scan: &mut Scan, key: &StoredKey, signed: &[u8]| {
        let sealed = seal_raw(TableId::Roster, key, signed, 62)?;
        scan.admit(&keys, TableId::Roster, key.clone(), &sealed)
    };

    let mut scan = scan_with_account(&keys, &account, 63)?;
    assert_eq!(scan.account_service.accounts_with_devices.len(), 1);
    admit(&mut scan, &key, b"what the account signed")?;
    assert!(scan.index.holds(TableId::Roster, &key));
    assert_eq!(scan.account_service.accounts_with_roster.len(), 1);

    let mut empty = scan_with_account(&keys, &account, 64)?;
    assert!(stale(admit(&mut empty, &key, b"")));

    let mut of_nobody = Scan::default();
    assert!(stale(admit(&mut of_nobody, &key, b"signed")));

    account.roster_number = 0;
    account.devices = DeviceList::default();
    let mut unpublished = scan_with_account(&keys, &account, 65)?;
    assert!(stale(admit(&mut unpublished, &key, b"signed")));
    Ok(())
}

#[test]
fn login_index_generation_counts_must_match_the_key_state() -> Result<(), RuntimeError> {
    let stable = LoginIndexKeyState::stable(1, LoginIndexKeyId::from_bytes([51; 32]))?;
    validate_login_index_generations(stable, &BTreeMap::from([(1, 3)]))?;
    validate_login_index_generations(stable, &BTreeMap::new())?;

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
        &BTreeMap::new(),
    )));
    Ok(())
}

#[test]
fn foreign_record_schema_is_rejected_before_decoding() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let key = KeyDeriver::account_key(account.account_id)?;
    let sealed = seal_with_schema(
        TableId::Account,
        &key,
        &account_value(&account)?.encode()?,
        71,
        2,
    )?;
    let mut scan = Scan::default();
    assert!(matches!(
        scan.admit(&keys, TableId::Account, key, &sealed),
        Err(RuntimeError::Storage(StorageError::UnsupportedVersion))
    ));
    assert!(scan.index.is_empty());
    Ok(())
}

fn sealed_key_state(
    key: &StoredKey,
    state: LoginIndexKeyState,
    nonce: u8,
) -> Result<Vec<u8>, RuntimeError> {
    seal_raw(TableId::LoginIndexKeyState, key, &state.encode()?, nonce)
}

#[test]
fn login_index_key_state_row_must_use_its_fixed_key_exactly_once() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let state = LoginIndexKeyState::stable(1, LoginIndexKeyId::from_bytes([72; 32]))?;
    let wrong_key = StoredKey::new(vec![73; 8])?;
    let mut wrong = Scan::default();
    assert!(stale(wrong.admit(
        &keys,
        TableId::LoginIndexKeyState,
        wrong_key.clone(),
        &sealed_key_state(&wrong_key, state, 73)?,
    )));
    assert!(wrong.account_service.login_index_key_state.is_none());

    let fixed_key = StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let mut duplicate = Scan::default();
    duplicate.admit(
        &keys,
        TableId::LoginIndexKeyState,
        fixed_key.clone(),
        &sealed_key_state(&fixed_key, state, 74)?,
    )?;
    assert!(stale(duplicate.admit(
        &keys,
        TableId::LoginIndexKeyState,
        fixed_key.clone(),
        &sealed_key_state(&fixed_key, state, 75)?,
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
fn login_index_rows_reject_duplicate_bindings() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let mut scan = scan_with_account(&keys, &account, 85)?;
    let admit_login = |scan: &mut Scan, row: &(StoredKey, Vec<u8>), nonce: u8| {
        scan.admit(
            &keys,
            TableId::LoginIndex,
            row.0.clone(),
            &seal_raw(TableId::LoginIndex, &row.0, &row.1, nonce)?,
        )
    };
    let live = |digest: u8| {
        login_row(
            &LoginIndexStoredKey::new(1, LoginIndexDigest::from_storage_key([digest; 32]))?,
            LoginIndexValueKind::Live {
                account_id: account.account_id,
                opaque_credential_id: OpaqueCredentialId::from_bytes([digest; 32]),
            },
        )
    };
    admit_login(&mut scan, &live(86)?, 86)?;
    admit_login(&mut scan, &live(87)?, 87)?;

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
    admit_sealed(&mut scan, &keys, TableId::SpentInvite, &key, &spent, 117)?;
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
            &value,
            118,
        )));
        assert!(scan.account_service.row_ends.is_empty());
    }
    Ok(())
}

#[test]
fn live_opaque_records_bind_generation_reference_and_one_row() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let opaque = |generation: u64, expires_at: Option<u64>, reference: RecordReference| {
        PersistentRecordValue::new(
            TableId::OpaqueRecord,
            LIVE_RECORD_KIND,
            1,
            generation,
            expires_at,
            vec![reference],
            opaque_record(),
        )
    };
    let self_reference = RecordReference::new(TableId::Account, account_key.clone())?;
    let other_reference =
        RecordReference::new(TableId::Account, KeyDeriver::account_key(account_id(2))?)?;
    let channel_reference = RecordReference::new(
        TableId::Channel,
        KeyDeriver::channel_key(ChannelInstanceId::from_bytes([124; 16]))?,
    )?;
    let generation = account.session_generation.get();
    for value in [
        opaque(0, None, self_reference.clone())?,
        opaque(2, None, self_reference.clone())?,
        opaque(generation, Some(920), self_reference.clone())?,
        opaque(generation, None, channel_reference)?,
        opaque(generation, None, other_reference)?,
    ] {
        let mut scan = scan_with_account(&keys, &account, 124)?;
        assert!(stale(admit_sealed(
            &mut scan,
            &keys,
            TableId::OpaqueRecord,
            &account_key,
            &value,
            125,
        )));
        assert!(scan.account_service.opaque_accounts.is_empty());
    }

    let mut unreadable = scan_with_account(&keys, &account, 129)?;
    let no_record = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        1,
        generation,
        None,
        vec![self_reference.clone()],
        vec![0; OpaqueRecord::BYTES],
    )?;
    assert!(matches!(
        admit_sealed(
            &mut unreadable,
            &keys,
            TableId::OpaqueRecord,
            &account_key,
            &no_record,
            130,
        ),
        Err(RuntimeError::Storage(StorageError::InvalidEncoding))
    ));

    let mut duplicate = scan_with_account(&keys, &account, 126)?;
    admit_sealed(
        &mut duplicate,
        &keys,
        TableId::OpaqueRecord,
        &account_key,
        &opaque(generation, None, self_reference.clone())?,
        127,
    )?;
    assert!(
        duplicate
            .account_service
            .opaque_accounts
            .contains(&account.account_id)
    );
    assert!(stale(admit_sealed(
        &mut duplicate,
        &keys,
        TableId::OpaqueRecord,
        &account_key,
        &opaque(generation, None, self_reference)?,
        128,
    )));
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
    let mut original = account(None)?;
    original.revision = Revision::new(9).map_err(|_| RuntimeError::InvalidValue)?;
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
        admit_sealed(&mut scan, &keys, TableId::Account, &key, &account, 161)?;
        let admitted = admit_sealed(
            &mut scan,
            &keys,
            TableId::OpaqueRecord,
            &key,
            &password,
            162,
        );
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
    let (id, generation) = (account_id(1), Generation::new(1)?);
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
    let owner = account_seeded(171)?;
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
        Revision::new(0).map_err(|_| RuntimeError::InvalidValue)?,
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
fn live_accounts_bind_key_generation_and_one_row() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let account_key = KeyDeriver::account_key(account.account_id)?;

    let foreign_key = KeyDeriver::account_key(account_id(2))?;
    let mut foreign = Scan::default();
    assert!(stale(admit_sealed(
        &mut foreign,
        &keys,
        TableId::Account,
        &foreign_key,
        &account_value(&account)?,
        129,
    )));
    assert!(foreign.accounts.is_empty());

    let wrong_generation = PersistentRecordValue::new(
        TableId::Account,
        LIVE_RECORD_KIND,
        account.revision.get(),
        2,
        None,
        Vec::new(),
        AccountRecordBody::encode(&account)?,
    )?;
    let mut generation = Scan::default();
    assert!(stale(admit_sealed(
        &mut generation,
        &keys,
        TableId::Account,
        &account_key,
        &wrong_generation,
        130,
    )));
    assert!(generation.accounts.is_empty());

    let mut duplicate = scan_with_account(&keys, &account, 131)?;
    assert!(stale(admit_sealed(
        &mut duplicate,
        &keys,
        TableId::Account,
        &account_key,
        &account_value(&account)?,
        132,
    )));
    assert_eq!(duplicate.accounts.len(), 1);
    Ok(())
}

#[test]
fn live_channels_bind_key_revision_and_one_row() -> Result<(), RuntimeError> {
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
        133,
    )?;
    assert!(valid.channel_keys.get(&channel_key) == Some(&channel.channel_id));
    assert!(stale(admit_sealed(
        &mut valid,
        &keys,
        TableId::Channel,
        &channel_key,
        &channel_value(&channel, 1)?,
        134,
    )));
    assert_eq!(valid.channels.len(), 1);

    let foreign_key = KeyDeriver::channel_key(ChannelInstanceId::from_bytes([135; 16]))?;
    let mut foreign = Scan::default();
    assert!(stale(admit_sealed(
        &mut foreign,
        &keys,
        TableId::Channel,
        &foreign_key,
        &channel_value(&channel, 1)?,
        135,
    )));
    assert!(foreign.channels.is_empty());

    let mut revision = Scan::default();
    assert!(stale(admit_sealed(
        &mut revision,
        &keys,
        TableId::Channel,
        &channel_key,
        &channel_value(&channel, 2)?,
        136,
    )));
    assert!(revision.channels.is_empty());
    Ok(())
}

#[test]
fn live_sessions_bind_identity_counters_and_one_row() -> Result<(), RuntimeError> {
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
        &value(0, 2, None)?,
        137,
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
            &row,
            138,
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
        139,
    )?;
    assert!(stale(admit_sealed(
        &mut duplicate,
        &keys,
        TableId::Session,
        &session_key,
        &value(0, 2, None)?,
        140,
    )));
    assert_eq!(duplicate.sessions.len(), 1);
    Ok(())
}

#[test]
fn session_account_references_must_name_the_live_account_exactly() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let account = account(None)?;
    let account_key = KeyDeriver::account_key(account.account_id)?;
    let mut linked = session(Vec::new())?;
    linked.account_id = Some(account.account_id);
    linked.account_session_generation = account.session_generation;
    let session_key = KeyDeriver::session_key(linked.session_id)?;
    let account_reference = RecordReference::new(TableId::Account, account_key)?;

    let mut bound = scan_with_account(&keys, &account, 141)?;
    admit_sealed(
        &mut bound,
        &keys,
        TableId::Session,
        &session_key,
        &session_value(&linked, vec![account_reference.clone()])?,
        142,
    )?;
    assert_eq!(bound.sessions.len(), 1);

    let channel_id = ChannelInstanceId::from_bytes([143; 16]);
    let channel_key = KeyDeriver::channel_key(channel_id)?;
    let channel_reference = RecordReference::new(TableId::Channel, channel_key.clone())?;
    let other_reference =
        RecordReference::new(TableId::Account, KeyDeriver::account_key(account_id(2))?)?;
    for references in [
        Vec::new(),
        vec![channel_reference.clone()],
        vec![other_reference],
    ] {
        let mut scan = scan_with_account(&keys, &account, 144)?;
        assert!(stale(admit_sealed(
            &mut scan,
            &keys,
            TableId::Session,
            &session_key,
            &session_value(&linked, references)?,
            145,
        )));
        assert!(scan.sessions.is_empty());
    }

    let joined = session(vec![channel_id])?;
    let joined_key = KeyDeriver::session_key(joined.session_id)?;
    let mut wrong_table = Scan::default();
    wrong_table
        .channel_keys
        .insert(channel_key.clone(), channel_id);
    assert!(stale(admit_sealed(
        &mut wrong_table,
        &keys,
        TableId::Session,
        &joined_key,
        &session_value(&joined, vec![account_reference.clone()])?,
        146,
    )));

    let unknown_reference = RecordReference::new(
        TableId::Channel,
        KeyDeriver::channel_key(ChannelInstanceId::from_bytes([147; 16]))?,
    )?;
    let mut unknown_channel = Scan::default();
    unknown_channel.channel_keys.insert(channel_key, channel_id);
    assert!(stale(admit_sealed(
        &mut unknown_channel,
        &keys,
        TableId::Session,
        &joined_key,
        &session_value(&joined, vec![unknown_reference])?,
        147,
    )));

    let guest = session(Vec::new())?;
    let mut stray = Scan::default();
    assert!(stale(admit_sealed(
        &mut stray,
        &keys,
        TableId::Session,
        &session_key,
        &session_value(&guest, vec![account_reference])?,
        148,
    )));
    assert!(stray.sessions.is_empty());
    Ok(())
}

#[test]
fn nickname_rows_must_match_account_reservations_exactly() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let nickname = NicknameValue::parse("Alice").map_err(|_| RuntimeError::InvalidValue)?;
    let nickname_key = keys.nickname_key(&nickname)?;
    let reserving = account(Some(nickname.clone()))?;
    let account_key = KeyDeriver::account_key(reserving.account_id)?;

    let mut missing_row = scan_with_account(&keys, &reserving, 153)?;
    assert!(stale(missing_row.bind_nicknames(&keys)));

    let unreferenced = PersistentRecordValue::new(
        TableId::NicknameReservation,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        Vec::new(),
        nickname.presentation().as_bytes().to_vec(),
    )?;
    let mut no_reference = scan_with_account(&keys, &reserving, 154)?;
    admit_sealed(
        &mut no_reference,
        &keys,
        TableId::NicknameReservation,
        &nickname_key,
        &unreferenced,
        155,
    )?;
    assert!(stale(no_reference.bind_nicknames(&keys)));

    let unreserved = account(None)?;
    let mut not_reserved = scan_with_account(&keys, &unreserved, 156)?;
    admit_sealed(
        &mut not_reserved,
        &keys,
        TableId::NicknameReservation,
        &nickname_key,
        &reservation_value(&account_key, &nickname)?,
        157,
    )?;
    assert!(stale(not_reserved.bind_nicknames(&keys)));

    let mut duplicate = scan_with_account(&keys, &reserving, 158)?;
    admit_sealed(
        &mut duplicate,
        &keys,
        TableId::NicknameReservation,
        &nickname_key,
        &reservation_value(&account_key, &nickname)?,
        159,
    )?;
    admit_sealed(
        &mut duplicate,
        &keys,
        TableId::NicknameReservation,
        &nickname_key,
        &reservation_value(&account_key, &nickname)?,
        160,
    )?;
    assert!(stale(duplicate.bind_nicknames(&keys)));
    Ok(())
}

#[test]
fn channel_name_rows_must_match_live_channels_exactly() -> Result<(), RuntimeError> {
    let keys = keys()?;
    let channel = channel(161, "#fixture")?;
    let channel_key = KeyDeriver::channel_key(channel.channel_id)?;
    let name_key = keys.channel_name_key(&channel.name)?;
    let typed_body = ChannelNameRecordBody::encode(channel.channel_id, &channel.name)?;
    let scan_with_channel = |nonce: u8| {
        let mut scan = Scan::default();
        admit_sealed(
            &mut scan,
            &keys,
            TableId::Channel,
            &channel_key,
            &channel_value(&channel, 1)?,
            nonce,
        )?;
        Ok::<Scan, RuntimeError>(scan)
    };

    let mut typed = scan_with_channel(161)?;
    admit_sealed(
        &mut typed,
        &keys,
        TableId::ChannelName,
        &name_key,
        &channel_name_row(&channel_key, typed_body.clone())?,
        162,
    )?;
    typed.bind_channel_names(&keys)?;
    assert!(typed.index.channel_name_row(channel.channel_id) == Some(&name_key));

    assert!(matches!(
        channel_name_row(
            &channel_key,
            channel.name.presentation().as_bytes().to_vec()
        ),
        Err(RuntimeError::Storage(StorageError::UnsupportedVersion))
    ));

    let mut unnamed = scan_with_channel(165)?;
    assert!(stale(unnamed.bind_channel_names(&keys)));

    let other_name = ChannelNameValue::parse("#other").map_err(|_| RuntimeError::InvalidValue)?;
    let other_key = keys.channel_name_key(&other_name)?;
    let mut wrong_key = scan_with_channel(166)?;
    admit_sealed(
        &mut wrong_key,
        &keys,
        TableId::ChannelName,
        &other_key,
        &channel_name_row(&channel_key, typed_body.clone())?,
        167,
    )?;
    assert!(stale(wrong_key.bind_channel_names(&keys)));

    let unreferenced = PersistentRecordValue::new(
        TableId::ChannelName,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        Vec::new(),
        typed_body.clone(),
    )?;
    let mut no_reference = scan_with_channel(168)?;
    admit_sealed(
        &mut no_reference,
        &keys,
        TableId::ChannelName,
        &name_key,
        &unreferenced,
        169,
    )?;
    assert!(stale(no_reference.bind_channel_names(&keys)));

    let misbound_body =
        ChannelNameRecordBody::encode(ChannelInstanceId::from_bytes([170; 16]), &channel.name)?;
    let mut misbound = scan_with_channel(170)?;
    admit_sealed(
        &mut misbound,
        &keys,
        TableId::ChannelName,
        &name_key,
        &channel_name_row(&channel_key, misbound_body)?,
        171,
    )?;
    assert!(stale(misbound.bind_channel_names(&keys)));

    let renamed_body = ChannelNameRecordBody::encode(channel.channel_id, &other_name)?;
    let mut renamed = scan_with_channel(172)?;
    admit_sealed(
        &mut renamed,
        &keys,
        TableId::ChannelName,
        &other_key,
        &channel_name_row(&channel_key, renamed_body)?,
        173,
    )?;
    assert!(stale(renamed.bind_channel_names(&keys)));

    let mut doubled = scan_with_channel(174)?;
    admit_sealed(
        &mut doubled,
        &keys,
        TableId::ChannelName,
        &name_key,
        &channel_name_row(&channel_key, typed_body.clone())?,
        175,
    )?;
    admit_sealed(
        &mut doubled,
        &keys,
        TableId::ChannelName,
        &name_key,
        &channel_name_row(&channel_key, typed_body)?,
        176,
    )?;
    assert!(stale(doubled.bind_channel_names(&keys)));
    Ok(())
}
