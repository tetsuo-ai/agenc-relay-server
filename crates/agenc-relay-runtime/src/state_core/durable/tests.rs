//! The projection of plans and audit events into storage batches.

use std::error::Error;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditCheckpointTbs, AdminAuditPhase, AuditEvent,
    MAX_ADMIN_COMMAND_BYTES, RelayIdentity,
};
use agenc_relay_crypto::{LoginIndexKey, StorageDigest};
use agenc_relay_domain::{AccountState, DomainState, SessionSeed};
use agenc_relay_storage::{
    LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, MIN_SEALED_RECORD_BYTES, STATE_META_STORED_KEY,
    logical_record_charge,
};
use agenc_relay_testkit::{account_id, deterministic_cloak};
use agenc_relay_types::{
    DatabaseId, DisplayName, Generation, NetworkId, Nickname, ServerId, ServerIncarnation,
    SessionId, UserId, UtcSecond,
};

use super::*;
use crate::test_support::audit::{audit_event, audit_key as audit_signing_key};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const STALE: RuntimeError = RuntimeError::Storage(StorageError::StaleState);

fn binding() -> DatabaseBinding {
    DatabaseBinding::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([2; 16]),
        ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    )
}

fn keys() -> Result<KeyDeriver, RuntimeError> {
    KeyDeriver::new(StorageMasterKey::from_bytes([7; 32]), binding(), 1)
}

const fn transaction(seed: u8) -> TransactionId {
    TransactionId::from_bytes([seed; 16])
}

const fn head(logical: u64, backup: u64) -> HeadCounters {
    HeadCounters {
        state_generation: 0,
        storage_commit_sequence: 0,
        logical_database_bytes: logical,
        bulk_database_bytes: 0,
        backup_stream_bytes: backup,
    }
}

const fn ceilings() -> AccountingCeilings {
    AccountingCeilings {
        database_max_bytes: 1_000_000,
        backup_max_bytes: 1_000_000,
    }
}

/// The identity of a stored row with a body of `bytes` bytes.
fn stored(bytes: usize) -> TestResult<ExistingRecord> {
    Ok(ExistingRecord::new(
        DOMAIN_RECORD_SCHEMA,
        StorageDigest::from_bytes([5; 32]),
        MIN_SEALED_RECORD_BYTES + bytes,
    )?)
}

fn account_plan() -> TestResult<MutationPlan> {
    let state = DomainState::new();
    let account = AccountState::new(account_id(1), [1; 32], Generation::new(1), state.revision());
    Ok(state.plan_account_created(account)?)
}

fn session_plan() -> TestResult<(DomainState, MutationPlan, SessionId, UserId)> {
    let state = DomainState::new();
    let session_id = SessionId::from_bytes([40; 16]);
    let user_id = UserId::from_bytes([41; 16]);
    let plan = state.plan_session_opened(SessionSeed {
        session_id,
        user_id,
        home_server_id: ServerId::from_bytes([42; 16]),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0),
        nickname: Nickname::parse("Projected")?,
        display_name: DisplayName::prepare("Projected")?,
        public_cloak: deterministic_cloak(43)?,
        created_at_utc: UtcSecond::from_unix_seconds(1_000),
        revision: state.revision(),
    })?;
    Ok((state, plan, session_id, user_id))
}

/// Projects one plan with its encoded rows.
fn try_project(
    plan: &MutationPlan,
    record_writes: &[RecordWrite],
    index: &DurableIndex,
    head: HeadCounters,
) -> TestResult<Result<ProjectedBatch, RuntimeError>> {
    Ok(project_batch(
        transaction(9),
        PlanProjection {
            plan,
            record_writes,
            bulk_writes: Vec::new(),
        },
        index,
        &keys()?,
        head,
        ceilings(),
    ))
}

fn project(
    plan: &MutationPlan,
    writes: &[RecordWrite],
    index: &DurableIndex,
    head: HeadCounters,
) -> TestResult<ProjectedBatch> {
    Ok(try_project(plan, writes, index, head)??)
}

fn tables(projected: &ProjectedBatch) -> Vec<TableId> {
    let mutations = projected.batch.mutations().iter();
    mutations.map(RecordMutation::table).collect()
}

/// A checkpoint in place of the first `count` events of the log.
fn checkpoint(count: u64) -> TestResult<AdminAuditCheckpoint> {
    let key = audit_signing_key();
    let last = audit_event(AdminAuditPhase::Observed, "MOTD")?;
    let tbs = AdminAuditCheckpointTbs {
        relay: RelayIdentity {
            network_id: NetworkId::from_bytes([1; 32]),
            server_id: ServerId::from_bytes([2; 16]),
        },
        audit_key_fingerprint: key.public_key().fingerprint(),
        checkpoint_sequence: 0,
        created_at: 100,
        deleted_first_sequence: 0,
        deleted_last_sequence: count.saturating_sub(1),
        deleted_count: count,
        deleted_last_event_hash: last.hash(),
        next_retained_sequence: count,
        previous_checkpoint_hash: [0; 32],
    };
    Ok(AdminAuditCheckpoint::sign(tbs, &key)?)
}

#[test]
fn an_audit_event_alone_does_not_advance_the_state() -> TestResult {
    let current = HeadCounters {
        state_generation: 9,
        storage_commit_sequence: 4,
        ..head(0, 0)
    };
    let projected = project_admin_event(
        transaction(25),
        &audit_event(AdminAuditPhase::Observed, "MOTD")?,
        None,
        &DurableIndex::default(),
        &keys()?,
        current,
        ceilings(),
    )?;
    assert_eq!(projected.batch.expected_state_generation(), 9);
    assert_eq!(projected.batch.resulting_state_generation(), 9);
    assert_eq!(tables(&projected), [TableId::Audit]);
    let event = projected.batch.mutations().first().ok_or("no event")?;
    assert_eq!(event.key().as_bytes(), 0_u64.to_be_bytes());
    assert!(projected.updates.is_empty());
    Ok(())
}

#[test]
fn a_change_and_its_audit_event_are_one_batch() -> TestResult {
    let plan = account_plan()?;
    let Some(DurableWrite::PutAccount(account)) = plan.durable_writes().first() else {
        return Err("no account".into());
    };
    let mut account = account.clone();
    account.admin_suspension_expires_at = Some(UtcSecond::from_unix_seconds(100));
    let event = audit_event(AdminAuditPhase::CommittedMutation, "ACCOUNT SUSPEND")?;
    let projected = project_admin_event(
        transaction(26),
        &event,
        Some((&AdminMutationAfterImage::Account(account), &[])),
        &DurableIndex::default(),
        &keys()?,
        head(0, 0),
        ceilings(),
    )?;
    assert_eq!(projected.batch.resulting_state_generation(), 1);
    assert_eq!(tables(&projected), [TableId::Account, TableId::Audit]);
    Ok(())
}

#[test]
fn a_checkpoint_replaces_at_most_one_batch_of_events() -> TestResult {
    let too_many = u64::try_from(MAX_AUDIT_RETENTION_EVENTS)? + 1;
    let projected = project_admin_audit_retention(
        transaction(32),
        &checkpoint(too_many)?,
        &DurableIndex::default(),
        &keys()?,
        head(100_000, 100_000),
        ceilings(),
    );
    assert_eq!(projected.err(), Some(RuntimeError::LimitExceeded));
    Ok(())
}

/// Otherwise the log would never become shorter.
#[test]
fn the_longest_events_fit_into_the_batch_of_a_full_checkpoint() -> TestResult {
    let longest = audit_event(
        AdminAuditPhase::Observed,
        &"x".repeat(MAX_ADMIN_COMMAND_BYTES),
    )?;
    let (_, value) = audit_event_row(&AuditEvent::Admin(longest))?;
    let row = stored(value.encode()?.len())?;
    let count = u64::try_from(MAX_AUDIT_RETENTION_EVENTS)?;
    let mut index = DurableIndex::default();
    for sequence in 0..count {
        index.record_known(TableId::Audit, audit_key(sequence)?, row);
    }
    let bytes = 1_000_000_000;
    let projected = project_admin_audit_retention(
        transaction(32),
        &checkpoint(count)?,
        &index,
        &keys()?,
        head(bytes, bytes),
        AccountingCeilings {
            database_max_bytes: bytes,
            backup_max_bytes: bytes,
        },
    )?;
    assert_eq!(
        projected.batch.mutations().len(),
        MAX_AUDIT_RETENTION_EVENTS + 1
    );
    Ok(())
}

#[test]
fn a_checkpoint_and_the_events_it_replaces_are_one_batch() -> TestResult {
    let mut index = DurableIndex::default();
    index.record_known(TableId::Audit, audit_key(0)?, stored(0)?);
    let projected = project_admin_audit_retention(
        transaction(32),
        &checkpoint(1)?,
        &index,
        &keys()?,
        head(100_000, 100_000),
        ceilings(),
    )?;
    assert_eq!(projected.batch.resulting_state_generation(), 0);
    assert_eq!(
        tables(&projected),
        [TableId::Audit, TableId::AuditCheckpoint]
    );
    let deletions = projected.batch.mutations().iter();
    assert_eq!(
        deletions
            .map(RecordMutation::is_deletion)
            .collect::<Vec<_>>(),
        [true, false]
    );
    Ok(())
}

#[test]
fn an_account_counts_what_its_row_held_before() -> TestResult {
    let plan = account_plan()?;
    let current = head(10_000, 20_000);
    let fresh = project(&plan, &[], &DurableIndex::default(), current)?;
    assert_eq!(fresh.batch.expected_state_generation(), 0);
    assert_eq!(fresh.batch.resulting_state_generation(), 1);
    assert_eq!(tables(&fresh), [TableId::Account]);

    let key = KeyDeriver::account_key(account_id(1))?;
    let before = stored(10)?;
    let mut index = DurableIndex::default();
    index.record_known(TableId::Account, key.clone(), before);
    let replacement = project(&plan, &[], &index, current)?;
    let charge = logical_record_charge(
        key.as_bytes().len(),
        usize::try_from(before.sealed_record_bytes())?,
    )?;
    // The integrity manifest names the row that is replaced by its 32-byte ID. In a backup every
    // row also has a length of 8 bytes.
    assert_eq!(
        fresh.batch.resulting_logical_database_bytes() + 32,
        replacement.batch.resulting_logical_database_bytes() + charge
    );
    assert_eq!(
        fresh.batch.resulting_backup_stream_bytes() + 32,
        replacement.batch.resulting_backup_stream_bytes() + charge + 8
    );
    Ok(())
}

#[test]
fn a_session_and_its_end_use_the_same_row() -> TestResult {
    let (mut state, opened, session_id, user_id) = session_plan()?;
    let key = KeyDeriver::session_key(session_id)?;
    let projected = project(&opened, &[], &DurableIndex::default(), head(0, 0))?;
    assert_eq!(tables(&projected), [TableId::Session]);
    let row = projected.batch.mutations().first().ok_or("no row")?;
    assert!(row.key() == &key);

    agenc_relay_testkit::apply_plan(&mut state, opened)?;
    let disconnected = state.plan_session_disconnected(user_id)?;
    let mut index = DurableIndex::default();
    index.record_known(TableId::Session, key.clone(), stored(0)?);
    let current = HeadCounters {
        state_generation: 1,
        storage_commit_sequence: 1,
        ..head(10_000, 10_000)
    };
    let projected = project(&disconnected, &[], &index, current)?;
    assert_eq!(tables(&projected), [TableId::Session]);
    let row = projected.batch.mutations().first().ok_or("no row")?;
    assert!(row.key() == &key);
    Ok(())
}

/// A used invitation, as the plan with this revision stores it.
fn spent_invitation(revision: u64) -> TestResult<RecordWrite> {
    let value = PersistentRecordValue::new(
        TableId::SpentInvite,
        LIVE_RECORD_KIND,
        revision,
        0,
        Some(30),
        Vec::new(),
        Vec::new(),
    )?;
    Ok(RecordWrite::put(
        TableId::SpentInvite,
        StoredKey::new(vec![6; 16])?,
        value.encode()?,
    )?)
}

#[test]
fn an_encoded_row_advances_the_state_with_its_plan() -> TestResult {
    let plan = DomainState::new().plan_account_service_checkpoint()?;
    assert!(plan.durable_writes().is_empty());
    let write = spent_invitation(plan.resulting_revision().get())?;
    let projected = project(&plan, &[write], &DurableIndex::default(), head(0, 0))?;
    assert_eq!(projected.batch.resulting_state_generation(), 1);
    assert_eq!(tables(&projected), [TableId::SpentInvite]);
    Ok(())
}

#[test]
fn an_encoded_row_of_another_revision_is_refused() -> TestResult {
    let plan = DomainState::new().plan_account_service_checkpoint()?;
    let stale = spent_invitation(plan.resulting_revision().get() + 1)?;
    let projected = try_project(&plan, &[stale], &DurableIndex::default(), head(0, 0))?;
    assert_eq!(projected.err(), Some(STALE));
    Ok(())
}

/// These rows carry no revision: a list of devices is what the account signed, and the login index
/// has formats of its own.
#[test]
fn rows_with_a_format_of_their_own_are_stored_as_they_are() -> TestResult {
    let login_key = LoginIndexKey::from_bytes([13; 32]);
    let state = LoginIndexKeyState::stable(1, login_key.key_id(NetworkId::from_bytes([12; 32])))?;
    let writes = [
        RecordWrite::put(
            TableId::Roster,
            KeyDeriver::account_key(account_id(1))?,
            b"what the account signed".to_vec(),
        )?,
        RecordWrite::put(
            TableId::LoginIndexKeyState,
            StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            state.encode()?,
        )?,
    ];
    let plan = DomainState::new().plan_account_service_checkpoint()?;
    let projected = project(&plan, &writes, &DurableIndex::default(), head(0, 0))?;
    assert_eq!(
        tables(&projected),
        [TableId::LoginIndexKeyState, TableId::Roster]
    );
    Ok(())
}

#[test]
fn only_some_tables_take_encoded_rows() -> TestResult {
    let put = |table: TableId, key: &[u8]| -> TestResult<_> {
        Ok(RecordWrite::put(table, StoredKey::new(key.to_vec())?, vec![0; 8]).err())
    };
    let refused = Some(RuntimeError::InvalidValue);
    assert_eq!(put(TableId::Channel, &[8; 16])?, refused);
    assert_eq!(put(TableId::StateMeta, STATE_META_STORED_KEY)?, refused);
    assert_eq!(put(TableId::ConversationState, &[8; 32])?, refused);
    assert_eq!(
        RecordWrite::delete(TableId::Audit, StoredKey::new(vec![1])?).err(),
        refused
    );
    Ok(())
}

#[test]
fn only_a_row_that_is_there_can_be_deleted() -> TestResult {
    let keys = keys()?;
    let row = StoredKey::new(vec![1])?;
    let empty = DurableIndex::default();
    let mut missing = Projection::new(&empty, &keys);
    assert_eq!(
        missing.delete(TableId::NicknameReservation, row.clone()),
        Err(STALE)
    );

    let mut known = DurableIndex::default();
    known.record_known(TableId::NicknameReservation, row.clone(), stored(0)?);
    let mut present = Projection::new(&known, &keys);
    present.delete(TableId::NicknameReservation, row)?;
    let deletion = present.mutations.first().ok_or("no deletion")?;
    assert!(deletion.is_deletion());
    assert_eq!(present.mutations.len(), 1);
    Ok(())
}

#[test]
fn a_deleted_account_and_an_ended_channel_lose_all_their_rows() -> TestResult {
    let keys = keys()?;
    let (account, nickname) = (account_id(1), Nickname::parse("Alice")?);
    let channel = ChannelInstanceId::from_bytes([11; 16]);
    let name = ChannelName::parse("#ended")?;
    let nickname_key = keys.nickname_key(&nickname)?;
    let mut index = DurableIndex::default();
    index.record_nickname(
        account,
        nickname.canonical().to_owned(),
        nickname_key.clone(),
    );
    let rows = [
        (TableId::Account, KeyDeriver::account_key(account)?),
        (TableId::NicknameReservation, nickname_key),
        (TableId::Channel, KeyDeriver::channel_key(channel)?),
        (TableId::ChannelName, keys.channel_name_key(&name)?),
    ];
    for (table, key) in &rows {
        index.record_known(*table, key.clone(), stored(10)?);
    }
    let mut projection = Projection::new(&index, &keys);
    projection.delete_account(account)?;
    projection.delete_channel(channel, &name)?;
    assert_eq!(projection.mutations.len(), rows.len());
    for ((table, key), change) in rows.iter().zip(&projection.mutations) {
        assert!(change.is_deletion(), "{table:?}");
        assert!(change.table() == *table && change.key() == key, "{table:?}");
    }
    Ok(())
}

#[test]
fn the_index_follows_what_storage_reports() -> TestResult {
    let (kept, gone) = (StoredKey::new(vec![8])?, StoredKey::new(vec![9])?);
    let name = StoredKey::new(vec![10])?;
    let channel_id = ChannelInstanceId::from_bytes([11; 16]);
    let mut index = DurableIndex::default();
    index.record_known(TableId::Account, gone.clone(), stored(0)?);
    let owned = |canonical: &str| IndexUpdate::NicknameOwned {
        account_id: account_id(1),
        canonical: canonical.to_owned(),
        key: name.clone(),
    };
    index.commit(
        vec![
            CommittedRecord {
                table: TableId::Account,
                key: kept.clone(),
                record: Some(stored(10)?),
            },
            CommittedRecord {
                table: TableId::Account,
                key: gone.clone(),
                record: None,
            },
        ],
        vec![
            owned("alice"),
            owned("bob"),
            IndexUpdate::ChannelNamed {
                channel_id,
                key: name.clone(),
            },
        ],
    );
    assert_eq!(index.existing(TableId::Account, &kept), Some(stored(10)?));
    assert!(!index.holds(TableId::Account, &gone));
    assert!(!index.holds(TableId::Session, &kept));
    assert_eq!(index.len(), 1);
    assert_eq!(index.rows_of(TableId::Account), 1);
    assert_eq!(index.rows_of(TableId::Session), 0);
    assert_eq!(index.nickname_rows(account_id(1)).len(), 2);
    assert!(index.channel_name_row(channel_id) == Some(&name));

    let released = |canonical: &str| IndexUpdate::NicknameReleased {
        account_id: account_id(1),
        canonical: canonical.to_owned(),
    };
    index.commit(
        Vec::new(),
        vec![
            released("alice"),
            released("nobody"),
            IndexUpdate::ChannelUnnamed { channel_id },
        ],
    );
    let left = index.nickname_rows(account_id(1));
    assert_eq!(left.keys().collect::<Vec<_>>(), ["bob"]);
    assert!(index.channel_name_row(channel_id).is_none());
    index.commit(Vec::new(), vec![released("bob")]);
    assert!(index.nicknames.is_empty());
    Ok(())
}

#[test]
fn the_state_generation_does_not_wrap() -> TestResult {
    let last = HeadCounters {
        state_generation: u64::MAX,
        ..head(0, 0)
    };
    let plan = account_plan()?;
    let projected = try_project(&plan, &[], &DurableIndex::default(), last)?;
    let overflow = RuntimeError::Storage(StorageError::Overflow);
    assert_eq!(projected.err(), Some(overflow));
    Ok(())
}

#[test]
fn keys_have_fixed_shapes_and_a_generation() -> TestResult {
    assert!(matches!(
        KeyDeriver::new(StorageMasterKey::from_bytes([1; 32]), binding(), 0),
        Err(RuntimeError::InvalidValue)
    ));
    let length = |key: StoredKey| key.as_bytes().len();
    assert_eq!(length(KeyDeriver::account_key(account_id(1))?), 24);
    let channel_id = ChannelInstanceId::from_bytes([2; 16]);
    assert_eq!(length(KeyDeriver::channel_key(channel_id)?), 16);
    Ok(())
}

#[test]
fn a_session_row_carries_the_revision_of_its_plan() -> TestResult {
    let (_, plan, _, _) = session_plan()?;
    let Some(DurableWrite::PutSession(session)) = plan.durable_writes().first() else {
        return Err("no session".into());
    };
    let (keys, index) = (keys()?, DurableIndex::default());
    let mut projection = Projection::new(&index, &keys);
    assert_eq!(projection.put_session(session, 999), Err(STALE));
    let revision = plan.resulting_revision().get();
    assert_eq!(projection.put_session(session, revision), Ok(()));
    Ok(())
}
