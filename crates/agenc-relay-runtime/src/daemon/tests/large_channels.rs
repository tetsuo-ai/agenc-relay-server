//! A start ends sessions although their channels are larger than a batch.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    ChannelModes, ChannelNameValue, DisplayNameValue, DurableChannel, DurableListEntry,
    DurableMembership, DurableSession, HistoryPolicy, MAX_MASK_ENTRIES_PER_LIST, NicknameValue,
    PersistencePolicy, Principal, Role, Visibility,
};
use agenc_relay_storage::{
    ChannelNameRecordBody, ChannelRecordBody, LIVE_RECORD_KIND, PersistentRecordValue,
    RecordMutation, RecordReference, SessionRecordBody, StorageMutationBatch, StorageMutationHead,
    StoredKey, TableId,
};
use agenc_relay_testkit::{bytes, deterministic_cloak};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, EntryId, Generation, Revision, SessionId, UserId, UtcSecond,
};

use super::relay::{Start, commit, run};
use super::*;
use crate::daemon::recovery::{LiveStorage, accounting_ceilings, startup_transaction_id};
use crate::state_core::durable::KeyDeriver;

const CHANNELS: u8 = 200;
const GUESTS: [u8; 2] = [1, 2];
const HALF_A_BATCH: u64 = 8_388_608;
const LONG_AGO: UtcSecond = UtcSecond::from_unix_seconds(1);

/// A list with as many entries as it may have, each as long as it may be.
fn full_list(setter: Principal) -> Vec<DurableListEntry> {
    let numbers = (1..).take(MAX_MASK_ENTRIES_PER_LIST);
    let entry = |number: u128| DurableListEntry {
        entry_id: EntryId::from_bytes(number.to_be_bytes()),
        mask: format!("$n:{number:0>96}"),
        setter,
        created_at: LONG_AGO,
    };
    numbers.map(entry).collect()
}

/// A channel that stays when the guests leave.
fn large_channel(number: u8, owner: AccountId, revision: Revision) -> TestResult<DurableChannel> {
    let list = full_list(Principal::Account(owner));
    let member = |guest| DurableMembership {
        user_id: UserId::from_bytes(bytes(guest)),
        account_id: None,
        session_role: Role::Member,
        effective_role: Role::Member,
        membership_revision: revision,
        joined_at: LONG_AGO,
    };
    Ok(DurableChannel {
        channel_id: ChannelInstanceId::from_bytes(bytes(number)),
        name: ChannelNameValue::parse(&format!("#large{number}"))?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(owner),
        created_at: LONG_AGO,
        revision,
        modes: ChannelModes::default(),
        key_verifier: None,
        member_limit: None,
        topic: None,
        memberships: GUESTS.map(member).into(),
        role_grants: vec![(owner, Role::Owner)],
        bans: list.clone(),
        exceptions: list.clone(),
        invite_exceptions: list,
        invites: Vec::new(),
        history: HistoryPolicy::Off,
        admin_quarantined: false,
    })
}

/// The rows of the channels and of the guests, who are in all of them.
fn large_rows(
    config: &Config,
    storage: &LiveStorage,
    owner: AccountId,
) -> TestResult<Vec<RecordMutation>> {
    let revision = storage.reconstruction.domain.revision().checked_add(1)?;
    let row = |table, key: StoredKey, references, body| -> TestResult<RecordMutation> {
        let kind = LIVE_RECORD_KIND;
        let number = revision.get();
        let value = PersistentRecordValue::new(table, kind, number, 0, None, references, body)?;
        Ok(RecordMutation::put(table, key, 1, None, value.encode()?)?)
    };
    let mut rows = Vec::new();
    let mut channels = Vec::new();
    let mut references = Vec::new();
    for number in 1..=CHANNELS {
        let channel = large_channel(number, owner, revision)?;
        let id = channel.channel_id;
        let key = KeyDeriver::channel_key(id)?;
        let reference = RecordReference::new(TableId::Channel, key.clone())?;
        let body = ChannelRecordBody::encode(&channel)?;
        rows.push(row(TableId::Channel, key, Vec::new(), body)?);
        let key = storage.keys.channel_name_key(&channel.name)?;
        let body = ChannelNameRecordBody::encode(id, &channel.name)?;
        rows.push(row(
            TableId::ChannelName,
            key,
            vec![reference.clone()],
            body,
        )?);
        channels.push(id);
        references.push(reference);
    }
    for guest in GUESTS {
        let nickname = format!("guest{guest}");
        let session = DurableSession {
            session_id: SessionId::from_bytes(bytes(guest)),
            user_id: UserId::from_bytes(bytes(guest)),
            home_server_id: config.server.server_id,
            account_id: None,
            device: None,
            account_session_generation: Generation::new(0),
            nickname: NicknameValue::parse(&nickname)?,
            display_name: DisplayNameValue::prepare(&nickname)?,
            public_cloak: deterministic_cloak(guest)?,
            away: None,
            joined_channels: channels.clone(),
            created_at_utc: LONG_AGO,
            revision,
        };
        let key = KeyDeriver::session_key(session.session_id)?;
        let body = SessionRecordBody::encode(&session)?;
        rows.push(row(TableId::Session, key, references.clone(), body)?);
    }
    Ok(rows)
}

#[tokio::test]
async fn a_start_ends_sessions_whose_channels_are_larger_than_a_batch() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let owner = run(&config, async |relay| relay.create_account("ada").await).await?;

    let storage = Start::new(&config)?.open_storage()?;
    let head = storage.reconstruction.head;
    let batch = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: startup_transaction_id()?,
            expected_storage_commit_sequence: head.storage_commit_sequence,
            expected_state_generation: head.state_generation,
            advances_state: true,
        },
        head.accounting(accounting_ceilings(&config)),
        large_rows(&config, &storage, owner)?,
        Vec::new(),
    )?;
    // The end of a session writes all these rows again, and a batch counts both versions.
    assert!(batch.resulting_logical_database_bytes() > HALF_A_BATCH);
    commit(&storage, batch)?;
    storage.owner.shutdown()?;

    run(&config, async |relay| {
        for guest in GUESTS {
            relay.enter(&format!("guest{guest}")).await?;
        }
        Ok(())
    })
    .await
}
