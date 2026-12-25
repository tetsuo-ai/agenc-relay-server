//! Metadata must be usable by the selector before it enters the startup index.
#![forbid(unsafe_code)]

use super::*;

use crate::state_core::history::{CHANNEL_SHARE, INDEX_SHARE, MAX_MESSAGES, has_room};

use agenc_relay_domain::federation::SourceView;
use agenc_relay_domain::{ChannelNameValue, MessageKind, NicknameValue};
use agenc_relay_types::{ChannelInstanceId, MessageId, UserId};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn empty(budget: Arc<MemoryBudget>) -> HistoryState {
    HistoryState {
        enabled: true,
        coordinator: true,
        default: HistoryPolicy::OneHour,
        budget,
        maximum_messages: MAX_MESSAGES,
        message_count: 0,
        logical_bytes: 0,
        channels: BTreeMap::new(),
        queries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    }
}

fn message(
    channel_id: ChannelInstanceId,
    channel_sequence: u64,
    received_unix_milliseconds: u64,
) -> Result<HistoryMessageRecord, Box<dyn std::error::Error>> {
    Ok(HistoryMessageRecord {
        channel_id,
        channel_sequence,
        message_id: MessageId::from_bytes([2; 16]),
        received_unix_milliseconds,
        expires_unix_milliseconds: received_unix_milliseconds + 3_600_000,
        retention_seconds: 3_600,
        channel_name: ChannelNameValue::parse("#history")?,
        sender: SourceView {
            user_id: UserId::from_bytes([3; 16]),
            nickname: NicknameValue::parse("HistorySender")?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(4)?,
            account_label: None,
        },
        kind: MessageKind::Privmsg,
        tags: Vec::new(),
        body: "message".into(),
    })
}

#[test]
fn storage_valid_zero_timestamp_is_refused_before_index_insertion() -> TestResult {
    let budget = Arc::new(MemoryBudget::new(1_048_576));
    let mut history = empty(Arc::clone(&budget));
    let channel_id = ChannelInstanceId::from_bytes([1; 16]);
    history.insert_control(HistoryControlRecord::empty(channel_id, 1)?)?;
    let message = message(channel_id, 1, 0)?;
    assert!(message.validate().is_ok());
    assert!(history.insert_message(message, 100).is_err());
    assert!(
        history
            .channels
            .get(&channel_id)
            .ok_or("channel")?
            .rows
            .is_empty()
    );
    assert_eq!(history.message_count, 0);
    drop(history);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

/// The memory for one entry of a map. A node has room for eleven entries, and at least five are
/// there. An inner node has twelve pointers more.
fn entry_bytes<Key, Value>() -> usize {
    node_bytes::<Key, Value>().div_ceil(5)
}

fn node_bytes<Key, Value>() -> usize {
    11 * (size_of::<Key>() + size_of::<Value>()) + 14 * size_of::<usize>()
}

#[test]
fn the_index_takes_no_more_memory_than_it_is_charged() -> TestResult {
    let key_in_database = 2 * size_of::<usize>() + 24;
    let in_database = key_in_database + entry_bytes::<(TableId, StoredKey), ExistingRecord>();
    let message = in_database + entry_bytes::<u64, HistoryRow>();
    assert!(u64::try_from(message)? <= MESSAGE_CHARGE, "{message}");
    let channel = in_database
        + entry_bytes::<ChannelInstanceId, HistoryChannel>()
        + node_bytes::<u64, HistoryRow>();
    assert!(u64::try_from(channel)? <= CHANNEL_CHARGE, "{channel}");
    Ok(())
}

/// `check-config` counts the messages of a stopped relay, and a start puts them into the index.
#[test]
fn the_check_has_room_for_as_many_messages_as_a_start() -> TestResult {
    let pool = 2 * INDEX_SHARE * MESSAGE_CHARGE;
    for (pool, most) in [(pool, 2), (pool - 1, 1)] {
        let mut history = empty(Arc::new(MemoryBudget::new(1_048_576)));
        history.maximum_messages = maximum_messages(pool);
        let channel_id = ChannelInstanceId::from_bytes([1; 16]);
        history.insert_control(HistoryControlRecord::empty(channel_id, 1)?)?;
        for count in 1..=3 {
            let message = message(channel_id, count, 1)?;
            let fits = history.insert_message(message, 100).is_ok();
            assert_eq!(fits, count <= most, "{count} messages in {pool} bytes");
            assert_eq!(has_room(count, pool), fits);
        }
    }
    Ok(())
}

#[test]
fn the_messages_have_room_in_an_eighth_of_the_memory() {
    for (memory, messages) in [
        (1 << 30, 262_144),
        (1 << 40, 262_144),
        (1 << 29, 131_072),
        (4_096, 1),
        (4_095, 0),
    ] {
        assert_eq!(maximum_messages(memory), messages);
    }
}

#[test]
fn the_documents_name_the_limits_of_the_messages() {
    let one = MAX_MESSAGES / CHANNEL_SHARE;
    let guide = include_str!("../../../../../../../docs/operator-guide.md").replace(',', "");
    for row in [
        format!("| Channels with a history | {MAX_CHANNELS} |"),
        format!("| Messages in one channel | {one} |"),
        format!("| Messages in all of them | {MAX_MESSAGES} |"),
        format!(
            "one for each {} KiB of it",
            INDEX_SHARE * MESSAGE_CHARGE / 1_024
        ),
    ] {
        assert!(guide.contains(&row), "{row}");
    }
    let protocol = include_str!("../../../../../../../docs/client-protocol.md").replace(',', "");
    let sentence =
        format!("- A channel keeps up to {one} messages and all channels together {MAX_MESSAGES}.");
    assert!(protocol.contains(&sentence), "{sentence}");
}

#[test]
fn startup_control_cannot_name_a_future_authority_or_message_cut() -> TestResult {
    let mut control = HistoryControlRecord::empty(ChannelInstanceId::from_bytes([1; 16]), 3)?;
    assert!(validate_control_cut(&control, 2).is_err());
    assert!(validate_control_cut(&control, 3).is_ok());
    control.high_water_sequence = 4;
    assert!(validate_control_cut(&control, 3).is_err());
    assert!(validate_control_cut(&control, 4).is_ok());
    Ok(())
}

#[test]
fn coordinator_requires_live_history_controls_while_edges_keep_only_projection() -> TestResult {
    use agenc_relay_domain::{
        ChannelModes, DurableChannel, PersistencePolicy, Principal, Role, Visibility,
    };
    let mut domain = DomainState::new()?;
    let (owner, _) = agenc_relay_testkit::create_account(&mut domain, 1, 1)?;
    let channel_id = ChannelInstanceId::from_bytes([1; 16]);
    let channel = DurableChannel {
        channel_id,
        name: ChannelNameValue::parse("#history")?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(owner),
        created_at: agenc_relay_types::UtcSecond::from_unix_seconds(1),
        revision: domain.revision(),
        modes: ChannelModes::default(),
        key_verifier: None,
        member_limit: None,
        topic: None,
        memberships: Vec::new(),
        role_grants: vec![(owner, Role::Owner)],
        bans: Vec::new(),
        exceptions: Vec::new(),
        invite_exceptions: Vec::new(),
        invites: Vec::new(),
        history: HistoryPolicy::OneHour,
        admin_quarantined: false,
    };
    let domain = DomainState::restore(
        domain.revision(),
        domain.durable_accounts().collect(),
        Vec::new(),
        vec![channel],
        agenc_relay_types::MonotonicTick::from_ticks(0),
        agenc_relay_types::UtcSecond::from_unix_seconds(0),
    )?;
    let mut history = empty(Arc::new(MemoryBudget::new(1_048_576)));
    assert!(history.validate_loaded(&domain).is_err());
    history.coordinator = false;
    assert!(history.validate_loaded(&domain).is_ok());
    history.coordinator = true;
    history.insert_control(HistoryControlRecord::empty(
        channel_id,
        domain.revision().get(),
    )?)?;
    assert!(history.validate_loaded(&domain).is_ok());
    Ok(())
}
