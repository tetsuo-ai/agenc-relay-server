//! The state owner that a start builds from the configuration and the storage.
#![forbid(unsafe_code)]

use std::fs;
use std::time::{Duration, Instant};

use agenc_relay_admin::AdminAuditPhase;
use agenc_relay_config::{LimitKey, RateKey, RateSpec};
use agenc_relay_domain::MessageKind;
use agenc_relay_domain::federation::SourceView;
use agenc_relay_storage::federation_records::{
    DeliveryCursorRecord, FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_storage::history_records::{
    HISTORY_CONTROL_KIND, HISTORY_MESSAGE_KIND, HistoryControlRecord, HistoryMessageRecord,
    history_control_key, history_message_key,
};
use agenc_relay_storage::{
    BulkWrite, MIN_SEALED_RECORD_BYTES, PersistentRecordValue, StorageError, StoredKey, TableId,
    logical_record_charge,
};
use agenc_relay_types::{
    ChannelInstanceId, ChannelName, MessageId, Nickname, UserId, WallClock as _,
};
use tokio::sync::{mpsc, oneshot};

use super::links::edge_config;
use super::relay::{Row, Start, peer, run, run_built, store, store_bulk_row};
use super::*;
use crate::RuntimeError;
use crate::cancel::CancellationToken;
use crate::clock::SystemWallClock;
use crate::daemon::ReconstructionSurface;
use crate::daemon::live::LiveState;
use crate::daemon::owners::StateOwner;
use crate::daemon::shutdown::join_bridges;
use crate::federation::edge::{EdgeRestoreCause, EdgeRestoreStep};
use crate::observe::health::{Liveness, ReadinessGate, ReadinessStage};
use crate::offline::{check_relay, describe_daemon_error};
use crate::state_core::durable::RecordWrite;
use crate::state_core::inbox::{connection_close_channel, lifecycle_channel};
use crate::state_core::{IndeterminateCause, StateCoreExit};
use crate::sync::Arc;
use crate::test_support::audit::{audit_event_of, signed_command};

/// Builds the state owner of a relay, but does not let it run.
fn build(config: &Config) -> TestResult<LiveState> {
    let start = Start::new(config)?;
    let (live, _admin) = start.build(start.open_storage()?)??;
    Ok(live)
}

#[tokio::test]
async fn an_operator_hears_of_damaged_rows_at_the_start() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let table = TableId::ConversationState;
    let row = BulkWrite::put(table, StoredKey::new(vec![0; 33])?, b"damaged".to_vec())?;
    store_bulk_row(&config, row)?;
    let start = Start::new(&config)?;
    let (live, _admin) = start.build(start.open_storage()?)??;
    end(live).await?;
    let log = start.log().await;
    let event = |line: &&String| line.contains("event=conversation_rows_damaged severity=error");
    assert_eq!(log.iter().filter(event).count(), 1, "{log:?}");
    Ok(())
}

/// Whether the change is stored only shows when the relay starts again.
#[tokio::test]
async fn an_operator_hears_that_the_last_change_may_not_be_stored() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let lost = StateCoreExit::Indeterminate(IndeterminateCause::CompletionChannelClosed);
    for (exit, events) in [(lost, 1), (StateCoreExit::Cancelled, 0)] {
        let start = Start::new(&config)?;
        let (mut live, _admin) = start.build(start.open_storage()?)??;
        let stop = CancellationToken::root();
        if exit == lost {
            // The storage has gone without a word.
            live.completions.storage = mpsc::channel(1).1;
        } else {
            stop.cancel();
        }
        let (_inbox, inbox) = mpsc::channel(1);
        let (_closes, connection_closes) = connection_close_channel();
        let (_lifecycle, lifecycle) = lifecycle_channel();
        let readiness = Arc::new(ReadinessGate::new());
        readiness.mark(ReadinessStage::Federation);
        let owner = StateOwner {
            state: live.state,
            inbox,
            connection_closes,
            lifecycle,
            completions: live.completions,
            readiness: Arc::clone(&readiness),
            liveness: Arc::new(Liveness::new()),
            observer: Arc::clone(&start.observer),
        };
        let (exited, reason) = oneshot::channel();
        let ended = Box::pin(owner.run(stop, oneshot::channel().0, exited)).await;
        assert_eq!(ended.is_ok(), exit == StateCoreExit::Cancelled);
        assert_eq!(reason.await?, exit);
        assert!(!readiness.ready(), "nobody answers the clients any more");
        live.owner.shutdown()?;
        let log = start.log().await;
        let event = |line: &&String| line.starts_with("event=storage_indeterminate ");
        assert_eq!(log.iter().filter(event).count(), events, "{log:?}");
    }
    Ok(())
}

/// A row whose seal is broken costs only itself, but a start needs every page of this table.
#[test]
fn a_check_and_a_start_find_a_lost_page_of_the_state_of_conversations() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let key = [0xa5; 33];
    let table = TableId::ConversationState;
    let row = BulkWrite::put(table, StoredKey::new(key.to_vec())?, b"a row".to_vec())?;
    store_bulk_row(&config, row)?;
    check_relay(relay.config_file())?;

    let path = config.storage.state_dir.join("database.redb");
    let mut file = fs::read(&path)?;
    let holds_the_row = |page: &&mut [u8]| page.windows(key.len()).any(|bytes| bytes == key);
    for page in file.chunks_mut(4_096).filter(holds_the_row) {
        page.fill(0xff);
    }
    fs::write(&path, file)?;
    let refused = check_relay(relay.config_file()).err().ok_or("accepted")?;
    assert!(
        refused.to_string().ends_with(": it is damaged"),
        "{refused}"
    );
    let refused = Start::new(&config)?.open_storage().err();
    let refused = describe_daemon_error(relay.config_file(), &refused.ok_or("started")?);
    assert!(refused.ends_with(": it is damaged"), "{refused}");
    Ok(())
}

/// Ends a state owner that never ran.
async fn end(live: LiveState) -> TestResult {
    let (storage, crypto) = live.state.into_bridges();
    join_bridges(storage, crypto).await;
    Ok(live.owner.shutdown()?)
}

/// Writes messages of one channel, and the row of the channel itself, which counts them.
fn store_messages(config: &Config, count: u64) -> TestResult {
    let channel_id = ChannelInstanceId::from_bytes([1; 16]);
    let start = Start::new(config)?;
    let storage = start.open_storage()?;
    let domain = &storage.reconstruction.domain;
    let plan = domain.plan_account_service_checkpoint()?;
    let table = TableId::History;
    let row = |kind, expiry, body| {
        let revision = plan.resulting_revision().get();
        let references = Vec::new();
        PersistentRecordValue::new(table, kind, revision, 0, expiry, references, body)?.encode()
    };
    let mut control = HistoryControlRecord::empty(channel_id, 1)?;
    control.high_water_sequence = count;
    control.retained_message_count = count;
    let mut rows = Vec::new();
    let mut message = HistoryMessageRecord {
        channel_id,
        channel_sequence: 0,
        message_id: MessageId::from_bytes([2; 16]),
        received_unix_milliseconds: 1,
        expires_unix_milliseconds: 3_600_001,
        retention_seconds: 3_600,
        channel_name: ChannelName::parse("#history")?,
        sender: SourceView {
            user_id: UserId::from_bytes([3; 16]),
            nickname: Nickname::parse("sender")?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(4)?,
            account_label: None,
        },
        kind: MessageKind::Privmsg,
        tags: Vec::new(),
        body: "message".into(),
    };
    for number in 1..=count {
        message.channel_sequence = number;
        let key = history_message_key(channel_id, number)?;
        let stored = row(HISTORY_MESSAGE_KIND, Some(3_601), message.encode()?)?;
        // All messages have the same length.
        let sealed_bytes = stored.len() + MIN_SEALED_RECORD_BYTES;
        let bytes = logical_record_charge(key.as_bytes().len(), sealed_bytes)?;
        control.retained_logical_bytes = count * bytes;
        rows.push(RecordWrite::put(table, key, stored)?);
    }
    let key = history_control_key(channel_id)?;
    let control = row(HISTORY_CONTROL_KIND, None, control.encode()?)?;
    rows.push(RecordWrite::put(table, key, control)?);
    store(&storage, config, &plan, &rows)?;
    Ok(storage.owner.shutdown()?)
}

/// A relay that had more memory once may keep more messages than it can hold now.
#[test]
fn what_the_channels_keep_has_to_fit_into_the_memory() -> TestResult {
    let keeping = |count| -> TestResult<(Relay, Config)> {
        let relay = Relay::new()?;
        relay.edit("crypto_worker_threads = 4", "crypto_worker_threads = 1")?;
        relay.edit(
            "memory_budget_bytes = 6442450944",
            "memory_budget_bytes = 536870912",
        )?;
        let config = relay.config()?;
        store_messages(&config, count)?;
        Ok((relay, config))
    };
    // The index may take an eighth of the pool of 72 MiB, and each message takes 512 bytes.
    let most = 18_432;
    let (relay, _) = keeping(most)?;
    check_relay(relay.config_file())?;
    let (relay, config) = keeping(most + 1)?;
    let refused = check_relay(relay.config_file()).err().ok_or("accepted")?;
    assert!(
        refused.to_string().contains("server.memory_budget_bytes"),
        "{refused}"
    );
    let refused = refusal_to_build(&config)?;
    assert!(matches!(refused, DaemonError::HistoryMemory), "{refused}");
    Ok(())
}

/// Why no state owner can be built. The storage is closed then, and can be opened again.
fn refusal_to_build(config: &Config) -> TestResult<DaemonError> {
    let start = Start::new(config)?;
    let refused = start.build(start.open_storage()?)?.err();
    start.open_storage()?.owner.shutdown()?;
    refused.ok_or_else(|| "the state owner was built".into())
}

#[tokio::test]
async fn people_meet_the_relay_that_was_configured() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    let file = |name, text: &str| relay.secret_file(name, text.as_bytes()).map(Some);
    config.privacy.motd_file = file("motd.txt", "Be kind.\n")?;
    config.privacy.public_info_file = file("info.txt", "Run by volunteers.\n")?;
    config.privacy.secret_lookup_floor_milliseconds = 500;
    config.limits.values = config.limits.values.with(LimitKey::ChannelsPerSession, 1);
    let rare = RateSpec::new(1, 3_600, 1);
    config.limits.rates = config.limits.rates.with(RateKey::ExpensiveQuery, rare);
    let name = config.server.name.as_str();
    run(&config, async |relay| {
        let mut alice = relay.enter("alice").await?;
        alice.hear("Be kind.").await?;
        alice.say("INFO").await?;
        alice.hear("Run by volunteers.").await?;
        alice.say("JOIN #first").await?;
        alice.say("JOIN #second").await?;
        let refusal = format!(":{name} 405 alice #second ");
        alice.hear(&refusal).await?;
        let asked = Instant::now();
        alice.say("TOPIC #unknown").await?;
        alice.hear(" #unknown ").await?;
        // The relay counts whole milliseconds, so the first one may be shorter.
        assert!(asked.elapsed() >= Duration::from_millis(499));
        alice.say("LIST").await?;
        alice.say("LIST").await?;
        alice.hear(" 263 alice LIST ").await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_relay_with_a_full_database_refuses_newcomers_and_goes_on() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let start = Start::new(&config)?;
    let mut built = start.build(start.open_storage()?)??;
    built.0.state.fill_fixture_database();
    let visit = run_built(&config, built, async |relay| {
        for nickname in ["alice", "bob"] {
            let mut guest = relay.connect().await?;
            guest.say(&format!("NICK {nickname}")).await?;
            guest.say("USER guest 0 * :A guest").await?;
            let busy = format!(" 263 {nickname} USER :Server is busy");
            guest.hear(&busy).await?;
            guest.hear(" ERROR :Registration rejected").await?;
        }
        Ok(())
    });
    Box::pin(visit).await
}

/// The relay looks for it when it has to know how the last command of the operator ended.
#[tokio::test]
async fn a_backup_of_an_operator_is_made_and_found_in_the_configured_directory() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let start = Start::new(&config)?;
    let (live, admin) = start.build(start.open_storage()?)??;
    let now = SystemWallClock.utc_now()?.get();
    let command = signed_command("BACKUP")?;
    let intent = audit_event_of(AdminAuditPhase::Intent, &command, now)?;
    assert!(!admin.backups.is_there(&intent).await?);
    let name = admin.backups.create(&intent, [1; 16]).await?;
    assert!(config.storage.backup_dir.join(name).is_file());
    assert!(admin.backups.is_there(&intent).await?);
    end(live).await
}

#[tokio::test]
async fn only_the_coordinator_of_a_federation_reports_every_change() -> TestResult {
    let relay = Relay::new()?;
    let alone = relay.config()?;
    let mut coordinator = alone.clone();
    coordinator.federation.enabled = true;
    coordinator.federation.peers = vec![peer(1)?];
    for (config, reports) in [
        (alone, false),
        (coordinator, true),
        (edge_config(&relay)?, false),
    ] {
        let live = build(&config)?;
        assert_eq!(live.state.context().federation().is_some(), reports);
        end(live).await?;
    }
    Ok(())
}

#[test]
fn a_coordinator_needs_every_key_of_the_accounts() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    config.accounts.opaque_fake_credential_key_file = None;
    let refused = refusal_to_build(&config)?.to_string();
    assert!(refused.contains("accounts.opaque_fake_credential_key_file"));
    config.accounts.account_service_private_key_file = None;
    let refused = refusal_to_build(&config)?.to_string();
    assert!(refused.contains("accounts.account_service_private_key_file"));
    config.accounts.opaque_server_setup_file = None;
    let refused = refusal_to_build(&config)?.to_string();
    assert!(refused.contains("accounts.opaque_server_setup_file"));
    Ok(())
}

#[tokio::test]
async fn an_edge_needs_no_key_of_the_accounts() -> TestResult {
    let relay = Relay::new()?;
    let mut config = edge_config(&relay)?;
    config.accounts.opaque_fake_credential_key_file = None;
    config.accounts.account_service_private_key_file = None;
    config.accounts.opaque_server_setup_file = None;
    end(build(&config)?).await
}

#[tokio::test]
async fn an_edge_refuses_the_history_of_a_former_coordinator() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    config.privacy.history_enabled = true;
    run(&config, async |relay| {
        relay.create_account("alice").await?;
        let mut alice = relay.enter_as("alice").await?;
        alice.say("JOIN #room").await?;
        alice.say("CHANCTL REGISTER #room").await?;
        alice.hear(" NOTE CHANCTL UPDATED #room ").await?;
        alice.say("CHANCTL HISTORY #room ON").await?;
        alice.hear(" NOTE CHANCTL UPDATED #room ").await?;
        Ok(())
    })
    .await?;
    end(build(&config)?).await?;

    let edge = edge_config(&relay)?;
    config.network.role = edge.network.role;
    config.federation = edge.federation;
    let refused = refusal_to_build(&config)?;
    assert!(
        matches!(
            refused,
            DaemonError::Reconstruction(
                ReconstructionSurface::History,
                RuntimeError::Storage(StorageError::StaleState)
            )
        ),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn an_edge_that_contradicts_itself_about_its_coordinator_is_refused() -> TestResult {
    let relay = Relay::new()?;
    let config = edge_config(&relay)?;
    let coordinator = &config.federation.peers[0];
    let record = FederationPeerRecord {
        server_incarnation: [1; 16],
        recovery_epoch: [2; 16],
        phase: PeerPhase::Suspended,
        projection_generation: 1,
        // The last delivery was number 3, so the next one is number 4.
        next_delivery_sequence: 3,
        cursor: Some(DeliveryCursorRecord {
            delivery_sequence: 3,
            event_id: [5; 16],
        }),
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: false,
        quarantined: false,
    };
    let row = Row {
        table: TableId::FederationPeer,
        key: peer_key(coordinator.server_id)?,
        kind: PEER_RECORD_KIND,
        body: record.encode()?,
    };
    row.store(&config)?;
    let refused = refusal_to_build(&config)?;
    assert!(
        matches!(
            refused,
            DaemonError::Reconstruction(
                ReconstructionSurface::EdgeFederation(
                    EdgeRestoreStep::ProjectionInstall,
                    EdgeRestoreCause::Unclassified
                ),
                RuntimeError::Storage(StorageError::StaleState)
            )
        ),
        "{refused:?}"
    );
    Ok(())
}
