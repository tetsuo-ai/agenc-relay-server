#![forbid(unsafe_code)]

//! Which copies an edge can start with, and what the operator reads if it cannot.

use super::*;
use agenc_relay_types::ChannelName;

use agenc_relay_domain::Role;
use agenc_relay_domain::federation::{
    MembershipRecord, ProjectionRecord, ReplicaError, SessionRecord,
};
use agenc_relay_federation_wire::CanonicalEncode;
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, PEER_RECORD_KIND, PROJECTION_ENTRY_KIND, PeerPhase,
    ProjectionEntryRecord, peer_key, projection_entry_key,
};
use agenc_relay_storage::{InitialStorageRecord, PersistentRecordValue, StorageError, TableId};

use crate::federation::edge::{EdgeRestoreCause, EdgeRestoreStep};

/// The row of the coordinator, whose copy of `generation` has this many entries.
fn peer_row(generation: u64, entries: u64) -> TestResult<InitialStorageRecord> {
    let record = FederationPeerRecord {
        server_incarnation: *HUB_INCARNATION.as_bytes(),
        recovery_epoch: *COORDINATOR_EPOCH.as_bytes(),
        phase: PeerPhase::Suspended,
        projection_generation: generation,
        next_delivery_sequence: 0,
        cursor: None,
        active_entry_count: entries,
        pending_generation: None,
        snapshot_required: false,
        quarantined: false,
    };
    durable_row(
        TableId::FederationPeer,
        peer_key(COORDINATOR)?,
        (PEER_RECORD_KIND, 0),
        record.encode()?,
    )
}

/// The row of an entry.
fn projection_row(generation: u64, record: &ProjectionRecord) -> TestResult<InitialStorageRecord> {
    let arm = crate::federation::codec::projection::projection_arm_object(record)
        .map_err(|error| format!("arm: {error:?}"))?;
    let entry = agenc_relay_federation_wire::ProjectionEntryHeader {
        network_id: NETWORK,
        target_server_id: EDGE,
        projection_generation: generation,
        projection_kind: crate::federation::codec::projection::projection_kind(record),
    }
    .build(&arm)
    .map_err(|error| format!("entry: {error:?}"))?
    .encode_canonical()
    .map_err(|error| format!("encode: {error:?}"))?;
    let bytes = entry.as_slice().to_vec();
    let row = ProjectionEntryRecord {
        entry_object_id: *agenc_relay_federation_wire::federation_object_id(&bytes).as_bytes(),
        entry_object: bytes,
    };
    let semantic = record.key();
    durable_row(
        TableId::EdgeProjection,
        projection_entry_key(EDGE, generation, semantic.kind(), &semantic.primary())?,
        (PROJECTION_ENTRY_KIND, generation),
        row.encode()?,
    )
}

fn durable_row(
    table: TableId,
    key: agenc_relay_storage::StoredKey,
    record: (u16, u64),
    body: Vec<u8>,
) -> TestResult<InitialStorageRecord> {
    let (kind, generation) = record;
    let value =
        PersistentRecordValue::new(table, kind, 1, generation, None, Vec::new(), body)?.encode()?;
    Ok(InitialStorageRecord::new(table, key, 1, value)?)
}

/// A membership without its channel and its session.
fn dangling_membership() -> ProjectionRecord {
    ProjectionRecord::Membership(MembershipRecord {
        channel_id: ChannelInstanceId::from_bytes([91; 16]),
        user_id: UserId::from_bytes([92; 16]),
        role: Role::Member,
        membership_revision: Revision::new(4),
        joined_at: agenc_relay_types::UtcSecond::from_unix_seconds(1_700_000_000),
    })
}

#[tokio::test]
async fn the_operator_reads_what_is_wrong_with_the_copy() -> TestResult {
    let mut records = peer_row(1, 1).map(|row| vec![row])?;
    records.push(projection_row(1, &dangling_membership())?);
    let fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut edge = resync_edge();
    let refusal = fixture
        .restore_edge_refusal(&mut edge)?
        .err()
        .ok_or("the edge has started")?;
    assert_eq!(refusal.step, EdgeRestoreStep::ProjectionInstall);
    assert_eq!(
        refusal.cause,
        EdgeRestoreCause::ActiveProjection(ReplicaError::DanglingReference)
    );
    assert_eq!(
        refusal.error,
        RuntimeError::Storage(StorageError::StaleState)
    );
    assert_eq!(
        crate::daemon::DaemonError::from(refusal).to_string(),
        "the relay cannot use what its database holds: the copy of an edge, at \
         edge-projection-install (the copy in use: an entry needs another one that is not there): \
         storage state is stale or inconsistent",
    );
    Ok(())
}

#[tokio::test]
async fn the_operator_reads_at_least_which_step_has_failed() -> TestResult {
    let fixture = StateCoreFixture::with_registration_router_and_records(
        varied_entropy(),
        vec![peer_row(1, 7)?],
    )?;
    let mut edge = resync_edge();
    let refusal = fixture
        .restore_edge_refusal(&mut edge)?
        .err()
        .ok_or("the edge has started without its entries")?;
    assert_eq!(refusal.cause, EdgeRestoreCause::Unclassified);
    assert_eq!(
        crate::daemon::DaemonError::from(refusal).to_string(),
        "the relay cannot use what its database holds: the copy of an edge, at \
         edge-projection-install: storage state is stale or inconsistent",
    );
    Ok(())
}

/// An edge can be killed between `ChannelVisible` and `MemberJoined`, or between the end of the last
/// membership and `ChannelHidden`.
#[tokio::test]
async fn an_edge_starts_with_a_channel_that_nobody_is_in() -> TestResult {
    let (records, entries) = rows_with_an_empty_channel()?;
    let fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut edge = resync_edge();
    fixture.restore_edge_state(&mut edge)?;
    assert_eq!(edge.replica.entry_count(), entries);
    Ok(())
}

#[tokio::test]
async fn an_edge_does_not_start_with_a_membership_without_its_channel() -> TestResult {
    let (rows, entries) = rows_with_an_empty_channel()?;
    let mut records = vec![peer_row(1, u64::try_from(entries)?.saturating_add(1))?];
    records.extend(rows.into_iter().skip(1));
    records.push(projection_row(1, &dangling_membership())?);
    let fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut edge = resync_edge();
    let refusal = fixture
        .restore_edge_refusal(&mut edge)?
        .err()
        .ok_or("the edge has started")?;
    assert_eq!(refusal.step, EdgeRestoreStep::ProjectionInstall);
    assert_eq!(
        refusal.cause,
        EdgeRestoreCause::ActiveProjection(ReplicaError::DanglingReference)
    );
    Ok(())
}

/// The rows of somebody in one channel and of another channel that nobody is in, and the number of
/// their entries.
fn rows_with_an_empty_channel() -> TestResult<(Vec<InitialStorageRecord>, usize)> {
    let session = SessionRecord {
        session_id: SessionId::from_bytes([41; 16]),
        user_id: UserId::from_bytes([42; 16]),
        home_server_id: EDGE,
        session_revision: Revision::new(1),
        account: None,
        nickname: Nickname::parse("member")?,
        display_name: DisplayName::prepare("Member")?,
        public_cloak: agenc_relay_testkit::deterministic_cloak(43)?,
        account_label: None,
        away: None,
    };
    let joined = ChannelInstanceId::from_bytes([44; 16]);
    let empty = ChannelInstanceId::from_bytes([45; 16]);
    let entries = vec![
        ProjectionRecord::Session(session.clone()),
        ProjectionRecord::ChannelDetail(channel_detail(joined, "#joined")?),
        ProjectionRecord::ChannelDetail(channel_detail(empty, "#empty")?),
        ProjectionRecord::Membership(MembershipRecord {
            channel_id: joined,
            user_id: session.user_id,
            role: Role::Member,
            membership_revision: Revision::new(1),
            joined_at: agenc_relay_types::UtcSecond::from_unix_seconds(1_700_000_000),
        }),
    ];
    let count = entries.len();
    let mut records = vec![peer_row(1, u64::try_from(count)?)?];
    for entry in &entries {
        records.push(projection_row(1, entry)?);
    }
    Ok((records, count))
}

fn channel_detail(
    channel_id: ChannelInstanceId,
    name: &str,
) -> TestResult<agenc_relay_domain::federation::ChannelDetailRecord> {
    Ok(agenc_relay_domain::federation::ChannelDetailRecord {
        channel_id,
        name: ChannelName::parse(name)?,
        channel_revision: Revision::new(1),
        visibility: agenc_relay_domain::Visibility::Listed,
        persistence: agenc_relay_domain::PersistencePolicy::Ephemeral,
        simple_mode_bits: 4,
        history: agenc_relay_domain::HistoryPolicy::Off,
    })
}
