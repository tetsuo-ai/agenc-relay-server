#![forbid(unsafe_code)]

//! The stages of link synchronization the edge refuses, abandons or resumes.

use agenc_relay_domain::federation::{ProjectionRecord, SessionRecord};
use agenc_relay_domain::{DisplayNameValue, NicknameValue};
use agenc_relay_federation_wire::CanonicalEncode;
use agenc_relay_storage::federation_records::{ProjectionGenerationState, ProjectionMarkerRecord};
use agenc_relay_types::{
    EventId, FederationRole, NetworkId, RecoveryEpoch, Revision, ServerId, ServerIncarnation,
    SessionId, UserId,
};

use super::*;
use crate::connection::ConnectionGeneration;
use crate::federation::edge::startup::EdgeRestoreCause;
use crate::federation::edge::{EdgeConfig, LiveLink};
use crate::federation::link::{LinkQueue, link_queue};
use crate::federation::{LinkCloseReason, LinkId, PeerIdentity};
use crate::state_core::PeerLink;
use crate::test_support::StateCoreFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
const EDGE: ServerId = ServerId::from_bytes([2; 16]);
const HUB: ServerId = ServerId::from_bytes([3; 16]);
const EDGE_INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([4; 16]);
const HUB_EPOCH: RecoveryEpoch = RecoveryEpoch::from_bytes([5; 16]);
const DATABASE: CoordinatorDatabase = CoordinatorDatabase {
    incarnation: ServerIncarnation::from_bytes([17; 16]),
    recovery_epoch: HUB_EPOCH,
};
const CONNECTION: ConnectionGeneration = ConnectionGeneration::new(1);

fn edge() -> EdgeFederation {
    EdgeFederation::new(EdgeConfig {
        network_id: NETWORK,
        server_id: EDGE,
        server_name: "edge.example".to_owned(),
        incarnation: EDGE_INCARNATION,
        coordinator: PeerIdentity::new(
            HUB,
            "coordinator.example",
            FederationRole::Coordinator,
            [6; 32],
            [7; 32],
        ),
    })
}

fn link(edge: &mut EdgeFederation, coordinator: CoordinatorDatabase) -> LinkQueue {
    let (handle, queue) = link_queue(1 << 20);
    edge.live = Some(LiveLink {
        link: LinkId::new(1),
        handle,
        coordinator,
    });
    queue
}

/// Databases of the coordinator that differ from [`DATABASE`] in one identity.
fn other_databases() -> [CoordinatorDatabase; 2] {
    let recovery_epoch = RecoveryEpoch::from_bytes([99; 16]);
    let incarnation = ServerIncarnation::from_bytes([99; 16]);
    [
        CoordinatorDatabase {
            recovery_epoch,
            ..DATABASE
        },
        CoordinatorDatabase {
            incarnation,
            ..DATABASE
        },
    ]
}

async fn next_line(queue: &mut LinkQueue) -> TestResult<String> {
    let line = tokio::time::timeout(std::time::Duration::from_secs(5), queue.recv())
        .await?
        .ok_or("the link closed")?;
    Ok(line.as_str().to_owned())
}

fn rendered(frame: &FederationFrame) -> TestResult<String> {
    Ok(frame.render("edge.example")?.as_str().to_owned())
}

fn session(seed: u8) -> TestResult<SessionRecord> {
    Ok(SessionRecord {
        session_id: SessionId::from_bytes([seed; 16]),
        user_id: UserId::from_bytes([seed; 16]),
        home_server_id: EDGE,
        session_revision: Revision::new(1)?,
        account: None,
        nickname: NicknameValue::parse(&format!("member{seed}"))?,
        display_name: DisplayNameValue::prepare("Real Name")?,
        public_cloak: agenc_relay_testkit::deterministic_cloak(seed)?,
        account_label: None,
        away: None,
    })
}

fn sessions(seeds: &[u8]) -> TestResult<Vec<ProjectionRecord>> {
    let mut entries = Vec::new();
    for seed in seeds {
        entries.push(ProjectionRecord::Session(session(*seed)?));
    }
    entries.sort_by_key(ProjectionRecord::key);
    Ok(entries)
}

fn identity(generation: u64) -> SnapshotIdentity {
    SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes([9; 32]),
        recovery_epoch: HUB_EPOCH,
        projection_generation: generation,
        state_generation: 7,
        snapshot_digest: FederationHash32::from_bytes([8; 32]),
    }
}

fn installing(entries: Vec<ProjectionRecord>) -> SnapshotInstall {
    SnapshotInstall {
        identity: identity(2),
        coordinator: DATABASE,
        expected: u64::try_from(entries.len()).unwrap_or(u64::MAX),
        entries,
        ids: Vec::new(),
        bytes: 0,
        verified: false,
        written: 0,
        ready_sent: false,
        staged_end: None,
    }
}

fn ready(entries: Vec<ProjectionRecord>) -> SnapshotInstall {
    let written = entries.len();
    SnapshotInstall {
        verified: true,
        ready_sent: true,
        written,
        ..installing(entries)
    }
}

#[test]
fn a_stopping_edge_holds_the_safe_point_only_for_a_staged_batch() {
    let mut edge = edge();
    assert!(!holds_safe_point(&edge));
    edge.snapshot = Some(installing(Vec::new()));
    assert!(
        holds_safe_point(&edge),
        "a running edge finishes its install"
    );
    edge.stopping = true;
    assert!(
        !holds_safe_point(&edge),
        "the coordinator is not waited for"
    );
    abandon_for_shutdown(&mut edge);
    assert!(edge.snapshot.is_none());
    abandon_for_shutdown(&mut edge);
    edge.snapshot = Some(SnapshotInstall {
        staged_end: Some(0),
        ..installing(Vec::new())
    });
    assert!(holds_safe_point(&edge), "a staged batch must settle");
    abandon_for_shutdown(&mut edge);
    assert!(edge.snapshot.is_some());
}

#[tokio::test]
async fn a_ready_snapshot_is_resent_only_to_the_coordinator_that_cut_it() -> TestResult {
    let [restored, replaced] = other_databases();
    for (database, kept) in [(restored, false), (replaced, false), (DATABASE, true)] {
        let mut edge = edge();
        let mut queue = link(&mut edge, database);
        edge.snapshot = Some(ready(Vec::new()));
        begin(&mut edge);
        assert_eq!(edge.snapshot.is_some(), kept);
        let line = next_line(&mut queue).await?;
        if kept {
            assert_eq!(edge.phase, Phase::Snapshot);
            let expected = FederationFrame::SnapshotReady {
                coordinator_server_id: HUB,
                identity: identity(2),
            };
            assert_eq!(line, rendered(&expected)?);
        } else {
            assert_eq!(edge.phase, Phase::Resuming);
            assert!(line.contains("FRESUME"), "{line}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn resume_offers_a_cursor_only_to_the_database_that_produced_it() -> TestResult {
    let at = |delivery_sequence, event_id| DeliveryCursor::At {
        delivery_sequence,
        event_id,
    };
    let unknown = at(u64::MAX, EventId::from_bytes([0; 16]));
    let known = EventId::from_bytes([44; 16]);
    let [restored, replaced] = other_databases().map(Some);
    for (installed, cursor, expected) in [
        (Some(DATABASE), None, DeliveryCursor::Empty),
        (Some(DATABASE), Some((6, known)), at(6, known)),
        (None, None, unknown),
        (restored, None, unknown),
        (restored, Some((6, known)), unknown),
        (replaced, Some((6, known)), unknown),
    ] {
        let mut edge = edge();
        let mut queue = link(&mut edge, DATABASE);
        edge.installed = installed;
        edge.cursor = cursor;
        edge.replica.install_recovered(1, sessions(&[20])?)?;
        begin(&mut edge);
        let frame = FederationFrame::Resume {
            coordinator_server_id: HUB,
            projection_generation: edge.replica.projection_generation(),
            cursor: expected,
        };
        assert_eq!(next_line(&mut queue).await?, rendered(&frame)?);
        assert_eq!(edge.phase, Phase::Resuming);
    }
    Ok(())
}

#[tokio::test]
async fn resume_ok_must_continue_the_exact_generation_and_sequence() -> TestResult {
    let mut edge = edge();
    let _queue = link(&mut edge, DATABASE);
    edge.installed = Some(DATABASE);
    edge.cursor = Some((6, EventId::from_bytes([44; 16])));
    assert_eq!(resume_ok(&mut edge, 1, 7), Err(Violation::Phase));
    assert_eq!(resume_snapshot(&mut edge), Err(Violation::Phase));
    edge.phase = Phase::Resuming;
    let generation = edge.replica.projection_generation();
    for (claimed, next) in [(generation, 6), (generation, 8), (generation + 1, 7)] {
        assert_eq!(
            resume_ok(&mut edge, claimed, next),
            Err(Violation::Consistency)
        );
        assert_eq!(edge.phase, Phase::Resuming);
    }
    assert_eq!(resume_ok(&mut edge, generation, 7), Ok(()));
    assert_eq!(edge.phase, Phase::Origins);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_asked_for_a_snapshot_does_not_take_a_resume_for_it() -> TestResult {
    let [restored, _] = other_databases().map(Some);
    for installed in [None, restored] {
        let mut edge = edge();
        let _queue = link(&mut edge, DATABASE);
        edge.installed = installed;
        edge.phase = Phase::Resuming;
        assert_eq!(resume_ok(&mut edge, 1, 0), Err(Violation::Consistency));
        assert_eq!(edge.installed, installed);
    }
    Ok(())
}

#[tokio::test]
async fn a_reset_that_cannot_be_written_is_no_violation() -> TestResult {
    let mut edge = edge();
    drop(link(&mut edge, DATABASE));
    edge.installed = Some(DATABASE);
    edge.phase = Phase::Resuming;
    assert_eq!(resume_ok(&mut edge, 1, 0), Ok(()));
    assert!(edge.live.is_none());
    assert_eq!(edge.counters.violations, 0);
    Ok(())
}

#[tokio::test]
async fn the_coordinator_is_ready_only_after_it_has_heard_of_every_connection() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let mut edge = edge();
    edge.connection_opened(context, CONNECTION);
    assert_eq!(
        origin_ready(&mut edge, EDGE_INCARNATION),
        Err(Violation::Consistency),
        "nothing has been declared"
    );
    let mut queue = link(&mut edge, DATABASE);
    let handle = edge.live.as_ref().ok_or("link")?.handle.clone();
    let ping = FederationFrame::Ping {
        peer_server_id: HUB,
        nonce: [1; 32],
    };
    while handle.has_room() {
        handle.try_send(ping.render("edge.example")?)?;
    }
    edge.installed = Some(DATABASE);
    edge.phase = Phase::Resuming;
    assert_eq!(resume_ok(&mut edge, 1, 0), Ok(()));
    assert_eq!(
        origin_ready(&mut edge, EDGE_INCARNATION),
        Err(Violation::Consistency),
        "the declarations wait for room on the link"
    );
    while !next_line(&mut queue).await?.contains("FORIGIN RESET") {}
    outgoing::continue_sending(&mut edge);
    assert_eq!(
        origin_ready(&mut edge, DATABASE.incarnation),
        Err(Violation::Consistency)
    );
    assert_eq!(edge.phase, Phase::Origins);
    assert!(!queue.is_up());
    assert_eq!(edge.links(), [(HUB, PeerLink::Down)].into());
    assert_eq!(origin_ready(&mut edge, EDGE_INCARNATION), Ok(()));
    assert_eq!(edge.phase, Phase::Active);
    assert!(queue.is_up());
    assert_eq!(edge.links(), [(HUB, PeerLink::Up)].into());
    assert!(next_line(&mut queue).await?.contains("FORIGIN ADD"));
    assert!(next_line(&mut queue).await?.contains("FORIGIN END"));
    Ok(())
}

fn entry_object(record: &ProjectionRecord, generation: u64) -> TestResult<Vec<u8>> {
    let arm = crate::federation::codec::projection::projection_arm_object(record)?;
    let entry = ProjectionEntryHeader {
        network_id: NETWORK,
        target_server_id: EDGE,
        projection_generation: generation,
        projection_kind: crate::federation::codec::projection::projection_kind(record),
    }
    .build(&arm)?;
    Ok(entry.encode_canonical()?.as_slice().to_vec())
}

fn assembled(bytes: &[u8], token: FederationHash32) -> TestResult<AssembledObject> {
    use agenc_relay_federation_wire::{
        AssemblyProgress, FragmentAssembler, federation_object_id, split_fragments,
    };
    let object_id = federation_object_id(bytes);
    let mut assembler = FragmentAssembler::new();
    for fragment in split_fragments(object_id, bytes)? {
        let frame = FederationFrame::SnapshotEntry {
            edge_server_id: EDGE,
            snapshot_token: token,
            entry_index: 0,
            object_id,
            fragment,
        };
        let (_, key) =
            crate::federation::link::carrier_of(&frame).map_err(LinkCloseReason::label)?;
        if let AssemblyProgress::Complete(object) =
            assembler.admit(key, frame.fragment().ok_or("fragment")?, 0)?
        {
            return Ok(object);
        }
    }
    Err("object did not assemble".into())
}

#[test]
fn an_entry_that_crosses_the_snapshot_byte_ceiling_is_refused() -> TestResult {
    let mut edge = edge();
    let record = ProjectionRecord::Session(session(20)?);
    let bytes = entry_object(&record, 2)?;
    let token = identity(2).snapshot_token;
    let object = assembled(&bytes, token)?;
    edge.snapshot = Some(SnapshotInstall {
        expected: 1,
        bytes: MAX_SNAPSHOT_BYTES,
        ..installing(Vec::new())
    });
    assert_eq!(
        snapshot_entry(&mut edge, token, 0, object.object_id(), &object),
        Err(Violation::Ceiling)
    );
    let snapshot = edge.snapshot.as_mut().ok_or("snapshot")?;
    assert!(snapshot.entries.is_empty(), "the entry was not admitted");
    snapshot.bytes = 0;
    assert_eq!(
        snapshot_entry(&mut edge, token, 0, object.object_id(), &object),
        Ok(())
    );
    let snapshot = edge.snapshot.as_ref().ok_or("snapshot")?;
    assert_eq!(snapshot.bytes, u64::try_from(bytes.len())?);
    assert!(snapshot.entries.contains(&record));
    Ok(())
}

#[tokio::test]
async fn a_settled_install_batch_is_the_last_one_of_a_stopping_edge() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let mut edge = edge();
    edge.phase = Phase::Snapshot;
    edge.snapshot = Some(SnapshotInstall {
        verified: true,
        staged_end: Some(1),
        ..installing(sessions(&[20, 21])?)
    });
    edge.stopping = true;
    installed(&mut edge);
    continue_install(&mut edge, context);
    assert!(
        edge.snapshot.is_none(),
        "the rest of the install is abandoned"
    );
    assert_eq!(edge.counters.snapshots_installed, 0);
    assert!(!context.is_storing());
    Ok(())
}

/// Another router's checkpoint is staged, so one of the edge's has to wait.
fn open_other_batch(
    edge: &EdgeFederation,
    context: &mut crate::state_core::StateCoreContext,
) -> TestResult {
    let plan = context.domain().plan_account_service_checkpoint()?;
    let write = edge
        .peer_row(edge.cursor, plan.resulting_revision().get())
        .map_err(|violation| format!("peer row: {violation:?}"))?;
    context
        .stage_durable_with_records(
            plan,
            crate::state_core::fanout::FanoutRequest::empty(),
            None,
            vec![write],
        )
        .map_err(|error| format!("other batch: {error:?}"))?;
    assert!(context.is_storing());
    Ok(())
}

/// An install batch waits until the batch of another router is stored or refused.
#[tokio::test]
async fn an_install_batch_waits_while_another_router_has_a_batch_open() -> TestResult {
    for refused in [false, true] {
        let mut fixture = StateCoreFixture::new(vec![1; 256])?;
        let mut edge = edge();
        let _queue = link(&mut edge, DATABASE);
        edge.phase = Phase::Snapshot;
        edge.snapshot = Some(SnapshotInstall {
            verified: true,
            written: 1,
            ..installing(sessions(&[20, 21])?)
        });
        open_other_batch(&edge, fixture.context_mut()?)?;
        continue_install(&mut edge, fixture.context_mut()?);
        assert!(edge.commit.is_none(), "the next batch waits");
        if refused {
            fixture
                .state_mut()?
                .reject_fixture_batch_before_submission(
                    agenc_relay_storage::StorageError::QueueFull,
                )?;
            edge.batch_rejected(fixture.context_mut()?);
        } else {
            fixture.commit_staged_batch().await?;
            assert!(edge.batch_applied(fixture.context_mut()?).is_empty());
        }
        assert!(edge.live.is_some(), "the link stays up");
        assert_eq!(edge.counters.violations, 0);
        assert!(edge.has_work());
        continue_install(&mut edge, fixture.context_mut()?);
        assert!(
            matches!(edge.commit, Some(PendingCommit::SnapshotInstalled)),
            "refused={refused}"
        );
        assert_eq!(
            edge.snapshot.as_ref().map(|snapshot| snapshot.staged_end),
            Some(Some(2))
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_last_install_batch_sends_ready() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let mut edge = edge();
    let mut queue = link(&mut edge, DATABASE);
    edge.phase = Phase::Snapshot;
    edge.snapshot = Some(SnapshotInstall {
        verified: true,
        staged_end: Some(1),
        ..installing(sessions(&[20])?)
    });
    installed(&mut edge);
    assert!(has_durable_ready(&edge));
    assert_eq!(pending_generation(&edge), Some(2));
    assert_eq!(edge.installed, None, "it is not active yet");
    assert_eq!(edge.counters.snapshots_installed, 1);
    let expected = FederationFrame::SnapshotReady {
        coordinator_server_id: HUB,
        identity: identity(2),
    };
    assert_eq!(next_line(&mut queue).await?, rendered(&expected)?);
    continue_install(&mut edge, context);
    assert!(edge.commit.is_none(), "there is nothing left to install");
    Ok(())
}

#[tokio::test]
async fn active_is_refused_before_ready_for_another_cut_or_over_an_open_batch() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let mut edge = edge();
    assert_eq!(
        snapshot_active(&mut edge, context, identity(2)),
        Err(Violation::Phase)
    );
    edge.snapshot = Some(installing(Vec::new()));
    assert_eq!(
        snapshot_active(&mut edge, context, identity(2)),
        Err(Violation::Consistency)
    );
    edge.snapshot = Some(ready(Vec::new()));
    assert_eq!(
        snapshot_active(&mut edge, context, identity(3)),
        Err(Violation::Consistency)
    );
    edge.commit = Some(PendingCommit::SnapshotInstalled);
    assert_eq!(
        snapshot_active(&mut edge, context, identity(2)),
        Err(Violation::Ceiling)
    );
    assert!(!context.is_storing());
    edge.commit = None;
    assert_eq!(snapshot_active(&mut edge, context, identity(2)), Ok(()));
    assert!(matches!(
        edge.commit,
        Some(PendingCommit::SnapshotActivated)
    ));
    assert!(context.is_storing());
    Ok(())
}

#[tokio::test]
async fn an_activated_cut_the_replica_refuses_fails_the_link() -> TestResult {
    let mut edge = edge();
    activated(&mut edge);
    assert_eq!(edge.counters.violations, 0, "there is no snapshot");
    let queue = link(&mut edge, DATABASE);
    let mut unordered = sessions(&[20, 21])?;
    unordered.reverse();
    edge.snapshot = Some(ready(unordered));
    activated(&mut edge);
    assert_eq!(edge.counters.violations, 1);
    assert!(edge.live.is_none());
    assert_eq!(edge.phase, Phase::Down);
    assert_eq!(edge.installed, None);
    assert_eq!(edge.replica.entry_count(), 0);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), queue.ended()).await?;
    let reason = LinkCloseReason::Violation(Violation::Consistency);
    assert_eq!(ended, reason);
    Ok(())
}

#[tokio::test]
async fn an_activation_that_outlives_its_link_waits_for_the_next_one() -> TestResult {
    let mut edge = edge();
    edge.cursor = Some((6, EventId::from_bytes([44; 16])));
    edge.snapshot = Some(ready(sessions(&[20, 21])?));
    activated(&mut edge);
    assert_eq!(edge.phase, Phase::Down);
    assert_eq!(edge.replica.projection_generation(), 2);
    assert_eq!(edge.replica.entry_count(), 2);
    assert_eq!(edge.cursor, None, "a new generation begins with event 0");
    assert_eq!(edge.installed, Some(DATABASE));
    assert!(edge.snapshot.is_none());
    Ok(())
}

#[test]
fn a_refused_install_batch_keeps_only_a_durably_ready_snapshot() {
    let mut edge = edge();
    rejected_install(&mut edge);
    assert!(edge.snapshot.is_none());
    edge.snapshot = Some(SnapshotInstall {
        staged_end: Some(0),
        ..installing(Vec::new())
    });
    rejected_install(&mut edge);
    assert!(edge.snapshot.is_none(), "an unmarked generation is dropped");
    edge.snapshot = Some(SnapshotInstall {
        staged_end: Some(0),
        ..ready(Vec::new())
    });
    rejected_install(&mut edge);
    assert!(has_durable_ready(&edge));
    assert_eq!(pending_generation(&edge), Some(2));
}

fn marker(entries: &[ProjectionRecord], generation: u64) -> TestResult<ProjectionMarkerRecord> {
    let mut ids = Vec::new();
    let mut bytes = 0_u64;
    for record in entries {
        let encoded = entry_object(record, generation)?;
        bytes = bytes.saturating_add(u64::try_from(encoded.len())?);
        ids.push(agenc_relay_federation_wire::federation_object_id(&encoded));
    }
    Ok(ProjectionMarkerRecord {
        state: ProjectionGenerationState::Pending,
        state_generation: 7,
        entry_count: u64::try_from(entries.len())?,
        entry_bytes: bytes,
        digest: *snapshot_digest(&HUB_EPOCH, generation, 7, &ids)?.as_bytes(),
        snapshot_token: Some([9; 32]),
        recovery_epoch: *HUB_EPOCH.as_bytes(),
    })
}

type Defect = fn(&mut ProjectionMarkerRecord, &mut Vec<ProjectionRecord>);

#[test]
fn a_restored_pending_generation_must_match_its_marker_exactly() -> TestResult {
    let defects: [Defect; 7] = [
        |marker, _| marker.snapshot_token = None,
        |marker, _| marker.state = ProjectionGenerationState::Active,
        |marker, _| marker.entry_count = 3,
        |_, entries| entries.reverse(),
        |marker, _| marker.digest = [0; 32],
        |marker, _| marker.entry_bytes += 1,
        |marker, _| marker.state_generation = 8,
    ];
    for defect in defects {
        let mut edge = edge();
        let mut entries = sessions(&[20, 21])?;
        let mut marker = marker(&entries, 2)?;
        defect(&mut marker, &mut entries);
        let mut cause = EdgeRestoreCause::Unclassified;
        let refused = restore_pending(&mut edge, DATABASE, 2, marker, entries, &mut cause);
        assert!(matches!(
            refused,
            Err(crate::RuntimeError::Storage(
                agenc_relay_storage::StorageError::StaleState
            ))
        ));
        assert_eq!(cause, EdgeRestoreCause::Unclassified);
        assert!(edge.snapshot.is_none());
    }
    Ok(())
}

#[test]
fn a_restored_pending_generation_names_a_ceiling_or_a_stale_generation() -> TestResult {
    let entries = sessions(&[20, 21])?;
    let mut edge = edge();
    let mut cause = EdgeRestoreCause::Unclassified;
    let mut oversized = marker(&entries, 2)?;
    oversized.entry_count = MAX_SNAPSHOT_ENTRIES + 1;
    let mut many = EdgeRestoreCause::Unclassified;
    assert!(restore_pending(&mut edge, DATABASE, 2, oversized, Vec::new(), &mut many).is_err());
    assert_eq!(
        many,
        EdgeRestoreCause::Unclassified,
        "the count is checked first"
    );
    let stale = marker(&entries, 1)?;
    assert!(restore_pending(&mut edge, DATABASE, 1, stale, entries.clone(), &mut cause).is_err());
    assert_eq!(cause, EdgeRestoreCause::Unclassified);
    let [other, _] = other_databases();
    let foreign = marker(&entries, 2)?;
    assert!(restore_pending(&mut edge, other, 2, foreign, entries.clone(), &mut cause).is_err());
    assert!(edge.snapshot.is_none());
    let honest = marker(&entries, 2)?;
    restore_pending(&mut edge, DATABASE, 2, honest, entries, &mut cause)?;
    assert!(has_durable_ready(&edge));
    assert_eq!(pending_generation(&edge), Some(2));
    Ok(())
}

#[test]
fn a_restored_cut_over_the_entry_ceiling_is_an_admission_refusal() -> TestResult {
    let edge = edge();
    let mut oversized = marker(&[], 2)?;
    oversized.entry_count = MAX_SNAPSHOT_ENTRIES + 1;
    let mut cause = EdgeRestoreCause::Unclassified;
    let refused = verify_restored_cut(&edge, 2, (&oversized, &[]), &mut cause);
    assert!(matches!(refused, Err(crate::RuntimeError::LimitExceeded)));
    assert_eq!(cause, EdgeRestoreCause::PendingProjectionCeiling);
    Ok(())
}
