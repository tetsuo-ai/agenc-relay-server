#![forbid(unsafe_code)]

//! An edge begins a link once, and says READY only for the snapshot that it has got. A snapshot
//! that nobody can finish goes with its link.

use super::*;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};
use agenc_relay_federation_wire::{DeliveryCursor, SnapshotIdentity};

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const STRANGER: ServerId = ServerId::from_bytes([77; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

struct Bench {
    fixture: StateCoreFixture,
    coordinator: FederationCoordinator,
    queue: LinkQueue,
}

/// A coordinator whose one edge holds live link 1.
fn linked() -> TestResult<Bench> {
    linked_with(1 << 20)
}

fn linked_with(queue_bytes: u64) -> TestResult<Bench> {
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(PEER, "edge.example")],
    )?;
    let mut coordinator = standalone_coordinator(PEER);
    let (handle, queue) = link_queue(queue_bytes);
    coordinator.inbound(
        fixture.context_mut()?,
        established(1, PEER, INCARNATION, handle),
    );
    Ok(Bench {
        fixture,
        coordinator,
        queue,
    })
}

impl Bench {
    fn resume(&mut self, generation: u64, cursor: DeliveryCursor) -> Result<(), Violation> {
        let context = self.fixture.context_mut().map_err(|_| Violation::Codec)?;
        outbox::resume(
            &mut self.coordinator,
            context,
            LinkId::new(1),
            PEER,
            generation,
            cursor,
        )
    }

    fn ready(&mut self, identity: SnapshotIdentity) -> Result<(), Violation> {
        let context = self.fixture.context_mut().map_err(|_| Violation::Codec)?;
        snapshot::ready(
            &mut self.coordinator,
            context,
            LinkId::new(1),
            PEER,
            identity,
        )
    }

    /// Stores the open batch.
    async fn store(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        self.coordinator.batch_applied(self.fixture.context_mut()?);
        Ok(())
    }

    fn peer(&mut self) -> TestResult<&mut PeerState> {
        Ok(self.coordinator.peers.get_mut(&PEER).ok_or("peer")?)
    }

    /// Opens generation 1 by a resume that names nothing retained.
    fn open_snapshot(&mut self) -> TestResult<SnapshotIdentity> {
        self.resume(9, DeliveryCursor::Empty)
            .map_err(|violation| format!("{violation:?}"))?;
        let identity = self
            .peer()?
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.identity)
            .ok_or("no snapshot opened")?;
        Ok(identity)
    }

    /// Every line queued for the edge so far.
    async fn lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        while let Ok(Some(line)) =
            tokio::time::timeout(std::time::Duration::from_millis(20), self.queue.recv()).await
        {
            lines.push(line.as_str().trim_end_matches("\r\n").to_owned());
        }
        lines
    }
}

fn parsed(lines: &[String]) -> TestResult<Vec<FederationFrame>> {
    lines
        .iter()
        .map(|text| {
            parse_frame(text, COORDINATOR_NAME).map_err(|error| format!("{error:?}: {text}").into())
        })
        .collect()
}

/// A due timer entry of `kind` for `id`, as the timer heap would deliver it.
fn due_timer(bench: &mut Bench, kind: TimerKind, id: TimedId) -> TestResult<TimerEntry> {
    let context = bench.fixture.context_mut()?;
    let now = context.now();
    let _cancelled = context.timers_mut().cancel(kind, id);
    context.timers_mut().schedule(now, kind, id)?;
    while let Some(entry) = context.timers_mut().pop_due(now) {
        if entry.kind == kind && entry.id == id {
            return Ok(entry);
        }
    }
    Err("the scheduled timer never came due".into())
}

fn fire(bench: &mut Bench, kind: TimerKind, id: TimedId) -> TestResult<bool> {
    let entry = due_timer(bench, kind, id)?;
    let context = bench.fixture.context_mut()?;
    Ok(snapshot::timer_fired(
        &mut bench.coordinator,
        context,
        entry,
    ))
}

#[test]
fn a_link_begins_once() -> TestResult {
    let mut bench = linked()?;
    let identity = bench.open_snapshot()?;
    let again = bench.resume(10, DeliveryCursor::Empty);
    assert_eq!(again, Err(Violation::Phase), "its snapshot is under way");
    let peer = bench.peer()?;
    peer.snapshot = None;
    peer.ready_identity = Some(identity);
    for sending in [
        Delivery::Live,
        Delivery::FromOutbox {
            next: 0,
            read: None,
        },
    ] {
        bench.peer()?.delivery = sending;
        let again = bench.resume(10, DeliveryCursor::Empty);
        assert_eq!(again, Err(Violation::Phase));
        assert_eq!(bench.ready(identity), Err(Violation::Phase));
    }
    Ok(())
}

#[tokio::test]
async fn a_retained_empty_cursor_resumes_without_a_snapshot() -> TestResult {
    let mut bench = linked()?;
    assert_eq!(bench.resume(1, DeliveryCursor::Empty), Ok(()));
    let lines = bench.lines().await;
    assert!(
        matches!(
            parsed(&lines)?.as_slice(),
            [FederationFrame::ResumeOk {
                projection_generation: 1,
                next_delivery_sequence: 0,
                ..
            }]
        ),
        "{lines:?}"
    );
    let state = bench.peer()?;
    assert!(matches!(state.delivery, Delivery::Live));
    assert!(state.snapshot.is_none());
    Ok(())
}

/// An edge that has the copy says READY for it again instead.
#[tokio::test]
async fn a_copy_that_is_not_in_use_yet_cannot_go_on() -> TestResult {
    let mut bench = linked()?;
    let generation = bench.open_snapshot()?.projection_generation;
    bench.store().await?;
    let snapshot = bench.peer()?.snapshot.as_mut().ok_or("snapshot")?;
    snapshot.ready = true;
    snapshot.link = LinkId::new(0);
    assert_eq!(bench.resume(generation, DeliveryCursor::Empty), Ok(()));
    let state = bench.peer()?;
    assert_eq!(state.projection_generation, generation + 1);
    assert!(matches!(state.delivery, Delivery::Stopped));
    Ok(())
}

#[tokio::test]
async fn a_cursor_the_coordinator_never_retained_opens_the_next_generation() -> TestResult {
    let mut bench = linked()?;
    let cursor = DeliveryCursor::At {
        delivery_sequence: 4,
        event_id: agenc_relay_types::EventId::from_bytes([61; 16]),
    };
    assert_eq!(bench.resume(1, cursor), Ok(()));
    assert_eq!(bench.peer()?.projection_generation, 2);
    assert!(matches!(
        bench.coordinator.pending,
        Some(PendingCommit::SnapshotRows { peer: PEER })
    ));
    let lines = bench.lines().await;
    assert!(lines.is_empty(), "the generation is not stored yet");
    bench.store().await?;
    let lines = bench.lines().await;
    assert!(
        matches!(
            parsed(&lines)?.as_slice(),
            [
                FederationFrame::ResumeSnapshot { .. },
                FederationFrame::SnapshotBegin { entry_count: 0, .. },
                FederationFrame::SnapshotEnd { .. }
            ]
        ),
        "{lines:?}"
    );
    Ok(())
}

#[test]
fn ready_is_refused_while_it_answers_no_snapshot() -> TestResult {
    let mut bench = linked()?;
    let stranger_identity = SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes([1; 32]),
        recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
        projection_generation: 1,
        state_generation: 0,
        snapshot_digest: FederationHash32::from_bytes([2; 32]),
    };
    bench.peer()?.delivery = Delivery::Live;
    assert_eq!(bench.ready(stranger_identity), Err(Violation::Phase));
    bench.peer()?.delivery = Delivery::Stopped;
    let identity = bench.open_snapshot()?;
    assert_eq!(
        bench.ready(identity),
        Err(Violation::Origin),
        "its end is not sent yet"
    );
    if let Some(snapshot) = bench.peer()?.snapshot.as_mut() {
        snapshot.end_sent = true;
    }
    assert_eq!(bench.ready(stranger_identity), Err(Violation::Origin));
    Ok(())
}

#[tokio::test]
async fn a_repeated_ready_gets_the_identical_active_line() -> TestResult {
    let mut bench = linked()?;
    let identity = bench.open_snapshot()?;
    let _opening = bench.lines().await;
    bench.coordinator.pending = None;
    let context = bench.fixture.context_mut()?;
    snapshot::ready_committed(&mut bench.coordinator, context, PEER);
    snapshot::ready_committed(&mut bench.coordinator, context, PEER);
    snapshot::ready_committed(&mut bench.coordinator, context, STRANGER);
    assert_eq!(bench.peer()?.ready_identity, Some(identity));
    bench.peer()?.delivery = Delivery::Stopped;
    assert_eq!(bench.ready(identity), Ok(()));
    let lines = bench.lines().await;
    let [first, second] = lines.as_slice() else {
        return Err(format!("expected two ACTIVE lines: {lines:?}").into());
    };
    assert_eq!(first, second, "the repeated ACTIVE is byte-identical");
    assert!(matches!(
        parsed(&lines)?.as_slice(),
        [FederationFrame::SnapshotActive { identity: sent, .. }, _] if *sent == identity
    ));
    assert!(matches!(bench.peer()?.delivery, Delivery::Live));
    Ok(())
}

#[test]
fn a_rejected_snapshot_drops_its_generation_and_retires_only_its_own_link() -> TestResult {
    let mut bench = linked()?;
    let _identity = bench.open_snapshot()?;
    let context = bench.fixture.context_mut()?;
    snapshot::rejected(&mut bench.coordinator, context, STRANGER);
    snapshot::rejected(&mut bench.coordinator, context, PEER);
    assert!(bench.peer()?.snapshot.is_none());
    let outbox = &bench.peer()?.outbox;
    assert!(outbox.snapshot_required && outbox.dirty);
    assert!(
        bench.peer()?.live.is_none(),
        "the snapshot's link is retired"
    );
    assert_eq!(bench.coordinator.counters.violations, 1);
    // Nothing is left to reject, and a newer link is never retired for it.
    let context = bench.fixture.context_mut()?;
    snapshot::rejected(&mut bench.coordinator, context, PEER);
    assert_eq!(bench.coordinator.counters.violations, 1);
    Ok(())
}

#[test]
fn a_rejected_snapshot_of_an_older_link_leaves_the_newer_link_alone() -> TestResult {
    let mut bench = linked()?;
    let _identity = bench.open_snapshot()?;
    let (handle, _newer_queue) = link_queue(1 << 20);
    let context = bench.fixture.context_mut()?;
    bench
        .coordinator
        .inbound(context, established(2, PEER, INCARNATION, handle));
    let kept = bench.peer()?.snapshot.is_some();
    let context = bench.fixture.context_mut()?;
    snapshot::rejected(&mut bench.coordinator, context, PEER);
    assert!(
        bench
            .peer()?
            .live
            .as_ref()
            .is_some_and(|live| live.link == LinkId::new(2)),
        "kept={kept}"
    );
    assert_eq!(bench.coordinator.counters.violations, 0);
    Ok(())
}

#[test]
fn a_timer_without_a_snapshot_ends_no_link() -> TestResult {
    let mut bench = linked()?;
    let expiry = TimerKind::FederationSnapshotExpiry;
    let connection = TimedId::Connection(crate::connection::ConnectionGeneration::new(1));
    assert!(!fire(&mut bench, expiry, connection)?);
    for peer in [PEER, STRANGER] {
        assert!(fire(&mut bench, expiry, TimedId::Peer(peer))?);
    }
    assert!(bench.peer()?.live.is_some());
    Ok(())
}

#[tokio::test]
async fn an_expired_snapshot_is_dropped_with_its_link_unless_ready_arrived() -> TestResult {
    let mut bench = linked()?;
    let _identity = bench.open_snapshot()?;
    if let Some(snapshot) = bench.peer()?.snapshot.as_mut() {
        snapshot.ready = true;
    }
    let expiry = TimerKind::FederationSnapshotExpiry;
    assert!(fire(&mut bench, expiry, TimedId::Peer(PEER))?);
    assert!(bench.peer()?.snapshot.is_some(), "READY is being recorded");
    if let Some(snapshot) = bench.peer()?.snapshot.as_mut() {
        snapshot.ready = false;
    }
    assert!(fire(&mut bench, expiry, TimedId::Peer(PEER))?);
    assert!(bench.peer()?.snapshot.is_none());
    assert!(bench.peer()?.live.is_none());
    let reason = LinkCloseReason::Violation(Violation::SlowConsumer);
    assert_eq!(bench.queue.ended().await, reason);
    Ok(())
}

#[test]
fn a_new_link_ends_the_snapshot_of_the_last_one() -> TestResult {
    let mut bench = linked()?;
    let _identity = bench.open_snapshot()?;
    let (handle, _newer_queue) = link_queue(1 << 20);
    let context = bench.fixture.context_mut()?;
    bench
        .coordinator
        .inbound(context, established(2, PEER, INCARNATION, handle));
    assert!(bench.peer()?.snapshot.is_none());
    assert!(matches!(bench.peer()?.delivery, Delivery::Stopped));
    assert!(fire(
        &mut bench,
        TimerKind::FederationSnapshotExpiry,
        TimedId::Peer(PEER)
    )?);
    assert!(bench.peer()?.live.is_some());
    assert_eq!(bench.coordinator.counters.violations, 0);
    Ok(())
}
