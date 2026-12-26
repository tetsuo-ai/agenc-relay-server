//! A snapshot begins a new projection generation. The rows of the ones before it go when nobody
//! waits for the storage.
#![forbid(unsafe_code)]

use agenc_relay_federation_wire::{
    DeliveryCursor, FederationFragment, FederationHash32, SnapshotIdentity, snapshot_digest,
};
use agenc_relay_storage::StorageError;

use super::shutdown_pending_install::session_entries;
use super::*;

/// A snapshot with some sessions.
struct Snapshot {
    identity: SnapshotIdentity,
    entries: Vec<Vec<u8>>,
}

impl Snapshot {
    fn new(generation: u64, sessions: u16) -> TestResult<Self> {
        Self::of(COORDINATOR_EPOCH, generation, sessions)
    }

    /// One that was taken from this database.
    fn of(recovery_epoch: RecoveryEpoch, generation: u64, sessions: u16) -> TestResult<Self> {
        let entries = session_entries(sessions, generation)?;
        let ids = entries.iter().map(|entry| federation_object_id(entry));
        let ids: Vec<_> = ids.collect();
        let identity = SnapshotIdentity {
            snapshot_token: FederationHash32::from_bytes([87; 32]),
            recovery_epoch,
            projection_generation: generation,
            state_generation: 10,
            snapshot_digest: snapshot_digest(&recovery_epoch, generation, 10, &ids)?,
        };
        Ok(Self { identity, entries })
    }

    fn begin(&self) -> TestResult<FederationFrame> {
        Ok(FederationFrame::SnapshotBegin {
            edge_server_id: EDGE,
            identity: self.identity,
            entry_count: u64::try_from(self.entries.len())?,
        })
    }

    /// The frames of one entry.
    fn entry(&self, index: usize) -> TestResult<impl Fn(FederationFragment) -> FederationFrame> {
        let entry_index = u32::try_from(index)?;
        let object_id = federation_object_id(&self.entries[index]);
        let snapshot_token = self.identity.snapshot_token;
        Ok(move |fragment| FederationFrame::SnapshotEntry {
            edge_server_id: EDGE,
            snapshot_token,
            entry_index,
            object_id,
            fragment,
        })
    }

    fn end(&self) -> FederationFrame {
        FederationFrame::SnapshotEnd {
            edge_server_id: EDGE,
            snapshot_token: self.identity.snapshot_token,
        }
    }

    fn active(&self) -> FederationFrame {
        FederationFrame::SnapshotActive {
            edge_server_id: EDGE,
            identity: self.identity,
        }
    }
}

/// An edge that a test works for step by step.
struct Stepped {
    core: StateCoreFixture,
    edge: EdgeFederation,
}

impl Stepped {
    fn new() -> TestResult<Self> {
        Ok(Self {
            core: StateCoreFixture::new(varied_entropy())?,
            edge: resync_edge(),
        })
    }

    /// Hears a snapshot to its end, but stores nothing of it yet.
    fn hear(&mut self, snapshot: &Snapshot) -> TestResult {
        self.frame(snapshot.begin()?)?;
        let snapshot_token = snapshot.identity.snapshot_token;
        for (index, encoded) in snapshot.entries.iter().enumerate() {
            let object = resync_assembled(encoded, snapshot.entry(index)?)?;
            let (index, id) = (u32::try_from(index)?, object.object_id());
            sync::snapshot_entry(&mut self.edge, snapshot_token, index, id, &object)
                .map_err(|error| format!("{error:?}"))?;
        }
        self.frame(snapshot.end())
    }

    /// Stores a snapshot, but does not take it over yet.
    async fn receive(&mut self, snapshot: &Snapshot) -> TestResult {
        self.hear(snapshot)?;
        commit_edge_batches(&mut self.edge, &mut self.core).await?;
        assert!(sync::has_durable_ready(&self.edge));
        Ok(())
    }

    async fn install(&mut self, generation: u64, sessions: u16) -> TestResult {
        let _queue = resync_snapshot_link(&mut self.edge);
        let snapshot = Snapshot::new(generation, sessions)?;
        self.receive(&snapshot).await?;
        self.frame(snapshot.active())?;
        self.store().await?;
        assert_eq!(self.edge.replica.projection_generation(), generation);
        Ok(())
    }

    fn restart(&mut self) -> TestResult {
        self.core.restart_storage(varied_entropy(), false)?;
        self.edge = resync_edge();
        self.core.restore_edge_state(&mut self.edge)
    }

    fn frame(&mut self, frame: FederationFrame) -> TestResult {
        let context = self.core.context_mut()?;
        let handled = self.edge.handle_frame(context, frame);
        handled.map_err(|error| format!("{error:?}"))?;
        Ok(())
    }

    /// Nobody waits for the storage. Returns whether the edge has something for it.
    fn idle(&mut self) -> TestResult<bool> {
        assert!(self.edge.has_idle_work());
        self.edge.continue_idle_work(self.core.context_mut()?);
        Ok(self.edge.commit.is_some())
    }

    async fn store(&mut self) -> TestResult {
        self.core.commit_staged_batch().await?;
        assert!(self.edge.batch_applied(self.core.context_mut()?).is_empty());
        Ok(())
    }

    /// The number of rows of each generation, one of which says that the others are complete.
    fn rows(&self) -> TestResult<Vec<(u64, usize)>> {
        Ok(self.core.rows_of_generations()?.into_iter().collect())
    }
}

/// What the edge says next.
async fn next_frame(queue: &mut LinkQueue) -> TestResult<FederationFrame> {
    let line = queue.recv().await.ok_or("the edge says nothing")?;
    let frame = parse_frame(line.as_str().trim_end_matches("\r\n"), EDGE_NAME);
    Ok(frame.map_err(|error| format!("{error:?}"))?)
}

#[tokio::test]
async fn the_rows_go_batch_by_batch_and_a_restart_goes_on() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 200).await?;
    relay.install(3, 200).await?;
    relay.install(4, 2).await?;
    assert_eq!(relay.rows()?, [(2, 201), (3, 201), (4, 3)]);
    assert!(relay.idle()?);
    assert!(!relay.edge.has_idle_work());
    relay.store().await?;
    assert_eq!(relay.rows()?, [(3, 146), (4, 3)]);

    relay.restart()?;
    assert_eq!(relay.edge.replica.entry_count(), 2);
    assert_eq!(relay.edge.installed, Some(COORDINATOR_DATABASE));
    assert!(relay.idle()?);
    relay.store().await?;
    assert_eq!(relay.rows()?, [(4, 3)]);
    assert!(!relay.idle()?);
    assert!(!relay.edge.has_idle_work());
    Ok(())
}

#[tokio::test]
async fn a_snapshot_that_is_not_active_yet_deletes_nothing() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 3).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    let snapshot = Snapshot::new(3, 1)?;
    relay.receive(&snapshot).await?;
    assert!(!relay.idle()?);
    assert_eq!(relay.rows()?, [(2, 4), (3, 2)]);

    relay.restart()?;
    assert_eq!(relay.edge.replica.entry_count(), 3, "it has the old copy");
    assert_eq!(relay.edge.installed, Some(COORDINATOR_DATABASE));
    assert!(!relay.idle()?);
    let _queue = resync_snapshot_link(&mut relay.edge);
    relay.frame(snapshot.active())?;
    relay.store().await?;
    assert!(relay.idle()?);
    relay.store().await?;
    assert_eq!(relay.rows()?, [(3, 2)]);
    Ok(())
}

/// It still has the copy before it, but the coordinator has kept nothing of what came after that.
#[tokio::test]
async fn an_edge_that_cannot_store_a_snapshot_asks_for_another_one() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 3).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    relay.hear(&Snapshot::new(3, 1)?)?;
    sync::continue_install(&mut relay.edge, relay.core.context_mut()?);
    let core = relay.core.state_mut()?;
    core.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    relay.edge.batch_rejected();
    assert!(relay.edge.live.is_none());

    let mut queue = resync_snapshot_link(&mut relay.edge);
    sync::begin(&mut relay.edge);
    let said = next_frame(&mut queue).await?;
    let FederationFrame::Resume {
        projection_generation,
        cursor: DeliveryCursor::At {
            delivery_sequence, ..
        },
        ..
    } = said
    else {
        return Err("it does not ask for anything".into());
    };
    assert_eq!((projection_generation, delivery_sequence), (3, u64::MAX));
    Ok(())
}

/// The edge has stored a snapshot that the coordinator cannot use any more, and gets another one.
#[tokio::test]
async fn a_snapshot_that_was_never_active_goes_when_the_next_one_comes() -> TestResult {
    for restarts in [false, true] {
        let mut relay = Stepped::new()?;
        relay.install(2, 3).await?;
        let _queue = resync_snapshot_link(&mut relay.edge);
        relay.receive(&Snapshot::new(3, 5)?).await?;
        let mut queue = resync_snapshot_link(&mut relay.edge);
        sync::begin(&mut relay.edge);
        let said = next_frame(&mut queue).await?;
        assert!(matches!(said, FederationFrame::SnapshotReady { .. }));

        let edge_server_id = EDGE;
        relay.frame(FederationFrame::ResumeSnapshot { edge_server_id })?;
        let next = Snapshot::new(4, 1)?;
        relay.receive(&next).await?;
        if restarts {
            relay.restart()?;
            let _queue = resync_snapshot_link(&mut relay.edge);
        }
        relay.frame(next.active())?;
        relay.store().await?;
        assert_eq!(relay.edge.replica.projection_generation(), 4);
        assert_eq!(relay.edge.replica.entry_count(), 1);
        assert!(relay.idle()?);
        relay.store().await?;
        assert_eq!(relay.rows()?, [(4, 2)]);
    }
    Ok(())
}

/// How far the edge has come with the last snapshot of the old database.
#[derive(Clone, Copy, Debug)]
enum Progress {
    Stored,
    StoredBeforeARestart,
    HalfStoredBeforeARestart,
}

/// The coordinator was restored from a backup. It does not know any more which generations it has
/// given to snapshots since then.
#[tokio::test]
async fn a_restored_coordinator_hears_of_the_last_snapshot_and_counts_on() -> TestResult {
    let restored = RecoveryEpoch::from_bytes([88; 16]);
    for progress in [
        Progress::Stored,
        Progress::StoredBeforeARestart,
        Progress::HalfStoredBeforeARestart,
    ] {
        let mut relay = Stepped::new()?;
        relay.install(2, 3).await?;
        let _queue = resync_snapshot_link(&mut relay.edge);
        let last = Snapshot::new(3, 300)?;
        match progress {
            Progress::Stored => relay.receive(&last).await?,
            Progress::StoredBeforeARestart => {
                relay.receive(&last).await?;
                relay.restart()?;
            }
            Progress::HalfStoredBeforeARestart => {
                relay.hear(&last)?;
                relay.edge.continue_work(relay.core.context_mut()?);
                relay.store().await?;
                relay.restart()?;
            }
        }

        let mut queue = resync_snapshot_link(&mut relay.edge);
        let live = relay.edge.live.as_mut().ok_or("no link")?;
        live.coordinator.recovery_epoch = restored;
        sync::begin(&mut relay.edge);
        let FederationFrame::Resume {
            projection_generation,
            ..
        } = next_frame(&mut queue).await?
        else {
            return Err("the edge does not ask for a snapshot".into());
        };
        let edge_server_id = EDGE;
        relay.frame(FederationFrame::ResumeSnapshot { edge_server_id })?;
        let next = Snapshot::of(restored, projection_generation + 1, 1)?;
        relay.receive(&next).await?;
        relay.frame(next.active())?;
        relay.store().await?;
        relay
            .restart()
            .map_err(|error| format!("{progress:?}: {error}"))?;
        assert_eq!(relay.edge.replica.entry_count(), 1, "{progress:?}");
    }
    Ok(())
}

/// It does not need another snapshot.
#[tokio::test]
async fn an_edge_goes_on_with_its_copy_after_a_restart() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 0).await?;
    relay.restart()?;
    let mut queue = resync_snapshot_link(&mut relay.edge);
    sync::begin(&mut relay.edge);
    let said = next_frame(&mut queue).await?;
    assert!(matches!(
        said,
        FederationFrame::Resume {
            projection_generation: 2,
            cursor: DeliveryCursor::Empty,
            ..
        }
    ));
    Ok(())
}

/// Rows of both would lie under the number.
#[tokio::test]
async fn a_snapshot_has_a_number_that_none_had_before() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 1).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    relay.receive(&Snapshot::new(4, 1)?).await?;
    let edge_server_id = EDGE;
    relay.frame(FederationFrame::ResumeSnapshot { edge_server_id })?;
    for number in [2, 3, 4] {
        let begin = Snapshot::new(number, 1)?.begin()?;
        let answer = relay.edge.handle_frame(relay.core.context_mut()?, begin);
        assert_eq!(answer.err(), Some(Violation::Consistency), "{number}");
    }
    relay.receive(&Snapshot::new(5, 1)?).await
}

/// The copy of the edge is empty. If the edge said that it goes on from there, the coordinator
/// would believe that it has the last snapshot.
#[tokio::test]
async fn an_edge_asks_for_another_snapshot_if_it_has_only_heard_of_the_last_one() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 0).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    relay.frame(Snapshot::new(3, 5)?.begin()?)?;
    let mut queue = resync_snapshot_link(&mut relay.edge);
    sync::begin(&mut relay.edge);
    let said = next_frame(&mut queue).await?;
    assert!(matches!(
        said,
        FederationFrame::Resume {
            projection_generation: 3,
            cursor: DeliveryCursor::At {
                delivery_sequence: u64::MAX,
                ..
            },
            ..
        }
    ));
    Ok(())
}

/// The coordinator has another database than the one that the edge has a copy of, and has not sent a
/// snapshot of it yet.
#[tokio::test]
async fn deleting_rows_does_not_turn_an_old_copy_into_one_of_a_new_database() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 300).await?;
    relay.install(3, 2).await?;
    let live = relay.edge.live.as_mut().ok_or("no link")?;
    live.coordinator.recovery_epoch = RecoveryEpoch::from_bytes([88; 16]);
    for left in [vec![(2, 45), (3, 3)], vec![(3, 3)]] {
        assert!(relay.idle()?);
        relay.store().await?;
        assert_eq!(relay.rows()?, left);
        relay.restart()?;
        assert_eq!(relay.edge.installed, None);
    }
    Ok(())
}

/// The edge has stored a snapshot of the new database, but the link has ended before it was active.
#[tokio::test]
async fn deleting_rows_does_not_turn_a_new_copy_into_one_of_the_old_database() -> TestResult {
    let restored = RecoveryEpoch::from_bytes([88; 16]);
    let mut relay = Stepped::new()?;
    relay.install(2, 3).await?;
    relay.install(3, 2).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    let live = relay.edge.live.as_mut().ok_or("no link")?;
    live.coordinator.recovery_epoch = restored;
    relay.receive(&Snapshot::of(restored, 4, 1)?).await?;
    relay.edge.link_closed(LinkId::new(1));
    assert!(relay.idle()?);
    relay.store().await?;
    assert_eq!(relay.rows()?, [(3, 3), (4, 2)]);
    relay.restart()?;
    assert!(sync::has_durable_ready(&relay.edge));
    Ok(())
}

#[tokio::test]
async fn rows_that_the_storage_keeps_for_now_go_after_the_next_snapshot() -> TestResult {
    let mut relay = Stepped::new()?;
    relay.install(2, 3).await?;
    relay.install(3, 3).await?;
    let _queue = resync_snapshot_link(&mut relay.edge);
    assert!(relay.idle()?);
    let core = relay.core.state_mut()?;
    core.reject_fixture_batch_before_submission(StorageError::QueueFull)?;
    relay.edge.batch_rejected();
    assert!(!relay.edge.has_idle_work());
    assert!(relay.edge.live.is_some());
    assert_eq!(relay.rows()?, [(2, 4), (3, 4)]);

    relay.install(4, 1).await?;
    assert!(relay.idle()?);
    relay.store().await?;
    assert_eq!(relay.rows()?, [(4, 2)]);
    Ok(())
}

/// Plays a coordinator that gives its edge a snapshot.
async fn give(hub: &mut Hub, generation: u64, sessions: u16) -> TestResult {
    let snapshot = Snapshot::new(generation, sessions)?;
    hub.establish().await?;
    hub.expect_frame(|frame, _| matches!(frame, FederationFrame::Resume { .. }))
        .await?;
    let edge_server_id = EDGE;
    hub.frame(FederationFrame::ResumeSnapshot { edge_server_id })
        .await?;
    hub.frame(snapshot.begin()?).await?;
    for (index, encoded) in snapshot.entries.iter().enumerate() {
        hub.object(encoded, snapshot.entry(index)?).await?;
    }
    hub.frame(snapshot.end()).await?;
    hub.expect_frame(|frame, _| matches!(frame, FederationFrame::SnapshotReady { .. }))
        .await?;
    hub.frame(snapshot.active()).await?;
    hub.expect_frame(|frame, _| matches!(frame, FederationFrame::OriginEnd { .. }))
        .await?;
    hub.send(LinkEvent::Closed).await
}

#[tokio::test]
async fn a_running_edge_deletes_them_by_itself() -> TestResult {
    let mut fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator_identity())?;
    let (node, run) = start_node(&mut fixture)?;
    let driven = async {
        let mut hub = Hub::new(node.federation.clone());
        give(&mut hub, 2, 3).await?;
        give(&mut hub, 3, 1).await?;
        for _ in 0..5_000 {
            if fixture.rows_of_generations()? == [(3, 2)].into() {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        Err("the rows of the first snapshot are still there".into())
    };
    let driven = async {
        let outcome: TestResult = driven.await;
        let _stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
        outcome
    };
    let (exit, driven) = tokio::join!(run, driven);
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    driven
}
