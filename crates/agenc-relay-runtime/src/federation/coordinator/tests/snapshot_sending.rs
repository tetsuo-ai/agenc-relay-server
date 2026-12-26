#![forbid(unsafe_code)]

//! A snapshot is sent piece by piece as the link has room. An entry that has changed since the
//! snapshot was taken is not stored from it any more.

use agenc_relay_domain::{CanonicalCommand, NicknameValue, PlanDecision};
use agenc_relay_federation_wire::DeliveryCursor;
use agenc_relay_storage::StorageError;
use agenc_relay_testkit::DomainTestIdentity;

use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::plan_live;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const STRANGER: ServerId = ServerId::from_bytes([77; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

struct Cutting {
    fixture: StateCoreFixture,
    coordinator: FederationCoordinator,
    handle: LinkHandle,
    queue: LinkQueue,
}

/// A coordinator whose edge has a link and one session.
fn cutting() -> TestResult<Cutting> {
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(PEER, "edge.example")],
    )?;
    let context = fixture.context_mut()?;
    let seed = crate::test_support::remote_session_seed(context, PEER, "rae")?;
    let plan = context.domain().plan_session_opened(seed)?;
    crate::test_support::apply_live_plan(context, plan)?;
    let mut coordinator = standalone_coordinator(PEER);
    let (handle, queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, PEER, INCARNATION, handle.clone()));
    Ok(Cutting {
        fixture,
        coordinator,
        handle,
        queue,
    })
}

impl Cutting {
    /// Stores the open batch.
    async fn store(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        self.coordinator.batch_applied(self.fixture.context_mut()?);
        Ok(())
    }

    fn open(&mut self) -> TestResult<Result<(), Violation>> {
        let context = self.fixture.context_mut()?;
        Ok(outbox::resume(
            &mut self.coordinator,
            context,
            LinkId::new(1),
            PEER,
            9,
            DeliveryCursor::Empty,
        ))
    }

    fn progress(&mut self) -> TestResult<(usize, usize, bool)> {
        let snapshot = self
            .coordinator
            .peers
            .get(&PEER)
            .and_then(|state| state.snapshot.as_ref())
            .ok_or("no snapshot")?;
        Ok((
            snapshot.next_send,
            snapshot.entries.len(),
            snapshot.end_sent,
        ))
    }

    async fn drain(&mut self) -> usize {
        let mut lines = 0;
        while let Ok(Some(_line)) =
            tokio::time::timeout(std::time::Duration::from_millis(20), self.queue.recv()).await
        {
            lines += 1;
        }
        lines
    }
}

#[tokio::test]
async fn the_entries_of_a_snapshot_wait_until_the_link_has_room() -> TestResult {
    let mut cutting = cutting()?;
    while cutting.handle.has_room() {
        let line = FederationFrame::ResumeSnapshot {
            edge_server_id: PEER,
        };
        cutting.handle.try_send(line.render(COORDINATOR_NAME)?)?;
    }
    assert_eq!(cutting.open()?, Ok(()));
    cutting.store().await?;
    let (sent, entries, end_sent) = cutting.progress()?;
    assert!(entries > 0, "the session of the edge is an entry");
    assert_eq!((sent, end_sent), (0, false));
    assert_eq!(cutting.coordinator.links_without_room().len(), 1);

    cutting.drain().await;
    let context = cutting.fixture.context_mut()?;
    cutting.coordinator.continue_work(context);
    assert_eq!(cutting.progress()?, (entries, entries, true));
    assert!(cutting.coordinator.links_without_room().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_finished_or_foreign_snapshot_send_step_queues_nothing() -> TestResult {
    let mut cutting = cutting()?;
    assert_eq!(cutting.open()?, Ok(()));
    cutting.store().await?;
    let (sent, entries, end_sent) = cutting.progress()?;
    assert_eq!((sent, end_sent), (entries, true));
    let queued = cutting.drain().await;
    assert!(queued > 2);
    let context = cutting.fixture.context_mut()?;
    snapshot::continue_send(&mut cutting.coordinator, context, PEER);
    snapshot::continue_send(&mut cutting.coordinator, context, STRANGER);
    assert_eq!(cutting.drain().await, 0, "END is sent once");

    // A snapshot opened for an older link is never sent over a newer one.
    let (handle, mut newer) = link_queue(1 << 20);
    if let Some(snapshot) = cutting
        .coordinator
        .peers
        .get_mut(&PEER)
        .and_then(|state| state.snapshot.as_mut())
    {
        snapshot.end_sent = false;
        snapshot.next_send = 0;
    }
    let context = cutting.fixture.context_mut()?;
    cutting
        .coordinator
        .inbound(context, established(2, PEER, INCARNATION, handle));
    snapshot::continue_send(&mut cutting.coordinator, context, PEER);
    let idle = tokio::time::timeout(std::time::Duration::from_millis(50), newer.recv()).await;
    assert!(
        idle.is_err(),
        "the newer link received a stale snapshot line"
    );
    Ok(())
}

/// The row of the new nickname is there already, and the one from the snapshot would replace it.
#[tokio::test]
async fn an_entry_that_has_changed_since_the_snapshot_was_taken_is_not_stored_from_it() -> TestResult
{
    let mut cutting = cutting()?;
    assert_eq!(cutting.open()?, Ok(()));
    // The first row is refused, so that others can store something.
    let core = cutting.fixture.state_mut()?;
    core.reject_fixture_batch_before_submission(StorageError::QueueFull)?;
    cutting.coordinator.pending = None;
    let context = cutting.fixture.context_mut()?;
    context.resume_federation_peer(PEER);
    let user = context
        .domain()
        .resolve_nickname(&NicknameValue::parse("rae")?);
    let user_id = user.ok_or("user")?;
    let session = context.domain().session(user_id).ok_or("session")?;
    let identity = DomainTestIdentity {
        session_id: session.session_id(),
        user_id,
        account_id: None,
    };
    let rename = || Ok(CanonicalCommand::nick(NicknameValue::parse("ray")?));
    let PlanDecision::Mutation(plan) = plan_live(context, identity, &rename)? else {
        return Err("no new nickname".into());
    };
    let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|error| format!("{error:?}"))?;
    cutting.fixture.commit_staged_batch().await?;
    let context = cutting.fixture.context_mut()?;
    let step = snapshot::write_batch(&mut cutting.coordinator, context, PEER);
    assert!(matches!(step, snapshot::WriteStep::Skipped));
    Ok(())
}

#[test]
fn entries_that_are_gone_since_the_snapshot_was_taken_are_not_stored() -> TestResult {
    let mut cutting = cutting()?;
    assert_eq!(cutting.open()?, Ok(()));
    let entries = cutting.progress()?.1;
    // The marker batch is refused, so the writer is free to run.
    cutting
        .fixture
        .state_mut()?
        .reject_fixture_batch_before_submission(StorageError::QueueFull)?;
    let context = cutting.fixture.context_mut()?;
    snapshot::continue_write(&mut cutting.coordinator, context, PEER);
    assert!(
        matches!(
            cutting.coordinator.pending,
            Some(PendingCommit::SnapshotRows { peer: PEER })
        ),
        "a commit is already pending, so no page is staged over it"
    );
    cutting.coordinator.pending = None;
    // Every standing key of the edge was removed after the cut.
    context
        .federation_mut()
        .ok_or("projector")?
        .install_edge(PEER, &[]);
    let step = snapshot::write_batch(&mut cutting.coordinator, context, PEER);
    assert!(matches!(step, snapshot::WriteStep::Skipped));
    assert!(cutting.coordinator.pending.is_none());
    assert!(!context.is_storing());
    let written = cutting
        .coordinator
        .peers
        .get(&PEER)
        .and_then(|state| state.snapshot.as_ref())
        .map(|snapshot| snapshot.next_write);
    assert_eq!(written, Some(entries));
    snapshot::continue_write(&mut cutting.coordinator, context, PEER);
    assert!(cutting.coordinator.pending.is_none(), "nothing is left");
    Ok(())
}
