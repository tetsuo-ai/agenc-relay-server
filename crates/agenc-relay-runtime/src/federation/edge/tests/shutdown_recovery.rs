//! An edge runs the four-phase shutdown to completion inside its budgets while
//! the coordinator owes it an answer, and finds everything that it has stored
//! when it starts again.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agenc_relay_storage::{ReadPlan, StoredKey, TableId};

use super::*;
use crate::state_core::inbox::LifecycleControl;
use crate::supervisor::{
    PhaseOutcome, ShutdownFailure, ShutdownHooks, ShutdownPhase, ShutdownPlan, run_shutdown,
};

/// A stored row: its exact key and its sealed bytes.
type StoredRow = (StoredKey, Vec<u8>);

/// Tightened budgets: every phase below is a fraction of the defaults,
/// so a run that completes here also completes inside the configured plan.
pub(super) fn tightened_plan() -> TestResult<ShutdownPlan> {
    Ok(ShutdownPlan::new(
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(2),
    )?)
}

/// The physical close the connection task reports once drain has enqueued
/// the connection's final line.
pub(super) struct PendingClose {
    closes: ConnectionClosePort,
    generation: ConnectionGeneration,
    final_line_sequence: u64,
}

impl PendingClose {
    fn publish(&self) -> Result<(), ShutdownFailure> {
        let reason = CloseReason::Shutdown;
        report_closed(
            &self.closes,
            self.generation,
            reason,
            self.final_line_sequence,
        )
        .map_err(|_| ShutdownFailure::Writer)
    }
}

/// Drives the edge's state owner through the four phases and reports the
/// connection's physical close from the drain phase, as the daemon does.
pub(super) struct EdgeHooks {
    pub(super) lifecycle: LifecycleControl,
    pub(super) close: Option<PendingClose>,
    pub(super) stop_deadline_expired: Arc<AtomicBool>,
}

impl ShutdownHooks for EdgeHooks {
    fn run(
        &mut self,
        phase: ShutdownPhase,
        _budget: Duration,
    ) -> impl Future<Output = Result<(), ShutdownFailure>> + Send {
        let lifecycle = self.lifecycle.clone();
        let close = (phase == ShutdownPhase::Drain)
            .then(|| self.close.take())
            .flatten();
        let requested = match phase {
            ShutdownPhase::Quiesce => LifecyclePhase::Quiesce,
            ShutdownPhase::Drain => LifecyclePhase::Drain,
            ShutdownPhase::Flush => LifecyclePhase::Flush,
            ShutdownPhase::Stop => LifecyclePhase::Stop,
        };
        async move {
            if let Some(close) = close {
                close.publish()?;
            }
            lifecycle
                .request(requested)
                .await
                .map_err(|_| ShutdownFailure::StateCore)
        }
    }

    fn stop_deadline_expired(&mut self) {
        self.stop_deadline_expired.store(true, Ordering::Release);
    }
}

/// The rows of the copy that the edge keeps, and of the coordinator.
fn stored_rows(fixture: &StateCoreFixture) -> TestResult<Vec<StoredRow>> {
    let mut rows = Vec::new();
    for table in [TableId::EdgeProjection, TableId::FederationPeer] {
        let plan = ReadPlan::range(
            table,
            StoredKey::new(vec![0; 16])?,
            StoredKey::new(vec![255; 64])?,
            4_096,
            agenc_relay_storage::MAX_RANGE_READ_BYTES,
        )?;
        let records = fixture.read_rows(plan)?.records;
        rows.extend(
            records
                .into_iter()
                .map(|record| (record.key, record.sealed_record)),
        );
    }
    Ok(rows)
}

/// Registers `quinn` through the coordinator and returns the client.
async fn register_through_hub(
    hub: &mut Hub,
    inbox: mpsc::Sender<StateCoreMessage>,
) -> TestResult<Client> {
    hub.establish().await?;
    hub.synchronize().await?;
    let mut client = Client::open(inbox, 1).await?;
    hub.ack_origin().await?;
    client.line("NICK quinn").await?;
    client.line("USER quinn 0 * :Quinn Real").await?;
    let (header, operation, bytes) = hub.next_request().await?;
    if !matches!(operation, FederatedOperation::SessionOpen { .. }) {
        return Err("expected session_open".into());
    }
    hub.open_session((&header, &bytes), "quinn", None).await?;
    client.wait_for(" 001 quinn ").await?;
    hub.ack_origin().await?;
    Ok(client)
}

#[tokio::test]
async fn an_edge_stops_inside_its_budgets_with_an_unanswered_federated_request() -> TestResult {
    let mut fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator_identity())?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver)?;
    let (close_port, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let storage = &fixture;
    let driven = drive_edge_stop(federation, inbox, close_port, lifecycle, storage);
    let run = parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        crate::cancel::CancellationToken::root(),
    );
    let (exit, driver) = tokio::join!(run, driven);
    let stored = driver?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(
        parts.state.context().sessions().is_empty(),
        "the stop stranded a physical session"
    );
    let (bridge, crypto) = parts.state.into_bridges();
    drop((bridge, crypto));
    fixture.restart_registration_storage(varied_entropy())?;
    assert!(stored_rows(&fixture)? == stored);
    Ok(())
}

/// Leaves one request unanswered with the link lost, proves that the client
/// never saw a reply, and then runs the real four-phase driver.
async fn drive_edge_stop(
    federation: mpsc::Sender<FederationInbound>,
    inbox: mpsc::Sender<StateCoreMessage>,
    closes: ConnectionClosePort,
    lifecycle: LifecycleControl,
    fixture: &StateCoreFixture,
) -> TestResult<Vec<StoredRow>> {
    let mut hub = Hub::new(federation);
    let mut client = register_through_hub(&mut hub, inbox.clone()).await?;
    client.line("JOIN #recovery").await?;
    let (_header, operation, _bytes) = hub.next_request().await?;
    assert_eq!(asked(&operation)?.0, "JOIN #recovery");
    hub.send(LinkEvent::Closed).await?;
    let stored = stored_rows(fixture)?;
    assert!(!stored.is_empty(), "the edge has stored nothing");
    assert!(
        !client
            .sink
            .lines()
            .iter()
            .any(|line| line.contains(" JOIN ")),
        "the edge answered a request its coordinator never committed"
    );
    run_bounded_edge_stop(lifecycle, closes, &client).await?;
    drop(inbox);
    Ok(stored)
}

/// Runs the four phases and requires each one inside its own budget.
async fn run_bounded_edge_stop(
    lifecycle: LifecycleControl,
    closes: ConnectionClosePort,
    client: &Client,
) -> TestResult {
    let plan = tightened_plan()?;
    let expired = Arc::new(AtomicBool::new(false));
    let mut hooks = EdgeHooks {
        lifecycle,
        close: Some(PendingClose {
            closes,
            generation: client.generation,
            final_line_sequence: client.sequence,
        }),
        stop_deadline_expired: Arc::clone(&expired),
    };
    let (_signals, mut signal_receiver) = mpsc::channel(4);
    let started = tokio::time::Instant::now();
    let report = run_shutdown(plan, &mut hooks, &mut signal_receiver).await;
    assert!(
        started.elapsed() <= plan.total(),
        "the stop exceeded its total budget"
    );
    assert!(
        !expired.load(Ordering::Acquire),
        "the stop deadline expired"
    );
    assert_eq!(report.first_problem(), None, "{report:?}");
    for phase in ShutdownPhase::ALL {
        assert_eq!(report.outcome(phase), PhaseOutcome::Completed, "{report:?}");
    }
    Ok(())
}
