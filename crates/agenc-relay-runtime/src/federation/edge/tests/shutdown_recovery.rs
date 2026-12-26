//! An edge stops although its coordinator owes it an answer, and finds everything that it has stored
//! when it starts again.
#![forbid(unsafe_code)]

use agenc_relay_storage::{ReadPlan, StoredKey, TableId};

use super::*;
use crate::state_core::inbox::LifecycleControl;
use crate::test_support::{STOP, go_through};

/// A stored row: its exact key and its sealed bytes.
type StoredRow = (StoredKey, Vec<u8>);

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
async fn an_edge_stops_although_its_coordinator_owes_it_an_answer() -> TestResult {
    let mut fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator_identity())?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver);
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

/// Leaves a request without an answer, because the link is lost, and stops the edge.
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
    go_through(&lifecycle, &STOP[..2]).await?;
    // The client has read its last line, so its connection ends.
    let (generation, last_line) = (client.generation, client.sequence);
    report_closed(&closes, generation, CloseReason::Shutdown, last_line)?;
    go_through(&lifecycle, &STOP[2..]).await?;
    drop(inbox);
    Ok(stored)
}
