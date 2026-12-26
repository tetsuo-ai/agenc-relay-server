//! Long work of the coordinator and everything else take turns.
#![forbid(unsafe_code)]

use super::declared_together::{many, send_declaration};
use super::*;
use crate::federation::edge::Client;

const CONNECTIONS: u16 = 1_280;

/// So many batches does their end take.
const BATCHES: u64 = 10;

/// Links an edge that has many connections.
async fn crowded(mut edge: Edge) -> TestResult<Edge> {
    edge.establish().await?;
    synchronize_ok(&mut edge, &mut []).await?;
    let mut origins = many(CONNECTIONS);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    for _ in &origins {
        let answer = edge.next_wire_frame().await?;
        assert!(matches!(answer, FederationFrame::OriginAck { .. }));
    }
    Ok(edge)
}

/// A client of the edge enters a channel. Returns the number of the batch that has stored it.
async fn enter(edge: &mut Edge, guest: &mut Origin, channel: &str) -> TestResult<u64> {
    let (session, _) = guest.session.ok_or("no session")?;
    request(edge, guest, &said(session, &format!("JOIN {channel}"))).await?;
    guest.sequence += 1;
    let mut events = Vec::new();
    answer(edge, &mut events).await?;
    let (joined, _) = events.last().ok_or("no event")?;
    Ok(joined.coordinator_state_generation)
}

#[tokio::test]
async fn the_requests_of_an_edge_and_the_end_of_another_one_take_turns() -> TestResult {
    let identities = [
        peer_identity(ServerId::from_bytes([44; 16]), "edge-a.example"),
        peer_identity(ServerId::from_bytes([45; 16]), "edge-b.example"),
    ];
    run_coordinator_with_admin(&identities, |inbox, operator| async move {
        let leaving = crowded(Edge::new(inbox.clone(), 44)).await?;
        let mut staying = Edge::new(inbox, 45);
        staying.establish().await?;
        let mut guest = Origin::new(70);
        synchronize_ok(&mut staying, &mut [&mut guest]).await?;
        open_session(&mut staying, &mut guest, "guest", &mut Vec::new()).await?;
        let before = enter(&mut staying, &mut guest, "#before").await?;
        assert_eq!(operator.lock_out(leaving.server_id).await, Ok(()));
        let mut answered = Vec::new();
        for number in 0..5 {
            let batch = enter(&mut staying, &mut guest, &format!("#c{number}")).await?;
            answered.push(batch - before);
        }
        // The first batch stores the command, and each answer has one of its own. The others are
        // those of the long work. It has at least one turn before each answer, as long as it lasts.
        let long: Vec<u64> = answered
            .iter()
            .zip(2..)
            .map(|(all, rest)| all - rest)
            .collect();
        let is_fair = |two: &[u64]| two[1] > two[0] || two[0] == BATCHES;
        assert!(
            long[0] < BATCHES && long.windows(2).all(is_fair),
            "{long:?}"
        );
        Ok(())
    })
    .await
}

/// Whoever has left should not be seen for long.
#[tokio::test]
async fn a_client_that_leaves_is_gone_before_the_end_of_long_work() -> TestResult {
    let identities = [
        peer_identity(ServerId::from_bytes([44; 16]), "edge-a.example"),
        peer_identity(ServerId::from_bytes([45; 16]), "edge-b.example"),
    ];
    run_coordinator_with_clients(&identities, |ends| async move {
        let leaving = crowded(Edge::new(ends.links.clone(), 44)).await?;
        let mut staying = Edge::new(ends.links, 45);
        staying.establish().await?;
        let mut guest = Origin::new(70);
        synchronize_ok(&mut staying, &mut [&mut guest]).await?;
        open_session(&mut staying, &mut guest, "guest", &mut Vec::new()).await?;
        enter(&mut staying, &mut guest, "#lounge").await?;
        let mut client = Client::open(ends.clients, 1).await?;
        client.line("NICK neighbour").await?;
        client.line("USER neighbour 0 * :Neighbour").await?;
        client.line("JOIN #lounge").await?;
        let mut before = 0;
        while !client.sink.has_line(" 366 ") {
            let (joined, _) = next_event(&mut staying).await?;
            before = joined.coordinator_state_generation;
        }
        // Nothing that an edge has said waits any more when this is answered.
        assert!(ends.operator.links().await.is_ok());
        assert_eq!(ends.operator.lock_out(leaving.server_id).await, Ok(()));
        client.close(&ends.closes)?;
        let (gone, event) = next_event(&mut staying).await?;
        assert!(matches!(event, ProjectedEvent::SessionHidden { .. }));
        // The work for the edge takes more than ten batches.
        let batches = gone.coordinator_state_generation - before;
        assert!(batches < 5, "{batches}");
        Ok(())
    })
    .await
}
