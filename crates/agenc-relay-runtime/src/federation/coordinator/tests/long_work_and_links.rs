//! Long work of the coordinator and what the links bring take turns.
#![forbid(unsafe_code)]

use super::declared_together::{many, send_declaration};
use super::*;

/// So many that their end takes ten batches.
const CONNECTIONS: u16 = 1_280;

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
        // The first batch stores the command. Then one of the long work comes before each answer.
        assert_eq!(answered, [3, 5, 7, 9, 11]);
        Ok(())
    })
    .await
}
