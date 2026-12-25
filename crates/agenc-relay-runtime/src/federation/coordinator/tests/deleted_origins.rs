//! A deletion names what the coordinator holds of a live origin. Of an origin that has ended it
//! changes nothing, and is acknowledged.
#![forbid(unsafe_code)]

use super::*;

/// Runs one session open under `origin`'s generation zero, without the
/// update a registration declares next.
async fn run_one_request(edge: &mut Edge, origin: &mut Origin, nickname: &str) -> TestResult {
    request(edge, origin, &session_open(nickname)).await?;
    let answered = answer(edge, &mut Vec::new()).await?;
    if !matches!(answered.arm, ResultArm::SessionRegistered(_)) {
        return Err("the session open was refused".into());
    }
    origin.sequence += 1;
    Ok(())
}

/// Sends the edge's deletion of `origin` naming `generation` and
/// `next_sequence`, and requires its acknowledgement at that generation.
pub(super) async fn deleted(
    edge: &mut Edge,
    origin: &Origin,
    generation: u64,
    next_sequence: u64,
) -> TestResult {
    send_deletion(edge, origin, generation, next_sequence).await?;
    loop {
        match edge.next_frame().await? {
            FederationFrame::OriginAck {
                origin_id,
                generation: acked,
                object_id: None,
                ..
            } if origin_id == origin.id && acked == generation => return Ok(()),
            FederationFrame::Event { .. } => {}
            other => {
                return Err(format!("expected the deletion's ACK, got {:?}", other.kind()).into());
            }
        }
    }
}

async fn send_deletion(
    edge: &mut Edge,
    origin: &Origin,
    generation: u64,
    next_sequence: u64,
) -> TestResult {
    edge.frame(FederationFrame::OriginDel {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation,
        next_operation_sequence: next_sequence,
    })
    .await
}

#[tokio::test]
async fn a_deletion_of_an_ended_origin_is_acknowledged_whatever_it_names() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([56; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 56);
        let mut origin = Origin::new(84);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        run_one_request(&mut edge, &mut origin, "wren").await?;
        for (generation, next_sequence) in [(0, 1), (0, 1), (1, 0), (0, 0), (7, 7)] {
            deleted(&mut edge, &origin, generation, next_sequence).await?;
        }
        deleted(&mut edge, &Origin::new(86), 0, 0).await?;
        declare(&mut edge, &mut Origin::new(85), false).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_deletion_that_names_another_state_of_a_live_origin_closes_the_link() -> TestResult {
    for (seed, generation, next_sequence) in [(57, 1, 1), (58, 0, 0)] {
        let identity = peer_identity(ServerId::from_bytes([seed; 16]), "edge.example");
        run_coordinator(&[identity], |inbox| async move {
            let mut edge = Edge::new(inbox, seed);
            let mut origin = Origin::new(seed.wrapping_add(30));
            edge.establish().await?;
            synchronize_ok(&mut edge, &mut [&mut origin]).await?;
            run_one_request(&mut edge, &mut origin, "yara").await?;
            send_deletion(&mut edge, &origin, generation, next_sequence).await?;
            edge.expect_closed().await
        })
        .await?;
    }
    Ok(())
}
