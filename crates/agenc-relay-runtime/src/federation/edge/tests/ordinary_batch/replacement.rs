#![forbid(unsafe_code)]

use super::*;

#[tokio::test]
async fn replacement_resume_waits_for_the_owned_ordinary_receipt() -> TestResult {
    let mut fixture = queued_prefix().await?;
    fixture.edge.installed = Some(COORDINATOR_DATABASE);
    let (replacement, mut queue) = link_queue(1 << 20);
    fixture.edge.link_established(
        LinkSession {
            link: LinkId::new(2),
            peer: COORDINATOR,
            peer_incarnation: HUB_INCARNATION,
            peer_recovery_epoch: COORDINATOR_EPOCH,
        },
        replacement.clone(),
    );
    assert_no_ack(&mut queue).await?;
    assert_eq!(fixture.handle.queued_bytes(), 0);
    assert_eq!(fixture.edge.cursor, Some((0, event_identity(0)?)));
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_outputs(&fixture.sink, 3);
    assert_eq!(fixture.edge.cursor, Some((2, event_identity(2)?)));
    let resume = tokio::time::timeout(std::time::Duration::from_secs(1), queue.recv())
        .await?
        .ok_or("delayed resume")?;
    let frame = parse_frame(resume.as_str().trim_end_matches("\r\n"), EDGE_NAME)
        .map_err(|error| format!("resume grammar: {error:?}"))?;
    assert!(matches!(frame, FederationFrame::Resume {
        projection_generation: 1,
        cursor: agenc_relay_federation_wire::DeliveryCursor::At { delivery_sequence: 2, event_id },
        ..
    } if event_id == event_identity(2)?));
    assert_no_ack(&mut fixture.queue).await?;
    assert_no_ack(&mut queue).await?;
    assert_eq!(replacement.queued_bytes(), 0);
    Ok(())
}

#[tokio::test]
async fn an_old_rejection_callback_cannot_abort_a_new_exclusive_prefix() -> TestResult {
    let mut fixture = queued_prefix().await?;
    for _ in 0..3 {
        fixture.edge.batch_rejected(fixture.core.context_mut()?);
    }
    assert!(matches!(
        fixture.edge.commit,
        Some(PendingCommit::OrdinaryBatch(_))
    ));
    assert_eq!(fixture.edge.phase, Phase::Active);
    assert_no_ack(&mut fixture.queue).await?;
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_next_ack(&mut fixture.queue, 2).await?;
    assert_outputs(&fixture.sink, 3);
    Ok(())
}
