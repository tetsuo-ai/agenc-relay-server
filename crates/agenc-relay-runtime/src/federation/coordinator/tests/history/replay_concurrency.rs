//! Replay metadata reads retain exclusive history ownership until body delivery.
#![forbid(unsafe_code)]

use super::*;
use agenc_relay_domain::federation::{
    EdgeLink, EdgePhase, OperationKey, OriginEntry, OriginKey, OriginPrincipal, OriginStatus,
    RetainedRequest,
};

fn retain_request(coordinator: &mut FederationCoordinator, header: RequestHeader, bytes: &[u8]) {
    let replay = header.replay_key;
    let origin = OriginKey {
        home_server_id: replay.home_server_id,
        server_incarnation: replay.server_incarnation,
        origin_id: replay.origin_id,
    };
    coordinator.origins.restore_edge(
        replay.home_server_id,
        EdgeLink {
            server_incarnation: replay.server_incarnation,
            phase: EdgePhase::Ready,
        },
    );
    coordinator.origins.restore_origin(
        origin,
        OriginEntry {
            generation: replay.origin_generation,
            next_sequence: replay.operation_sequence.saturating_add(1),
            object_id: [1; 32],
            principal: OriginPrincipal::UNREGISTERED,
            status: OriginStatus::Live,
            deleted_after: None,
        },
    );
    coordinator.retained.insert(
        OperationKey {
            origin,
            generation: replay.origin_generation,
            sequence: replay.operation_sequence,
        },
        RetainedRequest {
            request_id: header.request_id,
            request_object_id: *federation_object_id(bytes).as_bytes(),
        },
    );
}

#[tokio::test]
async fn history_duplicate_waits_while_the_original_metadata_read_is_pending() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let (inbox, mut receiver) = mpsc::channel(8);
    let mut edge = Edge::new(inbox, 41);
    let mut origin = Origin::new(61);
    let operation = latest(SessionId::from_bytes([70; 16]), 1, None);
    let bytes = request(&mut edge, &mut origin, &operation).await?;
    let header = RequestHeader::from_object(&SchemaObject::decode_exact(
        "FederationRequest",
        &bytes,
        &mut DecodeBudget::new(2048, 64),
    )?)?;
    send_request(&mut edge, &header, &bytes).await?;
    let mut coordinator = standalone_coordinator(edge.server_id);
    let link = established(
        edge.link.get(),
        edge.server_id,
        edge.incarnation,
        edge.handle.clone(),
    );
    coordinator.inbound(fixture.context_mut()?, link);
    retain_request(&mut coordinator, header, &bytes);
    for _ in 0..2 {
        let message = receiver.recv().await.ok_or("request object")?;
        let LinkEvent::Object {
            carrier: ObjectCarrier::Request(descriptor),
            object,
        } = message.event
        else {
            return Err("request carrier".into());
        };
        crate::federation::coordinator::intake::receive(
            &mut coordinator,
            fixture.context_mut()?,
            message.peer,
            QueuedRequest {
                link: message.link,
                descriptor,
                object,
                charge: None,
            },
        )
        .map_err(|error| format!("{error:?}"))?;
    }
    assert!(coordinator.replay.is_some());
    assert_eq!(
        coordinator
            .peers
            .get(&edge.server_id)
            .ok_or("peer")?
            .queued
            .len(),
        1,
        "the second request waits until the first is answered"
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_history_retries_each_receive_the_original_page() -> TestResult {
    run_history(|inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session, _) = open_session(&mut edge, &mut origin, "reader", &mut Vec::new()).await?;
        join_channel(&mut edge, &mut origin, session, "#history").await?;
        speak(
            &mut edge,
            &mut origin,
            session,
            "immutable concurrent replay",
        )
        .await?;
        let bytes = request(&mut edge, &mut origin, &latest(session, 1, None)).await?;
        let mut events = Vec::new();
        let original = answer(&mut edge, &mut events).await?;
        assert!(matches!(original.arm, ResultArm::HistoryPage(_)));
        let header = RequestHeader::from_object(&SchemaObject::decode_exact(
            "FederationRequest",
            &bytes,
            &mut DecodeBudget::new(2048, 64),
        )?)?;
        send_request(&mut edge, &header, &bytes).await?;
        send_request(&mut edge, &header, &bytes).await?;
        for _ in 0..2 {
            let replay = answer(&mut edge, &mut events).await?;
            assert_eq!(replay.bytes, original.bytes);
        }
        assert!(events.is_empty());
        Ok(())
    })
    .await
}
