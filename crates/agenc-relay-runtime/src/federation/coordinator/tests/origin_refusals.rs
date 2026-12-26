#![forbid(unsafe_code)]

//! An edge resets its origins once over each link, after it has got its copy, and names its own
//! incarnation. A declaration has to agree with the record that it carries.

use agenc_relay_types::OriginId;

use super::ended_edges::is_linked;
use super::stepped_relay::SteppedRelay;
use super::*;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

fn frame(link: u64, frame: FederationFrame) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer: PEER,
        event: LinkEvent::Frame(frame),
        charge: None,
    }
}

fn reset(incarnation: ServerIncarnation) -> FederationFrame {
    FederationFrame::OriginReset {
        coordinator_server_id: COORDINATOR,
        server_incarnation: incarnation,
    }
}

fn live(coordinator: &FederationCoordinator) -> TestResult<bool> {
    Ok(coordinator.peers.get(&PEER).ok_or("peer")?.live.is_some())
}

fn linked() -> TestResult<(StateCoreFixture, FederationCoordinator, LinkQueue)> {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut coordinator = standalone_coordinator(PEER);
    let (handle, queue) = link_queue(1 << 20);
    coordinator.inbound(
        fixture.context_mut()?,
        established(1, PEER, INCARNATION, handle),
    );
    deliver_live(&mut coordinator, PEER)?;
    Ok((fixture, coordinator, queue))
}

/// It has not asked yet how to go on, or it has to wait for a new copy.
#[tokio::test]
async fn an_edge_declares_its_connections_only_after_it_has_got_its_copy() -> TestResult {
    for has_asked in [false, true] {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        edge.establish().await?;
        if has_asked {
            edge.last_ack = Some((u64::MAX, EventId::from_bytes([0; 16])));
            edge.resume().await?;
        }
        edge.origins(false).await?;
        relay.settle().await?;
        assert!(!is_linked(&relay, &edge)?, "{has_asked}");
        let out_of_turn = LinkCloseReason::Violation(Violation::Phase);
        assert_eq!(edge.queue.ended().await, out_of_turn);
    }
    Ok(())
}

#[tokio::test]
async fn an_origin_reset_names_the_incarnation_of_the_link() -> TestResult {
    for (incarnation, violations) in [
        (ServerIncarnation::from_bytes([99; 16]), 1),
        (INCARNATION, 0),
    ] {
        let (mut fixture, mut coordinator, _queue) = linked()?;
        coordinator.inbound(fixture.context_mut()?, frame(1, reset(incarnation)));
        assert_eq!(coordinator.counters().violations, violations);
        assert_eq!(live(&coordinator)?, violations == 0);
        assert!(!fixture.context_mut()?.is_storing());
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_resets_its_origins_once_over_each_link() -> TestResult {
    let (mut fixture, mut coordinator, queue) = linked()?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, frame(1, reset(INCARNATION)));
    assert!(live(&coordinator)?);
    coordinator.inbound(context, frame(1, reset(INCARNATION)));
    assert!(!live(&coordinator)?);
    let out_of_turn = LinkCloseReason::Violation(Violation::Phase);
    assert_eq!(queue.ended().await, out_of_turn);

    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(2, PEER, INCARNATION, handle));
    deliver_live(&mut coordinator, PEER)?;
    coordinator.inbound(context, frame(2, reset(INCARNATION)));
    assert_eq!(coordinator.counters().violations, 1);
    assert!(live(&coordinator)?);
    Ok(())
}

fn origin_record(network: NetworkId, generation: u64) -> OriginRecord {
    OriginRecord {
        network_id: network,
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([70; 16]),
        generation,
        session: None,
        account: None,
    }
}

fn declaration(
    record: &OriginRecord,
    descriptor_generation: u64,
) -> TestResult<(ObjectCarrier, AssembledObject)> {
    let encoded = record.to_object()?.encode_canonical()?;
    let bytes = encoded.as_slice().to_vec();
    let object_id = federation_object_id(&bytes);
    let descriptor = OriginDescriptor {
        coordinator_server_id: COORDINATOR,
        server_incarnation: INCARNATION,
        origin_id: record.origin_id,
        generation: descriptor_generation,
        object_id,
    };
    let mut assembler = FragmentAssembler::new();
    let mut assembled = None;
    let mut carrier = None;
    for fragment in split_fragments(object_id, &bytes)? {
        let built = FederationFrame::OriginAdd {
            descriptor,
            fragment,
        };
        let (this_carrier, key) = carrier_of(&built).map_err(LinkCloseReason::label)?;
        let fragment = built.fragment().ok_or("frame without fragment")?;
        carrier = Some(this_carrier);
        if let AssemblyProgress::Complete(object) = assembler.admit(key, fragment, 0)? {
            assembled = Some(object);
        }
    }
    match (assembled, carrier) {
        (Some(object), Some(carrier)) => Ok((carrier, object)),
        _ => Err("the declaration did not assemble".into()),
    }
}

#[tokio::test]
async fn an_origin_declaration_must_agree_with_its_record_and_this_network() -> TestResult {
    let disagreeing = [
        declaration(&origin_record(NETWORK, 0), 1)?,
        declaration(&origin_record(NetworkId::from_bytes([99; 32]), 0), 0)?,
    ];
    for (carrier, object) in disagreeing {
        let (mut fixture, mut coordinator, _queue) = linked()?;
        coordinator.inbound(fixture.context_mut()?, frame(1, reset(INCARNATION)));
        assert_eq!(coordinator.counters().violations, 0);
        // The reset commits before the declaration is looked at.
        if fixture.context_mut()?.is_storing() {
            fixture.commit_staged_batch().await?;
            coordinator.batch_applied(fixture.context_mut()?);
        }
        assert!(coordinator.pending.is_none());
        coordinator.inbound(
            fixture.context_mut()?,
            FederationInbound {
                link: LinkId::new(1),
                peer: PEER,
                event: LinkEvent::Object { carrier, object },
                charge: None,
            },
        );
        assert_eq!(coordinator.counters().violations, 1);
        assert!(!live(&coordinator)?);
        assert!(coordinator.pending.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn the_end_of_the_declarations_comes_once_after_a_reset() -> TestResult {
    let end = || FederationFrame::OriginEnd {
        coordinator_server_id: COORDINATOR,
        server_incarnation: INCARNATION,
    };
    let (mut fixture, mut coordinator, _queue) = linked()?;
    coordinator.inbound(fixture.context_mut()?, frame(1, end()));
    assert_eq!(coordinator.counters().violations, 1, "without a reset");
    assert!(!live(&coordinator)?);

    let (mut fixture, mut coordinator, mut queue) = linked()?;
    coordinator.inbound(fixture.context_mut()?, frame(1, reset(INCARNATION)));
    assert!(!fixture.context_mut()?.is_storing(), "it is not ready");
    coordinator.inbound(fixture.context_mut()?, frame(1, end()));
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let line = queue.recv().await.ok_or("line")?;
    let answer = parse_frame(line.as_str().trim_end_matches("\r\n"), COORDINATOR_NAME)
        .map_err(|error| format!("{error:?}"))?;
    assert!(matches!(answer, FederationFrame::OriginReady { .. }));
    assert!(live(&coordinator)?);
    coordinator.inbound(fixture.context_mut()?, frame(1, end()));
    assert_eq!(coordinator.counters().violations, 1, "a second time");
    assert!(!live(&coordinator)?);
    Ok(())
}

#[tokio::test]
async fn a_deletion_of_a_fenced_origin_is_acknowledged_and_changes_nothing() -> TestResult {
    let (mut fixture, mut coordinator, mut queue) = linked()?;
    coordinator.inbound(fixture.context_mut()?, frame(1, reset(INCARNATION)));
    let (carrier, object) = declaration(&origin_record(NETWORK, 0), 0)?;
    coordinator.inbound(
        fixture.context_mut()?,
        FederationInbound {
            link: LinkId::new(1),
            peer: PEER,
            event: LinkEvent::Object { carrier, object },
            charge: None,
        },
    );
    while fixture.context_mut()?.is_storing() {
        fixture.commit_staged_batch().await?;
        coordinator.batch_applied(fixture.context_mut()?);
    }
    let key = OriginKey {
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([70; 16]),
    };
    let declared = coordinator.origins.origin(&key).ok_or("origin")?;
    let fenced = agenc_relay_domain::federation::OriginEntry {
        status: agenc_relay_domain::federation::OriginStatus::Fenced,
        ..declared
    };
    coordinator.origins.restore_origin(key, fenced);
    while let Ok(Some(_line)) =
        tokio::time::timeout(std::time::Duration::from_millis(20), queue.recv()).await
    {}
    for (generation, next) in [(0, 0), (1, 0), (0, 5)] {
        coordinator.inbound(
            fixture.context_mut()?,
            frame(
                1,
                FederationFrame::OriginDel {
                    coordinator_server_id: COORDINATOR,
                    server_incarnation: INCARNATION,
                    origin_id: key.origin_id,
                    generation,
                    next_operation_sequence: next,
                },
            ),
        );
        assert_eq!(
            coordinator.counters().violations,
            0,
            "({generation}, {next})"
        );
        assert!(live(&coordinator)?);
        assert!(!fixture.context_mut()?.is_storing());
        let line = tokio::time::timeout(std::time::Duration::from_secs(1), queue.recv())
            .await?
            .ok_or("acknowledgement")?;
        let acknowledged = parse_frame(line.as_str().trim_end_matches("\r\n"), COORDINATOR_NAME)
            .map_err(|error| format!("{error:?}"))?;
        assert!(
            matches!(
                acknowledged,
                FederationFrame::OriginAck {
                    generation: acked,
                    object_id: None,
                    ..
                } if acked == generation
            ),
            "({generation}, {next})"
        );
        let entry = coordinator.origins.origin(&key).ok_or("origin")?;
        assert_eq!(
            (entry.status, entry.generation),
            (agenc_relay_domain::federation::OriginStatus::Fenced, 0)
        );
    }
    Ok(())
}
