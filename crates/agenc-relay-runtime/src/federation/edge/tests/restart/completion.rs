#![forbid(unsafe_code)]

//! A result that a restored edge receives waits for the durable completion that covers it.

use agenc_relay_federation_wire::ReplayKey;
use agenc_relay_storage::federation_records::{
    FederationOriginRecord, ORIGIN_RECORD_KIND, OriginRowStatus, origin_key,
};
use agenc_relay_storage::{InitialStorageRecord, PersistentRecordValue, TableId};
use agenc_relay_types::{OriginId, RequestId};

use super::*;
use crate::federation::edge::request::{PendingKind, PendingRequest};
use crate::state_core::durable::AccountServiceDurableWrite;

mod credentials;
mod deletion;

fn request_fixture() -> TestResult<(RequestHeader, Vec<u8>)> {
    let operation = FederatedOperation::Part {
        session_id: SessionId::from_bytes([21; 16]),
        expected_session_revision: 1,
        all_channels: false,
        channels: vec![ChannelInstanceId::from_bytes([22; 16])],
        reason: "leave".to_owned(),
    };
    let header = RequestHeader {
        network_id: NETWORK,
        replay_key: ReplayKey {
            home_server_id: EDGE,
            server_incarnation: EDGE_INCARNATION,
            origin_id: OriginId::from_bytes([23; 16]),
            origin_generation: 1,
            operation_sequence: 0,
        },
        request_id: RequestId::from_bytes([24; 16]),
        opcode: operation.opcode(),
    };
    let bytes = header
        .build(&operation.to_object()?)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    Ok((header, bytes))
}

/// The committed peer checkpoint and the origin that sent `request`.
fn restart_rows(request: &RequestHeader) -> TestResult<Vec<InitialStorageRecord>> {
    let AccountServiceDurableWrite::Put {
        table,
        key,
        plaintext,
    } = installed_edge()
        .peer_row(None, 1)
        .map_err(|error| format!("{error:?}"))?
    else {
        return Err("peer row".into());
    };
    let peer = InitialStorageRecord::new(table, key, 1, plaintext.to_vec())?;
    let origin = agenc_relay_federation_wire::OriginRecord {
        network_id: NETWORK,
        home_server_id: EDGE,
        server_incarnation: EDGE_INCARNATION,
        origin_id: request.replay_key.origin_id,
        generation: 1,
        previous_origin_object_id: [1; 32],
        connection_id: agenc_relay_types::ConnectionId::from_bytes([25; 16]),
        session: Some(agenc_relay_federation_wire::OriginSession {
            session_id: SessionId::from_bytes([21; 16]),
            user_id: UserId::from_bytes([26; 16]),
        }),
        account: None,
        connection_nonce: [27; 32],
    }
    .to_object()?
    .encode_canonical()?
    .as_slice()
    .to_vec();
    let body = FederationOriginRecord {
        origin_object_id: *federation_object_id(&origin).as_bytes(),
        origin_object: origin,
        next_sequence: 1,
        status: OriginRowStatus::Live,
        flags: 0,
    }
    .encode()?;
    let table = TableId::FederationOrigin;
    let value =
        PersistentRecordValue::new(table, ORIGIN_RECORD_KIND, 1, 0, None, Vec::new(), body)?
            .encode()?;
    let key = origin_key(
        EDGE,
        EDGE_INCARNATION,
        *request.replay_key.origin_id.as_bytes(),
        1,
    )?;
    Ok(vec![peer, InitialStorageRecord::new(table, key, 1, value)?])
}

/// Delivers the ordered event that completes `request`.
fn deliver_completion(
    base: &mut EdgeFederation,
    fixture: &mut StateCoreFixture,
    request: RequestHeader,
) -> TestResult {
    let event = ProjectedEvent::RequestCompleted {
        resulting_state_generation: 10,
    };
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: EDGE,
        projection_generation: 1,
        coordinator_state_generation: 10,
        delivery_sequence: 0,
        event_id: EventId::from_bytes([78; 16]),
        event_kind: event.kind(),
        correlation: Some(RequestCorrelation {
            replay_key: request.replay_key,
            request_id: request.request_id,
        }),
    };
    let bytes = header
        .build(&event_arm_object(&event).map_err(|e| format!("{e:?}"))?)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    let descriptor = agenc_relay_federation_wire::EventDescriptor {
        target_server_id: EDGE,
        delivery_sequence: 0,
        event_id: header.event_id,
        object_id: federation_object_id(&bytes),
    };
    let object = resync_assembled(&bytes, |fragment| FederationFrame::Event {
        descriptor,
        fragment,
    })?;
    assert!(
        events::receive(base, fixture.context_mut()?, descriptor, &object)
            .is_ok_and(|outputs| outputs.is_empty())
    );
    Ok(())
}

fn result_object(
    header: &RequestHeader,
    request: &[u8],
    replies: Vec<WireMessage>,
) -> TestResult<(OperationDescriptor, AssembledObject)> {
    let arm = ResultArm::Committed {
        resulting_state_generation: 10,
    };
    let result = ResultHeader {
        network_id: NETWORK,
        replay_key: header.replay_key,
        request_id: header.request_id,
        request_object_id: federation_object_id(request),
        completion_event_id: Some(EventId::from_bytes([78; 16])),
        result_kind: arm.kind(),
    };
    let replies = replies
        .iter()
        .map(reply_object)
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = result
        .build(&arm.to_object()?, replies)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    let descriptor = OperationDescriptor {
        addressed_server_id: COORDINATOR,
        server_incarnation: header.replay_key.server_incarnation,
        origin_id: header.replay_key.origin_id,
        origin_generation: header.replay_key.origin_generation,
        operation_sequence: header.replay_key.operation_sequence,
        request_id: header.request_id,
        object_id: federation_object_id(&bytes),
    };
    let mut assembler = FragmentAssembler::new();
    for fragment in split_fragments(descriptor.object_id, &bytes)? {
        let frame = FederationFrame::Result {
            descriptor,
            fragment,
        };
        let (_, key) = carrier_of(&frame).map_err(|e| e.to_string())?;
        if let AssemblyProgress::Complete(object) =
            assembler.admit(key, frame.fragment().ok_or("fragment")?, 0)?
        {
            return Ok((descriptor, object));
        }
    }
    Err("incomplete result".into())
}

fn install_request(base: &mut EdgeFederation, header: RequestHeader, bytes: Vec<u8>) -> TestResult {
    let message = parse_message(FramedLine::new("PART #kept")?)?.ok_or("command")?;
    base.pending.insert(
        header.request_id,
        PendingRequest {
            sink_gone: false,
            result_bytes: Vec::new(),
            generation: ConnectionGeneration::new(1),
            kind: PendingKind::Command {
                echo_channels: None,
                message: Box::new(message),
            },
            header,
            bytes,
            sent: true,
            result: None,
            replies: Vec::new(),
            join_echoes: Vec::new(),
            message_echoes: Vec::new(),
            completion: None,
            completion_generation: None,
            completion_coverage: None,
        },
    );
    Ok(())
}
