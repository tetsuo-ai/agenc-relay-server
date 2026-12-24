//! Results at the limits of the protocol.

use std::error::Error;

use agenc_relay_federation_wire::access::opaque;
use agenc_relay_federation_wire::{
    FederationHash32, ReplayKey, ResultHeader, SchemaObject, WireValue,
};
use agenc_relay_types::{
    FederationOpcode, NetworkId, OriginId, RequestId, ServerId, ServerIncarnation,
};

use crate::federation::codec::presence;
use crate::federation::codec::results::{ResultArm, ResultObject, encode_result, result_budget};
use crate::query_pages::MAX_PAGE_REPLIES;

const MAX_PARAMETERS: usize = 15;

fn longest_reply() -> Result<SchemaObject, Box<dyn Error>> {
    let mut parameters = Vec::with_capacity(MAX_PARAMETERS);
    for _ in 0..MAX_PARAMETERS {
        parameters.push(SchemaObject::new(
            "FederationParameter",
            vec![opaque(b"p")?],
        )?);
    }
    Ok(SchemaObject::new(
        "FederationReply",
        vec![
            opaque(b"352")?,
            WireValue::Vector(parameters),
            presence(true),
            opaque(b"text")?,
        ],
    )?)
}

#[test]
fn a_page_with_the_most_replies_and_parameters_is_read() -> Result<(), Box<dyn Error>> {
    let arm = ResultArm::ReplyPage {
        snapshot_token: [1; 32],
        page_sequence: 0,
        next_cursor: None,
    };
    let header = ResultHeader {
        network_id: NetworkId::from_bytes([2; 32]),
        replay_key: ReplayKey {
            home_server_id: ServerId::from_bytes([3; 16]),
            server_incarnation: ServerIncarnation::from_bytes([4; 16]),
            origin_id: OriginId::from_bytes([5; 16]),
            origin_generation: 1,
            operation_sequence: 0,
        },
        request_id: RequestId::from_bytes([6; 16]),
        request_object_id: FederationHash32::from_bytes([7; 32]),
        completion_event_id: None,
        result_kind: arm.kind(),
    };
    let replies = (0..MAX_PAGE_REPLIES)
        .map(|_| longest_reply())
        .collect::<Result<_, _>>()?;
    let bytes = encode_result(FederationOpcode::DirectoryQuery, &header, &arm, replies)?;
    let result = ResultObject::read(&bytes, &mut result_budget())?;
    assert_eq!(result.replies()?.len(), MAX_PAGE_REPLIES);
    Ok(())
}
