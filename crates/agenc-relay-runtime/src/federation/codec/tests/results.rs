//! Results at the limits of the protocol.

use std::error::Error;

use agenc_relay_client_wire::{WireMessage, numeric_reply};
use agenc_relay_federation_wire::access::opaque;
use agenc_relay_federation_wire::{
    FederationHash32, ReplayKey, ResultHeader, SchemaObject, WireValue,
};
use agenc_relay_types::{
    FederationOpcode, LoginOutcome, NetworkId, OriginId, RequestId, ServerId, ServerIncarnation,
};

use crate::federation::codec::presence;
use crate::federation::codec::results::{
    ResultArm, ResultObject, encode_result, reply_line, reply_object, result_budget,
};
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
            opaque(b"")?,
            opaque(b"352")?,
            WireValue::Vector(parameters),
            presence(true),
            opaque(b"text")?,
        ],
    )?)
}

fn header_of(arm: &ResultArm) -> ResultHeader {
    ResultHeader {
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
        result_kind: arm.kind(),
    }
}

#[test]
fn the_answer_to_a_login_is_read_as_it_was_written() -> Result<(), Box<dyn Error>> {
    // The longest one that the protocol has room for, and the shortest.
    for (outcome, answer) in [
        (LoginOutcome::Continue, vec![1; 8_192]),
        (LoginOutcome::Accepted, vec![2; 560]),
        (LoginOutcome::Refused, Vec::new()),
    ] {
        let arm = ResultArm::LoginAnswered { outcome, answer };
        let header = header_of(&arm);
        let bytes = encode_result(FederationOpcode::Login, &header, &arm, Vec::new())?;
        let result = ResultObject::read(&bytes, &mut result_budget())?;
        assert!(result.arm == arm, "{outcome:?}");
        // No other operation has such an answer.
        assert!(
            encode_result(FederationOpcode::SessionOpen, &header, &arm, Vec::new()).is_err(),
            "{outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn a_page_with_the_most_replies_and_parameters_is_read() -> Result<(), Box<dyn Error>> {
    let arm = ResultArm::ReplyPage {
        snapshot_token: [1; 32],
        page_sequence: 0,
        next_cursor: None,
    };
    let header = header_of(&arm);
    let replies = (0..MAX_PAGE_REPLIES)
        .map(|_| longest_reply())
        .collect::<Result<_, _>>()?;
    let bytes = encode_result(FederationOpcode::Command, &header, &arm, replies)?;
    let result = ResultObject::read(&bytes, &mut result_budget())?;
    assert_eq!(result.replies()?.len(), MAX_PAGE_REPLIES);
    Ok(())
}

#[test]
fn a_line_of_the_relay_comes_from_the_relay_that_the_client_knows() -> Result<(), Box<dyn Error>> {
    let edge = "edge.example";
    let member = "bob!u@cloak";
    let elsewhere = "elsewhere.example";
    for (line, seen_from) in [
        (
            numeric_reply(edge, 331, "amy", &["#a"], Some("No topic is set"))?,
            elsewhere,
        ),
        (
            WireMessage::new(edge, "ERROR", &[], Some("bye"))?,
            elsewhere,
        ),
        (WireMessage::new(member, "PART", &["#a"], None)?, member),
        (WireMessage::new(member, "PART", &["#a"], Some(""))?, member),
    ] {
        let shown = reply_line(&reply_object(&line, edge)?, elsewhere)?;
        assert_eq!(shown.prefix(), seen_from);
        assert_eq!(shown.command(), line.command());
        assert_eq!(shown.middle(), line.middle());
        assert_eq!(shown.trailing(), line.trailing());
    }
    Ok(())
}
