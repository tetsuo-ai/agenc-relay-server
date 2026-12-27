//! How lines are read and written, and how long they can be.

use std::collections::BTreeSet;
use std::error::Error;

use agenc_relay_types::{
    CLIENT_PHYSICAL_LINE_BYTES, EventId, FederationRole, NetworkId, OriginId, RecoveryEpoch,
    RequestId, ServerId, ServerIncarnation,
};

use super::*;
use crate::objects::{FederationHello, HELLO_SIGNATURE_BYTES, HELLO_SIGNING_KEY_BYTES, HelloTbs};
use crate::text::FEDERATION_COMMAND_FORMS;

type TestResult = Result<(), Box<dyn Error>>;

const PEER: &str = "core.example";
const MAX_NAME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn hello() -> FederationHello {
    FederationHello {
        tbs: HelloTbs {
            network_id: NetworkId::from_bytes([1; 32]),
            sender_server_id: ServerId::from_bytes([2; 16]),
            expected_peer_server_id: ServerId::from_bytes([3; 16]),
            server_incarnation: ServerIncarnation::from_bytes([4; 16]),
            recovery_epoch: RecoveryEpoch::from_bytes([5; 16]),
            role: FederationRole::Edge,
            hello_nonce: [6; 32],
            profile_hash: [7; 32],
            tls_exporter: [8; 32],
        },
        signing_key: Box::new([9; HELLO_SIGNING_KEY_BYTES]),
        signature: Box::new([10; HELLO_SIGNATURE_BYTES]),
    }
}

#[test]
fn hello_carries_the_one_profile_version_and_refuses_any_other() -> TestResult {
    let hello = hello();
    let encoded = hello.encode()?;
    let mut wire = encoded.as_slice().to_vec();
    assert_eq!(wire.get(..2), Some(1_u16.to_be_bytes().as_slice()));
    assert_eq!(wire.get(..196), Some(hello.tbs.encode()?.as_slice()));
    assert_eq!(wire.get(196..2_180), Some(hello.signing_key.as_slice()));
    assert_eq!(wire.get(2_180..), Some(hello.signature.as_slice()));
    assert_eq!(FederationHello::decode(&wire)?, hello);
    for version in [0_u16, 2, 3, 4, u16::MAX] {
        wire.get_mut(..2)
            .ok_or("missing version")?
            .copy_from_slice(&version.to_be_bytes());
        assert!(FederationHello::decode(&wire).is_err());
    }
    Ok(())
}

fn max_fragment() -> Result<FederationFragment, Box<dyn Error>> {
    let object_id = FederationHash32::from_bytes([0xff; 32]);
    let segment = [0xff; 2_940];
    Ok(FederationFragment::new(
        object_id, 88, 90, 262_144, &segment,
    )?)
}

fn fragment_for(object_id: FederationHash32) -> Result<FederationFragment, Box<dyn Error>> {
    Ok(FederationFragment::new(object_id, 0, 1, 3, b"abc")?)
}

fn operation_descriptor(object_id: FederationHash32) -> OperationDescriptor {
    OperationDescriptor {
        addressed_server_id: ServerId::from_bytes([u8::MAX; 16]),
        server_incarnation: ServerIncarnation::from_bytes([u8::MAX; 16]),
        origin_id: OriginId::from_bytes([u8::MAX; 16]),
        origin_generation: u64::MAX,
        operation_sequence: u64::MAX,
        request_id: RequestId::from_bytes([u8::MAX; 16]),
        object_id,
    }
}

fn identity() -> SnapshotIdentity {
    SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes([u8::MAX; 32]),
        recovery_epoch: RecoveryEpoch::from_bytes([u8::MAX; 16]),
        projection_generation: u64::MAX,
        state_generation: u64::MAX,
        snapshot_digest: FederationHash32::from_bytes([u8::MAX; 32]),
    }
}

/// Every form at its widest legal parameter values.
fn widest_frames() -> Result<Vec<FederationFrame>, Box<dyn Error>> {
    let wide_id = ServerId::from_bytes([u8::MAX; 16]);
    let wide_incarnation = ServerIncarnation::from_bytes([u8::MAX; 16]);
    let wide_hash = FederationHash32::from_bytes([u8::MAX; 32]);
    let cursor = DeliveryCursor::At {
        delivery_sequence: u64::MAX,
        event_id: EventId::from_bytes([u8::MAX; 16]),
    };
    let fragment = max_fragment()?;
    let object_id = fragment.object_id();
    Ok(vec![
        FederationFrame::Hello {
            peer_server_id: wide_id,
            hello: hello(),
        },
        FederationFrame::Ready {
            peer_server_id: wide_id,
            hello_nonce: [u8::MAX; 32],
        },
        FederationFrame::Ping {
            peer_server_id: wide_id,
            nonce: [u8::MAX; 32],
        },
        FederationFrame::Pong {
            peer_server_id: wide_id,
            nonce: [u8::MAX; 32],
        },
        FederationFrame::Request {
            descriptor: operation_descriptor(object_id),
            fragment: max_fragment()?,
        },
        FederationFrame::Result {
            descriptor: operation_descriptor(object_id),
            fragment: max_fragment()?,
        },
        FederationFrame::Event {
            descriptor: EventDescriptor {
                target_server_id: wide_id,
                delivery_sequence: u64::MAX,
                event_id: EventId::from_bytes([u8::MAX; 16]),
                object_id,
            },
            fragment: max_fragment()?,
        },
        FederationFrame::Ack {
            coordinator_server_id: wide_id,
            delivery_sequence: u64::MAX,
            event_id: EventId::from_bytes([u8::MAX; 16]),
        },
        FederationFrame::OriginReset {
            coordinator_server_id: wide_id,
            server_incarnation: wide_incarnation,
        },
        FederationFrame::OriginAdd {
            descriptor: OriginDescriptor {
                coordinator_server_id: wide_id,
                server_incarnation: wide_incarnation,
                origin_id: OriginId::from_bytes([u8::MAX; 16]),
                generation: u64::MAX,
                object_id,
            },
            fragment: max_fragment()?,
        },
        FederationFrame::OriginUpdate {
            descriptor: OriginDescriptor {
                coordinator_server_id: wide_id,
                server_incarnation: wide_incarnation,
                origin_id: OriginId::from_bytes([u8::MAX; 16]),
                generation: u64::MAX,
                object_id,
            },
            fragment: max_fragment()?,
        },
        FederationFrame::OriginEnd {
            coordinator_server_id: wide_id,
            server_incarnation: wide_incarnation,
        },
        FederationFrame::OriginDel {
            coordinator_server_id: wide_id,
            server_incarnation: wide_incarnation,
            origin_id: OriginId::from_bytes([u8::MAX; 16]),
            generation: u64::MAX,
            next_operation_sequence: u64::MAX,
        },
        FederationFrame::OriginAck {
            edge_server_id: wide_id,
            server_incarnation: wide_incarnation,
            origin_id: OriginId::from_bytes([u8::MAX; 16]),
            generation: u64::MAX,
            object_id: Some(wide_hash),
        },
        FederationFrame::OriginAck {
            edge_server_id: wide_id,
            server_incarnation: wide_incarnation,
            origin_id: OriginId::from_bytes([u8::MAX; 16]),
            generation: u64::MAX,
            object_id: None,
        },
        FederationFrame::OriginReady {
            edge_server_id: wide_id,
            server_incarnation: wide_incarnation,
        },
        FederationFrame::Resume {
            coordinator_server_id: wide_id,
            projection_generation: u64::MAX,
            cursor,
        },
        FederationFrame::Resume {
            coordinator_server_id: wide_id,
            projection_generation: 0,
            cursor: DeliveryCursor::Empty,
        },
        FederationFrame::ResumeOk {
            edge_server_id: wide_id,
            projection_generation: u64::MAX,
            next_delivery_sequence: u64::MAX,
        },
        FederationFrame::ResumeSnapshot {
            edge_server_id: wide_id,
        },
        FederationFrame::SnapshotBegin {
            edge_server_id: wide_id,
            identity: identity(),
            entry_count: u64::MAX,
        },
        FederationFrame::SnapshotEntry {
            edge_server_id: wide_id,
            snapshot_token: wide_hash,
            entry_index: u32::MAX,
            object_id,
            fragment: max_fragment()?,
        },
        FederationFrame::SnapshotEnd {
            edge_server_id: wide_id,
            snapshot_token: wide_hash,
        },
        FederationFrame::SnapshotReady {
            coordinator_server_id: wide_id,
            identity: identity(),
        },
        FederationFrame::SnapshotActive {
            edge_server_id: wide_id,
            identity: identity(),
        },
    ])
}

/// Reads a line of the relay with this name.
fn read(line: &str, name: &str) -> Result<FederationFrame, FrameError> {
    let mut words = line.trim_end_matches("\r\n").split(' ').peekable();
    let tag = words.next_if(|word| word.starts_with('@'));
    let sender = words.next().unwrap().strip_prefix(':').unwrap();
    let command = words.next().unwrap();
    let parameters: Vec<&str> = words.collect();
    let line = FederationLine {
        sender,
        fragment: tag.map(|tag| tag.strip_prefix("@agenc.ag/fed=").unwrap()),
        command,
        parameters: &parameters,
    };
    FederationFrame::parse(line, name)
}

#[test]
fn every_line_is_read_as_it_was_written_and_is_not_too_long() -> TestResult {
    let limit = usize::try_from(CLIENT_PHYSICAL_LINE_BYTES)?;
    let mut kinds = BTreeSet::new();
    for frame in widest_frames()? {
        let line = frame.render(MAX_NAME)?;
        let read = read(line.as_str(), MAX_NAME)?;
        assert_eq!(read.kind(), frame.kind());
        assert_eq!(read.render(MAX_NAME)?.as_str(), line.as_str());
        let length = line.as_str().len();
        assert!(length <= limit, "{:?} has {length} bytes", frame.kind());
        kinds.insert(format!("{:?}", frame.kind()));
    }
    assert_eq!(kinds.len(), FEDERATION_COMMAND_FORMS.len());
    Ok(())
}

#[test]
fn a_frame_has_the_values_of_its_line() -> TestResult {
    let line = ":core.example FACK AQEBAQEBAQEBAQEBAQEBAQ 77 AgICAgICAgICAgICAgICAg\r\n";
    let frame = read(line, PEER)?;
    let FederationFrame::Ack {
        coordinator_server_id,
        delivery_sequence,
        event_id,
    } = &frame
    else {
        return Err(format!("{:?}", frame.kind()).into());
    };
    assert_eq!(*coordinator_server_id, ServerId::from_bytes([1; 16]));
    assert_eq!(*delivery_sequence, 77);
    assert_eq!(*event_id, EventId::from_bytes([2; 16]));
    assert_eq!(frame.render(PEER)?.as_str(), line);

    let line = FederationFrame::Hello {
        peer_server_id: ServerId::from_bytes([3; 16]),
        hello: hello(),
    }
    .render(PEER)?;
    let FederationFrame::Hello {
        peer_server_id,
        hello: greeting,
    } = read(line.as_str(), PEER)?
    else {
        return Err("another line".into());
    };
    assert_eq!(peer_server_id, ServerId::from_bytes([3; 16]));
    assert_eq!(greeting, hello());

    let object_id = FederationHash32::from_bytes([4; 32]);
    let line = FederationFrame::Request {
        descriptor: operation_descriptor(object_id),
        fragment: fragment_for(object_id)?,
    }
    .render(PEER)?;
    let FederationFrame::Request {
        descriptor,
        fragment,
    } = read(line.as_str(), PEER)?
    else {
        return Err("another line".into());
    };
    assert_eq!(descriptor, operation_descriptor(object_id));
    assert_eq!(fragment.segment(), b"abc");
    Ok(())
}

fn refusal(line: &str) -> Option<FrameError> {
    read(line, PEER).err()
}

#[test]
fn a_line_comes_from_the_relay_at_the_other_end() {
    let line = ":core.example FPING AQEBAQEBAQEBAQEBAQEBAQ AQEBAQEBAQEBAQEBAQEBAQ";
    let other = read(line, "edge.example").err();
    assert_eq!(other, Some(FrameError::WrongPrefix));
    assert_ne!(refusal(line), Some(FrameError::WrongPrefix));
}

#[test]
fn the_tag_and_the_parameters_name_the_same_object() -> TestResult {
    let line = FederationFrame::Request {
        descriptor: operation_descriptor(FederationHash32::from_bytes([4; 32])),
        fragment: fragment_for(FederationHash32::from_bytes([5; 32]))?,
    }
    .render(PEER)?;
    let refused = refusal(line.as_str());
    assert_eq!(refused, Some(FrameError::ObjectIdMismatch));
    Ok(())
}

#[test]
fn a_cursor_has_two_stars_or_none() {
    let resume = |cursor: &str| {
        refusal(&format!(
            ":core.example FRESUME AQEBAQEBAQEBAQEBAQEBAQ 1 {cursor}"
        ))
    };
    assert_eq!(resume("* *"), None);
    assert_eq!(resume("5 AgICAgICAgICAgICAgICAg"), None);
    let half = Some(FrameError::CursorShape);
    assert_eq!(resume("* AgICAgICAgICAgICAgICAg"), half);
    assert_eq!(resume("5 *"), half);
}

#[test]
fn a_greeting_is_a_hello_in_base64url() -> TestResult {
    let line = FederationFrame::Hello {
        peer_server_id: ServerId::from_bytes([3; 16]),
        hello: hello(),
    }
    .render(PEER)?;
    let line = line.as_str().trim_end_matches("\r\n");
    assert_eq!(refusal(line), None);
    let not_base64 = Some(FrameError::Text(FederationTextError::NonCanonical));
    assert_eq!(refusal(&format!("{line}=")), not_base64);
    let shorter = line.get(..line.len() - 4).ok_or("a short line")?;
    assert!(matches!(refusal(shorter), Some(FrameError::Codec(_))));
    Ok(())
}

#[test]
fn a_line_is_only_written_with_a_name_of_a_relay() -> TestResult {
    let frame = FederationFrame::ResumeSnapshot {
        edge_server_id: ServerId::from_bytes([1; 16]),
    };
    let too_long = format!("{}.example", "a".repeat(120));
    for name in [
        "",
        "nodot",
        "Upper.example",
        "a b.example",
        "-bad.example",
        &too_long,
    ] {
        let refused = frame.render(name).err();
        assert_eq!(refused, Some(FrameError::InvalidServerName), "{name}");
    }
    assert_eq!(
        frame.render(PEER)?.as_str(),
        ":core.example FRESUME SNAPSHOT AQEBAQEBAQEBAQEBAQEBAQ\r\n"
    );
    Ok(())
}
