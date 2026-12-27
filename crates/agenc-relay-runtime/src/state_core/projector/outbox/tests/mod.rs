//! An edge that does not take its events gets the whole state later, and no more events until then.
#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use agenc_relay_federation_wire::FederationHash32;
use agenc_relay_types::{EventId, NetworkId};
use std::collections::BTreeMap;

#[test]
fn an_edge_whose_events_have_no_room_gets_the_whole_state_again() -> TestResult {
    let peer = ServerId::from_bytes([2; 16]);
    let mut projector = FederationProjector::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([1; 16]),
    );
    projector.set_outbox_budget(
        peer,
        OutboxBudget {
            objects: 2,
            bytes: 256,
            max_objects: 2,
            max_bytes: 1024,
            peer: FederationPeerRecord {
                server_incarnation: [3; 16],
                recovery_epoch: [4; 16],
                phase: PeerPhase::Ready,
                projection_generation: 0,
                next_delivery_sequence: 2,
                cursor: None,
                active_entry_count: 0,
                pending_generation: None,
                snapshot_required: false,
                quarantined: false,
            },
        },
    );
    let event = OutboundEvent {
        target: peer,
        projection_generation: 0,
        delivery_sequence: 2,
        event_id: EventId::from_bytes([5; 16]),
        object_id: FederationHash32::from_bytes([6; 32]),
        encoded: vec![0; 128],
    };
    let mut output = ProjectedOutput {
        writes: Vec::new(),
        events: Vec::new(),
        advances: BTreeMap::new(),
        revision: 3,
        state_generation: 3,
        fences: Vec::new(),
    };
    let result = projector.fit_outbox(
        peer,
        EdgeDelivery {
            projection_generation: 0,
            next_delivery_sequence: 2,
        },
        &[event],
        &mut output,
    );
    assert!(!result?);
    assert_eq!(output.writes.len(), 1);
    assert_eq!(output.fences, vec![peer]);
    Ok(())
}
