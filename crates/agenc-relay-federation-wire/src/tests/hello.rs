#![forbid(unsafe_code)]

//! What a hello must say to be accepted.

use agenc_relay_types::{FederationRole, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

use super::*;

fn expectation() -> HelloExpectation {
    HelloExpectation {
        local_role: FederationRole::Coordinator,
        network_id: NetworkId::from_bytes([1; 32]),
        local_server_id: ServerId::from_bytes([3; 16]),
        peer_server_id: ServerId::from_bytes([2; 16]),
        tls_exporter: [7; 32],
        profile_hash: [8; 32],
    }
}

fn matching_tbs() -> HelloTbs {
    HelloTbs {
        network_id: NetworkId::from_bytes([1; 32]),
        sender_server_id: ServerId::from_bytes([2; 16]),
        expected_peer_server_id: ServerId::from_bytes([3; 16]),
        server_incarnation: ServerIncarnation::from_bytes([4; 16]),
        recovery_epoch: RecoveryEpoch::from_bytes([5; 16]),
        role: FederationRole::Edge,
        hello_nonce: [6; 32],
        profile_hash: [8; 32],
        tls_exporter: [7; 32],
    }
}

#[test]
fn matching_tuple_is_accepted_for_both_roles() {
    assert_eq!(verify_hello_tuple(&matching_tbs(), &expectation()), Ok(()));
    let edge_side = HelloExpectation {
        local_role: FederationRole::Edge,
        ..expectation()
    };
    let coordinator_hello = HelloTbs {
        role: FederationRole::Coordinator,
        ..matching_tbs()
    };
    assert_eq!(verify_hello_tuple(&coordinator_hello, &edge_side), Ok(()));
}

#[test]
fn every_tuple_field_is_checked_in_order() {
    let cases = [
        (
            HelloTbs {
                role: FederationRole::Coordinator,
                ..matching_tbs()
            },
            HelloRejection::Role,
        ),
        (
            HelloTbs {
                network_id: NetworkId::from_bytes([9; 32]),
                ..matching_tbs()
            },
            HelloRejection::Network,
        ),
        (
            HelloTbs {
                sender_server_id: ServerId::from_bytes([9; 16]),
                ..matching_tbs()
            },
            HelloRejection::SenderId,
        ),
        (
            HelloTbs {
                expected_peer_server_id: ServerId::from_bytes([9; 16]),
                ..matching_tbs()
            },
            HelloRejection::ExpectedPeerId,
        ),
        (
            HelloTbs {
                tls_exporter: [9; 32],
                ..matching_tbs()
            },
            HelloRejection::Exporter,
        ),
        (
            HelloTbs {
                profile_hash: [9; 32],
                ..matching_tbs()
            },
            HelloRejection::ProfileHash,
        ),
    ];
    for (tbs, expected) in cases {
        assert_eq!(verify_hello_tuple(&tbs, &expectation()), Err(expected));
    }
}

/// A relay that has been restored has other ones, and needs nobody's permission for them.
#[test]
fn the_incarnation_and_the_recovery_epoch_are_the_peers_own() {
    let restored = HelloTbs {
        server_incarnation: ServerIncarnation::from_bytes([9; 16]),
        recovery_epoch: RecoveryEpoch::from_bytes([9; 16]),
        ..matching_tbs()
    };
    assert_eq!(verify_hello_tuple(&restored, &expectation()), Ok(()));
}
