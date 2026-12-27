//! What the fields of a peer's hello must equal.
//!
//! The runtime checks the signature and the TLS key. By these it knows the peer; the incarnation
//! and the recovery epoch are what the peer says about itself.

use agenc_relay_types::{FederationRole, NetworkId, ServerId};

use crate::objects::HelloTbs;

/// What the receiver knows before it reads the hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloExpectation {
    /// The role of the receiver.
    pub local_role: FederationRole,
    /// The network of the receiver.
    pub network_id: NetworkId,
    /// The receiver.
    pub local_server_id: ServerId,
    /// The peer that the key of the connection belongs to.
    pub peer_server_id: ServerId,
    /// What the TLS exporter of this connection gives the receiver.
    pub tls_exporter: [u8; 32],
    /// The hash of the registry of the receiver.
    pub profile_hash: [u8; 32],
}

/// The first field that is wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelloRejection {
    /// The peer has the same role as the receiver.
    Role,
    /// The peer belongs to another network.
    Network,
    /// The hello is of another relay than the key of the connection.
    SenderId,
    /// The hello is meant for another relay.
    ExpectedPeerId,
    /// The hello is of another connection.
    Exporter,
    /// The peer has another registry.
    ProfileHash,
}

/// Compares a hello with what the receiver knows.
pub fn verify_hello_tuple(
    tbs: &HelloTbs,
    expectation: &HelloExpectation,
) -> Result<(), HelloRejection> {
    let expected_role = match expectation.local_role {
        FederationRole::Coordinator => FederationRole::Edge,
        FederationRole::Edge => FederationRole::Coordinator,
    };
    if tbs.role != expected_role {
        return Err(HelloRejection::Role);
    }
    if tbs.network_id != expectation.network_id {
        return Err(HelloRejection::Network);
    }
    if tbs.sender_server_id != expectation.peer_server_id {
        return Err(HelloRejection::SenderId);
    }
    if tbs.expected_peer_server_id != expectation.local_server_id {
        return Err(HelloRejection::ExpectedPeerId);
    }
    if tbs.tls_exporter != expectation.tls_exporter {
        return Err(HelloRejection::Exporter);
    }
    if tbs.profile_hash != expectation.profile_hash {
        return Err(HelloRejection::ProfileHash);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/hello.rs"]
mod tests;
