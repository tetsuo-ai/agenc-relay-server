//! What the fields of a peer's hello must equal.
//!
//! The runtime checks the signature and the TLS key. By these it knows the peer; the incarnation
//! and the recovery epoch are what the peer says about itself.

use agenc_relay_types::{FederationRole, NetworkId, ServerId};

use crate::objects::HelloTbs;

/// Everything the receiver already knows before reading a peer hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloExpectation {
    /// The receiver's configured role.
    pub local_role: FederationRole,
    /// The configured network identity.
    pub network_id: NetworkId,
    /// The receiver's Server ID.
    pub local_server_id: ServerId,
    /// The authenticated peer's configured Server ID.
    pub peer_server_id: ServerId,
    /// The receiver's own exporter output for this connection.
    pub tls_exporter: [u8; 32],
    /// The federation profile hash.
    pub profile_hash: [u8; 32],
}

/// The one field that disqualified a peer hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelloRejection {
    /// The peer did not claim the inverse of the local role.
    Role,
    /// The network identity differs.
    Network,
    /// The sender is not the authenticated peer.
    SenderId,
    /// The sender expected a different receiver.
    ExpectedPeerId,
    /// The exporter outputs differ.
    Exporter,
    /// The profile hash differs.
    ProfileHash,
}

/// Checks a hello against the receiver's expectation.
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
