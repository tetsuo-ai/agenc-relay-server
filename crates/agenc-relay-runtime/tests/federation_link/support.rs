//! A coordinator and an edge that know each other.

use std::error::Error;
use std::sync::Arc;

use agenc_relay_crypto::{SIGNING_SEED_BYTES, SigningKey};
use agenc_relay_runtime::federation::{LocalIdentity, PeerIdentity};
use agenc_relay_transport::TlsIdentity;
use agenc_relay_types::{
    EntropyError, EntropySource, FederationRole, NetworkId, RecoveryEpoch, ServerId,
    ServerIncarnation,
};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) const COORDINATOR: ServerId = ServerId::from_bytes([1; 16]);
pub(crate) const COORDINATOR_NAME: &str = "core.example";
pub(crate) const EDGE: ServerId = ServerId::from_bytes([2; 16]);
pub(crate) const EDGE_NAME: &str = "edge.example";
pub(crate) const NETWORK: NetworkId = NetworkId::from_bytes([3; 32]);
pub(crate) const EPOCH: RecoveryEpoch = RecoveryEpoch::from_bytes([4; 16]);
pub(crate) const COORDINATOR_INCARNATION: ServerIncarnation =
    ServerIncarnation::from_bytes([5; 16]);
pub(crate) const EDGE_INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([6; 16]);

pub(crate) const COORDINATOR_SEED: u8 = 11;
pub(crate) const EDGE_SEED: u8 = 12;

/// Every number is another one.
pub(crate) struct Counter(pub(crate) u8);

impl EntropySource for Counter {
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        self.0 = self.0.wrapping_add(1);
        destination.fill(self.0);
        Ok(())
    }
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; SIGNING_SEED_BYTES])
}

pub(crate) fn tls_identity(seed: u8) -> TestResult<TlsIdentity> {
    Ok(TlsIdentity::self_signed(&[seed; 32])?)
}

pub(crate) fn coordinator() -> TestResult<LocalIdentity> {
    Ok(LocalIdentity::new(
        NETWORK,
        COORDINATOR,
        COORDINATOR_NAME,
        COORDINATOR_INCARNATION,
        EPOCH,
        FederationRole::Coordinator,
        Arc::new(signing_key(COORDINATOR_SEED)),
    )?)
}

/// The edge, which says in its hello that it has this role and epoch and signs with this key.
pub(crate) fn edge_with(
    role: FederationRole,
    epoch: RecoveryEpoch,
    seed: u8,
) -> TestResult<LocalIdentity> {
    let key = Arc::new(signing_key(seed));
    Ok(LocalIdentity::new(
        NETWORK,
        EDGE,
        EDGE_NAME,
        EDGE_INCARNATION,
        epoch,
        role,
        key,
    )?)
}

pub(crate) fn edge() -> TestResult<LocalIdentity> {
    edge_with(FederationRole::Edge, EPOCH, EDGE_SEED)
}

/// What the edge has in its configuration about the coordinator.
pub(crate) fn configured_coordinator() -> TestResult<PeerIdentity> {
    Ok(PeerIdentity::new(
        COORDINATOR,
        COORDINATOR_NAME,
        FederationRole::Coordinator,
        signing_key(COORDINATOR_SEED).public_key().fingerprint(),
        *tls_identity(COORDINATOR_SEED)?.key_sha256(),
    ))
}

/// What the coordinator has in its configuration about the edge.
pub(crate) fn configured_edge() -> TestResult<PeerIdentity> {
    Ok(PeerIdentity::new(
        EDGE,
        EDGE_NAME,
        FederationRole::Edge,
        signing_key(EDGE_SEED).public_key().fingerprint(),
        *tls_identity(EDGE_SEED)?.key_sha256(),
    ))
}
