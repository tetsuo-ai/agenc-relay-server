//! The federation role of this node: who it is, whom it knows and, on an edge, how it reaches its
//! coordinator.

use std::time::Duration;

use agenc_relay_config::{Config, NodeRole, SecretSet};
use agenc_relay_transport::{FEDERATION_ALPN, ServerTrust, TlsIdentity, client_config};
use agenc_relay_types::FederationRole;

use super::DaemonError;
use crate::StateCoreSeed;
use crate::federation::dial::RECONNECT_MAX;
use crate::federation::owner::{DialOwnerPlan, FederationControl};
use crate::federation::{LocalIdentity, PeerIdentity};
use crate::observe::health::ReadinessGate;
use crate::sync::Arc;

/// Everything that the router and the link owner need to take part in a federation.
pub(super) struct FederationSetup {
    pub(super) local: LocalIdentity,
    pub(super) peers: Vec<PeerIdentity>,
    pub(super) control: FederationControl,
    pub(super) readiness: Arc<ReadinessGate>,
    /// Only an edge dials.
    pub(super) dial: Option<DialOwnerPlan>,
}

impl FederationSetup {
    /// Prepares the role of this node, or nothing if it is on its own.
    pub(super) fn prepare(
        config: &Config,
        secrets: &SecretSet,
        seed: &StateCoreSeed,
        readiness: Arc<ReadinessGate>,
    ) -> Result<Option<Self>, DaemonError> {
        if !config.federation.enabled {
            return Ok(None);
        }
        let signing_key = secrets.federation_signing().ok_or(DaemonError::MissingKey(
            "federation.signing_private_key_file",
        ))?;
        let role = match config.network.role {
            NodeRole::Coordinator => FederationRole::Coordinator,
            NodeRole::Edge => FederationRole::Edge,
        };
        let storage = seed.storage();
        let local = LocalIdentity::new(
            config.network.network_id,
            config.server.server_id,
            config.server.name.as_str(),
            storage.database_binding().server_incarnation(),
            storage.recovery_epoch(),
            role,
            Arc::new(signing_key),
        )?;
        let known = config.federation.peers.iter().filter(|peer| peer.enabled);
        let peers: Vec<_> = known.map(PeerIdentity::from_config).collect();
        let control = FederationControl::new(role, peers.iter().map(PeerIdentity::server_id));
        let dial = match role {
            FederationRole::Coordinator => None,
            FederationRole::Edge => Some(dial_plan(config, secrets)?),
        };
        Ok(Some(Self {
            local,
            peers,
            control,
            readiness,
            dial,
        }))
    }
}

/// An edge presents its own TLS key and accepts exactly the one of its coordinator.
fn dial_plan(config: &Config, secrets: &SecretSet) -> Result<DialOwnerPlan, DaemonError> {
    let federation = &config.federation;
    let coordinator = federation
        .peers
        .iter()
        .find(|peer| peer.enabled && peer.role == NodeRole::Coordinator)
        .ok_or(DaemonError::NoCoordinator)?;
    let seed = secrets
        .federation_tls()
        .ok_or(DaemonError::MissingKey("federation.tls_private_key_file"))?;
    let tls = TlsIdentity::self_signed(seed)
        .and_then(|identity| {
            let trust = ServerTrust::Key(coordinator.tls_spki_sha256);
            client_config(trust, FEDERATION_ALPN, Some(identity))
        })
        .map_err(|error| DaemonError::Tls("federation".to_owned(), error))?;
    Ok(DialOwnerPlan {
        peer: PeerIdentity::from_config(coordinator),
        endpoints: coordinator.endpoints.clone(),
        tls,
        connect_timeout: Duration::from_secs(federation.connect_timeout_seconds),
        reconnect_max: RECONNECT_MAX,
        tor_proxy: federation.tor_socks_endpoint.clone(),
    })
}
