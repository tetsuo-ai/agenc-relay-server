//! The part that a relay plays in a federation.
#![forbid(unsafe_code)]

use std::time::Duration;

use agenc_relay_config::{LimitKey, NodeRole, PeerConfig, PeerEndpoint, SecretSet, SocksEndpoint};
use agenc_relay_transport::{FEDERATION_ALPN, TlsIdentity, server_config};
use agenc_relay_types::FederationRole;
use rustls::CertificateError;

use super::handshake::{handshake, identity, pin};
use super::relay::{Start, peer};
use super::*;
use crate::daemon::links::FederationSetup;
use crate::daemon::recovery::LiveStorage;
use crate::daemon::router::coordinator_config;
use crate::federation::PeerIdentity;
use crate::federation::owner::ControlRefusal;
use crate::observe::health::ReadinessGate;
use crate::sync::Arc;

/// A relay in a federation. A test may change its configuration.
struct Node {
    config: Config,
    storage: LiveStorage,
}

impl Node {
    fn coordinator(relay: &Relay, edges: Vec<PeerConfig>) -> TestResult<Self> {
        let mut config = relay.config()?;
        let storage = Start::new(&config)?.open_storage()?;
        config.federation.enabled = true;
        config.federation.peers = edges;
        Ok(Self { config, storage })
    }

    fn edge(relay: &Relay) -> TestResult<Self> {
        let storage = Start::new(&relay.config()?)?.open_storage()?;
        let config = edge_config(relay)?;
        Ok(Self { config, storage })
    }

    fn prepare(&self) -> TestResult<Result<Option<FederationSetup>, DaemonError>> {
        let secrets = SecretSet::load(&self.config)?;
        let readiness = Arc::new(ReadinessGate::new());
        let seed = &self.storage.seed;
        let setup = FederationSetup::prepare(&self.config, &secrets, seed, readiness);
        Ok(setup)
    }

    fn setup(&self) -> TestResult<FederationSetup> {
        self.prepare()??.ok_or_else(|| "no federation".into())
    }

    fn own_pin(&self) -> TestResult<[u8; 32]> {
        let secrets = SecretSet::load(&self.config)?;
        let seed = secrets.federation_tls().ok_or("no key")?;
        Ok(*TlsIdentity::self_signed(seed)?.key_sha256())
    }
}

/// The configuration of this relay as an edge whose coordinator is number 7.
pub(super) fn edge_config(relay: &Relay) -> TestResult<Config> {
    let mut coordinator = peer(7)?;
    coordinator.role = NodeRole::Coordinator;
    coordinator.tls_spki_sha256 = pin(7)?;
    coordinator.endpoints = vec![
        PeerEndpoint::parse("tcp:192.0.2.8:6700")?,
        PeerEndpoint::parse("tcp:192.0.2.9:6700")?,
    ];
    let mut config = relay.config()?;
    config.network.role = NodeRole::Edge;
    config.federation.enabled = true;
    config.federation.peers = vec![coordinator];
    Ok(config)
}

#[test]
fn a_relay_that_is_on_its_own_prepares_nothing() -> TestResult {
    let relay = Relay::new()?;
    let mut node = Node::coordinator(&relay, vec![peer(1)?])?;
    node.config.federation.enabled = false;
    assert!(node.prepare()??.is_none());
    Ok(())
}

#[test]
fn a_node_introduces_itself_as_its_configuration_and_its_storage_say() -> TestResult {
    let relays = [Relay::new()?, Relay::new()?];
    for (node, role) in [
        (
            Node::coordinator(&relays[0], Vec::new())?,
            FederationRole::Coordinator,
        ),
        (Node::edge(&relays[1])?, FederationRole::Edge),
    ] {
        let local = node.setup()?.local;
        let stored = node.storage.seed.storage();
        assert_eq!(local.role(), role);
        assert_eq!(local.network_id(), node.config.network.network_id);
        assert_eq!(local.server_id(), node.config.server.server_id);
        assert_eq!(local.server_name(), node.config.server.name.as_str());
        assert_eq!(
            local.incarnation(),
            stored.database_binding().server_incarnation()
        );
        assert_eq!(local.recovery_epoch(), stored.recovery_epoch());
        let configured = SecretSet::load(&node.config)?.federation_signing();
        let configured = configured.ok_or("no key")?.public_key();
        assert!(local.signing_key().public_key() == configured);
    }
    Ok(())
}

#[test]
fn a_disabled_peer_is_a_stranger() -> TestResult {
    let relay = Relay::new()?;
    let (known, mut disabled) = (peer(1)?, peer(2)?);
    disabled.enabled = false;
    let node = Node::coordinator(&relay, vec![known.clone(), disabled.clone()])?;
    let setup = node.setup()?;
    let peers: Vec<_> = setup.peers.iter().map(PeerIdentity::server_id).collect();
    assert_eq!(peers, [known.server_id]);
    let squit = |peer: PeerConfig| setup.control.squit(peer.server_id);
    assert_eq!(squit(known), Err(ControlRefusal::NoLink));
    assert_eq!(squit(disabled), Err(ControlRefusal::UnknownPeer));
    Ok(())
}

#[test]
fn a_coordinator_keeps_as_much_for_an_edge_as_the_configuration_says() -> TestResult {
    let relay = Relay::new()?;
    let mut node = Node::coordinator(&relay, vec![peer(1)?])?;
    let limits = node.config.limits.values;
    node.config.limits.values = limits
        .with(LimitKey::BaseOutboxBytesPerEdge, 11)
        .with(LimitKey::BaseOutboxObjectsPerEdge, 12);
    let coordinator = coordinator_config(&node.config, &node.setup()?)?;
    assert_eq!(coordinator.outbox_bytes_per_edge, 11);
    assert_eq!(coordinator.outbox_objects_per_edge, 12);
    Ok(())
}

#[test]
fn only_an_edge_connects_to_others() -> TestResult {
    let relays = [Relay::new()?, Relay::new()?];
    let coordinator = Node::coordinator(&relays[0], vec![peer(1)?])?.setup()?;
    assert!(coordinator.dial.is_none());
    let refusal = coordinator.control.connect(peer(1)?.server_id);
    assert_eq!(refusal, Err(ControlRefusal::WrongRole));

    let mut edge = Node::edge(&relays[1])?;
    edge.config.federation.connect_timeout_seconds = 3;
    let proxy = SocksEndpoint::parse("127.0.0.1:9050")?;
    edge.config.federation.tor_socks_endpoint = Some(proxy.clone());
    let setup = edge.setup()?;
    let coordinator = &edge.config.federation.peers[0];
    assert_eq!(setup.control.connect(coordinator.server_id), Ok(()));
    let dial = setup.dial.ok_or("an edge that does not dial")?;
    assert_eq!(dial.peer.server_id(), coordinator.server_id);
    assert_eq!(dial.endpoints, coordinator.endpoints);
    assert_eq!(dial.connect_timeout, Duration::from_secs(3));
    assert_eq!(dial.tor_proxy, Some(proxy));
    Ok(())
}

#[test]
fn an_edge_and_its_coordinator_know_each_other_by_their_keys() -> TestResult {
    let relay = Relay::new()?;
    let edge = Node::edge(&relay)?;
    let dial = edge.setup()?.dial.ok_or("an edge that does not dial")?;
    let listener = |seed, clients| -> TestResult<_> {
        Ok(server_config(
            identity(seed)?,
            FEDERATION_ALPN,
            Some(clients),
        )?)
    };
    let unknown = || Err(CertificateError::ApplicationVerificationFailure.into());
    let coordinator = listener(7, vec![edge.own_pin()?])?;
    assert_eq!(handshake(&dial.tls, &coordinator), Ok(()));
    let of_other_edges = listener(7, vec![pin(1)?])?;
    assert_eq!(handshake(&dial.tls, &of_other_edges), unknown());
    let somebody_else = listener(8, vec![edge.own_pin()?])?;
    assert_eq!(handshake(&dial.tls, &somebody_else), unknown());
    Ok(())
}

/// The configuration may still name the last one.
#[test]
fn an_edge_connects_to_the_coordinator_that_is_enabled() -> TestResult {
    let relay = Relay::new()?;
    let mut edge = Node::edge(&relay)?;
    let peers = &mut edge.config.federation.peers;
    let coordinator = peers[0].server_id;
    let mut last = peers[0].clone();
    (last.server_id, last.enabled) = (peer(8)?.server_id, false);
    peers.insert(0, last);
    let dial = edge.setup()?.dial.ok_or("an edge that does not dial")?;
    assert_eq!(dial.peer.server_id(), coordinator);
    Ok(())
}

#[test]
fn an_edge_needs_an_enabled_coordinator() -> TestResult {
    let relay = Relay::new()?;
    let mut node = Node::edge(&relay)?;
    node.config.federation.peers[0].enabled = false;
    assert!(matches!(node.prepare()?, Err(DaemonError::NoCoordinator)));
    let other_edge = &mut node.config.federation.peers[0];
    (other_edge.enabled, other_edge.role) = (true, NodeRole::Edge);
    assert!(matches!(node.prepare()?, Err(DaemonError::NoCoordinator)));
    Ok(())
}

#[test]
fn a_node_in_a_federation_needs_its_two_keys() -> TestResult {
    let relay = Relay::new()?;
    let mut node = Node::edge(&relay)?;
    let tls_key = node.config.federation.tls_private_key_file.take();
    assert!(matches!(
        node.prepare()?,
        Err(DaemonError::MissingKey("federation.tls_private_key_file"))
    ));
    node.config.federation.tls_private_key_file = tls_key;
    node.config.federation.signing_private_key_file = None;
    assert!(matches!(
        node.prepare()?,
        Err(DaemonError::MissingKey(
            "federation.signing_private_key_file"
        ))
    ));
    Ok(())
}
