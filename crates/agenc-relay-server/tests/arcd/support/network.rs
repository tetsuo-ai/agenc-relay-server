//! One coordinator with two edges, and what its tests wait for.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_admin::{
    StatsSelector, render_stats_storage_unavailable, render_stats_unavailable,
};
use agenc_relay_config::NodeRole;
use agenc_relay_types::AccountId;

use super::{
    ACCOUNT_CAPS, ACCOUNT_PASSWORD, AdminClient, ArcClient, DaemonProcess, FederationPlan,
    NodeFixture, NodeIdentity, Registration, TestError, TestResult, assert_contains, authenticate,
    failure, reserve_loopback_address, stats_values,
};

/// Bounds every wait for an ACTIVE federation link, which covers the
/// reconnection backoff of an edge whose coordinator was down.
pub(crate) const NETWORK_WAIT: Duration = Duration::from_secs(60);
/// What an edge answers a login while its coordinator cannot serve it.
pub(crate) const AUTHORITY_UNAVAILABLE: &str = "FAIL AUTHENTICATE UNAVAILABLE";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Member {
    Coordinator,
    EdgeA,
    EdgeB,
}

impl Member {
    pub(crate) const ALL: [Self; 3] = [Self::Coordinator, Self::EdgeA, Self::EdgeB];
}

pub(crate) struct Network {
    /// The coordinator's federation listener.
    pub(crate) address: SocketAddr,
    pub(crate) coordinator: NodeFixture,
    pub(crate) edge_a: NodeFixture,
    pub(crate) edge_b: NodeFixture,
}

impl Network {
    pub(crate) fn create() -> TestResult<Self> {
        let address = reserve_loopback_address()?;
        Self::with_addresses(address, address)
    }

    /// A network whose coordinator listens on `coordinator`, while edge A
    /// dials `edge_a_dials`.
    pub(crate) fn with_addresses(
        coordinator: SocketAddr,
        edge_a_dials: SocketAddr,
    ) -> TestResult<Self> {
        let core = NodeIdentity::new(20, NodeRole::Coordinator, "core.test")?;
        let edge_a = NodeIdentity::new(40, NodeRole::Edge, "edge-a.test")?;
        let edge_b = NodeIdentity::new(60, NodeRole::Edge, "edge-b.test")?;
        let node = |identity: &NodeIdentity, address, peers: &[&NodeIdentity]| {
            NodeFixture::federated(
                identity,
                &FederationPlan {
                    coordinator: &core,
                    address,
                    peers,
                },
            )
        };
        Ok(Self {
            address: coordinator,
            coordinator: node(&core, coordinator, &[&edge_a, &edge_b])?,
            edge_a: node(&edge_a, edge_a_dials, &[&core])?,
            edge_b: node(&edge_b, coordinator, &[&core])?,
        })
    }

    pub(crate) const fn node(&self, member: Member) -> &NodeFixture {
        match member {
            Member::Coordinator => &self.coordinator,
            Member::EdgeA => &self.edge_a,
            Member::EdgeB => &self.edge_b,
        }
    }

    /// Pins the coordinator's new recovery epoch in both edge
    /// configurations.
    pub(crate) fn repin_coordinator_epoch(&self, epoch: &str) -> TestResult {
        for edge in [&self.edge_a, &self.edge_b] {
            edge.repin_peer_epoch(self.coordinator.server_id, epoch)?;
        }
        Ok(())
    }
}

fn stderr_path(fixture: &NodeFixture) -> PathBuf {
    fixture.root.path().join("stderr.log")
}

/// What the node's daemons have written to standard error.
pub(crate) fn stderr_text(fixture: &NodeFixture) -> String {
    fs::read_to_string(stderr_path(fixture)).unwrap_or_default()
}

/// Starts a node with its standard error kept in the node's directory.
pub(crate) fn start_node(fixture: &NodeFixture) -> TestResult<DaemonProcess> {
    DaemonProcess::start_logged(&fixture.config_path, &stderr_path(fixture))
}

/// The three daemons of a network.
pub(crate) struct RunningNetwork {
    coordinator: DaemonProcess,
    edge_a: DaemonProcess,
    edge_b: DaemonProcess,
}

impl RunningNetwork {
    /// Starts every node and waits until both edges can serve an account.
    pub(crate) fn start(network: &Network) -> TestResult<Self> {
        let mut nodes = Self {
            coordinator: start_node(&network.coordinator)?,
            edge_a: start_node(&network.edge_a)?,
            edge_b: start_node(&network.edge_b)?,
        };
        for member in [Member::EdgeA, Member::EdgeB] {
            nodes.wait_for_link(network, member, 0)?;
        }
        Ok(nodes)
    }

    pub(crate) const fn daemon(&mut self, member: Member) -> &mut DaemonProcess {
        match member {
            Member::Coordinator => &mut self.coordinator,
            Member::EdgeA => &mut self.edge_a,
            Member::EdgeB => &mut self.edge_b,
        }
    }

    /// Waits until an edge logs one more established link than `before` and
    /// then has its account authority; a link is established before the edge
    /// has synchronized and can serve an account. An edge that exits first
    /// fails at once with its standard error.
    fn wait_for_link(&mut self, network: &Network, edge: Member, before: usize) -> TestResult {
        wait_for_link(network.node(edge), self.daemon(edge), before)?;
        wait_for_account_authority(network.node(edge))
    }

    /// Starts one stopped node and waits until every edge its absence cut
    /// off can serve an account again.
    pub(crate) fn start_member(&mut self, network: &Network, member: Member) -> TestResult {
        let mut awaited = Vec::new();
        for edge in [Member::EdgeA, Member::EdgeB] {
            if member == edge || (member == Member::Coordinator && self.daemon(edge).is_running()) {
                awaited.push((edge, links_established(network.node(edge))));
            }
        }
        *self.daemon(member) = start_node(network.node(member))?;
        for (edge, before) in awaited {
            self.wait_for_link(network, edge, before)?;
        }
        Ok(())
    }

    /// Stops one node through its admin socket and requires a clean exit.
    pub(crate) fn stop_member(
        &mut self,
        network: &Network,
        member: Member,
        reason: &str,
    ) -> TestResult {
        self.daemon(member).shut_down(network.node(member), reason)
    }

    /// Restarts every node after a change of the coordinator's identity or
    /// trust facts: the coordinator first, then both edges.
    pub(crate) fn restart_all(&mut self, network: &Network) -> TestResult {
        for member in [Member::EdgeA, Member::EdgeB, Member::Coordinator] {
            if self.daemon(member).is_running() {
                let status = self.daemon(member).stop()?;
                if !status.success() {
                    return Err(failure(format!("{member:?} exited with {status}")));
                }
            }
        }
        for member in Member::ALL {
            self.start_member(network, member)?;
        }
        Ok(())
    }

    /// Stops every running node with SIGTERM and requires clean exits.
    pub(crate) fn stop_all(&mut self) -> TestResult {
        for member in [Member::EdgeA, Member::EdgeB, Member::Coordinator] {
            if self.daemon(member).is_running() {
                let status = self.daemon(member).stop()?;
                if !status.success() {
                    return Err(failure(format!("{member:?} exited with {status}")));
                }
            }
        }
        Ok(())
    }
}

/// Runs `scenario` over a running network and stops every daemon. A failure
/// carries each node's log.
pub(crate) fn run_network(
    scenario: impl FnOnce(&Network, &mut RunningNetwork) -> TestResult,
) -> TestResult {
    run_network_on(&Network::create()?, scenario)
}

pub(crate) fn run_network_on(
    network: &Network,
    scenario: impl FnOnce(&Network, &mut RunningNetwork) -> TestResult,
) -> TestResult {
    let run = || -> TestResult {
        let mut nodes = RunningNetwork::start(network)?;
        scenario(network, &mut nodes)?;
        nodes.stop_all()
    };
    run().map_err(|error| {
        let mut report = error.to_string();
        for member in Member::ALL {
            let fixture = network.node(member);
            report.push_str(&format!(
                "\n--- {member:?} log ---\n{}\n--- {member:?} standard error ---\n{}",
                fixture.log_text(),
                stderr_text(fixture)
            ));
        }
        failure(report)
    })
}

/// Counts the link-established events an edge has logged so far.
pub(crate) fn links_established(fixture: &NodeFixture) -> usize {
    fixture
        .log_text()
        .matches("event=federation_link_established")
        .count()
}

/// Waits until the edge logs one more established link than `before`; an
/// edge that exits first fails at once with its standard error.
pub(crate) fn wait_for_link(
    fixture: &NodeFixture,
    daemon: &mut DaemonProcess,
    before: usize,
) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while links_established(fixture) <= before {
        if let Some(status) = daemon.exited()? {
            return Err(failure(format!(
                "{} exited with {status} before linking: {}",
                fixture.name,
                stderr_text(fixture)
            )));
        }
        if Instant::now() >= deadline {
            return Err(failure(format!(
                "{} never established its coordinator link",
                fixture.name
            )));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Waits until an edge has finished synchronizing with its coordinator.
pub(crate) fn wait_for_account_authority(fixture: &NodeFixture) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while Instant::now() < deadline {
        let lines = AdminClient::connect(fixture)?.command_batch("STATS FEDERATION")?;
        if federation_ready(&lines)? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(failure("edge did not finish synchronization"))
}

fn federation_ready(lines: &[String]) -> TestResult<bool> {
    // The admin socket can accept signed commands before the edge has a
    // federation sample.
    let unavailable = render_stats_unavailable(StatsSelector::Federation);
    if matches!(lines, [line] if line == &unavailable) {
        return Ok(false);
    }
    stats_values("FEDERATION", lines)?
        .into_iter()
        .find(|(name, _)| name == "active_peers")
        .map(|(_, active)| active == 1)
        .ok_or_else(|| failure("federation readiness counter missing"))
}

#[test]
fn federation_readiness_waits_for_a_sample_and_rejects_other_failures() -> TestResult {
    let selector = StatsSelector::Federation;
    assert!(!federation_ready(&[render_stats_unavailable(selector)])?);
    assert!(federation_ready(&[render_stats_storage_unavailable(selector)]).is_err());
    assert!(federation_ready(&[render_stats_unavailable(StatsSelector::Queues)]).is_err());
    assert!(federation_ready(&[]).is_err());
    Ok(())
}

/// Connects and registers a guest on an edge, retrying until its link is
/// ACTIVE, and returns the welcome lines through the end of the MOTD group.
pub(crate) fn welcome_when_available(
    fixture: &NodeFixture,
    nickname: &str,
) -> TestResult<(ArcClient, Vec<String>)> {
    let deadline = Instant::now() + NETWORK_WAIT;
    loop {
        let attempt = ArcClient::connect(fixture).and_then(|mut client| {
            let outcome = client.try_register(nickname)?;
            Ok((client, outcome))
        });
        let reason = match attempt {
            Ok((client, Registration::Welcome(lines))) => {
                assert_contains(&lines, &format!(" 001 {nickname} "))?;
                return Ok((client, lines));
            }
            Ok((_, Registration::Unavailable(lines))) => {
                failure(format!("{nickname} was not registered: {lines:?}"))
            }
            Err(error) => error,
        };
        if Instant::now() >= deadline {
            return Err(reason);
        }
        // Spaced so the per-address admission limit never trips.
        thread::sleep(Duration::from_secs(1));
    }
}

pub(crate) fn register_when_available(
    fixture: &NodeFixture,
    nickname: &str,
) -> TestResult<ArcClient> {
    welcome_when_available(fixture, nickname).map(|(client, _)| client)
}

/// Runs `attempt` again while it fails with what a node restart can cause;
/// any other failure is returned at once.
pub(crate) fn retry_transient<T>(
    fixture: &NodeFixture,
    mut attempt: impl FnMut() -> TestResult<T>,
) -> TestResult<T> {
    let deadline = Instant::now() + NETWORK_WAIT;
    loop {
        wait_for_account_authority(fixture)?;
        match attempt() {
            Err(error) if Instant::now() < deadline && transient_transport(&error) => {
                thread::sleep(Duration::from_secs(1));
            }
            outcome => return outcome,
        }
    }
}

/// Logs in as an existing account, retrying only transient transport
/// failures; an explicit authentication refusal is returned at once.
pub(crate) fn login_when_available(
    fixture: &NodeFixture,
    account: AccountId,
    nickname: &str,
    login: &str,
) -> TestResult<ArcClient> {
    retry_transient(fixture, || {
        let mut client = ArcClient::connect(fixture)?;
        client.capabilities()?;
        client.request_capabilities(ACCOUNT_CAPS)?;
        authenticate(&mut client, fixture, login, ACCOUNT_PASSWORD, account)?;
        client.complete_registration(nickname)?;
        Ok(client)
    })
}

/// Whether an error is a transient transport failure a node restart can
/// cause: a refused connection, a handshake or read cut short, a broken
/// pipe, or an account authority that named itself unavailable. A `904` the
/// carrier did not precede with that line is a refused credential, and
/// authentication and protocol failures are not transient either.
pub(crate) fn transient_transport(error: &TestError) -> bool {
    let text = error.to_string();
    if text.contains(AUTHORITY_UNAVAILABLE) {
        return true;
    }
    if text.contains(" 904 ") {
        return false;
    }
    [
        "os error 11",
        "UnexpectedEof",
        "unexpected end of file",
        "Broken pipe",
        "broken pipe",
        "Connection reset",
        "connection reset",
        "Connection refused",
        "connection refused",
        "transport closed",
        "did not start",
        "NETWORK_UNAVAILABLE",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

#[test]
fn an_authentication_refusal_is_not_a_transient_transport_failure() {
    for detail in [
        "SASL response framing was invalid: :server.test 904 user :Authentication failed",
        "SASL response framing was invalid: :server.test 904 user :Connection reset",
        "authentication returned the wrong challenge",
        "successful authentication omitted numeric 903",
        "InvalidLogin",
    ] {
        assert!(!transient_transport(&failure(detail)), "{detail}");
    }
    for detail in [
        "Connection refused (os error 111)",
        "SASL response ended: transport closed",
        "SASL response framing was invalid: :edge-a.test FAIL AUTHENTICATE UNAVAILABLE :Account authority unavailable",
    ] {
        assert!(transient_transport(&failure(detail)), "{detail}");
    }
}
