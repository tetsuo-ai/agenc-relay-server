//! One coordinator with two edges, and what its tests wait for.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_types::AccountId;

use super::{
    AUTHORITY_UNAVAILABLE, AdminClient, ArcClient, DaemonProcess, LOGIN_REFUSED, NodeFixture,
    Registration, TestError, TestResult, assert_contains, failure, login_session, replace_once,
    reserve_loopback_address,
};

/// Bounds every wait for an ACTIVE federation link, which covers the
/// reconnection backoff of an edge whose coordinator was down.
const NETWORK_WAIT: Duration = Duration::from_secs(60);
/// The time between two looks at something that a test waits for.
const POLL: Duration = Duration::from_millis(20);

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
        let core = NodeFixture::federated("core.test", None)?;
        core.accept_edges(coordinator)?;
        let record = core.peer_record()?;
        let endpoint = format!("tcp:{coordinator}");
        let edge = |name, dials: SocketAddr| -> TestResult<NodeFixture> {
            let edge = NodeFixture::federated(name, Some(&core))?;
            let mut record = record.clone();
            replace_once(&mut record, &endpoint, &format!("tcp:{dials}"))?;
            edge.join_coordinator(&record)?;
            core.add_peer(&edge.peer_record()?)?;
            Ok(edge)
        };
        let edge_a = edge("edge-a.test", edge_a_dials)?;
        let edge_b = edge("edge-b.test", coordinator)?;
        Ok(Self {
            coordinator: core,
            edge_a,
            edge_b,
        })
    }

    pub(crate) const fn node(&self, member: Member) -> &NodeFixture {
        match member {
            Member::Coordinator => &self.coordinator,
            Member::EdgeA => &self.edge_a,
            Member::EdgeB => &self.edge_b,
        }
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

    /// The nodes that have ended although nobody stopped them. A node that stops because of a
    /// fault needs a moment until it has said why.
    fn ended_by_themselves(&mut self) -> String {
        thread::sleep(Duration::from_millis(500));
        let mut text = String::new();
        for member in Member::ALL {
            if let Ok(Some(status)) = self.daemon(member).exited() {
                text.push_str(&format!("\n{member:?} has ended by itself with {status}"));
            }
        }
        text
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
        scenario(network, &mut nodes)
            .map_err(|error| failure(format!("{error}{}", nodes.ended_by_themselves())))?;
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

/// Asks again and again until `has_happened`.
pub(crate) fn wait_until(
    event: &str,
    mut has_happened: impl FnMut() -> TestResult<bool>,
) -> TestResult {
    let deadline = Instant::now() + NETWORK_WAIT;
    while !has_happened()? {
        if Instant::now() >= deadline {
            return Err(failure(format!("waited in vain until {event}")));
        }
        thread::sleep(POLL);
    }
    Ok(())
}

/// Waits until the edge logs one more established link than `before`; an
/// edge that exits first fails at once with its standard error.
pub(crate) fn wait_for_link(
    fixture: &NodeFixture,
    daemon: &mut DaemonProcess,
    before: usize,
) -> TestResult {
    wait_until(&format!("{} is linked", fixture.name), || {
        let is_linked = links_established(fixture) > before;
        match daemon.exited()? {
            Some(status) if !is_linked => Err(failure(format!(
                "{} exited with {status} before linking: {}",
                fixture.name,
                stderr_text(fixture)
            ))),
            _ => Ok(is_linked),
        }
    })
}

/// Waits until an edge has finished synchronizing with its coordinator.
pub(crate) fn wait_for_account_authority(fixture: &NodeFixture) -> TestResult {
    wait_until(&format!("{} is synchronized", fixture.name), || {
        federation_ready(&AdminClient::connect(fixture)?.command("STATS FEDERATION")?)
    })
}

fn federation_ready(answer: &[String]) -> TestResult<bool> {
    let has = |start: &str| answer.iter().any(|line| line.starts_with(start));
    if has("NOTE STATS VALUE active_peers ") {
        return Ok(has("NOTE STATS VALUE active_peers 1"));
    }
    // An operator can log in before the edge has counted anything.
    if has("FAIL STATS UNAVAILABLE ") {
        return Ok(false);
    }
    Err(failure(format!("no federation figures: {answer:?}")))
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
    retry_transient(fixture, || login_session(fixture, nickname, login, account))
}

/// Whether a restart of a node can cause an error: a connection that was
/// refused or cut short, or a login that got no answer from the coordinator.
/// A refused password is not transient.
pub(crate) fn transient_transport(error: &TestError) -> bool {
    let text = error.to_string();
    !text.contains(LOGIN_REFUSED)
        && [
            AUTHORITY_UNAVAILABLE,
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
            "The network is unavailable",
        ]
        .iter()
        .any(|needle| text.contains(needle))
}
