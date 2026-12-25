//! One scenario in two places: on a node of its own, and on an edge of a network.

use super::{
    Member, Network, NodeFixture, TestResult, admit_many_connections, failure, run_network_on,
    start_node, stderr_text,
};

/// Where the people of a scenario are.
pub(crate) struct Places<'a> {
    /// The node of the person whom the scenario is about.
    pub(crate) here: &'a NodeFixture,
    /// The node of everybody else: the same one, or another edge.
    pub(crate) elsewhere: &'a NodeFixture,
    /// The node that owns the accounts and channels: the same one, or the coordinator.
    pub(crate) owner: &'a NodeFixture,
}

type Scenario = fn(&Places<'_>) -> TestResult;

/// Runs `scenario` on a node and on an edge.
pub(crate) fn on_a_node_and_on_an_edge(scenario: Scenario) -> TestResult {
    on_configured_nodes(|_| Ok(()), scenario)
}

/// Runs `scenario` on a node and on an edge, after `configure` changed the configuration of every
/// node.
pub(crate) fn on_configured_nodes(
    configure: fn(&NodeFixture) -> TestResult,
    scenario: Scenario,
) -> TestResult {
    let node = NodeFixture::standalone()?;
    // The nodes of a network do so, too.
    node.edit_config(admit_many_connections)?;
    configure(&node)?;
    let mut daemon = start_node(&node)?;
    let place = Places {
        here: &node,
        elsewhere: &node,
        owner: &node,
    };
    scenario(&place).map_err(|error| {
        let (log, stderr) = (node.log_text(), stderr_text(&node));
        failure(format!("on a node: {error}\n{log}\n{stderr}"))
    })?;
    daemon.shut_down(&node, "tested")?;

    let network = Network::create()?;
    for member in Member::ALL {
        configure(network.node(member))?;
    }
    run_network_on(&network, |network, _nodes| {
        scenario(&Places {
            here: &network.edge_a,
            elsewhere: &network.edge_b,
            owner: &network.coordinator,
        })
        .map_err(|error| failure(format!("on an edge: {error}")))
    })
}
