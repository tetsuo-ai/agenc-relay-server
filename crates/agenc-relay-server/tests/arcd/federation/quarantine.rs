//! An operator locks an edge out and lets it in again.

use crate::operations::restore::{RestoreKind, restore_node, write_backup};
use crate::support::{
    AdminClient, Member, NodeFixture, TestResult, joined, links_established, run_network,
    start_node, wait_for_account_authority, wait_for_link, wait_until,
};

/// What the coordinator says of the link to this edge.
fn link_to(operator: &mut AdminClient<'_>, edge: &NodeFixture) -> TestResult<String> {
    let id = edge.server_id.to_base64url();
    let answer = operator.command("LINKS")?;
    let line = answer.iter().find(|line| line.contains(&id));
    let state = line.and_then(|line| line.rsplit(' ').next());
    Ok(state.ok_or("the edge is not among the links")?.to_owned())
}

/// Whether the relay has logged that no link came about for this reason.
fn has_failed(relay: &NodeFixture, reason: &str) -> bool {
    let reason = format!(" reason={reason} ");
    let log = relay.log_text();
    let mut failures = log
        .lines()
        .filter(|line| line.starts_with("event=federation_link_failed "));
    failures.any(|line| line.contains(&reason))
}

/// Neither its own attempts nor a restart of the coordinator bring it back.
#[test]
fn an_edge_that_is_locked_out_comes_back_when_an_operator_lets_it_in() -> TestResult {
    run_network(|network, nodes| {
        let edge = &network.edge_a;
        let id = edge.server_id.to_base64url();
        let (mut witness, _) = joined(&network.edge_b, "witness", "batch", "#room")?;
        let (mut outcast, _) = joined(edge, "outcast", "batch", "#room")?;
        let mut operator = AdminClient::connect(&network.coordinator)?;
        assert_eq!(link_to(&mut operator, edge)?, "up");
        operator.run(&format!("PEER QUARANTINE {id} :stolen"))?;
        witness.read_until(|line| line.starts_with(":outcast!") && line.contains(" QUIT "))?;
        assert_eq!(link_to(&mut operator, edge)?, "quarantined");
        assert_eq!(link_to(&mut operator, &network.edge_b)?, "up");
        for (relay, reason) in [(&network.coordinator, "refused"), (edge, "peer_closed")] {
            wait_until("the edge has tried in vain to come back", || {
                Ok(has_failed(relay, reason))
            })?;
        }

        let before = links_established(&network.edge_b);
        nodes.stop_member(network, Member::Coordinator, "update")?;
        *nodes.daemon(Member::Coordinator) = start_node(&network.coordinator)?;
        wait_for_link(&network.edge_b, nodes.daemon(Member::EdgeB), before)?;
        let mut operator = AdminClient::connect(&network.coordinator)?;
        assert_eq!(link_to(&mut operator, edge)?, "quarantined");
        assert_eq!(links_established(edge), 1);

        operator.run(&format!("PEER RESTORE {id} :found again"))?;
        let coordinator = network.coordinator.server_id.to_base64url();
        AdminClient::connect(edge)?.run(&format!("CONNECT {coordinator} :again"))?;
        let farewell = outcast.shutdown_lines()?;
        let last = "ERROR :Network state resynchronization required; reconnect";
        assert!(farewell[0].ends_with(last), "{farewell:?}");
        wait_for_account_authority(edge)?;
        assert_eq!(link_to(&mut operator, edge)?, "up");
        let (mut back, _) = joined(edge, "outcast", "batch", "#room")?;
        back.send("PRIVMSG #room :here again")?;
        witness.read_until(|line| line.ends_with(" PRIVMSG #room :here again"))?;
        Ok(())
    })
}

#[test]
fn an_edge_that_is_locked_out_stays_so_after_a_restore() -> TestResult {
    run_network(|network, nodes| {
        let (coordinator, edge) = (&network.coordinator, &network.edge_a);
        let id = edge.server_id.to_base64url();
        AdminClient::connect(coordinator)?.run(&format!("PEER QUARANTINE {id} :stolen"))?;
        nodes.stop_member(network, Member::Coordinator, "restore")?;
        let backup = write_backup(coordinator, "locked.backup")?;
        restore_node(coordinator, &backup, RestoreKind::Disaster)?;

        let before = links_established(&network.edge_b);
        *nodes.daemon(Member::Coordinator) = start_node(coordinator)?;
        wait_for_link(&network.edge_b, nodes.daemon(Member::EdgeB), before)?;
        wait_until("the edge has tried to come back", || {
            Ok(has_failed(coordinator, "refused") || links_established(edge) > 1)
        })?;
        let mut operator = AdminClient::connect(coordinator)?;
        assert_eq!(link_to(&mut operator, edge)?, "quarantined");
        assert_eq!(links_established(edge), 1);

        operator.run(&format!("PEER RESTORE {id} :found again"))?;
        AdminClient::connect(edge)?.run(&format!(
            "CONNECT {} :again",
            coordinator.server_id.to_base64url()
        ))?;
        wait_for_account_authority(edge)?;
        assert_eq!(link_to(&mut operator, edge)?, "up");
        Ok(())
    })
}
