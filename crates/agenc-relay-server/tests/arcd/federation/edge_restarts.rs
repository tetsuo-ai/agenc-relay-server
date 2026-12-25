//! An edge stores nothing about its clients. When it is back after a crash, the coordinator ends
//! those that it had, and one link is enough for that.

use super::relay::run_relayed;
use crate::support::{ArcClient, Member, TestResult, joined, start_node};

pub(super) fn is_departure(line: &str, nickname: &str) -> bool {
    line.starts_with(&format!(":{nickname}!")) && line.contains(" QUIT ")
}

#[test]
fn the_clients_of_a_crashed_edge_end_when_it_is_back() -> TestResult {
    run_relayed(|network, relay, nodes| {
        let member = joined(&network.edge_b, "member", "standard-replies", "#crash");
        let (mut member, _) = member?;
        let (stays, _) = joined(&network.edge_a, "stays", "standard-replies", "#crash")?;
        let (leaves, _) = joined(&network.edge_a, "leaves", "standard-replies", "#crash")?;
        // The coordinator's answer to the end of this session gets lost.
        relay.hold_inbound(60_000);
        drop(leaves);
        member.read_until(|line| is_departure(line, "leaves"))?;
        relay.cut(network)?;
        relay.hold_inbound(0);

        nodes.daemon(Member::EdgeA).kill()?;
        drop(stays);
        *nodes.daemon(Member::EdgeA) = start_node(&network.edge_a)?;
        relay.mend(network, || {
            member.read_until(|line| is_departure(line, "stays"))?;
            ArcClient::connect(&network.edge_a)?.complete_registration("stays")?;
            Ok(())
        })
    })
}
