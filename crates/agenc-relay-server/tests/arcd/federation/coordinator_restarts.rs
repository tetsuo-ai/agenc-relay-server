//! A coordinator that dies loses its own clients. When it is back, the edges hear of it.

use super::edge_restarts::is_departure;
use crate::support::{LABEL_CAPS, Member, TestResult, joined, links_established, run_network};

#[test]
fn a_channel_goes_on_after_a_crash_that_took_some_of_its_members() -> TestResult {
    run_network(|network, nodes| {
        let (mut writer, _) = joined(&network.edge_a, "writer", LABEL_CAPS, "#crash")?;
        let (mut reader, _) = joined(&network.edge_b, "reader", LABEL_CAPS, "#crash")?;
        let (gone, _) = joined(&network.coordinator, "gone", LABEL_CAPS, "#crash")?;
        nodes.daemon(Member::Coordinator).kill()?;
        drop(gone);
        nodes.start_member(network, Member::Coordinator)?;
        let links = [&network.edge_a, &network.edge_b].map(links_established);
        for client in [&mut writer, &mut reader] {
            let lines = client.read_until(|line| is_departure(line, "gone"))?;
            let is_told = |line: &String| line.ends_with(" QUIT :connection closed");
            assert!(lines.last().is_some_and(is_told), "{lines:?}");
        }
        let said = writer.exchange("said", "PRIVMSG #crash :go on")?;
        assert!(said.to("said")?.is_acknowledgement(), "{said:?}");
        reader.read_until(|line| line.ends_with(" PRIVMSG #crash :go on"))?;
        // The nickname is free, and everybody hears who has it now.
        let (_back, _) = joined(&network.coordinator, "gone", LABEL_CAPS, "#crash")?;
        for client in [&mut writer, &mut reader] {
            client.read_until(|line| line.starts_with(":gone!") && line.contains(" JOIN "))?;
        }
        let links_now = [&network.edge_a, &network.edge_b].map(links_established);
        assert_eq!(links_now, links, "no link has ended");
        Ok(())
    })
}
