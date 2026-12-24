//! The statistics and the structured log every node of a network offers.

use agenc_relay_admin::StatsSelector;
use agenc_relay_runtime::observe::events::LogEventCode;

use super::{login_works, seed_state};
use crate::support::{AdminClient, Member, TestResult, run_network};

/// Every STATS selector answers with exactly its declared fields, on a
/// coordinator and on an edge.
#[test]
fn every_selector_reports_its_declared_fields() -> TestResult {
    run_network(|network, _nodes| {
        let account = seed_state(network)?;
        login_works(&network.edge_b, account, "observer")?;
        for member in Member::ALL {
            let mut admin = AdminClient::connect(network.node(member))?;
            for selector in StatsSelector::ALL {
                let names = admin
                    .stats(selector.as_str())?
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>();
                assert_eq!(names, selector.fields(), "{member:?} {}", selector.as_str());
            }
            admin.quit()?;
        }
        Ok(())
    })
}

/// Every log line names a registered event, its severity and its time.
#[test]
fn every_log_line_names_a_registered_event() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        login_works(&network.edge_b, account, "observer")?;
        nodes.stop_all()?;
        for member in Member::ALL {
            let text = network.node(member).log_text();
            assert!(!text.is_empty(), "{member:?}");
            for line in text.lines() {
                let event = line
                    .split_ascii_whitespace()
                    .find_map(|field| field.strip_prefix("event="));
                assert!(
                    LogEventCode::ALL
                        .iter()
                        .any(|code| Some(code.label()) == event)
                        && line.contains(" severity=")
                        && line.contains(" utc="),
                    "{line}"
                );
            }
        }
        Ok(())
    })
}
