//! `STATS`: what a relay does, in figures.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use agenc_relay_admin::AdminAuditPhase::Observed;
use agenc_relay_admin::StatsSelector;
use tokio::time::Instant;

use super::operator::{BUSY, Operator, STORAGE_UNAVAILABLE, refused};
use super::support::{Relay, TestResult};
use super::tap::Step;
use crate::state_core::admin::AdminCoreFailure;
use crate::test_support::TEST_CONVERSATION_LIMITS;

/// Asks for a group of figures, which have to come in their order.
async fn figures(
    operator: &mut Operator<'_>,
    selector: StatsSelector,
) -> TestResult<BTreeMap<&'static str, u64>> {
    let name = selector.as_str();
    let mut answer = operator.ask(&format!("STATS {name}")).await?;
    let last = answer.pop().ok_or("no answer")?;
    assert_eq!(last, format!("NOTE STATS OK :{name}"));
    let fields = selector.fields();
    assert_eq!(answer.len(), fields.len(), "{name}");
    let figures = answer.iter().zip(fields).map(|(line, field)| {
        let value = line.strip_prefix(&format!("NOTE STATS VALUE {field} "));
        Ok((*field, value.ok_or("another figure")?.parse()?))
    });
    figures.collect()
}

#[tokio::test]
async fn each_group_shows_its_figures() -> TestResult {
    let mut relay = Relay::new()?;
    relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.ask("SHOW USER Nobody").await?;
    running.tap.steps();
    let storage = relay.fixture.audit_source()?.storage;
    for selector in StatsSelector::ALL {
        let stored = storage.try_statistics()?.wait()?;
        let shown = figures(&mut operator, selector).await?;
        let steps = [Step::Snapshot, Step::Event(Observed)];
        assert_eq!(running.tap.steps(), steps);
        let expected = match selector {
            StatsSelector::Runtime => vec![("registered_sessions", 1), ("channels", 1)],
            StatsSelector::Storage => {
                let figures = selector.fields().iter().copied().zip(stored.values());
                // Others use the disk as well.
                let is_ours = |name: &str| name != "filesystem_available_bytes";
                figures.filter(|(name, _)| is_ours(name)).collect()
            }
            StatsSelector::Federation => vec![("configured_peers", 0)],
            // Reads, a batch and a checkpoint.
            StatsSelector::Queues => vec![("waiting_input", 0), ("storage_job_capacity", 16 + 2)],
            StatsSelector::Conversations => vec![
                ("direct_conversations", 0),
                ("conversation_max_bytes", TEST_CONVERSATION_LIMITS.total),
                (
                    "conversation_memory_max_bytes",
                    TEST_CONVERSATION_LIMITS.memory,
                ),
            ],
            // Somebody asked for nobody.
            StatsSelector::Rates => vec![("operator_commands_rejected_60s", 1)],
        };
        for (name, value) in expected {
            assert_eq!(shown.get(name), Some(&value), "{name}");
        }
    }
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn an_operator_waits_five_seconds_for_figures() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut snapshot = running.tap.hold(Step::Snapshot);
    operator.give("STATS RUNTIME").await?;
    snapshot.reached().await?;
    // Nobody works on anything, so the time jumps to what comes next.
    tokio::time::pause();
    let start = Instant::now();
    assert_eq!(operator.answer().await?, refused("STATS", BUSY));
    let time = start.elapsed();
    tokio::time::resume();
    assert!(
        time.abs_diff(Duration::from_secs(5)) < Duration::from_millis(200),
        "{time:?}"
    );

    snapshot.release();
    assert_eq!(running.tap.steps(), [Step::Snapshot]);
    figures(&mut operator, StatsSelector::Runtime).await?;
    running.stop().await?;
    assert_eq!(relay.log()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn figures_that_are_not_there_are_not_recorded() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let command = "STATS STORAGE";
    running.tap.refuse(Step::Snapshot, AdminCoreFailure::Busy);
    assert_eq!(operator.ask(command).await?, refused(command, BUSY));
    assert_eq!(running.tap.steps(), [Step::Snapshot]);
    // The storage ends with it.
    drop(relay);
    let answer = operator.ask(command).await?;
    assert_eq!(answer, refused(command, STORAGE_UNAVAILABLE));
    assert_eq!(running.tap.steps(), [Step::Snapshot]);
    running.crash().await;
    Ok(())
}
