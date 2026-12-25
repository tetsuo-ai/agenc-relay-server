//! When a relay has failed at a command, its state may be wrong. The client loses its connection
//! then, whatever relay it has. The others stay.
#![forbid(unsafe_code)]

use super::super::*;
use super::stage::run_single;
use crate::test_support::SteppedClock;

/// Fails without the date at the relay that keeps the state.
const TOPIC: &str = "TOPIC #room :News";
/// Fails without the date at the relay of the client.
const TIME: &str = "TIME";

/// Gives the relay with this name a clock that can lose the date.
pub(super) fn install(
    clock: SteppedClock,
    relay: &'static str,
) -> impl Fn(&mut StateCoreFixture) -> TestResult {
    move |fixture| {
        let context = fixture.context_mut()?;
        if context.server_prefix() == relay {
            context.use_clock_for_test(&clock)?;
        }
        Ok(())
    }
}

/// The clock loses the date, and amy says `line`. Bob is in the same channel.
async fn fail_at(line: &str, clock: SteppedClock, relay: Relay) -> TestResult {
    let mut amy = register_when_available(&relay.inbox, 1, "amy", None).await?;
    let mut bob = register_when_available(&relay.inbox, 2, "bob", None).await?;
    for client in [&mut amy, &mut bob] {
        client.line("JOIN #room").await?;
        client.wait_for(" #room :End of NAMES list").await?;
    }
    amy.wait_for(":bob!").await?;
    let heard = amy.sink.lines();
    clock.lose_date();
    amy.line(line).await?;
    let reason = wait_until(|| amy.sink.closed()).await;
    assert_eq!(reason, Some(CloseReason::Internal));
    assert_eq!(amy.sink.lines(), heard, "she gets no answer");
    amy.close(&relay.closes)?;
    bob.wait_for(" QUIT :connection closed").await?;
    bob.line("NAMES #room").await?;
    bob.wait_for(" #room :bob").await?;
    Ok(())
}

#[tokio::test]
async fn a_client_of_a_node_loses_its_connection() -> TestResult {
    for line in [TOPIC, TIME] {
        let clock = SteppedClock::start();
        let prepare = install(clock.clone(), HUB_NAME);
        run_single(prepare, |node| fail_at(line, clock, node)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_client_of_a_coordinator_loses_its_connection() -> TestResult {
    for line in [TOPIC, TIME] {
        let clock = SteppedClock::start();
        let prepare = install(clock.clone(), HUB_NAME);
        run_network(prepare, |hub, _| fail_at(line, clock, hub)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_client_of_an_edge_loses_its_connection() -> TestResult {
    for (line, failing) in [(TOPIC, HUB_NAME), (TIME, EDGE_NAME)] {
        let clock = SteppedClock::start();
        let prepare = install(clock.clone(), failing);
        run_network(prepare, |_, edge| fail_at(line, clock, edge)).await?;
    }
    Ok(())
}
