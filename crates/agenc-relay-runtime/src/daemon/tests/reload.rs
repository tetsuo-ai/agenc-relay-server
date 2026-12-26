//! A reload: what the daemon reads again, and what it refuses.
#![forbid(unsafe_code)]

use std::fs;
use std::time::Duration;

use agenc_relay_config::{RateTable, SchemaKey};
use rustix::process::{Resource, Rlimit, setrlimit};
use tokio::sync::Notify;
use tokio::time::timeout;

use super::log::event_names;
use super::relay::Start;
use super::*;
use crate::admission::TransportAdmission;
use crate::budget::MemoryBudget;
use crate::clock::SystemMonotonicClock;
use crate::daemon::reload::Reloads;
use crate::runtime_config::{
    ReloadControl, ReloadInbox, ReloadPort, ReloadRefusal, ReloadRequest, Reloaded,
    RuntimeConfigHandle, RuntimeConfigSnapshot, reload_channel, reload_orders,
};
use crate::sync::Arc;
use crate::test_support::observer;

/// Longer than anything here takes, however much the computer has to do.
const PATIENCE: Duration = Duration::from_secs(120);

pub(super) const NAME: &str = r#"display_name = "Example""#;
pub(super) const OTHER_NAME: &str = r#"display_name = "Elsewhere""#;

/// A daemon that serves reloads. The test plays its administration and its state owner.
struct Running {
    operator: ReloadControl,
    state: ReloadInbox,
}

impl Running {
    /// Asks for a reload that the daemon refuses by itself.
    async fn refusal(&self) -> TestResult<ReloadRefusal> {
        let refused = self.operator.reload().await.err();
        refused.ok_or_else(|| "not refused".into())
    }

    /// Asks for a reload that the state owner takes over.
    async fn change(&mut self) -> TestResult<Arc<RuntimeConfigSnapshot>> {
        let (answer, next) =
            tokio::join!(self.operator.reload(), use_next(&mut self.state, Ok(())));
        assert_eq!(answer, Ok(Reloaded::Changed));
        next
    }
}

/// Plays the state owner, who gets another configuration and gives this answer.
pub(super) async fn use_next(
    state: &mut ReloadInbox,
    answer: Result<(), ReloadRefusal>,
) -> TestResult<Arc<RuntimeConfigSnapshot>> {
    let request = state.requests.recv().await.ok_or("nobody asks")?;
    let ReloadRequest { next, reply } = request;
    if answer.is_ok() {
        state.handle.publish(Arc::clone(&next));
    }
    reply.send(answer).map_err(|_| "nobody waits")?;
    Ok(next)
}

/// The way from the daemon of this relay to a state owner that the test plays.
pub(super) fn state_owner(relay: &Relay) -> TestResult<(ReloadPort, ReloadInbox)> {
    let config = Start::new(&relay.config()?)?.snapshot()?;
    let budget = Arc::new(MemoryBudget::new(64 << 20));
    let clock = Box::new(SystemMonotonicClock::start());
    let admission = TransportAdmission::new(RateTable::defaults(), 8, budget, clock);
    let handle = RuntimeConfigHandle::new(Arc::new(config));
    Ok(reload_channel(handle, Arc::new(admission)))
}

/// Serves reloads while something happens, and returns the events of the log.
async fn serving(
    relay: &Relay,
    happens: impl AsyncFnOnce(&mut Running) -> TestResult,
) -> TestResult<Vec<String>> {
    let (port, state) = state_owner(relay)?;
    let (operator, orders) = reload_orders();
    let (observer, observed) = observer();
    let reloads = Reloads {
        config_path: relay.config_file().to_owned(),
        config: state.handle.clone(),
        state: port,
        orders,
        observer,
    };
    let no_signal = Notify::new();
    let mut running = Running { operator, state };
    tokio::select! {
        never = reloads.serve(&no_signal) => match never {},
        happened = timeout(PATIENCE, happens(&mut running)) => happened??,
    }
    event_names(&observed.log().await)
}

#[tokio::test]
async fn a_reload_reads_the_configuration_again() -> TestResult {
    let relay = Relay::new()?;
    let events = serving(&relay, async |running| {
        // Nobody else hears of a reload that changes nothing.
        assert_eq!(running.operator.reload().await, Ok(Reloaded::Unchanged));
        relay.edit(NAME, OTHER_NAME)?;
        assert_eq!(&*running.change().await?.display_name(), "Elsewhere");
        assert_eq!(running.operator.reload().await, Ok(Reloaded::Unchanged));
        Ok(())
    });
    assert_eq!(events.await?, ["reload_applied"; 3]);
    Ok(())
}

#[tokio::test]
async fn a_reload_reads_the_files_again_that_the_configuration_names() -> TestResult {
    let relay = Relay::new()?;
    let today = relay.secret_file("motd.txt", b"Good morning\n")?;
    let setting = format!("[privacy]\nmotd_file = {today:?}\n");
    relay.edit("[privacy]\n", &setting)?;
    let events = serving(&relay, async |running| {
        assert_eq!(
            running.state.handle.load().motd().as_deref(),
            Some("Good morning\n")
        );
        fs::write(&today, "Good evening\n")?;
        assert_eq!(
            running.change().await?.motd().as_deref(),
            Some("Good evening\n")
        );
        Ok(())
    });
    assert_eq!(events.await?, ["reload_applied"]);
    Ok(())
}

#[tokio::test]
async fn a_reload_says_that_a_value_or_a_secret_needs_a_restart() -> TestResult {
    let relay = Relay::new()?;
    let key = relay.config()?.accounts.invitation_key_file;
    let key = key.ok_or("no key for invitations")?;
    let events = serving(&relay, async |running| {
        for (old, new, setting) in [
            (
                "memory_budget_bytes = 6442450944",
                "memory_budget_bytes = 7516192768",
                SchemaKey::new("server", "memory_budget_bytes"),
            ),
            (
                "connect_timeout_seconds = 10",
                "connect_timeout_seconds = 9",
                SchemaKey::new("federation", "connect_timeout_seconds"),
            ),
            (
                "[limits]\n",
                "[limits]\nfederation_output_bytes = 8388608\n",
                SchemaKey::new("limits", "federation_output_bytes"),
            ),
        ] {
            relay.edit(old, new)?;
            let refusal = ReloadRefusal::RestartRequired(vec![setting]);
            assert_eq!(running.refusal().await?, refusal);
            relay.edit(new, old)?;
        }
        fs::write(key, [7; 32])?;
        let refusal = running.refusal().await?;
        assert_eq!(refusal, ReloadRefusal::RestartMaterialChanged);
        Ok(())
    });
    assert_eq!(events.await?, ["reload_rejected"; 4]);
    Ok(())
}

#[tokio::test]
async fn the_mistakes_of_a_configuration_are_told() -> TestResult {
    let relay = Relay::new()?;
    let events = serving(&relay, async |running| {
        relay.edit("memory_budget_bytes = 6442450944", "memory_bytes = 1")?;
        let unknown_key =
            "server: arcd does not know the key \"memory_bytes\"; look for a spelling mistake";
        let refusal = ReloadRefusal::InvalidConfig {
            setting: Some(SchemaKey::new("server", "")),
            mistakes: vec![unknown_key.to_owned()],
        };
        assert_eq!(running.refusal().await?, refusal);
        Ok(())
    });
    assert_eq!(events.await?, ["reload_rejected"]);
    Ok(())
}

#[tokio::test]
async fn a_mistake_that_is_in_no_setting_names_none() -> TestResult {
    let relay = Relay::new()?;
    let events = serving(&relay, async |running| {
        fs::write(relay.config_file(), "= = =\n")?;
        let refusal = ReloadRefusal::InvalidConfig {
            setting: None,
            mistakes: vec!["line 1 is not valid TOML".to_owned()],
        };
        assert_eq!(running.refusal().await?, refusal);
        Ok(())
    });
    assert_eq!(events.await?, ["reload_rejected"]);
    Ok(())
}

/// A reload is refused with everything that would keep the relay from starting again.
#[tokio::test]
async fn an_edge_cannot_go_on_without_a_coordinator() -> TestResult {
    let edge = Relay::public()?.new_edge()?;
    let events = serving(&edge, async |running| {
        let refusal = ReloadRefusal::InvalidConfig {
            setting: None,
            mistakes: vec![DaemonError::NoCoordinator.to_string()],
        };
        assert_eq!(running.refusal().await?, refusal);
        Ok(())
    });
    assert_eq!(events.await?, ["reload_rejected"]);
    Ok(())
}

#[test]
fn a_reload_allows_only_as_many_connections_as_the_relay_may_open_files() -> TestResult {
    let name = "daemon::tests::reload::a_reload_allows_only_as_many_connections_as_the_relay_may_open_files";
    alone(name, || {
        let relay = Relay::new()?;
        relay.edit("max_connections = 50000", "max_connections = 1000")?;
        // Beside these there are 4 for operators, and 1,024 files for other things.
        let files = Some(1_500 + 4 + 1_024);
        let few = Rlimit {
            current: files,
            maximum: files,
        };
        setrlimit(Resource::Nofile, few)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let events = runtime.block_on(serving(&relay, async |running| {
            relay.edit("max_connections = 1000", "max_connections = 1501")?;
            let refusal = ReloadRefusal::InvalidConfig {
                setting: None,
                mistakes: vec![
                    DaemonError::OpenFiles {
                        allowed: 2_528,
                        needed: 2_529,
                    }
                    .to_string(),
                ],
            };
            assert_eq!(running.refusal().await?, refusal);
            relay.edit("max_connections = 1501", "max_connections = 1500")?;
            running.change().await?;
            Ok(())
        }))?;
        assert_eq!(events, ["reload_rejected", "reload_applied"]);
        Ok(())
    })
}

#[tokio::test]
async fn whoever_asked_hears_why_the_state_owner_refuses() -> TestResult {
    let relay = Relay::new()?;
    let events = serving(&relay, async |running| {
        relay.edit(NAME, OTHER_NAME)?;
        let refusal = ReloadRefusal::BelowUse(SchemaKey::new("storage", "database_max_bytes"));
        let (answer, next) = tokio::join!(
            running.operator.reload(),
            use_next(&mut running.state, Err(refusal.clone()))
        );
        next?;
        assert_eq!(answer, Err(refusal));
        Ok(())
    });
    assert_eq!(events.await?, ["reload_rejected"]);
    Ok(())
}
