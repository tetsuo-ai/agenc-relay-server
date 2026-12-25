//! The work that comes with time.
#![forbid(unsafe_code)]

use std::time::Duration;

use agenc_relay_types::{MonotonicClock, MonotonicTick};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, yield_now};
use tokio::time::{Instant, advance, sleep};

use super::*;
use crate::RuntimeError;
use crate::admission::prefix::PREFIX_ERASURE_MILLIS;
use crate::admission::{RateLimits, TransportAdmission};
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::daemon::maintenance::run_maintenance;
use crate::listener::{AcceptAdmission as _, AdmissionVerdict};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::{MaintenanceEvent, SourceAddressKey};
use crate::sync::Arc;

const MINUTE: Duration = Duration::from_secs(60);

/// A clock that runs with the time of the test.
struct TestClock(Instant);

impl MonotonicClock for TestClock {
    fn now(&self) -> MonotonicTick {
        let elapsed = self.0.elapsed().as_millis();
        MonotonicTick::from_ticks(u64::try_from(elapsed).unwrap_or(u64::MAX))
    }
}

struct Maintenance {
    stop: CancellationToken,
    state_owner: mpsc::Receiver<MaintenanceEvent>,
    admission: Arc<TransportAdmission>,
    task: JoinHandle<Result<(), RuntimeError>>,
}

/// Starts the maintenance for a state owner that takes one event at a time.
fn start() -> TestResult<Maintenance> {
    let admission = Arc::new(TransportAdmission::new(
        RateLimits::defaults(),
        8,
        Arc::new(MemoryBudget::new(1_048_576)),
        Box::new(TestClock(Instant::now())),
    )?);
    let stop = CancellationToken::root();
    let (sender, state_owner) = mpsc::channel(1);
    let maintenance = run_maintenance(stop.clone(), sender, Arc::clone(&admission));
    Ok(Maintenance {
        stop,
        state_owner,
        admission,
        task: tokio::spawn(maintenance),
    })
}

#[tokio::test(start_paused = true)]
async fn the_clock_is_checked_every_minute_and_old_data_is_deleted_every_hour() -> TestResult {
    let mut maintenance = start()?;
    let begin = Instant::now();
    for hour in 1..=2 {
        for minute in 1..=60 {
            let event = maintenance.state_owner.recv().await;
            assert_eq!(event, Some(MaintenanceEvent::Minute));
            assert_eq!(begin.elapsed(), MINUTE * (60 * (hour - 1) + minute));
        }
        let event = maintenance.state_owner.recv().await;
        assert_eq!(event, Some(MaintenanceEvent::Hour));
        assert_eq!(begin.elapsed(), MINUTE * 60 * hour);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_busy_state_owner_finds_every_kind_of_work_once() -> TestResult {
    let mut maintenance = start()?;
    sleep(MINUTE * 200).await;
    // The first one was sent at once and the others had to wait.
    for expected in [
        MaintenanceEvent::Minute,
        MaintenanceEvent::Minute,
        MaintenanceEvent::Hour,
    ] {
        assert_eq!(maintenance.state_owner.recv().await, Some(expected));
    }
    let idle = Instant::now();
    assert_eq!(
        maintenance.state_owner.recv().await,
        Some(MaintenanceEvent::Minute)
    );
    assert_eq!(idle.elapsed(), MINUTE);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_maintenance_ends_with_the_daemon_or_the_state_owner() -> TestResult {
    // Work is waiting in both cases.
    let busy = async || {
        let maintenance = start()?;
        sleep(MINUTE * 200).await;
        TestResult::Ok(maintenance)
    };
    let maintenance = busy().await?;
    maintenance.stop.cancel();
    maintenance.task.await??;

    let maintenance = busy().await?;
    drop(maintenance.state_owner);
    maintenance.task.await??;
    Ok(())
}

/// Moves the clock and gives the maintenance the turns that it needs. A sleep would never end if
/// the maintenance worked without a pause.
async fn go_on(time: Duration) {
    advance(time).await;
    for _ in 0..1_000 {
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_address_is_forgotten_some_time_after_its_last_connection() -> TestResult {
    let maintenance = start()?;
    let admission = &maintenance.admission;
    let address = SourceAddressKey::ipv4([192, 0, 2, 7]);
    let purpose = ListenerPurpose::ClientTls;
    for _ in 0..2 {
        assert_eq!(admission.admit(purpose, address), AdmissionVerdict::Admit);
        admission.released(purpose, address);
        let limit = Duration::from_millis(PREFIX_ERASURE_MILLIS);
        let moment = Duration::from_millis(10);
        assert_eq!(admission.prefix_erasure_delay(), Some(limit));
        go_on(limit - moment).await;
        assert_eq!(admission.prefix_erasure_delay(), Some(moment));
        go_on(moment).await;
        assert_eq!(admission.prefix_erasure_delay(), None);
    }
    Ok(())
}
