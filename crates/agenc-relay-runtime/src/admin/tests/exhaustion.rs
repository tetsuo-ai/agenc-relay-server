//! A relay whose system has no time or no random bytes for it.
#![forbid(unsafe_code)]

use std::fs;

use agenc_relay_admin::AdminAuditPhase::{Intent, Observed, OutcomeFailure, OutcomeSuccess};
use agenc_relay_storage::StorageError;

use super::super::*;
use super::operator::{
    AUDIT_KEY_EXPIRED, BACKUP_KEY_EXPIRED, NO_CLOCK, STORAGE_UNAVAILABLE, done, refused,
};
use super::support::{KEY_END, NOW, OPERATOR, Relay, TestResult};
use super::tap::Step;
use crate::state_core::inbox::CloseReason;

/// The random bytes for one connection.
pub(super) const SESSION: usize = 32;
const GONE: RuntimeError = RuntimeError::Storage(StorageError::Unavailable);

#[tokio::test]
async fn nothing_is_done_at_a_time_that_cannot_be_written_down() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = cast.account.to_text();
    let channel = cast.channel.to_base64url();
    let user = cast.guest.user_id.to_base64url();
    for (time, reason) in [(0, NO_CLOCK), (KEY_END, AUDIT_KEY_EXPIRED)] {
        relay.clock.set(time);
        for command in [
            "MOTD",
            "SHOW USER Quill",
            "AUDIT EXPORT 0 100",
            &format!("ACCOUNT SUSPEND {account} 60 :spam"),
            &format!("CHANNEL HISTORY PURGE {channel} :spam"),
            &format!("KILL {user} :spam"),
            "BACKUP CREATE :daily",
            "RESTART :update",
            "DIE :the end",
        ] {
            let answer = operator.insist(command).await?;
            assert_eq!(answer, refused(command, reason), "{command} at {time}");
        }
        let steps = running.tap.steps();
        assert_eq!(steps, [Step::Show], "{time}");
        assert_eq!(operator.ask("PING").await?.len(), 1);
    }
    assert_eq!(cast.connection.closed(), None);
    assert_eq!(fs::read_dir(&relay.backups.0)?.count(), 0);
    assert!(running.orders.try_recv().is_err());

    relay.clock.set(NOW);
    operator.ask("MOTD").await?;
    running.stop().await?;
    assert_eq!(relay.log()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_relay_without_a_clock_does_not_invent_the_time() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    relay.clock.set(0);
    let answer = operator.ask("TIME").await?;
    assert_eq!(answer, refused("TIME", NO_CLOCK));
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn no_backup_is_made_that_could_not_be_restored() -> TestResult {
    let mut relay = Relay::new()?;
    relay.backup_key_end = NOW + 1;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let backup = "BACKUP CREATE :daily";
    let files = || fs::read_dir(&relay.backups.0).map(Iterator::count);
    let answer = operator.ask(backup).await?.concat();
    assert!(answer.starts_with("NOTE BACKUP OK :"), "{answer}");
    assert_eq!(files()?, 1);
    relay.clock.set(NOW + 1);
    let answer = operator.ask(backup).await?;
    assert_eq!(answer, refused(backup, BACKUP_KEY_EXPIRED));
    assert_eq!(files()?, 1);
    // Everything else goes on.
    assert_eq!(
        operator.ask("VERSION").await?,
        done("VERSION", concat!("arcd-", env!("CARGO_PKG_VERSION")))
    );
    running.stop().await?;
    let phases: Vec<_> = relay.log()?.into_iter().map(|(phase, _)| phase).collect();
    assert_eq!(
        phases,
        [Intent, OutcomeSuccess, Intent, OutcomeFailure, Observed]
    );
    Ok(())
}

#[tokio::test]
async fn a_relay_stops_without_random_bytes_for_a_session() -> TestResult {
    let mut relay = Relay::new()?;
    relay.entropy.truncate(SESSION);
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.ask("PING").await?;
    let visitor = running.connect(OPERATOR.peer())?;
    let silence = (String::new(), CloseReason::Shutdown);
    assert_eq!(visitor.end().await?, silence);
    assert_eq!(operator.wire.end().await?, silence);
    assert_eq!(running.ended().await?.0, Err(GONE));
    Ok(())
}

#[tokio::test]
async fn a_relay_stops_without_random_bytes_for_a_confirmation() -> TestResult {
    let mut relay = Relay::new()?;
    relay.entropy.truncate(SESSION);
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.give("DIE :the end").await?;
    let end = operator.wire.end().await?;
    assert_eq!(end, (String::new(), CloseReason::Shutdown));
    assert!(running.orders.try_recv().is_err());
    assert_eq!(running.ended().await?.0, Err(GONE));
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn a_backup_without_random_bytes_fails() -> TestResult {
    let mut relay = Relay::new()?;
    relay.entropy.truncate(SESSION);
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let command = "BACKUP CREATE :daily";
    let answer = operator.ask(command).await?;
    assert_eq!(answer, refused(command, STORAGE_UNAVAILABLE));
    let steps = [Step::Event(Intent), Step::Event(OutcomeFailure)];
    assert_eq!(running.tap.steps(), steps);
    assert_eq!(fs::read_dir(&relay.backups.0)?.count(), 0);
    running.stop().await?;
    Ok(())
}
