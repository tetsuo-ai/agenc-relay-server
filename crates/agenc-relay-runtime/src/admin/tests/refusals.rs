//! Without its event in the log nothing is done, changed or told.
#![forbid(unsafe_code)]

use std::fs;

use agenc_relay_admin::AdminAuditPhase::{Intent, Observed};
use agenc_relay_types::FederationRole;

use super::operator::{BUSY, INVALID_TARGET, STORAGE_UNAVAILABLE, UNAVAILABLE, refused};
use super::support::{Relay, TestResult, edge};
use super::tap::Step;
use crate::federation::owner::FederationControl;
use crate::state_core::admin::AdminCoreFailure;

#[tokio::test]
async fn each_failure_of_the_state_owner_has_its_refusal() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    for (failure, reason) in [
        (AdminCoreFailure::Busy, BUSY),
        (AdminCoreFailure::Quiescing, BUSY),
        (AdminCoreFailure::InvalidTarget, INVALID_TARGET),
        (AdminCoreFailure::NothingToDo, INVALID_TARGET),
        (AdminCoreFailure::Unavailable, UNAVAILABLE),
        (AdminCoreFailure::StorageUnavailable, STORAGE_UNAVAILABLE),
    ] {
        running.tap.refuse(Step::Event(Observed), failure);
        let answer = operator.ask("MOTD").await?;
        assert_eq!(answer, refused("MOTD", reason), "{failure:?}");
    }
    running.stop().await?;
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn no_action_is_done_that_is_not_announced() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let peer = edge(5)?.server_id;
    let control = FederationControl::new(FederationRole::Coordinator, [peer]);
    let link = control.link_for_test(peer);
    relay.federation = Some(control);
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let (user, peer) = (cast.guest.user_id.to_base64url(), peer.to_base64url());
    for command in [
        &format!("KILL {user} :spam"),
        &format!("SQUIT {peer} :repairs"),
        &format!("PEER QUARANTINE {peer} :stolen"),
        &format!("PEER RESTORE {peer} :found again"),
        "BACKUP CREATE :daily",
        "RESTART :update",
        "DIE :the end",
    ] {
        let intent = Step::Event(Intent);
        running.tap.refuse(intent, AdminCoreFailure::Busy);
        let answer = operator.insist(command).await?;
        assert_eq!(answer, refused(command, BUSY));
        assert_eq!(running.tap.steps(), [intent], "{command}");
    }
    assert_eq!(cast.connection.closed(), None);
    assert!(!link.is_cancelled());
    assert_eq!(fs::read_dir(&relay.backups.0)?.count(), 0);
    assert!(running.orders.try_recv().is_err());
    running.stop().await?;
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn nothing_is_told_or_changed_that_is_not_recorded() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = cast.account.to_text();
    for (command, step) in [
        ("MOTD", Step::Event(Observed)),
        ("STATS RUNTIME", Step::Event(Observed)),
        ("SHOW USER Quill", Step::Event(Observed)),
        ("AUDIT EXPORT 0 100", Step::Event(Observed)),
        (
            &format!("ACCOUNT SUSPEND {account} 60 :spam"),
            Step::Mutation,
        ),
    ] {
        let failure = AdminCoreFailure::StorageUnavailable;
        running.tap.refuse(step, failure);
        let answer = operator.ask(command).await?;
        assert_eq!(answer, refused(command, STORAGE_UNAVAILABLE));
    }
    let show = format!("SHOW ACCOUNT {account}");
    let shown = operator.ask(&show).await?;
    let is_suspended = shown.iter().any(|line| line.contains("suspended_until"));
    assert!(!is_suspended, "{shown:?}");
    running.stop().await?;
    // The log goes on as if nobody had asked before.
    assert_eq!(relay.log()?, [(Observed, show)]);
    Ok(())
}

#[tokio::test]
async fn what_is_not_there_can_be_neither_changed_nor_shown() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = cast.account.to_text();
    let nobody = agenc_relay_testkit::account_id(200).to_text();
    let nowhere = "BgYGBgYGBgYGBgYGBgYGBg";
    for command in [
        // It is not suspended.
        &format!("ACCOUNT RESTORE {account} :a mistake"),
        &format!("ACCOUNT SUSPEND {nobody} 60 :spam"),
        &format!("CHANNEL QUARANTINE {nowhere} :spam"),
        &format!("CHANNEL HISTORY PURGE {nowhere} :spam"),
        &format!("SHOW ACCOUNT {nobody}"),
        &format!("SHOW CHANNEL {nowhere}"),
        "SHOW USER Nobody",
    ] {
        let answer = operator.insist(command).await?;
        assert_eq!(answer, refused(command, INVALID_TARGET), "{command}");
    }
    running.stop().await?;
    assert_eq!(relay.log()?, []);
    Ok(())
}
