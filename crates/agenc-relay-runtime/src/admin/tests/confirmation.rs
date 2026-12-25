//! What an operator has to say twice.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::CommittedMutation;

use super::operator::{CONFIRMATION, INVALID_TARGET, done, refused};
use super::support::{Relay, TestResult};
use super::tap::Step;

/// One second more than an operator can suspend an account for without a confirmation.
const LONG: u64 = 30 * 24 * 60 * 60 + 1;

#[tokio::test]
async fn what_weighs_heavily_is_asked_back() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = cast.account.to_text();
    let channel = cast.channel.to_base64url();
    for command in [
        "DIE :the end",
        "RESTART :update",
        "PEER QUARANTINE BQUFBQUFBQUFBQUFBQUFBQ :stolen",
        "PEER RESTORE BQUFBQUFBQUFBQUFBQUFBQ :found again",
        &format!("ACCOUNT SUSPEND {account} {LONG} :spam"),
        &format!("CHANNEL HISTORY PURGE {channel} :spam"),
        "CHANNEL CLOSE #room :spam",
    ] {
        let answer = operator.ask(command).await?;
        assert!(operator.has_to_confirm(), "{answer:?}");
        assert_eq!(answer.len(), 1);
        assert_eq!(running.tap.steps(), [], "{command}");
    }
    let short = format!("ACCOUNT SUSPEND {account} {} :spam", LONG - 1);
    let answer = operator.ask(&short).await?;
    assert_eq!(answer, done(&short, "The change is stored"));
    running.stop().await?;
    assert_eq!(relay.log()?, [(CommittedMutation, short)]);
    Ok(())
}

#[tokio::test]
async fn a_confirmed_command_is_carried_out() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = cast.account.to_text();
    // The account is not any more what it was at first.
    let warning = format!("ACCOUNT SUSPEND {account} 60 :a warning");
    operator.ask(&warning).await?;
    let suspend = format!("ACCOUNT SUSPEND {account} {LONG} :spam");
    operator.ask(&suspend).await?;
    let answer = operator.confirm().await?;
    assert_eq!(answer, done(&suspend, "The change is stored"));
    let shown = operator.ask(&format!("SHOW ACCOUNT {account}")).await?;
    let until = 1_000 + LONG;
    let suspended = format!("NOTE SHOW TIME suspended_until {until}");
    assert!(shown.contains(&suspended), "{shown:?}");
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_confirmation_comes_too_late_after_a_minute() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let die = "DIE :the end";
    relay.ticks.set(5_000);
    operator.ask(die).await?;
    relay.ticks.set(65_000);
    assert_eq!(operator.confirm().await?, refused(die, CONFIRMATION));
    assert!(running.orders.try_recv().is_err());

    operator.ask(die).await?;
    relay.ticks.set(124_999);
    assert_eq!(operator.confirm().await?, done(die, "The relay stops"));
    assert!(running.orders.try_recv().is_ok());
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_confirmed_command_about_nothing_is_refused() -> TestResult {
    let mut relay = Relay::new()?;
    relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let nobody = agenc_relay_testkit::account_id(200).to_text();
    for command in [
        &format!("ACCOUNT SUSPEND {nobody} {LONG} :spam"),
        "CHANNEL HISTORY PURGE BgYGBgYGBgYGBgYGBgYGBg :spam",
        "CHANNEL CLOSE #nowhere :spam",
    ] {
        let answer = operator.insist(command).await?;
        assert_eq!(answer, refused(command, INVALID_TARGET));
        assert_eq!(running.tap.steps(), [Step::Mutation]);
    }
    running.stop().await?;
    assert_eq!(relay.log()?, []);
    Ok(())
}

/// The operator has not seen what the target was like, so a change of it is no reason to ask again.
#[tokio::test]
async fn a_confirmation_is_good_also_if_the_target_has_changed() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut colleague = running.operator().await?;
    let account = cast.account.to_text();
    let suspend = format!("ACCOUNT SUSPEND {account} {LONG} :spam");
    operator.ask(&suspend).await?;
    let warning = format!("ACCOUNT SUSPEND {account} 60 :a warning");
    let answer = colleague.ask(&warning).await?;
    assert_eq!(answer, done(&warning, "The change is stored"));
    let answer = operator.confirm().await?;
    assert_eq!(answer, done(&suspend, "The change is stored"));
    let shown = colleague.ask(&format!("SHOW ACCOUNT {account}")).await?;
    let until = 1_000 + LONG;
    let suspended = format!("NOTE SHOW TIME suspended_until {until}");
    assert!(shown.contains(&suspended), "{shown:?}");
    running.stop().await?;
    Ok(())
}
