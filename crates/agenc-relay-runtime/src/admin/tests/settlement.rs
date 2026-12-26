//! What the next start does about an action whose outcome is not in the log.
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use agenc_relay_admin::AdminAuditPhase::{
    self, CommittedMutation, Intent, Observed, OutcomeFailure, OutcomeSuccess,
};
use agenc_relay_types::{AdminPermission, FederationRole, ServerId};

use super::operator::{NO_CLOCK, STORAGE_UNAVAILABLE, done, refused};
use super::running::Running;
use super::support::{COLLEAGUE, NOW, OPERATOR, Relay, TestResult, soon};
use super::tap::Step;
use crate::federation::owner::FederationControl;
use crate::state_core::admin::{AdminCoreFailure, AdminCoreResult};
use crate::state_core::inbox::CloseReason;

/// Lets the relay lose its power as soon as the event with which this command begins is stored.
async fn interrupt(relay: &mut Relay, command: &str, step: Step) -> TestResult {
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let stored = running.tap.swallow(step);
    tokio::select! {
        answer = operator.insist(command) => return Err(format!("{answer:?}").into()),
        stored = soon(stored) => stored??.map_err(|failure| format!("{failure:?}"))?,
    }
    running.crash().await;
    Ok(())
}

/// Waits until the owner has settled the log, and stops the relay. The result is how far the last
/// command got.
async fn last_phase(relay: &Relay, running: Running) -> TestResult<Option<AdminAuditPhase>> {
    running.operator().await?;
    running.stop().await?;
    Ok(relay.log()?.last().map(|(phase, _)| *phase))
}

#[tokio::test]
async fn a_change_and_its_event_are_there_together() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let account = cast.account.to_text();
    let suspend = format!("ACCOUNT SUSPEND {account} 60 :spam");
    interrupt(&mut relay, &suspend, Step::Mutation).await?;
    let running = relay.restart()?;
    let mut operator = running.operator().await?;
    let show = format!("SHOW ACCOUNT {account}");
    let shown = operator.ask(&show).await?;
    let suspended = "NOTE SHOW TIME suspended_until 1060".to_owned();
    assert!(shown.contains(&suspended), "{shown:?}");
    running.stop().await?;
    let log = [(CommittedMutation, suspend), (Observed, show)];
    assert_eq!(relay.log()?, log);
    Ok(())
}

/// The disk can fill up while the relay acts, for example with the backup that it makes.
#[tokio::test]
async fn an_outcome_that_could_not_be_stored_comes_before_anything_else() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let account = cast.account.to_text();
    let kill = format!("KILL {} :spam", cast.guest.user_id.to_base64url());
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let outcome = Step::Event(OutcomeSuccess);
    let fill_disk = || {
        let failure = AdminCoreFailure::StorageUnavailable;
        running.tap.refuse(outcome, failure);
    };
    fill_disk();
    let answer = operator.ask(&kill).await?;
    assert_eq!(answer, done(&kill, "The relay ends the session"));
    running.tap.steps();
    let export = "AUDIT EXPORT 0 100";
    for command in [
        "VERSION",
        export,
        &format!("ACCOUNT SUSPEND {account} 60 :spam"),
        "BACKUP CREATE :daily",
        "DIE :the end",
    ] {
        fill_disk();
        let answer = operator.insist(command).await?;
        assert_eq!(answer, refused(command, STORAGE_UNAVAILABLE));
        assert_eq!(running.tap.steps(), [outcome], "{command}");
    }
    assert_eq!(relay.log()?, [(Intent, kill.clone())]);

    let answer = operator.ask(export).await?;
    let last = "NOTE AUDIT OK :0 checkpoints, 3 events".to_owned();
    assert_eq!(answer.last(), Some(&last));
    assert_eq!(running.tap.steps(), [outcome, Step::Event(Observed)]);
    running.stop().await?;
    let log = [
        (Intent, kill.clone()),
        (OutcomeSuccess, kill),
        (Observed, export.to_owned()),
    ];
    assert_eq!(relay.log()?, log);
    Ok(())
}

#[tokio::test]
async fn a_user_who_is_there_again_is_sent_away() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let kill = format!("KILL {} :spam", cast.guest.user_id.to_base64url());
    interrupt(&mut relay, &kill, Step::Event(Intent)).await?;
    assert_eq!(cast.connection.closed(), None);
    relay.reopen()?;
    // The start ends the session of the last run.
    relay.fixture.commit_staged_batch().await?;
    let guest = relay.fixture.store_session(2, "Quill", None).await?;
    assert_eq!(guest.user_id, cast.guest.user_id);
    let connection = relay.connect_user(guest)?;
    let running = relay.start()?;
    assert_eq!(last_phase(&relay, running).await?, Some(OutcomeSuccess));
    assert_eq!(connection.closed(), Some(CloseReason::EndedByOperator));
    Ok(())
}

/// Lets the state owner answer the settling request with each of these results.
async fn settle_with(
    command: &str,
    step: Step,
    cases: &[(AdminCoreResult, AdminAuditPhase)],
) -> TestResult {
    let mut relay = Relay::new()?;
    let peer = ServerId::from_bytes([5; 16]);
    relay.federation = Some(FederationControl::new(FederationRole::Coordinator, [peer]));
    for (result, phase) in cases {
        interrupt(&mut relay, command, Step::Event(Intent)).await?;
        let running = relay.restart()?;
        running.tap.answer(step, *result);
        running.operator().await?;
        assert_eq!(running.tap.steps(), [step, Step::Event(*phase)]);
        running.stop().await?;
        relay.reopen()?;
    }
    Ok(())
}

#[tokio::test]
async fn a_kill_has_worked_if_the_user_is_gone() -> TestResult {
    let cases = [
        (Ok(()), OutcomeSuccess),
        (Err(AdminCoreFailure::InvalidTarget), OutcomeSuccess),
        (Err(AdminCoreFailure::Busy), OutcomeFailure),
        (Err(AdminCoreFailure::StorageUnavailable), OutcomeFailure),
    ];
    let kill = "KILL BgYGBgYGBgYGBgYGBgYGBg :spam";
    settle_with(kill, Step::Kill, &cases).await
}

#[tokio::test]
async fn a_peer_is_locked_out_or_in_again_whether_now_or_before() -> TestResult {
    let cases = [
        (Ok(()), OutcomeSuccess),
        (Err(AdminCoreFailure::NothingToDo), OutcomeSuccess),
        (Err(AdminCoreFailure::InvalidTarget), OutcomeFailure),
        (Err(AdminCoreFailure::Busy), OutcomeFailure),
    ];
    let quarantine = "PEER QUARANTINE BQUFBQUFBQUFBQUFBQUFBQ :stolen";
    settle_with(quarantine, Step::LockOut, &cases).await?;
    let restore = "PEER RESTORE BQUFBQUFBQUFBQUFBQUFBQ :found again";
    settle_with(restore, Step::LetIn, &cases).await
}

/// The start itself has undone these, because it makes all links anew.
#[tokio::test]
async fn what_the_start_has_undone_has_failed() -> TestResult {
    let coordinator = ServerId::from_bytes([5; 16]);
    let peer = coordinator.to_base64url();
    let mut relay = Relay::new()?;
    relay.federation = Some(FederationControl::new(FederationRole::Edge, [coordinator]));
    for verb in ["CONNECT", "SQUIT"] {
        let command = format!("{verb} {peer} :test");
        interrupt(&mut relay, &command, Step::Event(Intent)).await?;
        let running = relay.restart()?;
        assert_eq!(last_phase(&relay, running).await?, Some(OutcomeFailure));
        relay.reopen()?;
    }
    Ok(())
}

#[tokio::test]
async fn the_end_of_the_relay_has_no_outcome() -> TestResult {
    let mut relay = Relay::new()?;
    for command in ["DIE :the end", "RESTART :update"] {
        interrupt(&mut relay, command, Step::Event(Intent)).await?;
        let running = relay.restart()?;
        assert_eq!(last_phase(&relay, running).await?, Some(Intent));
        relay.reopen()?;
    }
    assert_eq!(relay.log()?.len(), 2);
    Ok(())
}

const BACKUP: &str = "BACKUP CREATE :daily";

/// What is in the backup directory when the relay starts again.
enum Found {
    Nothing,
    /// The backup of another moment under this name.
    AtAnotherTime,
    Damaged,
    /// The backup, under a name with this start and this end.
    Under(&'static str, &'static str),
    BesideADamagedOne,
    AmongVeryManyFiles,
    NoDirectory,
}

const START: &str = "admin-00000000000000000002-";
const END: &str = ".agenc-backup";

/// Interrupts the second backup of a relay and returns how it is settled. The first one is always
/// there, and its file serves as the one that the second made.
async fn settle_backup(found: Found) -> TestResult<Option<AdminAuditPhase>> {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let answer = operator.ask(BACKUP).await?.concat();
    let name = answer.strip_prefix("NOTE BACKUP OK :").ok_or("no backup")?;
    running.stop().await?;
    relay.reopen()?;
    if matches!(found, Found::AtAnotherTime) {
        relay.clock.set(NOW + 1);
    }
    interrupt(&mut relay, BACKUP, Step::Event(Intent)).await?;

    let directory = relay.backups.0.clone();
    let backup = fs::read(directory.join(name))?;
    let mut damaged = backup.clone();
    *damaged.last_mut().ok_or("empty")? ^= 1;
    let put = |start: &str, middle: &str, end: &str, bytes: &[u8]| {
        write_file(&directory.join(format!("{start}{middle}{end}")), bytes)
    };
    match found {
        Found::Nothing => {}
        Found::AtAnotherTime => put(START, "a", END, &backup)?,
        Found::Damaged => put(START, "a", END, &damaged)?,
        Found::Under(start, end) => put(start, "a", end, &backup)?,
        Found::BesideADamagedOne => {
            put(START, "a", END, &damaged)?;
            put(START, "b", END, &backup)?;
            put(START, "c", END, &damaged)?;
        }
        Found::AmongVeryManyFiles => {
            // Some file systems list the newest file first and others the oldest one.
            let others = |start: &str| {
                (0..5_000).try_for_each(|number| {
                    fs::write(directory.join(format!("{start}{number}")), [])
                })
            };
            others("older")?;
            put(START, "a", END, &backup)?;
            others("newer")?;
        }
        Found::NoDirectory => fs::remove_dir_all(&directory)?,
    }
    let running = relay.restart()?;
    last_phase(&relay, running).await
}

/// Writes a file that only its owner can read, as the relay does.
fn write_file(path: &Path, bytes: &[u8]) -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[tokio::test]
async fn a_backup_has_worked_if_its_file_is_there() -> TestResult {
    for found in [
        Found::Under(START, END),
        Found::BesideADamagedOne,
        Found::AmongVeryManyFiles,
    ] {
        assert_eq!(settle_backup(found).await?, Some(OutcomeSuccess));
    }
    Ok(())
}

#[tokio::test]
async fn a_backup_has_failed_without_its_file() -> TestResult {
    for found in [
        Found::Nothing,
        Found::AtAnotherTime,
        Found::Damaged,
        Found::NoDirectory,
    ] {
        assert_eq!(settle_backup(found).await?, Some(OutcomeFailure));
    }
    Ok(())
}

/// The last event of a backup is that it was begun, and its file can be anywhere.
#[tokio::test]
async fn a_relay_that_was_restored_from_a_backup_knows_that_it_was_made() -> TestResult {
    for (made_at, phase) in [(NOW, OutcomeSuccess), (NOW - 1, OutcomeFailure)] {
        let mut relay = Relay::new()?;
        interrupt(&mut relay, BACKUP, Step::Event(Intent)).await?;
        relay.restored_backup_time = Some(made_at);
        let running = relay.restart()?;
        assert_eq!(last_phase(&relay, running).await?, Some(phase));
    }
    Ok(())
}

#[tokio::test]
async fn a_file_with_another_name_is_not_the_backup() -> TestResult {
    let another_event = "admin-00000000000000000003-";
    for (start, end) in [(another_event, END), (START, ".agenc-backup.part")] {
        let found = Found::Under(start, end);
        assert_eq!(settle_backup(found).await?, Some(OutcomeFailure));
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_runs_also_if_it_cannot_settle_its_log_yet() -> TestResult {
    let mut relay = Relay::new()?;
    let kill = "KILL BgYGBgYGBgYGBgYGBgYGBg :spam";
    interrupt(&mut relay, kill, Step::Event(Intent)).await?;
    let running = relay.restart()?;
    let outcome = Step::Event(OutcomeSuccess);
    let failure = AdminCoreFailure::StorageUnavailable;
    running.tap.refuse(outcome, failure);
    let mut operator = running.operator().await?;
    assert_eq!(operator.ask("PING").await?.len(), 1);
    running.stop().await?;
    assert_eq!(relay.log()?, [(Intent, kill.to_owned())]);

    // An event needs a time.
    relay.clock.set(0);
    let running = relay.restart()?;
    let mut operator = running.operator().await?;
    let answer = operator.ask("VERSION").await?;
    assert_eq!(answer, refused("VERSION", NO_CLOCK));
    relay.clock.set(NOW);
    operator.ask("VERSION").await?;
    running.stop().await?;
    let log = [
        (Intent, kill.to_owned()),
        (OutcomeSuccess, kill.to_owned()),
        (Observed, "VERSION".to_owned()),
    ];
    assert_eq!(relay.log()?, log);
    Ok(())
}

/// The daemon can read the configuration again at any time.
#[tokio::test]
async fn an_operator_who_is_removed_while_the_log_is_settled_stays_out() -> TestResult {
    let mut relay = Relay::new()?;
    let kill = "KILL BgYGBgYGBgYGBgYGBgYGBg :spam";
    interrupt(&mut relay, kill, Step::Event(Intent)).await?;
    let running = relay.restart()?;
    let mut settling = running.tap.hold(Step::Kill);
    settling.reached().await?;
    relay.set_operators(vec![COLLEAGUE.may(&AdminPermission::ALL)])?;
    settling.release();
    let (answer, reason) = running
        .fail_to_log_in(OPERATOR.peer(), running.identity, &OPERATOR.key)
        .await?;
    let refusal = refused("OPER", super::operator::PRIVILEGES).concat() + "\r\n";
    assert_eq!((answer, reason), (refusal, CloseReason::Refused));
    running.stop().await?;
    Ok(())
}
