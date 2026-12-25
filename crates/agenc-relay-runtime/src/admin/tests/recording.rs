//! Every command is answered and leaves the events in the log that it has to leave.
#![forbid(unsafe_code)]

use std::fs;

use agenc_relay_admin::AdminAuditPhase::{
    self, CommittedMutation, Intent, Observed, OutcomeFailure, OutcomeSuccess,
};
use agenc_relay_admin::encode_base64url;
use agenc_relay_config::PeerConfig;
use agenc_relay_storage::{FilesystemCause, StorageError};
use agenc_relay_types::{FederationRole, MonotonicClock as _, ServerId};

use super::super::commands::describe_backup_failure;
use super::operator::{INVALID_TARGET, STORAGE_UNAVAILABLE, UNAVAILABLE, done, explained, refused};
use super::support::{Relay, TestResult, edge};
use super::tap::Step;
use crate::RuntimeError;
use crate::federation::owner::FederationControl;
use crate::observe::health::ReadinessStage;
use crate::state_core::admin::{AdminCoreFailure, PeerLink};
use crate::state_core::inbox::CloseReason;
use crate::sync::Arc;

/// What the log has to say of these commands.
fn told(phases: &[AdminAuditPhase], commands: &[&str]) -> Vec<(AdminAuditPhase, String)> {
    let told = |command: &&str| {
        let command = (*command).to_owned();
        phases.iter().map(move |phase| (*phase, command.clone()))
    };
    commands.iter().flat_map(told).collect()
}

#[tokio::test]
async fn a_question_leaves_one_event_and_ping_leaves_none() -> TestResult {
    let mut relay = Relay::new()?;
    relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let answer = operator.ask("PING").await?;
    assert_eq!(answer, done("PING", "The relay is here"));
    assert_eq!(running.tap.steps(), []);

    let mut commands = Vec::new();
    for (command, question) in [
        ("MOTD", None),
        ("VERSION", None),
        ("TIME", None),
        ("INFO", None),
        ("LINKS", Some(Step::Links)),
        ("STATS RUNTIME", Some(Step::Snapshot)),
        ("STATS STORAGE", Some(Step::Snapshot)),
        ("SHOW USER Quill", Some(Step::Show)),
        ("AUDIT EXPORT 0 100", None),
    ] {
        let answer = operator.ask(command).await?;
        let verb = command.split(' ').next().unwrap_or_default();
        let last = answer.last().ok_or("no answer")?;
        assert!(last.starts_with(&format!("NOTE {verb} OK :")), "{answer:?}");
        let steps: Vec<_> = question
            .into_iter()
            .chain([Step::Event(Observed)])
            .collect();
        assert_eq!(running.tap.steps(), steps, "{command}");
        commands.push(command);
    }
    running.stop().await?;
    assert_eq!(relay.log()?, told(&[Observed], &commands));
    Ok(())
}

#[tokio::test]
async fn the_answers_tell_what_the_relay_is() -> TestResult {
    let mut relay = Relay::new()?;
    relay.clock.set(1_700_000);
    relay.configure(|config, parts| {
        parts.motd = Some(Arc::from("Good morning\n\nMind the gap"));
        let away = PeerConfig {
            enabled: false,
            ..edge(8)?
        };
        config.federation.peers = vec![edge(5)?, edge(6)?, edge(7)?, away];
        Ok(())
    })?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    assert_eq!(
        operator.ask("MOTD").await?,
        [
            "NOTE MOTD TEXT :Good morning",
            "NOTE MOTD TEXT :",
            "NOTE MOTD TEXT :Mind the gap",
            "NOTE MOTD OK :End of the message",
        ]
    );
    let version = concat!("NOTE VERSION OK :arcd-", env!("CARGO_PKG_VERSION"));
    assert_eq!(operator.ask("VERSION").await?, [version]);
    assert_eq!(
        operator.ask("TIME").await?,
        ["NOTE TIME VALUE unix_seconds 1700000", "NOTE TIME OK :TIME",]
    );
    let links = [
        (edge(5)?.server_id, PeerLink::Up),
        (edge(6)?.server_id, PeerLink::Down),
        (edge(7)?.server_id, PeerLink::Quarantined),
    ];
    running.tap.show_links(links.into());
    assert_eq!(
        operator.ask("LINKS").await?,
        [
            "NOTE LINKS TEXT :edge-5.example BQUFBQUFBQUFBQUFBQUFBQ edge up",
            "NOTE LINKS TEXT :edge-6.example BgYGBgYGBgYGBgYGBgYGBg edge down",
            "NOTE LINKS TEXT :edge-7.example BwcHBwcHBwcHBwcHBwcHBw edge quarantined",
            "NOTE LINKS TEXT :edge-8.example CAgICAgICAgICAgICAgICA edge disabled",
            "NOTE LINKS OK :End of the links",
        ]
    );
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn info_tells_whether_the_relay_is_ready_and_live() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut info = async |ready, live| -> TestResult {
        let expected = [
            format!("NOTE INFO VALUE ready {ready}"),
            format!("NOTE INFO VALUE live {live}"),
            "NOTE INFO OK :INFO".to_owned(),
        ];
        assert_eq!(operator.ask("INFO").await?, expected);
        Ok(())
    };
    info(0, 0).await?;
    for stage in [
        ReadinessStage::Configuration,
        ReadinessStage::Keys,
        ReadinessStage::StorageRecovered,
        ReadinessStage::StateCore,
        ReadinessStage::Federation,
    ] {
        relay.readiness.mark(stage);
    }
    info(1, 0).await?;
    let now = relay.ticks.now();
    relay.liveness.record_supervisor(now);
    relay.liveness.record_state_core(now);
    info(1, 1).await?;
    relay.ticks.set(u64::from(u32::MAX));
    info(1, 0).await?;
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_change_is_stored_together_with_its_event() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let account = cast.account.to_text();
    let channel = cast.channel.to_base64url();
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let commands = [
        format!("ACCOUNT SUSPEND {account} 60 :spam"),
        format!("ACCOUNT RESTORE {account} :a mistake"),
        format!("CHANNEL QUARANTINE {channel} :spam"),
        format!("CHANNEL HISTORY PURGE {channel} :spam"),
    ];
    let [suspend, restore, quarantine, purge] = &commands;
    let show_account = format!("SHOW ACCOUNT {account}");
    let show_channel = format!("SHOW CHANNEL {channel}");
    let suspended = "NOTE SHOW TIME suspended_until 1060".to_owned();
    let closed = "NOTE SHOW FIELD closed :yes".to_owned();
    let stored = |command: &str| done(command, "The change is stored");

    assert_eq!(operator.ask(suspend).await?, stored(suspend));
    assert_eq!(running.tap.steps(), [Step::Mutation]);
    assert!(operator.ask(&show_account).await?.contains(&suspended));
    running.tap.steps();
    assert_eq!(operator.ask(restore).await?, stored(restore));
    assert_eq!(running.tap.steps(), [Step::Mutation]);
    assert!(!operator.ask(&show_account).await?.contains(&suspended));

    assert!(!operator.ask(&show_channel).await?.contains(&closed));
    running.tap.steps();
    assert_eq!(operator.ask(quarantine).await?, stored(quarantine));
    assert_eq!(running.tap.steps(), [Step::Mutation]);
    assert!(operator.ask(&show_channel).await?.contains(&closed));
    running.tap.steps();
    assert_eq!(operator.insist(purge).await?, stored(purge));
    assert_eq!(running.tap.steps(), [Step::Mutation]);
    running.stop().await?;

    let commands = commands.each_ref().map(String::as_str);
    let changes = told(&[CommittedMutation], &commands);
    let log: Vec<_> = relay
        .log()?
        .into_iter()
        .filter(|(_, command)| !command.starts_with("SHOW"))
        .collect();
    assert_eq!(log, changes);
    Ok(())
}

#[tokio::test]
async fn an_action_is_announced_before_and_told_after() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let kill = format!("KILL {} :spam", cast.guest.user_id.to_base64url());

    let mut intent = running.tap.hold(Step::Event(Intent));
    operator.give(&kill).await?;
    intent.reached().await?;
    assert_eq!(cast.connection.closed(), None);
    intent.release();
    let answer = operator.answer().await?;
    assert_eq!(answer, done(&kill, "The connection is closed"));
    assert_eq!(cast.connection.closed(), Some(CloseReason::EndedByOperator));
    let success = [Step::Event(Intent), Step::Kill, Step::Event(OutcomeSuccess)];
    assert_eq!(running.tap.steps(), success);

    // Now the user is gone.
    let answer = operator.ask(&kill).await?;
    assert_eq!(answer, refused(&kill, INVALID_TARGET));
    let failure = [Step::Event(Intent), Step::Kill, Step::Event(OutcomeFailure)];
    assert_eq!(running.tap.steps(), failure);
    running.stop().await?;
    let mut log = told(&[Intent, OutcomeSuccess], &[&kill]);
    log.extend(told(&[Intent, OutcomeFailure], &[&kill]));
    assert_eq!(relay.log()?, log);
    Ok(())
}

#[tokio::test]
async fn an_operator_can_do_everything_without_room_in_the_database() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    relay.fixture.state_mut()?.fill_fixture_database();
    let account = cast.account.to_text();
    let channel = cast.channel.to_base64url();
    let kill = format!("KILL {} :spam", cast.guest.user_id.to_base64url());
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    for (command, outcome) in [
        (kill, "The connection is closed"),
        (
            format!("ACCOUNT SUSPEND {account} 60 :spam"),
            "The change is stored",
        ),
        (
            format!("ACCOUNT RESTORE {account} :sorry"),
            "The change is stored",
        ),
        (
            format!("CHANNEL QUARANTINE {channel} :spam"),
            "The change is stored",
        ),
    ] {
        assert_eq!(operator.insist(&command).await?, done(&command, outcome));
    }
    let answer = operator.ask("BACKUP CREATE :before the clean-up").await?;
    assert!(answer[0].starts_with("NOTE BACKUP OK "), "{answer:?}");
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_backup_is_there_when_the_operator_reads_its_name() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    operator.ask("VERSION").await?;
    running.tap.steps();
    let backups = relay.backups.0.clone();

    let mut intent = running.tap.hold(Step::Event(Intent));
    operator.give("BACKUP CREATE :before the move").await?;
    intent.reached().await?;
    assert_eq!(fs::read_dir(&backups)?.count(), 0);
    intent.release();
    let answer = operator.answer().await?;
    let [line] = &answer[..] else {
        return Err(format!("{answer:?}").into());
    };
    let name = line.strip_prefix("NOTE BACKUP OK :").ok_or("no backup")?;
    // The number of the event that announces the backup, and the random bytes that follow on
    // those of the login.
    let random = encode_base64url(&relay.entropy[32..48]);
    let expected = format!("admin-00000000000000000001-{random}.agenc-backup");
    assert_eq!(name, expected);
    assert!(fs::metadata(backups.join(name))?.len() > 0);
    let steps = [Step::Event(Intent), Step::Event(OutcomeSuccess)];
    assert_eq!(running.tap.steps(), steps);

    fs::remove_dir_all(&backups)?;
    let again = "BACKUP CREATE :once more";
    let reason = ["storage.backup_dir: the directory does not exist"];
    let expected = explained(again, &reason, STORAGE_UNAVAILABLE);
    assert_eq!(operator.ask(again).await?, expected);
    let steps = [Step::Event(Intent), Step::Event(OutcomeFailure)];
    assert_eq!(running.tap.steps(), steps);
    running.stop().await?;
    Ok(())
}

#[test]
fn a_failed_backup_says_what_an_operator_can_do() {
    let directory = "storage.backup_dir: ";
    let rejected = StorageError::FilesystemRejected;
    for (error, start) in [
        (
            StorageError::LimitExceeded,
            "storage.backup_max_bytes: the backup would be larger",
        ),
        (
            StorageError::WriterLocked,
            "storage.backup_dir: another relay is making a backup there",
        ),
        (rejected(FilesystemCause::PermissionRejected), directory),
        (rejected(FilesystemCause::InsufficientCapacity), directory),
        (
            StorageError::StaleState,
            "the database cannot be copied: storage state is",
        ),
    ] {
        let reasons = describe_backup_failure(RuntimeError::Storage(error));
        assert!(
            matches!(&reasons[..], [reason] if reason.starts_with(start)),
            "{reasons:?}"
        );
    }
    let busy = [StorageError::QueueFull, StorageError::AllocationFailed];
    for error in busy.map(RuntimeError::Storage) {
        assert_eq!(describe_backup_failure(error), [""; 0]);
    }
}

#[tokio::test]
async fn an_edge_connects_and_disconnects_when_an_operator_wants_it() -> TestResult {
    let mut relay = Relay::new()?;
    let coordinator = ServerId::from_bytes([5; 16]);
    let control = FederationControl::new(FederationRole::Edge, [coordinator]);
    let link = control.link_for_test(coordinator);
    relay.federation = Some(control.clone());
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let (known, unknown) = (coordinator.to_base64url(), "BgYGBgYGBgYGBgYGBgYGBg");

    let squit = format!("SQUIT {known} :repairs");
    let mut intent = running.tap.hold(Step::Event(Intent));
    operator.give(&squit).await?;
    intent.reached().await?;
    assert!(!link.is_cancelled());
    intent.release();
    let answer = operator.answer().await?;
    assert_eq!(answer, done(&squit, "The relay closes the link"));
    assert!(link.is_cancelled());
    assert!(control.is_suspended(coordinator));
    let connect = format!("CONNECT {known} :repaired");
    let answer = operator.ask(&connect).await?;
    assert_eq!(answer, done(&connect, "The relay connects to the peer"));
    assert!(!control.is_suspended(coordinator));
    let success = [Step::Event(Intent), Step::Event(OutcomeSuccess)].repeat(2);
    assert_eq!(running.tap.steps(), success);

    for verb in ["SQUIT", "CONNECT"] {
        let command = format!("{verb} {unknown} :typo");
        let answer = operator.ask(&command).await?;
        assert_eq!(answer, refused(&command, INVALID_TARGET));
        let failure = [Step::Event(Intent), Step::Event(OutcomeFailure)];
        assert_eq!(running.tap.steps(), failure);
    }
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_relay_without_federation_refuses_what_is_about_peers() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    for verb in ["CONNECT", "SQUIT", "PEER QUARANTINE", "PEER RESTORE"] {
        let command = format!("{verb} BQUFBQUFBQUFBQUFBQUFBQ :test");
        let answer = operator.insist(&command).await?;
        assert_eq!(answer, refused(&command, UNAVAILABLE));
        let steps = [Step::Event(Intent), Step::Event(OutcomeFailure)];
        assert_eq!(running.tap.steps(), steps, "{verb}");
    }
    running.stop().await?;
    Ok(())
}

/// The state owner plays no part here: what it does to a peer has its own tests.
#[tokio::test]
async fn a_coordinator_locks_a_peer_out_and_lets_it_in_again() -> TestResult {
    let mut relay = Relay::new()?;
    let peer = edge(5)?.server_id;
    relay.federation = Some(FederationControl::new(FederationRole::Coordinator, [peer]));
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let id = peer.to_base64url();
    for (command, step, text) in [
        (
            format!("PEER QUARANTINE {id} :compromised"),
            Step::LockOut,
            "The peer is in quarantine",
        ),
        (
            format!("PEER RESTORE {id} :clean again"),
            Step::LetIn,
            "The peer may connect again",
        ),
    ] {
        let steps = |outcome| [Step::Event(Intent), step, Step::Event(outcome)];
        running.tap.answer(step, Ok(()));
        let answer = operator.insist(&command).await?;
        assert_eq!(answer, done(&command, text));
        assert_eq!(running.tap.steps(), steps(OutcomeSuccess));

        running.tap.refuse(step, AdminCoreFailure::NothingToDo);
        let answer = operator.insist(&command).await?;
        assert_eq!(answer, refused(&command, INVALID_TARGET));
        assert_eq!(running.tap.steps(), steps(OutcomeFailure));
    }

    // A coordinator never connects by itself, and there is no link.
    for verb in ["CONNECT", "SQUIT"] {
        let command = format!("{verb} {id} :test");
        let answer = operator.ask(&command).await?;
        assert_eq!(answer, refused(&command, INVALID_TARGET));
    }
    running.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_restart_goes_on_with_the_log() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let kill = format!("KILL {} :spam", cast.guest.user_id.to_base64url());
    let suspend = format!("ACCOUNT SUSPEND {} 60 :spam", cast.account.to_text());
    let quarantine = format!("CHANNEL QUARANTINE {} :spam", cast.channel.to_base64url());
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    for command in [
        "VERSION",
        &kill,
        "BACKUP CREATE :daily",
        &suspend,
        &quarantine,
    ] {
        operator.ask(command).await?;
    }
    running.stop().await?;
    let mut log = relay.log()?;
    assert_eq!(log.len(), 7);

    let running = relay.restart()?;
    let mut operator = running.operator().await?;
    let answer = operator.ask("AUDIT EXPORT 0 100").await?;
    assert_eq!(
        answer.last().ok_or("no answer")?,
        "NOTE AUDIT OK :0 checkpoints, 8 events"
    );
    log.extend(told(&[Observed], &["AUDIT EXPORT 0 100"]));
    assert_eq!(running.tap.steps(), [Step::Event(Observed)]);
    running.stop().await?;
    assert_eq!(relay.log()?, log);
    Ok(())
}
