//! Who is let in, who may do what, and what happens when that changes.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::Observed;
use agenc_relay_admin::RelayIdentity;
use agenc_relay_types::{AdminPermission, ServerId};

use super::super::connection::AdminMessage;
use super::operator::{CONFIRMATION, PRIVILEGES, Played, done, refused};
use super::support::{COLLEAGUE, OPERATOR, Relay, TestResult};
use super::tap::Step;
use crate::state_core::inbox::CloseReason;

#[tokio::test]
async fn an_operator_does_only_what_is_permitted() -> TestResult {
    let mut relay = Relay::new()?;
    relay.set_operators(vec![COLLEAGUE.may(&[AdminPermission::Observe])])?;
    let running = relay.start()?;
    let mut operator = running.log_in(&COLLEAGUE).await?;
    for command in [
        "KILL BgYGBgYGBgYGBgYGBgYGBg :spam",
        "CHANNEL QUARANTINE BgYGBgYGBgYGBgYGBgYGBg :spam",
        "AUDIT EXPORT 0 100",
        "DIE :the end",
    ] {
        let answer = operator.ask(command).await?;
        assert_eq!(answer, refused(command, PRIVILEGES));
        assert_eq!(running.tap.steps(), [], "{command}");
    }
    let answer = operator.ask("STATS RUNTIME").await?;
    assert!(answer.len() > 1, "{answer:?}");
    let observed = running.stop().await?;
    assert_eq!(relay.log()?, [(Observed, "STATS RUNTIME".to_owned())]);
    assert_eq!(observed.rate("operator_commands_rejected_60s")?, 4);
    let log = observed.log().await;
    assert_eq!(count(&log, "admin_action", "warning"), 4, "{log:#?}");
    assert_eq!(count(&log, "admin_action", "info"), 1, "{log:#?}");
    Ok(())
}

/// How many lines of the log tell of this event with this severity.
fn count(log: &[String], event: &str, severity: &str) -> usize {
    let start = format!("event={event} severity={severity} ");
    log.iter().filter(|line| line.starts_with(&start)).count()
}

#[tokio::test]
async fn a_stranger_is_told_no_more_than_that() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let here = running.identity;
    let elsewhere = RelayIdentity {
        server_id: ServerId::from_bytes([77; 16]),
        ..here
    };
    for (peer, identity, key) in [
        // A key that the relay does not know.
        (OPERATOR.peer(), here, &COLLEAGUE.key),
        // A user of the machine who is no operator.
        (COLLEAGUE.peer(), here, &OPERATOR.key),
        // The login of an operator who means another relay.
        (OPERATOR.peer(), elsewhere, &OPERATOR.key),
    ] {
        let (line, reason) = running.fail_to_log_in(peer, identity, key).await?;
        assert_eq!([line.trim_end()], refused("OPER", PRIVILEGES));
        assert_eq!(reason, CloseReason::Refused);
    }
    let log = running.stop().await?.log().await;
    assert_eq!(count(&log, "admin_rejected", "warning"), 3, "{log:#?}");
    assert!(
        log.iter()
            .all(|line| line.contains(" purpose=admin_local "))
    );
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn whoever_breaks_the_rules_of_the_language_is_sent_away() -> TestResult {
    let mut relay = Relay::new()?;
    let running = relay.start()?;
    let mut wire = running.connect(OPERATOR.peer())?;
    wire.line().await?;
    wire.send("HELLO\r\n").await?;
    let malformed = (
        "ERROR :malformed line\r\n".to_owned(),
        CloseReason::ProtocolError,
    );
    assert_eq!(wire.end().await?, malformed);

    let mut operator = running.operator().await?;
    operator.wire.send("PING\r\n").await?;
    assert_eq!(operator.wire.end().await?, malformed);

    // Somebody who has listened says a line again.
    let mut operator = running.operator().await?;
    let line = operator.sign("PING")?;
    operator.wire.send(&line).await?;
    operator.wire.line().await?;
    operator.wire.send(&line).await?;
    let error = "ERROR :wrong command counter\r\n".to_owned();
    assert_eq!(
        operator.wire.end().await?,
        (error, CloseReason::ProtocolError)
    );

    // A line that was signed for another connection.
    let mut operator = running.operator().await?;
    let line = running.operator().await?.sign("PING")?;
    operator.wire.send(&line).await?;
    let error = "ERROR :wrong command signature\r\n".to_owned();
    assert_eq!(
        operator.wire.end().await?,
        (error, CloseReason::ProtocolError)
    );

    let log = running.stop().await?.log().await;
    assert_eq!(count(&log, "admin_rejected", "warning"), 1, "{log:#?}");
    assert_eq!(count(&log, "admin_authenticated", "info"), 4, "{log:#?}");
    assert_eq!(count(&log, "admin_action", "warning"), 3, "{log:#?}");
    assert_eq!(count(&log, "admin_action", "info"), 1, "{log:#?}");
    assert_eq!(relay.log()?, []);
    Ok(())
}

#[tokio::test]
async fn a_line_that_waits_is_not_carried_out_for_somebody_who_was_removed() -> TestResult {
    let mut relay = Relay::new()?;
    let everything = &AdminPermission::ALL;
    let who_stays = OPERATOR.may(everything);
    let who_goes = COLLEAGUE.may(everything);
    relay.set_operators(vec![who_stays.clone(), who_goes])?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let mut removed = running.log_in(&COLLEAGUE).await?;
    let mut question = running.tap.hold(Step::Event(Observed));
    operator.give("MOTD").await?;
    question.reached().await?;
    removed.give("VERSION").await?;
    relay.set_operators(vec![who_stays])?;
    question.release();

    assert_eq!(operator.answer().await?, done("MOTD", "End of the message"));
    let end = removed.wire.end().await?;
    let error = "ERROR :operator revoked\r\n".to_owned();
    assert_eq!(end, (error, CloseReason::Refused));
    assert_eq!(
        operator.ask("PING").await?,
        done("PING", "The relay is here")
    );
    running.stop().await?;
    assert_eq!(relay.log()?, [(Observed, "MOTD".to_owned())]);
    Ok(())
}

#[tokio::test]
async fn a_change_of_permissions_counts_at_once() -> TestResult {
    let mut relay = Relay::new()?;
    let mut running = relay.start()?;
    let mut operator = running.operator().await?;
    let die = "DIE :the end";
    // The same operators as before: nothing changes for them.
    operator.ask(die).await?;
    relay.configure(|_, _| Ok(()))?;
    assert_eq!(operator.confirm().await?, done(die, "The relay stops"));
    assert!(running.orders.try_recv().is_ok());

    operator.ask(die).await?;
    let less = [AdminPermission::Observe, AdminPermission::Process];
    relay.set_operators(vec![OPERATOR.may(&less)])?;
    assert_eq!(operator.confirm().await?, refused(die, CONFIRMATION));
    let export = "AUDIT EXPORT 0 100";
    assert_eq!(operator.ask(export).await?, refused(export, PRIVILEGES));
    assert!(running.orders.try_recv().is_err());
    running.stop().await?;
    Ok(())
}

/// How a session ends.
#[derive(Clone, Copy, Debug)]
enum End {
    ConnectionIsOver,
    WrongLine,
    OperatorIsRemoved,
}

/// Otherwise the owner would remember more and more sessions, and a line that is still on its way
/// could do something.
#[tokio::test]
async fn a_session_that_is_over_is_forgotten() -> TestResult {
    for end in [
        End::ConnectionIsOver,
        End::WrongLine,
        End::OperatorIsRemoved,
    ] {
        let mut relay = Relay::new()?;
        let running = relay.start()?;
        let mut operator = Played::log_in(&running, &OPERATOR).await?;
        let last_word = match end {
            End::ConnectionIsOver => {
                operator.tell(AdminMessage::Closed).await?;
                None
            }
            End::WrongLine => {
                let line = AdminMessage::Line(b"PING\r\n".to_vec());
                operator.tell(line).await?;
                Some(CloseReason::ProtocolError)
            }
            End::OperatorIsRemoved => {
                relay.set_operators(vec![COLLEAGUE.may(&AdminPermission::ALL)])?;
                Some(CloseReason::Refused)
            }
        };
        operator.give("VERSION").await?;
        if last_word.is_some() {
            let goodbye = operator.output().await?.ok_or("no last word")?;
            assert_eq!(goodbye.close, last_word, "{end:?}");
        }
        assert!(operator.output().await?.is_none(), "{end:?}");
        running.stop().await?;
        assert_eq!(relay.log()?, []);
    }
    Ok(())
}
