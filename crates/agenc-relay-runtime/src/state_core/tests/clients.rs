//! Whole conversations of clients with a running state owner.
#![forbid(unsafe_code)]

use super::*;

#[tokio::test]
async fn a_guest_session_registers_and_commands_flow_through_the_router() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "CAP LS 302"),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "CAP REQ :multi-prefix userhost-in-names"),
        (1, "CAP END"),
        (1, "WAIT  001 "),
        (1, "PING :probe"),
        (1, "JOIN #room"),
        (1, "WAIT JOIN #room"),
        (1, "TOPIC #room :welcome"),
        (1, "NAMES #room"),
        (1, "WHO #room"),
        (1, "MODE #room +m"),
        (1, "PRIVMSG #room :hello"),
        (1, "AWAY :busy"),
        (1, "AWAY"),
        (1, "LIST"),
        (1, "MOTD"),
        (1, "PART #room :bye"),
        (1, "WAIT PART #room"),
        (1, "JOIN #room"),
        (1, "WAIT 366 "),
        (1, "QUIT :done"),
        (1, "WAIT ERROR :done"),
    ];
    let sinks = vec![FrameSink::new(ConnectionGeneration::new(1), true)];
    let (exit, (_open, sinks, outcomes, stopped)) =
        run_core(true, |inbox, lifecycle, _token| async move {
            let outcomes = open_connections(&inbox, &sinks).await?;
            drive_script(&inbox, &sinks, SCRIPT).await?;
            let stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, sinks, outcomes, stopped))
        })
        .await?;
    assert!(matches!(outcomes[..], [ConnectionOpenOutcome::Accepted]));
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let lines = sinks.first().ok_or("no sink")?.lines();
    for expected in [
        " 001 alice ",
        " TOPIC #room :welcome",
        " MODE #room +m",
        " 306 alice ",
        " 305 alice ",
        " 322 alice #room 1 :welcome",
        " PART #room :bye",
        " 366 alice #room ",
        "ERROR :done",
    ] {
        assert!(
            lines.iter().any(|line| line.contains(expected)),
            "{expected}: {lines:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn postregistration_capability_changes_reach_recipient_renderers() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (1, "PRIVMSG bob :before-capability"),
        (2, "WAIT PRIVMSG bob :before-capability"),
        (2, "CAP LS 302"),
        (2, "CAP REQ :message-tags server-time"),
        (2, "WAIT CAP bob ACK :message-tags server-time"),
        (1, "PRIVMSG bob :after-capability"),
        (2, "WAIT PRIVMSG bob :after-capability"),
        (2, "CAP REQ :-server-time -message-tags"),
        (2, "WAIT CAP bob ACK :-server-time -message-tags"),
        (1, "PRIVMSG bob :after-disable"),
        (2, "WAIT PRIVMSG bob :after-disable"),
        (1, "QUIT :done"),
        (2, "QUIT :done"),
    ];
    let sinks = vec![
        FrameSink::new(ConnectionGeneration::new(1), true),
        FrameSink::new(ConnectionGeneration::new(2), true),
    ];
    let (exit, (_open, sinks, stopped)) = run_core(true, |inbox, lifecycle, _token| async move {
        open_connections(&inbox, &sinks).await?;
        drive_script(&inbox, &sinks, SCRIPT).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        Ok((inbox, sinks, stopped))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(stopped.is_ok());
    let lines = sinks.get(1).ok_or("missing recipient")?.lines();
    for (body, tagged) in [
        ("before-capability", false),
        ("after-capability", true),
        ("after-disable", false),
    ] {
        let line = lines
            .iter()
            .find(|line| line.ends_with(body))
            .ok_or("missing message")?;
        assert_eq!(line.starts_with("@time="), tagged, "{line}");
    }
    Ok(())
}

#[tokio::test]
async fn two_guests_share_a_channel_and_exercise_moderation_and_failures() -> TestResult {
    // (connection, line) in delivery order; connection 3 refuses output.
    const SCRIPT: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
        (2, "CAP LS"),
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (
            2,
            "CAP REQ :away-notify invite-notify extended-join account-notify setname",
        ),
        (2, "CAP END"),
        (2, "WAIT  001 "),
        (3, "NICK carol"),
        (3, "USER carol 0 * :Carol"),
        (1, "JOIN #room"),
        (1, "WAIT JOIN #room"),
        (2, "JOIN #room"),
        (2, "WAIT JOIN #room"),
        (3, "JOIN #room"),
        (1, "PRIVMSG bob :hi bob"),
        (2, "NOTICE alice :hi alice"),
        (2, "@+draft/react=hi TAGMSG #room"),
        (1, "PRIVMSG nobody :nobody home"),
        (1, "JOIN !bad"),
        (1, "BOGUS command"),
        (1, "MODE #room +o bob"),
        (1, "WAIT +o bob"),
        (2, "MODE #room +b $n:troll"),
        (2, "MODE #room +b"),
        (2, "MODE #room -b $n:troll"),
        (1, "MODE #room -o bob"),
        (1, "WAIT -o bob"),
        (2, "MODE #room +m"),
        (1, "TOPIC #room :moderated"),
        (2, "WHOIS alice"),
        (2, "ISON alice carol dave"),
        (2, "USERHOST alice"),
        (2, "SETNAME :Robert"),
        (2, "NICK bobby"),
        (2, "WAIT NICK :bobby"),
        (1, "MONITOR + bobby"),
        (1, "MONITOR L"),
        (1, "MONITOR S"),
        (1, "MONITOR - bobby"),
        (1, "MONITOR C"),
        (1, "KICK #room bobby :out"),
        (1, "WAIT KICK #room bobby"),
        (1, "INVITE bobby #room"),
        (2, "WAIT INVITE"),
        (2, "JOIN #room"),
        (2, "WAIT 366 "),
        (1, "MODE #room +i"),
        (2, "PART #room"),
        (2, "WAIT PART #room"),
        (2, "JOIN #room"),
        (1, "MODE #room +l 1"),
        (1, "MODE #room -i-l"),
        (2, "JOIN #room"),
        (1, "PING"),
        (1, "PONG :probe"),
        (1, "CAP LS 302"),
        (1, "VERSION"),
        (1, "TIME"),
        (1, "LUSERS"),
        (1, "ADMIN"),
        (1, "INFO"),
        (1, "LINKS"),
        (1, "WHOWAS bob"),
        (1, "LIST #room"),
        (2, "QUIT"),
        (1, "PART #room"),
    ];
    let sinks: Vec<_> = (1..=3)
        .map(|index| FrameSink::new(ConnectionGeneration::new(index), index != 3))
        .collect();
    let (exit, (_open, sinks, outcomes, stopped)) =
        run_core(true, |inbox, lifecycle, _token| async move {
            let outcomes = open_connections(&inbox, &sinks).await?;
            drive_script(&inbox, &sinks, SCRIPT).await?;
            let stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, sinks, outcomes, stopped))
        })
        .await?;
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, ConnectionOpenOutcome::Accepted))
    );
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let commits: Vec<_> = sinks.iter().map(|sink| sink.commits()).collect();
    assert_eq!(commits.len(), 3, "{commits:?}");
    assert_eq!(commits.last(), Some(&0), "{commits:?}");
    assert!(
        commits.iter().take(2).all(|commits| *commits > 0),
        "{commits:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_command_that_stores_nothing_keeps_its_place_behind_one_that_does() -> TestResult {
    const REGISTER: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
    ];
    let sinks = vec![FrameSink::new(ConnectionGeneration::new(1), true)];
    let (exit, (_open, sinks, stopped)) = run_core_with(
        true,
        |fixture| {
            fixture.state_mut()?.install_client_inputs()?;
            Ok(())
        },
        |inbox, lifecycle, _token, ()| async move {
            let outcomes = open_connections(&inbox, &sinks).await?;
            let port = outcomes
                .into_iter()
                .find_map(|outcome| match outcome {
                    ConnectionOpenOutcome::AcceptedInput(port) => Some(port),
                    _ => None,
                })
                .ok_or("missing admitted input port")?;
            drive_script(&inbox, &sinks, REGISTER).await?;
            // AWAY is stored, and MONITOR is not. It arrives without any
            // pause behind it.
            for (sequence, line) in [
                (3, "AWAY :busy"),
                (4, "MONITOR + alice"),
                (5, "MONITOR S"),
                (6, "MONITOR L"),
            ] {
                let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
                port.send(StateCoreMessage::Line {
                    generation: ConnectionGeneration::new(1),
                    sequence,
                    message: Box::new(message),
                    place: None,
                })?;
            }
            drive_script(&inbox, &sinks, &[(1, "WAIT  733 ")]).await?;
            let stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, sinks, stopped))
        },
    )
    .await?;
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let lines = sinks.first().ok_or("no sink")?.lines();
    let away = lines.iter().position(|line| line.contains(" 306 alice "));
    let monitor: Vec<_> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            (line.contains(" 730 alice ") && line.ends_with(":alice")).then_some(index)
        })
        .collect();
    assert_eq!(monitor.len(), 2, "expected both MONITOR replies: {lines:?}");
    let added = monitor.first().copied().ok_or("no MONITOR addition")?;
    let status = monitor.last().copied().ok_or("no MONITOR status")?;
    let away = away.ok_or("no AWAY reply")?;
    assert!(away < added, "{lines:?}");
    assert!(added < status, "{lines:?}");
    assert!(
        !lines.iter().any(|line| line.contains("SERVERBUSY")),
        "{lines:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_message_pipelined_behind_a_join_reaches_the_channel() -> TestResult {
    const SETUP: &[(u64, &str)] = &[
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (2, "JOIN #room"),
        (2, "WAIT JOIN #room"),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
    ];
    let sinks = vec![
        FrameSink::new(ConnectionGeneration::new(1), true),
        FrameSink::new(ConnectionGeneration::new(2), true),
    ];
    let (exit, (_open, sinks, stopped)) = run_core(true, |inbox, lifecycle, _token| async move {
        let _outcomes = open_connections(&inbox, &sinks).await?;
        drive_script(&inbox, &sinks, SETUP).await?;
        // JOIN stages a durable batch; the PRIVMSG arrives behind it
        // in the same write and must see the committed membership.
        for (sequence, line) in [(3, "JOIN #room"), (4, "PRIVMSG #room :hi")] {
            let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
            send(
                &inbox,
                StateCoreMessage::Line {
                    generation: ConnectionGeneration::new(1),
                    sequence,
                    message: Box::new(message),
                    place: None,
                },
            )
            .await?;
        }
        drive_script(&inbox, &sinks, &[(2, "WAIT PRIVMSG #room :hi")]).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        Ok((inbox, sinks, stopped))
    })
    .await?;
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let alice = sinks.first().ok_or("no sink")?.lines();
    assert!(
        !alice.iter().any(|line| line.contains(" 403 ")),
        "{alice:?}"
    );
    Ok(())
}
