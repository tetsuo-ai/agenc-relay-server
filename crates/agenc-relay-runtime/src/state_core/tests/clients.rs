//! Whole conversations of clients with a running state owner.
#![forbid(unsafe_code)]

use super::*;

#[tokio::test]
async fn a_guest_registers_chats_and_leaves() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "CAP LS 302"),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "CAP REQ :multi-prefix userhost-in-names"),
        (1, "CAP END"),
        (1, "WAIT  001 "),
        (1, "PING :probe"),
        (1, "JOIN #room"),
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
        (1, "QUIT :done"),
        (1, "WAIT ERROR :done"),
    ];
    let lines = play(1, SCRIPT).await?.concat();
    for expected in [
        " 001 alice ",
        " JOIN #room",
        " TOPIC #room :welcome",
        " 366 alice #room ",
        " 315 alice #room ",
        " MODE #room +m",
        " 306 alice ",
        " 305 alice ",
        " 322 alice #room 1 :welcome",
        " 422 alice ",
        " PART #room :bye",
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
async fn a_message_looks_as_its_recipient_asked_last() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (1, "PRIVMSG bob :before"),
        (2, "WAIT PRIVMSG bob :before"),
        (2, "CAP LS 302"),
        (2, "CAP REQ :message-tags server-time"),
        (2, "WAIT CAP bob ACK :message-tags server-time"),
        (1, "PRIVMSG bob :with the time"),
        (2, "WAIT PRIVMSG bob :with the time"),
        (2, "CAP REQ :-server-time -message-tags"),
        (2, "WAIT CAP bob ACK :-server-time -message-tags"),
        (1, "PRIVMSG bob :after"),
        (2, "WAIT PRIVMSG bob :after"),
    ];
    let lines = play(2, SCRIPT).await?;
    for (text, has_time) in [("before", false), ("with the time", true), ("after", false)] {
        let line = lines[1].iter().find(|line| line.ends_with(text));
        let line = line.ok_or("no message")?;
        assert_eq!(line.starts_with("@time="), has_time, "{line}");
    }
    Ok(())
}

/// The connection of the third client is over, and the state owner has not heard of it yet.
#[tokio::test]
async fn a_client_that_takes_nothing_does_not_disturb_the_others() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
        (1, "JOIN #room"),
        (1, "WAIT  366 "),
        (3, "NICK carol"),
        (3, "USER carol 0 * :Carol"),
        (3, "JOIN #room"),
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (2, "JOIN #room"),
        (2, "WAIT  366 "),
        (1, "PRIVMSG #room :hi"),
        (2, "WAIT PRIVMSG #room :hi"),
        (2, "PRIVMSG #room :hello"),
        (1, "WAIT PRIVMSG #room :hello"),
    ];
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut sinks = connections(2);
    sinks.push(FrameSink::new(ConnectionGeneration::new(3), false));
    serve(fixture.take_run_parts()?, async |controls| {
        open_connections(&controls.inbox, &sinks).await?;
        drive_script(&controls.inbox, &sinks, SCRIPT).await
    })
    .await?;
    assert_eq!(sinks[2].commits(), 0);
    Ok(())
}

#[tokio::test]
async fn a_command_that_stores_nothing_keeps_its_place_behind_one_that_does() -> TestResult {
    const REGISTER: &[(u64, &str)] = &[
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
    ];
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    fixture.state_mut()?.install_client_inputs()?;
    let sinks = connections(1);
    serve(fixture.take_run_parts()?, async |controls| {
        let mut outcomes = open_connections(&controls.inbox, &sinks).await?;
        let Some(ConnectionOpenOutcome::AcceptedInput(port)) = outcomes.pop() else {
            return Err("the connection has no input of its own".into());
        };
        drive_script(&controls.inbox, &sinks, REGISTER).await?;
        // AWAY is stored, and MONITOR is not.
        let commands = ["AWAY :busy", "MONITOR + alice", "MONITOR S", "MONITOR L"];
        for (sequence, command) in (3..).zip(commands) {
            port.send(line(ConnectionGeneration::new(1), sequence, command)?)?;
        }
        drive_script(&controls.inbox, &sinks, &[(1, "WAIT  733 ")]).await
    })
    .await?;
    let lines = sinks[0].lines();
    let answers = lines.iter().filter_map(|line| line.split(' ').nth(1));
    let answers: Vec<&str> = answers.skip_while(|numeric| *numeric != "306").collect();
    assert_eq!(answers, ["306", "730", "730", "732", "733"], "{lines:?}");
    Ok(())
}

#[tokio::test]
async fn a_message_that_comes_with_the_join_reaches_the_channel() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (2, "JOIN #room"),
        (2, "WAIT  366 "),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "WAIT  001 "),
        (1, "JOIN #room"),
        (1, "PRIVMSG #room :hi"),
        (2, "WAIT PRIVMSG #room :hi"),
    ];
    let lines = play(2, SCRIPT).await?;
    let refused = lines[0].iter().any(|line| line.contains(" 403 "));
    assert!(!refused, "{lines:?}");
    Ok(())
}
