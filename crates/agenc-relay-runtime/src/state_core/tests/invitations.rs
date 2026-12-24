//! Who is told of an invitation to a channel.
#![forbid(unsafe_code)]

use super::*;

#[tokio::test]
async fn operators_who_asked_hear_of_an_invitation() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "JOIN #room"),
        (1, "WAIT  366 "),
        (2, "JOIN #room"),
        (3, "JOIN #room"),
        (4, "JOIN #room"),
        (1, "MODE #room +oo operator quiet"),
        (4, "WAIT MODE #room +oo "),
        (1, "INVITE guest #room"),
        (5, "WAIT INVITE"),
        (2, "INVITE guest #room"),
        (1, "WAIT INVITE guest"),
    ];
    let people = [
        ("owner", "invite-notify"),
        ("operator", "invite-notify"),
        ("quiet", "setname"),
        ("member", "invite-notify"),
        ("guest", "invite-notify"),
    ];
    let mut script = Vec::new();
    for (connection, (nickname, capability)) in (1..).zip(people) {
        script.extend([
            (connection, format!("CAP REQ :{capability}")),
            (connection, format!("NICK {nickname}")),
            (connection, format!("USER {nickname} 0 * :Somebody")),
            (connection, "CAP END".to_owned()),
            (connection, "WAIT  001 ".to_owned()),
        ]);
    }
    script.extend(
        SCRIPT
            .iter()
            .map(|(connection, line)| (*connection, (*line).to_owned())),
    );
    for connection in 1..=5 {
        script.push((connection, "PING :end".to_owned()));
        script.push((connection, "WAIT PONG".to_owned()));
    }
    let script: Vec<_> = script
        .iter()
        .map(|(connection, line)| (*connection, line.as_str()))
        .collect();
    let sinks: Vec<_> = (1..=5)
        .map(|index| FrameSink::new(ConnectionGeneration::new(index), true))
        .collect();
    let (exit, (_open, sinks)) = run_core(true, |inbox, lifecycle, _token| async move {
        let outcomes = open_connections(&inbox, &sinks).await?;
        drive_script(&inbox, &sinks, &script).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        assert!(stopped.is_ok());
        Ok((outcomes, sinks))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    // Each source without its user and host.
    let told = sinks.iter().map(|sink| {
        sink.lines()
            .iter()
            .filter(|line| line.contains(" INVITE ") || line.contains(" 341 "))
            .filter_map(|line| line.split_once(' '))
            .map(|(source, line)| {
                let name = source.split('!').next().unwrap_or(source);
                format!("{name} {line}")
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(
        told.collect::<Vec<_>>(),
        [
            vec![
                ":server.example 341 owner guest #room",
                ":operator INVITE guest #room",
            ],
            vec![
                ":owner INVITE guest #room",
                ":server.example 341 operator guest #room",
            ],
            Vec::new(),
            Vec::new(),
            vec![":owner INVITE guest #room", ":operator INVITE guest #room",],
        ]
    );
    Ok(())
}
