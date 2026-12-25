#![forbid(unsafe_code)]

//! The author of a message reads its echo once: with the event, or in the answer if the line has a
//! label.

use super::scripted::{LABELS, Quinn, commands, run_with_quinn};
use super::*;

/// Lets quinn send a message and returns the request, which leads to the next state.
async fn send(
    hub: &mut Hub,
    quinn: &mut Quinn,
    line: &str,
) -> TestResult<(RequestHeader, Vec<u8>)> {
    quinn.client.line(line).await?;
    let (header, _, bytes) = hub.next_request().await?;
    hub.state_generation += 1;
    Ok((header, bytes))
}

#[tokio::test]
async fn an_echo_comes_with_the_event_or_in_the_answer_with_the_label() -> TestResult {
    for (line, expected, comes_with_the_event) in [
        ("@label=m1 PRIVMSG #edge :one", "@label=m1 :quinn!", false),
        ("PRIVMSG #edge :one", ":quinn!", true),
    ] {
        run_with_quinn(|mut hub, mut quinn| async move {
            quinn.ask_for(LABELS).await?;
            let (header, bytes) = send(&mut hub, &mut quinn, line).await?;
            let message = quinn.delivered("one")?;
            hub.event(&message).await?;
            assert_eq!(quinn.heard(":one").len(), usize::from(comes_with_the_event));
            hub.answer((&header, &bytes), Vec::new()).await?;
            quinn.client.wait_for(":one").await?;
            quinn.settle("after").await?;
            let heard = quinn.heard(":one");
            assert!(
                heard.len() == 1 && heard[0].starts_with(expected),
                "{heard:?}"
            );
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The edge has not stored the event yet when the result arrives.
#[tokio::test]
async fn an_answer_comes_behind_what_has_happened_before_it() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        let (header, bytes) = send(&mut hub, &mut quinn, "PRIVMSG #edge :one").await?;
        hub.send_event(&quinn.delivered("one")?).await?;
        let done = numeric(366, &["#Edge"], "done")?;
        hub.answer((&header, &bytes), vec![done]).await?;
        let lines = quinn.client.wait_for(" :done").await?;
        let place = |text: &str| lines.iter().position(|line| line.ends_with(text));
        let (echo, answer) = (place(" :one"), place(" :done"));
        assert!(echo.is_some() && echo < answer, "{lines:?}");
        Ok(())
    })
    .await
}

/// Without `echo-message` the event says nothing to its author.
#[tokio::test]
async fn a_message_is_not_echoed_to_a_client_that_did_not_ask_for_it() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for("message-tags batch labeled-response").await?;
        let (header, bytes) = send(&mut hub, &mut quinn, "@label=m3 PRIVMSG #edge :one").await?;
        let message = quinn.delivered("one")?;
        hub.event(&message).await?;
        hub.answer((&header, &bytes), Vec::new()).await?;
        let answer = labelled_reply(&quinn.client, "m3").await?;
        assert_eq!(commands(&answer), ["ACK"]);
        assert!(quinn.heard(":one").is_empty());
        Ok(())
    })
    .await
}
