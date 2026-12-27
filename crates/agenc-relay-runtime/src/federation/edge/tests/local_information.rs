#![forbid(unsafe_code)]

//! What an edge answers itself, with a link and without one: `MOTD`, `LUSERS`, `VERSION`, `TIME`,
//! `ADMIN`, `INFO` and `LINKS`. The answer comes behind those to what the client has sent before.

use super::*;

/// Each question, and the number of the last line of its answer. This edge has no message of the day
/// and no information for the public.
const QUERIES: [(&str, &str); 7] = [
    ("MOTD", " 422 "),
    ("LUSERS", " 255 "),
    ("VERSION", " 374 "),
    ("TIME", " 391 "),
    ("ADMIN", " 374 "),
    ("INFO", " 374 "),
    ("LINKS", " 374 "),
];

/// The answer to `LUSERS`. It is the same on every edge and has no figures.
fn static_lusers(nickname: &str) -> [String; 2] {
    [
        format!(":{EDGE_NAME} 251 {nickname} :User counts are not published by this server"),
        format!(":{EDGE_NAME} 255 {nickname} :Local counts are not published by this server"),
    ]
}

/// Registers a client. The coordinator has heard of its session.
async fn registered_client(
    hub: &mut Hub,
    inbox: mpsc::Sender<StateCoreMessage>,
    nickname: &str,
) -> TestResult<Client> {
    let mut client = Client::open(inbox, 1).await?;
    hub.ack_origin().await?;
    client.line(&format!("NICK {nickname}")).await?;
    client
        .line(&format!("USER {nickname} 0 * :{nickname} Real"))
        .await?;
    let (header, _, bytes) = hub.next_request().await?;
    hub.open_session((&header, &bytes), nickname, None).await?;
    client.wait_for(&format!(" 001 {nickname} ")).await?;
    hub.ack_origin().await?;
    Ok(client)
}

/// The answers to all questions, each up to its last line.
async fn plain_replies(client: &mut Client, nickname: &str) -> TestResult<Vec<Vec<String>>> {
    let mut replies = Vec::new();
    for (query, ending) in QUERIES {
        let before = client.sink.lines().len();
        client.line(query).await?;
        let reply = new_query_reply(client, before, &format!("{ending}{nickname} ")).await?;
        let last = reply.last().ok_or("empty reply")?;
        assert!(
            last.starts_with(&format!(":{EDGE_NAME}{ending}{nickname} ")),
            "{query}: {reply:?}"
        );
        assert!(
            reply.iter().all(|line| !line.contains(" FAIL ")),
            "{query}: {reply:?}"
        );
        replies.push(reply);
    }
    Ok(replies)
}

/// Asks each question with a label. The answer is one line or one batch with this label.
async fn labeled_replies(client: &mut Client, nickname: &str) -> TestResult {
    let before = client.sink.lines().len();
    client
        .line("CAP REQ :message-tags batch labeled-response")
        .await?;
    new_query_reply(client, before, " ACK ").await?;
    for (query, ending) in QUERIES {
        let label = query.to_ascii_lowercase();
        client.line(&format!("@label={label} {query}")).await?;
        let reply = labelled_reply(client, &label).await?;
        assert!(
            reply
                .iter()
                .all(|line| line.contains(&format!(":{EDGE_NAME} "))),
            "{query}: {reply:?}"
        );
        let ([last] | [_, .., last, _]) = reply.as_slice() else {
            return Err(format!("{query}: an empty batch: {reply:?}").into());
        };
        assert!(
            last.contains(&format!("{ending}{nickname} ")),
            "{query}: {reply:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_answers_questions_about_itself_without_the_coordinator() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = registered_client(&mut hub, inbox, "lena").await?;
        let replies = plain_replies(&mut client, "lena").await?;
        assert_eq!(
            replies.get(1).map(Vec::as_slice),
            Some(&static_lusers("lena")[..])
        );
        assert_eq!(
            replies.get(2).map(Vec::as_slice),
            Some(
                &[
                    format!(":{EDGE_NAME} 371 lena :arcd-{}", env!("CARGO_PKG_VERSION")),
                    format!(":{EDGE_NAME} 374 lena :End of INFO"),
                ][..]
            )
        );
        labeled_replies(&mut client, "lena").await?;
        // The coordinator has not been asked anything since the registration.
        client.line("LIST").await?;
        let (_, operation, _) = hub.next_request().await?;
        assert_eq!(asked(&operation)?.0, "LIST");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_edge_without_a_link_answers_questions_about_itself() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = registered_client(&mut hub, inbox, "mira").await?;
        hub.send(LinkEvent::Closed).await?;
        client.line("PRIVMSG #edge :anyone").await?;
        client.wait_for(" 263 mira PRIVMSG ").await?;
        let replies = plain_replies(&mut client, "mira").await?;
        assert_eq!(
            replies.get(1).map(Vec::as_slice),
            Some(&static_lusers("mira")[..])
        );
        labeled_replies(&mut client, "mira").await
    })
    .await
}

/// Sends `WHO nora` and then `line`. `answer` has to come behind the answer to the WHO. `other` sends
/// its line later, so its answer shows that the edge has read both.
async fn answer_waits_behind_who(
    hub: &mut Hub,
    (client, other): (&mut Client, &mut Client),
    line: &str,
    answer: &str,
) -> TestResult {
    let before = client.sink.lines().len();
    client.line("WHO nora").await?;
    let (header, operation, bytes) = hub.next_request().await?;
    assert_eq!(asked(&operation)?.0, "WHO nora");
    client.line(line).await?;
    other.line(&format!("PING :{line}")).await?;
    other.wait_for(&format!(" :{line}")).await?;
    let early = client.sink.lines().len();
    assert_eq!(early, before, "{line} was answered before the WHO");
    let end = agenc_relay_client_wire::numeric_reply(
        COORDINATOR_NAME,
        315,
        "nora",
        &["nora"],
        Some("End of WHO list"),
    )?;
    hub.answer((&header, &bytes), vec![end]).await?;
    let lines = new_query_reply(client, before, answer).await?;
    let who = lines
        .iter()
        .position(|reply| reply.contains(" 315 nora nora "))
        .ok_or("no WHO reply")?;
    let local = lines
        .iter()
        .position(|reply| reply.contains(answer))
        .ok_or("no local reply")?;
    assert!(who < local, "{line} overtook the WHO: {lines:?}");
    Ok(())
}

#[tokio::test]
async fn an_answer_of_the_edge_comes_behind_the_answers_to_earlier_commands() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut nora = registered_client(&mut hub, inbox.clone(), "nora").await?;
        let mut other = Client::open(inbox, 2).await?;
        nora.line("CAP REQ :message-tags batch labeled-response")
            .await?;
        nora.wait_for(" ACK ").await?;
        for (line, answer) in [
            ("TIME", " 391 nora "),
            ("MOTD", " 422 nora "),
            ("MODE nora", " 221 nora "),
            ("PING :behind", " PONG "),
            ("CAP LIST", " CAP nora LIST "),
            ("@label=later LUSERS", "@label=later "),
        ] {
            answer_waits_behind_who(&mut hub, (&mut nora, &mut other), line, answer).await?;
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_edge_answers_only_clients_whose_session_is_in_its_copy() -> TestResult {
    use super::request_refusals::{command, registered_edge};
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    for (query, _) in QUERIES {
        assert_eq!(
            command(&mut edge, context, query)?,
            Err(agenc_relay_domain::DomainError::RegistrationRequired),
            "{query}"
        );
    }
    assert_eq!(edge.pending.len(), 0, "no query left the edge");
    Ok(())
}
