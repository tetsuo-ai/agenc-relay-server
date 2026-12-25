//! The answer to a JOIN names the topic of every channel that the client is in now and the reason for
//! every other one. The edge gets the same answer again when it asks again.

#![forbid(unsafe_code)]

use super::*;

/// The answer to a command that changed something, which the edge hears of before.
async fn committed(edge: &mut Edge, origin: &mut Origin) -> TestResult<Answer> {
    let mut events = Vec::new();
    let answer = answer(edge, &mut events).await?;
    assert_eq!(answer.header.result_kind, FederationResultKind::Answered);
    assert!(!events.is_empty());
    origin.sequence += 1;
    Ok(answer)
}

/// Sends a request again after its answer, as an edge does that has not got it.
pub(super) async fn asked_again(edge: &mut Edge, request: &[u8]) -> TestResult<Answer> {
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let object = SchemaObject::decode_exact("FederationRequest", request, &mut budget)?;
    send_request(edge, &RequestHeader::from_object(&object)?, request).await?;
    let mut events = Vec::new();
    let again = answer(edge, &mut events).await?;
    assert!(events.is_empty());
    Ok(again)
}

/// The lines without what differs from run to run: the address of a user, and the time of a topic.
fn told(answer: &Answer) -> Vec<String> {
    let lines = answer.lines.iter().map(|line| {
        let (source, rest) = line.split_once(' ').unwrap_or_default();
        let nickname = source.split('!').next().unwrap_or_default();
        let is_setter = rest.starts_with("333 ");
        let rest = rest
            .rsplit_once(' ')
            .filter(|_| is_setter)
            .map_or(rest, |(rest, _)| rest);
        format!("{nickname} {rest}")
    });
    lines.collect()
}

#[tokio::test]
async fn every_channel_of_a_join_has_its_own_answer() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([74; 16]), RELAY);
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 74);
        let (mut first, mut second) = (Origin::new(94), Origin::new(95));
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut first, &mut second]).await?;
        let mut events = Vec::new();
        let (june, _) = open_session(&mut edge, &mut first, "june", &mut events).await?;
        let (jules, _) = open_session(&mut edge, &mut second, "jules", &mut events).await?;

        let asked = request(&mut edge, &mut first, &said(june, "JOIN #topic")).await?;
        let created = committed(&mut edge, &mut first).await?;
        assert_eq!(
            told(&created),
            [
                ":june JOIN #topic",
                ":edge.example 331 june #topic :No topic is set"
            ]
        );
        assert_eq!(asked_again(&mut edge, &asked).await?.bytes, created.bytes);

        let topic = said(june, "TOPIC #topic :A preserved topic");
        request(&mut edge, &mut first, &topic).await?;
        committed(&mut edge, &mut first).await?;
        request(&mut edge, &mut second, &said(jules, "JOIN #topic,#empty")).await?;
        let joined = committed(&mut edge, &mut second).await?;
        assert_eq!(
            told(&joined),
            [
                ":jules JOIN #empty",
                ":edge.example 331 jules #empty :No topic is set",
                ":jules JOIN #topic",
                ":edge.example 332 jules #topic :A preserved topic",
                ":edge.example 333 jules #topic june",
            ]
        );

        request(&mut edge, &mut first, &said(june, "JOIN #topic,#fresh")).await?;
        let partial = committed(&mut edge, &mut first).await?;
        assert_eq!(
            told(&partial),
            [
                ":june JOIN #fresh",
                ":edge.example 331 june #fresh :No topic is set",
                ":edge.example 443 june june #topic :is already on channel",
            ]
        );

        let asked = request(&mut edge, &mut first, &said(june, "JOIN #topic,#fresh")).await?;
        events.clear();
        let refused = answer(&mut edge, &mut events).await?;
        assert_eq!(refused.header.result_kind, FederationResultKind::Answered);
        assert!(events.is_empty());
        assert_eq!(
            told(&refused),
            [
                ":edge.example 443 june june #fresh :is already on channel",
                ":edge.example 443 june june #topic :is already on channel",
            ]
        );
        assert_eq!(asked_again(&mut edge, &asked).await?.bytes, refused.bytes);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn marking_oneself_away_is_answered_once_and_the_same_when_asked_again() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([75; 16]), RELAY);
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 75);
        let mut origin = Origin::new(96);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (atlas, _) = open_session(&mut edge, &mut origin, "atlas", &mut Vec::new()).await?;
        for (line, reply) in [
            (
                "AWAY :at lunch",
                ":edge.example 306 atlas :You have been marked as being away",
            ),
            (
                "AWAY",
                ":edge.example 305 atlas :You are no longer marked as being away",
            ),
        ] {
            let asked = request(&mut edge, &mut origin, &said(atlas, line)).await?;
            let marked = committed(&mut edge, &mut origin).await?;
            assert_eq!(marked.lines, [reply]);
            assert_eq!(asked_again(&mut edge, &asked).await?.bytes, marked.bytes);
        }
        Ok(())
    })
    .await
}
