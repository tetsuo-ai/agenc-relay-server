//! The cursor of a history is good only for the connection, the channel and the question that it
//! was made for.
#![forbid(unsafe_code)]

use super::*;

/// A reader in `#history` with ten retained messages and the cursor that
/// follows its first page.
async fn paged_reader(edge: &mut Edge, origin: &mut Origin) -> TestResult<(SessionId, [u8; 32])> {
    let (session, _) = open_session(edge, origin, "reader", &mut Vec::new()).await?;
    join_channel(edge, origin, session, "#history").await?;
    for number in 0..10 {
        speak(edge, origin, session, &format!("original-{number}")).await?;
    }
    let first = complete(edge, origin, &latest(session, 100, None)).await?;
    let ResultArm::HistoryPage(page) = &first.arm else {
        return Err("first page".into());
    };
    let cursor = page.next_cursor()?.ok_or("next cursor")?;
    Ok((session, cursor))
}

fn failure_code(answer: &Answer) -> Option<PublicErrorCode> {
    match answer.arm {
        ResultArm::Failed(code) => Some(code),
        _ => None,
    }
}

#[tokio::test]
async fn a_cursor_presented_with_another_query_expires_but_stays_usable() -> TestResult {
    run_history(|inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session, cursor) = paged_reader(&mut edge, &mut origin).await?;
        let other_limit = latest(session, 99, Some(cursor));
        let refused = complete(&mut edge, &mut origin, &other_limit).await?;
        assert_eq!(failure_code(&refused), Some(PublicErrorCode::QUERYEXPIRED));
        let unknown = latest(session, 100, Some([9; 32]));
        let refused = complete(&mut edge, &mut origin, &unknown).await?;
        assert_eq!(failure_code(&refused), Some(PublicErrorCode::QUERYEXPIRED));

        let second = latest(session, 100, Some(cursor));
        let second = complete(&mut edge, &mut origin, &second).await?;
        let ResultArm::HistoryPage(page) = &second.arm else {
            return Err("the untouched cursor no longer pages".into());
        };
        assert_eq!(page.messages()?.len(), 3);
        Ok(())
    })
    .await
}

/// So a client can ask again at once if the link was lost in the middle of the answer.
#[tokio::test]
async fn a_client_that_asks_anew_gets_its_answer_and_no_more_of_the_earlier_one() -> TestResult {
    run_history(|inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session, cursor) = paged_reader(&mut edge, &mut origin).await?;
        let again = complete(&mut edge, &mut origin, &latest(session, 100, None)).await?;
        let ResultArm::HistoryPage(page) = &again.arm else {
            return Err(format!("not a page: {:?}", failure_code(&again)).into());
        };
        assert_eq!(page.messages()?.len(), 7);
        let rest = latest(session, 100, Some(cursor));
        let rest = complete(&mut edge, &mut origin, &rest).await?;
        assert_eq!(failure_code(&rest), Some(PublicErrorCode::QUERYEXPIRED));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_cursor_binds_its_origin_and_ends_with_the_membership() -> TestResult {
    run_history(|inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        let mut other = Origin::new(63);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin, &mut other]).await?;
        let (session, cursor) = paged_reader(&mut edge, &mut origin).await?;

        let (other_session, _) =
            open_session(&mut edge, &mut other, "other", &mut Vec::new()).await?;
        let join = said(other_session, "JOIN #history");
        let joined = complete(&mut edge, &mut other, &join).await?;
        assert!(joined.says("JOIN"), "{:?}", joined.lines);
        let theirs = latest(other_session, 100, Some(cursor));
        let elsewhere = complete(&mut edge, &mut other, &theirs).await?;
        assert_eq!(
            failure_code(&elsewhere),
            Some(PublicErrorCode::QUERYEXPIRED),
            "another origin"
        );

        let part = said(session, "PART #history :done");
        let parted = complete(&mut edge, &mut origin, &part).await?;
        assert!(parted.says("PART"), "{:?}", parted.lines);
        let next = latest(session, 100, Some(cursor));
        let refused = complete(&mut edge, &mut origin, &next).await?;
        assert_eq!(
            failure_code(&refused),
            Some(PublicErrorCode::QUERYEXPIRED),
            "after parting"
        );
        Ok(())
    })
    .await
}
