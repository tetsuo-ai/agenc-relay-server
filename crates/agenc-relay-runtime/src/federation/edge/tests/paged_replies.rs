#![forbid(unsafe_code)]

//! A reply of several pages that cannot go on says so inside its batch.

use agenc_relay_types::PublicErrorCode;

use super::scripted::{LABELS, Quinn, commands, lose_link, run_with_quinn};
use super::*;

/// The first page of the answer to a labelled LIST, and the request for the
/// second.
async fn first_page(hub: &mut Hub, quinn: &mut Quinn) -> TestResult<(RequestHeader, Vec<u8>)> {
    quinn.ask_for(LABELS).await?;
    quinn.client.line("@label=pages LIST").await?;
    let (header, _, bytes) = hub.next_request().await?;
    let page = ResultArm::ReplyPage {
        snapshot_token: [5; 32],
        page_sequence: 0,
        next_cursor: Some([6; 32]),
    };
    let line = numeric(322, &["#edge", "1"], "")?;
    hub.result((&header, &bytes), &page, vec![line]).await?;
    let (next, operation, next_bytes) = hub.next_request().await?;
    assert_eq!(asked(&operation)?, ("LIST", false));
    Ok((next, next_bytes))
}

/// The batch holds the first page and then the failure alone.
async fn assert_ends_with(quinn: &Quinn, failure: &str) -> TestResult {
    let answer = labelled_reply(&quinn.client, "pages").await?;
    assert_eq!(commands(&answer), ["BATCH", "322", "FAIL", "BATCH"]);
    assert!(
        answer.iter().any(|line| line.ends_with(failure)),
        "{answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_reply_ends_inside_its_batch_when_the_link_ends() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        first_page(&mut hub, &mut quinn).await?;
        lose_link(&hub).await?;
        let failure = " FAIL LIST UNAVAILABLE :The outcome of the command is not known";
        assert_ends_with(&quinn, failure).await
    })
    .await
}

#[tokio::test]
async fn a_reply_ends_inside_its_batch_when_its_snapshot_expired() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        let (header, bytes) = first_page(&mut hub, &mut quinn).await?;
        let expired = ResultArm::Failed(PublicErrorCode::QUERYEXPIRED);
        hub.result((&header, &bytes), &expired, Vec::new()).await?;
        assert_ends_with(&quinn, " FAIL LIST QUERY_EXPIRED :Query snapshot expired").await?;
        quinn.settle("open").await
    })
    .await
}
