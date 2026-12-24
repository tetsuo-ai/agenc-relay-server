#![forbid(unsafe_code)]

//! A reply of several pages that cannot go on says so inside its batch.

use super::*;

const CAPABILITIES: &str = "message-tags batch labeled-response";

/// The first page of the answer to a labelled LIST, and the request for the
/// second.
async fn first_page(hub: &mut Hub, client: &mut Client) -> TestResult<(RequestHeader, Vec<u8>)> {
    request_capabilities(client, CAPABILITIES).await?;
    client.line("@label=pages LIST").await?;
    let (header, _, bytes) = hub.next_request().await?;
    let page = ResultArm::ReplyPage {
        snapshot_token: [5; 32],
        page_sequence: 0,
        next_cursor: Some([6; 32]),
    };
    let line = agenc_relay_client_wire::numeric_reply(
        COORDINATOR_NAME,
        322,
        "quinn",
        &["#edge", "1"],
        Some(""),
    )?;
    hub.result(&header, &bytes, &page, vec![line], None).await?;
    let (next, _, next_bytes) = hub.next_request().await?;
    Ok((next, next_bytes))
}

/// The batch holds the first page and then the failure alone.
async fn assert_ends_with(client: &Client, failure: &str) -> TestResult {
    let answer = labelled_reply(client, "pages").await?;
    let commands: Vec<&str> = answer
        .iter()
        .filter_map(|line| untagged_fields(line).get(1).copied())
        .collect();
    assert_eq!(commands, ["BATCH", "322", "FAIL", "BATCH"], "{answer:?}");
    assert!(
        answer.iter().any(|line| line.ends_with(failure)),
        "{answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_reply_ends_inside_its_batch_when_the_link_ends() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let (mut quinn, _, _) = scripted_member(&mut hub, inbox).await?;
        first_page(&mut hub, &mut quinn).await?;
        hub.send(LinkEvent::Closed(
            crate::federation::LinkCloseReason::PeerClosed,
        ))
        .await?;
        assert_ends_with(
            &quinn,
            " FAIL LIST UNAVAILABLE :The outcome of the command is not known",
        )
        .await
    })
    .await
}

#[tokio::test]
async fn a_reply_ends_inside_its_batch_when_its_snapshot_expired() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let (mut quinn, _, _) = scripted_member(&mut hub, inbox).await?;
        let (header, bytes) = first_page(&mut hub, &mut quinn).await?;
        let expired = ResultArm::Failed {
            code: "QUERY_EXPIRED".to_owned(),
            context: String::new(),
        };
        hub.result(&header, &bytes, &expired, Vec::new(), None)
            .await?;
        assert_ends_with(&quinn, " FAIL LIST QUERY_EXPIRED :Query snapshot expired").await
    })
    .await
}
