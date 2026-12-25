//! A line that is not a valid frame closes the link without an answer.
#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use agenc_relay_crypto::OsEntropy;
use std::time::Duration;

#[tokio::test]
async fn a_malformed_line_closes_the_link_without_an_answer() -> TestResult {
    let (local, mut remote) = tokio::io::duplex(1 << 16);
    let (reader, writer) = FrameReader::new(local, "peer.example")?.split();
    let (_handle, queue) = link_queue(1 << 20);
    let (inbound, _receiver) = mpsc::channel(4);
    let context = LinkContext {
        link: LinkId::new(81),
        peer: ServerId::from_bytes([81; 16]),
        local: ServerId::from_bytes([80; 16]),
        local_name: "core.example".to_owned(),
        inbound,
        budget: ingress_budget(),
        objects: None,
        token: CancellationToken::root(),
    };
    let task = tokio::spawn(async move {
        let mut entropy = OsEntropy;
        run_link(reader, writer, queue, context, &mut entropy).await
    });
    remote.write_all(b":peer.example FPING\r\n").await?;
    let reason = tokio::time::timeout(Duration::from_secs(5), task).await??;
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(5), remote.read_to_string(&mut answer)).await??;
    assert_eq!(answer, "");
    assert_eq!(reason, LinkCloseReason::Framing);
    Ok(())
}
