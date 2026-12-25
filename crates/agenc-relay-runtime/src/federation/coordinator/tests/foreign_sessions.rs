//! An edge speaks for a session only over the connection that has it. If it names another session, it
//! has mixed up its clients: the link ends, and nothing happens to that session.

use super::history_tests::complete;
use super::*;

#[tokio::test]
async fn a_connection_speaks_only_for_its_own_session() -> TestResult {
    let edges = [(41, "one.example"), (43, "two.example")];
    let edges = edges.map(|(seed, name)| peer_identity(ServerId::from_bytes([seed; 16]), name));
    run_coordinator(&edges, |inbox| async move {
        let mut edge = Edge::new(inbox.clone(), 41);
        let mut other_edge = Edge::new(inbox, 43);
        let [mut own, mut near, mut far] = [61, 62, 63].map(Origin::new);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut own, &mut near]).await?;
        other_edge.establish().await?;
        synchronize_ok(&mut other_edge, &mut [&mut far]).await?;
        open_session(&mut edge, &mut own, "own", &mut Vec::new()).await?;
        let (near_id, ..) = open_session(&mut edge, &mut near, "near", &mut Vec::new()).await?;
        let (far_id, ..) = open_session(&mut other_edge, &mut far, "far", &mut Vec::new()).await?;
        for session_id in [near_id, far_id] {
            let close = FederatedOperation::SessionClose {
                session_id,
                reason: "enough".to_owned(),
            };
            for operation in [said(session_id, "NICK thief"), close] {
                request(&mut edge, &mut own, &operation).await?;
                edge.expect_closed().await?;
                edge.establish().await?;
                synchronize_ok(&mut edge, &mut [&mut own, &mut near]).await?;
            }
        }
        for (edge, origin, session_id, name) in [
            (&mut edge, &mut near, near_id, "near"),
            (&mut other_edge, &mut far, far_id, "far"),
        ] {
            let rename = said(session_id, &format!("NICK {name}er"));
            let renamed = complete(edge, origin, &rename).await?;
            let line = renamed.lines.first().ok_or("no answer")?;
            assert!(line.starts_with(&format!(":{name}!")), "{line}");
        }
        Ok(())
    })
    .await
}
