//! A session can end while its client still sends something. The edge gets an answer to that, and
//! the link goes on.

use agenc_relay_domain::federation::ProjectedEvent;

use super::deleted_origins::deleted;
use super::ended_edges::is_linked;
use super::history_tests::complete;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::test_support::apply_live_plan;

#[tokio::test]
async fn what_comes_after_the_end_of_a_session_is_refused_and_the_link_goes_on() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([46; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 46);
        let mut origin = Origin::new(66);
        let mut other = Origin::new(67);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin, &mut other]).await?;
        let (session_id, _) = open_session(&mut edge, &mut origin, "gina", &mut Vec::new()).await?;
        let end = FederatedOperation::SessionClose {
            session_id,
            reason: "enough".to_owned(),
        };
        let ended = complete(&mut edge, &mut origin, &end).await?;
        assert_eq!(ended.header.result_kind, FederationResultKind::Answered);
        for late in [&said(session_id, "NICK george"), &end] {
            let refused = complete(&mut edge, &mut origin, late).await?;
            assert!(matches!(refused.arm, ResultArm::Failed(_)));
        }
        deleted(&mut edge, &origin, origin.generation, origin.sequence).await?;
        let (session, _) = open_session(&mut edge, &mut other, "gina", &mut Vec::new()).await?;
        let renamed = complete(&mut edge, &mut other, &said(session, "NICK george")).await?;
        assert!(renamed.says("NICK"), "{:?}", renamed.lines);
        Ok(())
    })
    .await
}

/// Lets the relay go on with the key that is derived next.
async fn derive_key(relay: &mut SteppedRelay) -> TestResult {
    let derived = relay.core.next_crypto_completion().await?;
    let context = relay.core.context_mut()?;
    relay.coordinator.crypto_completed(context, derived);
    relay.settle().await
}

#[tokio::test]
async fn a_command_that_waits_for_its_key_is_refused_when_its_session_ends() -> TestResult {
    for command in ["MODE #room +k secretkey", "JOIN #locked secretkey"] {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        let [mut gina, mut kate] = [61, 62].map(Origin::new);
        let opened = async {
            edge.establish().await?;
            synchronize_ok(&mut edge, &mut [&mut gina, &mut kate]).await?;
            let mut events = Vec::new();
            let ended = open_session(&mut edge, &mut gina, "gina", &mut events).await?;
            complete(&mut edge, &mut gina, &said(ended.0, "JOIN #room")).await?;
            let (session, _) = open_session(&mut edge, &mut kate, "kate", &mut events).await?;
            complete(&mut edge, &mut kate, &said(session, "JOIN #room,#locked")).await?;
            let locked = said(session, "MODE #locked +k secretkey");
            request(&mut edge, &mut kate, &locked).await?;
            Ok(ended)
        };
        let (session, user) = relay.serve(opened).await?;
        derive_key(&mut relay).await?;
        assert!(answer(&mut edge, &mut Vec::new()).await?.says("MODE"));
        let mut asked = said(session, command);
        if let FederatedOperation::Command(command) = &mut asked {
            command.channel_keys = 1;
        }
        relay.serve(request(&mut edge, &mut gina, &asked)).await?;

        let context = relay.core.context_mut()?;
        let plan = context.domain().plan_session_disconnected(user)?;
        apply_live_plan(context, plan)?;
        relay.settle().await?;
        derive_key(&mut relay).await?;
        let refused = answer(&mut edge, &mut Vec::new()).await?;
        assert!(refused.says("403"), "{command}: {:?}", refused.lines);
        assert!(is_linked(&relay, &edge)?);
    }
    Ok(())
}

/// The edge passes on what its client has said, and the coordinator shows it to others.
#[tokio::test]
async fn nobody_reads_control_characters_in_the_last_words_of_a_client() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([46; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 46);
        let mut origin = Origin::new(66);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session_id, _) = open_session(&mut edge, &mut origin, "gina", &mut Vec::new()).await?;
        let end = FederatedOperation::SessionClose {
            session_id,
            reason: "\u{7}".to_owned(),
        };
        request(&mut edge, &mut origin, &end).await?;
        let mut events = Vec::new();
        let ended = answer(&mut edge, &mut events).await?;
        assert_eq!(ended.header.result_kind, FederationResultKind::Answered);
        let words = events.iter().find_map(|(_, event)| match event {
            ProjectedEvent::SessionHidden { reason, .. } => Some(reason.as_str()),
            _ => None,
        });
        assert_eq!(words, Some("connection closed"));
        Ok(())
    })
    .await
}
