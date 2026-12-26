#![forbid(unsafe_code)]

//! The coordinator ends the session of a client, for example with a new root key of its account.
//! Its connection ends, and everybody else on the edge goes on over the same link.

use agenc_relay_auth::LoginAction;
use agenc_relay_domain::federation::SessionHideKind;

use super::logins::Visitor;
use super::scripted::run_with_quinn;
use super::*;
use crate::test_support::AccountClient;

#[tokio::test]
async fn the_others_on_an_edge_go_on_when_a_session_ends_with_its_account() -> TestResult {
    run_network(
        |_| Ok(()),
        async move |_hub: Relay, edge: Relay| {
            let mut other = register_when_available(&edge.inbox, 1, "other", None).await?;
            let accounts = AccountClient::new(NETWORK)?;
            let mut rosa = Visitor::connect(edge.inbox.clone(), 2).await?;
            rosa.create_account(&accounts, "rosa").await?;
            rosa.enter("rosa").await?;
            rosa.hear(" 001 rosa ").await?;

            let mut owner = Visitor::connect(edge.inbox, 3).await?;
            let new_root = LoginAction::ReplaceRoot([8; 32]);
            owner.log_in_to(&accounts, "rosa", new_root).await?;
            rosa.hear("ERROR :connection closed").await?;
            rosa.client.close(&edge.closes)?;
            // The end of the connection is on its way between these questions.
            for round in 0..3 {
                other.line(&format!("WHOIS rosa-{round}")).await?;
                other.wait_for(&format!(" 401 other rosa-{round} ")).await?;
            }
            Ok(())
        },
    )
    .await
}

/// Storage is busy with the end of the first one while the others go.
#[tokio::test]
async fn an_edge_hears_why_each_client_of_the_coordinator_has_gone() -> TestResult {
    let farewells = [
        ("rosa", None, "connection closed"),
        ("sam", Some("QUIT :Gone fishing"), "Gone fishing"),
        ("tom", Some("QUIT"), "Client Quit"),
    ];
    run_network(
        |_| Ok(()),
        async move |hub: Relay, edge: Relay| {
            let mut stays = register_when_available(&edge.inbox, 1, "stays", None).await?;
            stays.line("JOIN #room").await?;
            let mut leaving = Vec::new();
            for (number, (nickname, _, _)) in (2..).zip(farewells) {
                let mut client = Client::open(hub.inbox.clone(), number).await?;
                register(&mut client, nickname).await?;
                client.line("JOIN #room").await?;
                stays.wait_for(&format!(":{nickname}!")).await?;
                leaving.push(client);
            }
            for (client, (_, goodbye, _)) in leaving.iter_mut().zip(farewells) {
                if let Some(line) = goodbye {
                    client.line(line).await?;
                    client.wait_for(" ERROR ").await?;
                }
            }
            for client in &leaving {
                client.close(&hub.closes)?;
            }
            for (nickname, _, words) in farewells {
                let lines = stays.wait_for(&format!(" QUIT :{words}")).await?;
                let is_told = |line: &String| {
                    line.starts_with(&format!(":{nickname}!")) && line.ends_with(words)
                };
                assert!(lines.iter().any(is_told), "{lines:?}");
            }
            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn a_connection_whose_session_has_ended_is_only_deleted() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        visitor.enter("quinn").await?;
        let (header, bytes, _, _) = hub.newcomer().await?;
        let (_, user) = hub.open_session((&header, &bytes), "quinn", None).await?;
        visitor.hear(" 001 quinn ").await?;
        hub.ack_origin().await?;
        let kind = SessionHideKind::SecurityFenced;
        hub.end_session(user, "quinn", kind).await?;
        visitor.hear("ERROR :connection closed").await?;
        visitor.client.close(&closes)?;
        let (frame, _) = hub
            .expect_frame(|frame, _| {
                matches!(
                    frame,
                    FederationFrame::OriginDel { .. } | FederationFrame::Request { .. }
                )
            })
            .await?;
        assert!(matches!(
            frame,
            FederationFrame::OriginDel { generation: 1, .. }
        ));
        Ok(())
    })
    .await
}

/// A repeated declaration would name a session that may just have ended, and the coordinator
/// closes what such a declaration names.
#[tokio::test]
async fn a_link_carries_the_declaration_of_a_connection_once() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.client.line("PRIVMSG #edge :one").await?;
        let (frame, _) = hub.expect_frame(|_, object| object.is_some()).await?;
        assert!(matches!(frame, FederationFrame::Request { .. }));
        Ok(())
    })
    .await
}
