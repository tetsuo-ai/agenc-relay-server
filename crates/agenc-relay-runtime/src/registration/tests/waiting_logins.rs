//! Logins that come while the workers or storage are busy. They wait for their turn.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountAnswer, LoginAction};

use super::support::{Node, PASSWORD, TestResult};
use crate::test_support::{AccountClient, Asked};

/// The clients that log in at the same moment. The one worker holds two jobs.
const CLIENTS: std::ops::RangeInclusive<u64> = 11..=20;

/// Sends the next message for each of the clients, and gives them the time that they need.
async fn ask_together(
    node: &mut Node,
    asked: Vec<(u64, Asked)>,
) -> TestResult<Vec<(AccountAnswer, Vec<String>)>> {
    let messages = asked
        .iter()
        .map(|(number, asked)| (*number, &asked.message[..]));
    let replies = node.send_together(messages.collect()).await?;
    let answers = asked.into_iter().zip(replies).map(|((_, asked), reply)| {
        let answer = asked.open(&reply.message)?;
        Ok((answer, reply.codes))
    });
    answers.collect()
}

/// Logs all clients in at the same moment.
async fn log_in_together(node: &mut Node) -> TestResult {
    let service = AccountClient::new(node.network())?;
    let (mut asked, mut proofs) = (Vec::new(), Vec::new());
    for number in CLIENTS {
        node.negotiate(number, "sasl")?;
        node.line(number, "AUTHENTICATE AGENC-PASSWORD")?;
        let (start, proof) = service.start_login("quinn", PASSWORD)?;
        asked.push((number, start));
        proofs.push(proof);
    }
    let challenges = ask_together(node, asked).await?;
    let mut asked = Vec::new();
    for ((number, proof), (challenge, _)) in CLIENTS.zip(proofs).zip(challenges) {
        let finish = service.finish_login(proof, challenge, LoginAction::OpenSession)?;
        asked.push((number, finish));
    }
    for (answer, codes) in ask_together(node, asked).await? {
        assert!(matches!(answer, AccountAnswer::LoggedIn { .. }));
        assert_eq!(codes, ["903"]);
    }
    Ok(())
}

async fn node_with_an_account() -> TestResult<Node> {
    let mut node = Node::new()?;
    node.negotiate(1, "sasl")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    Ok(node)
}

#[tokio::test]
async fn everybody_who_logs_in_at_the_same_moment_gets_in() -> TestResult {
    let mut node = Box::pin(node_with_an_account()).await?;
    log_in_together(&mut node).await
}

#[tokio::test]
async fn logins_wait_until_storage_has_room() -> TestResult {
    let mut node = Box::pin(node_with_an_account()).await?;
    node.occupy_storage()?;
    log_in_together(&mut node).await
}
