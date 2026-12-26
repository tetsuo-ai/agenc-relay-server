#![forbid(unsafe_code)]

//! The echo of a message that is stored with other events.

use super::*;
use crate::federation::edge::link_loss::answer_waiting;
use crate::test_support::negotiated_capabilities;

const REQUEST: RequestId = RequestId::from_bytes([7; 16]);

/// An edge whose one client waits for the answer to this line.
fn waiting_author(line: &str) -> TestResult<PrefixFixture> {
    let mut fixture = PrefixFixture::new()?;
    let capabilities = negotiated_capabilities(&["message-tags", "echo-message"])?;
    let session = fixture.edge.replica.session(fixture.recipient);
    let session = crate::state_core::session::BoundSession {
        session_id: session.ok_or("session")?.session_id,
        user_id: fixture.recipient,
    };
    let sessions = fixture.core.context_mut()?.sessions_mut();
    sessions.refresh_capabilities(ConnectionGeneration::new(1), session, &capabilities)?;
    let header = RequestHeader {
        network_id: NETWORK,
        replay_key: agenc_relay_federation_wire::ReplayKey {
            home_server_id: EDGE,
            server_incarnation: EDGE_INCARNATION,
            origin_id: OriginId::from_bytes([8; 16]),
            origin_generation: 1,
            operation_sequence: 0,
        },
        first_unanswered: 0,
        request_id: REQUEST,
        opcode: agenc_relay_types::FederationOpcode::Command,
    };
    let pending = waiting_command(line, header, vec![1, 2, 3])?;
    fixture.edge.pending.insert(REQUEST, pending);
    Ok(fixture)
}

/// The message of the author, as the coordinator delivers it.
fn delivery(author: UserId) -> TestResult<ProjectedEvent> {
    Ok(ProjectedEvent::MessageDelivered(DeliveredMessageRecord {
        message_id: MessageId::from_bytes([9; 16]),
        kind: agenc_relay_domain::MessageKind::Privmsg,
        target: DeliveryTarget::User(UserId::from_bytes([19; 16]), Nickname::parse("sender")?),
        sender: source(author, "recipient", 1)?,
        target_revision: Revision::new(1),
        received_unix_milliseconds: 1_000,
        tags: Vec::new(),
        body: "hello".to_owned(),
    }))
}

/// Without a label the author reads the echo with the event, and with one in the answer.
#[tokio::test]
async fn a_message_stored_with_others_is_echoed_once() -> TestResult {
    for (line, with_the_event, with_the_answer) in [
        ("PRIVMSG sender :hello", 1, 0),
        ("@label=m PRIVMSG sender :hello", 0, 1),
    ] {
        for is_result_early in [true, false] {
            let mut fixture = waiting_author(line)?;
            fixture.receive(0)?;
            fixture.receive_event(1, 11, &delivery(fixture.recipient)?)?;
            if is_result_early {
                let answers = fixture.receive_result(REQUEST, &ResultArm::Answered)?;
                assert!(answers.is_empty(), "the events are not stored yet");
            }
            fixture.take_up()?;
            if !is_result_early {
                let answers = fixture.receive_result(REQUEST, &ResultArm::Answered)?;
                assert!(answers.is_empty(), "the events are with the storage");
            }
            fixture.core.commit_staged_batch().await?;
            fixture.settle_edge()?;
            let lines = fixture.sink.lines();
            assert_eq!(lines.len(), 1 + with_the_event, "{line}");
            assert!(
                lines
                    .iter()
                    .skip(1)
                    .all(|line| line.ends_with(" PRIVMSG sender :hello"))
            );

            let answers = fixture.edge.continue_work(fixture.core.context_mut()?);
            let [
                EdgeCompletion::Answered(answer),
                EdgeCompletion::Ready { .. },
            ] = answers.as_slice()
            else {
                return Err(format!("{} completions", answers.len()).into());
            };
            let texts: Vec<_> = answer.lines.iter().map(WireMessage::trailing).collect();
            assert_eq!(texts, vec![Some("hello"); with_the_answer]);
            assert_eq!(answer.backing.len(), with_the_answer);
            assert_eq!(fixture.edge.pending.len(), 0);
        }
    }
    Ok(())
}

/// The next link brings the events again, and then the client reads its message.
#[tokio::test]
async fn an_answer_has_no_echo_of_a_message_that_is_not_stored() -> TestResult {
    for is_first in [true, false] {
        let mut fixture = waiting_author("@label=m PRIVMSG sender :hello")?;
        if !is_first {
            fixture.receive(0)?;
        }
        let message = delivery(fixture.recipient)?;
        fixture.receive_event(u64::from(!is_first), 11, &message)?;
        fixture.take_up()?;
        let full = agenc_relay_storage::StorageError::LimitExceeded;
        let state = fixture.core.state_mut()?;
        state.reject_fixture_batch_before_submission(full)?;
        fixture.edge.batch_rejected();
        let told = answer_waiting(&mut fixture.edge);
        let Some(EdgeCompletion::Unanswered { answer, .. }) = told.first() else {
            return Err("the client is told that there is no answer".into());
        };
        assert_eq!(answer.lines.len(), 0);
    }
    Ok(())
}
