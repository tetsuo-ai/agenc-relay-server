#![forbid(unsafe_code)]

//! What the coordinator gets of a line that a client sent.

use agenc_relay_client_wire::{CapabilityState, RegisteredCommandKind};
use zeroize::Zeroizing;

use super::request_refusals::{CONNECTION, parsed, registered_edge};
use super::*;
use crate::federation::edge::command::{Question, Routed};
use crate::test_support::negotiated_capabilities;

struct Scene {
    fixture: StateCoreFixture,
    edge: EdgeFederation,
}

impl Scene {
    async fn new() -> TestResult<Self> {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let mut edge = registered_edge(fixture.context_mut()?)?;
        commit_edge_batches(&mut edge, &mut fixture).await?;
        Ok(Self { fixture, edge })
    }

    fn send(&mut self, line: &str, capabilities: &CapabilityState) -> TestResult {
        let message = parsed(line)?;
        let command = agenc_relay_client_wire::validate_post_registration_command(&message)?;
        let kind = RegisteredCommandKind::Public(command.kind());
        let context = self.fixture.context_mut()?;
        let routed = self
            .edge
            .send_command(context, CONNECTION, kind, message, capabilities, 2);
        assert!(matches!(routed, Routed::Forwarded), "{line}");
        Ok(())
    }

    /// The one command that waits for the coordinator, and the line that its answer belongs to.
    async fn asked(&mut self) -> TestResult<(ClientCommand, String)> {
        commit_edge_batches(&mut self.edge, &mut self.fixture).await?;
        let mut requests = self.edge.pending.iter();
        let (Some((_, request)), None) = (requests.next(), requests.next()) else {
            return Err("expected one request".into());
        };
        let mut budget = DecodeBudget::new(1 << 20, 4_096);
        let object = SchemaObject::decode_exact("FederationRequest", &request.bytes, &mut budget)?;
        let arm = decode_request_operation(&object, &mut budget)?;
        let (request::PendingKind::Command { message } | request::PendingKind::History { message }) =
            &request.kind
        else {
            return Err("expected a command".into());
        };
        match FederatedOperation::from_object(request.header.opcode, &arm)? {
            FederatedOperation::Command(command) => Ok((command, message.to_line()?.to_string())),
            _ => Err("expected a command".into()),
        }
    }
}

#[tokio::test]
async fn the_coordinator_gets_a_line_as_the_client_wrote_it() -> TestResult {
    let capabilities = negotiated_capabilities(&["message-tags", "batch", "labeled-response"])?;
    for line in [
        "@+example/tag=a\\sb PRIVMSG #Room,Bob :Hello  you",
        "JOIN #One,#Two the-key-of-it",
        "MODE #Room +ov Bob Carol",
        "TOPIC #Room :",
        "TOPIC #Room",
        "WHO #Room",
    ] {
        let mut scene = Scene::new().await?;
        scene.send(line, &capabilities)?;
        let (command, own) = scene.asked().await?;
        assert_eq!((command.line.as_str(), own.as_str()), (line, line));
        assert_eq!(command.session_id, SessionId::from_bytes([41; 16]));
        for name in ["message-tags", "batch", "labeled-response"] {
            let mut enabled = command.capabilities.split(' ');
            assert!(enabled.any(|enabled| enabled == name), "{name}");
        }
        assert!(command.charged, "the line counts");
        assert_eq!(command.channel_keys, 2);
        assert_eq!(command.cursor, None);
    }
    Ok(())
}

/// The edge itself puts the label on the answer.
#[tokio::test]
async fn the_label_of_a_line_stays_with_the_edge() -> TestResult {
    let mut scene = Scene::new().await?;
    let capabilities = CapabilityState::default();
    scene.send("@label=one;+example/tag=1 TAGMSG #Room", &capabilities)?;
    let (command, _) = scene.asked().await?;
    assert_eq!(command.line.as_str(), "@+example/tag=1 TAGMSG #Room");
    Ok(())
}

/// The record of the read has no room for tags.
#[tokio::test]
async fn a_read_of_history_goes_without_its_tags() -> TestResult {
    let mut scene = Scene::new().await?;
    let line = "CHATHISTORY LATEST #Room * 10";
    let capabilities = CapabilityState::default();
    scene.send(&format!("@+example/tag=1 {line}"), &capabilities)?;
    let (command, own) = scene.asked().await?;
    assert_eq!(command.line.as_str(), line);
    assert_eq!(own, format!("@+example/tag=1 {line}"));
    Ok(())
}

#[tokio::test]
async fn the_next_part_of_an_answer_is_asked_with_the_same_line_and_not_charged() -> TestResult {
    let mut scene = Scene::new().await?;
    let question = Question {
        line: Zeroizing::new("WHO #Room".to_owned()),
        capabilities: &CapabilityState::default(),
        is_charged: false,
        channel_keys: 0,
        cursor: Some([47; 32]),
    };
    let context = scene.fixture.context_mut()?;
    let asked = scene
        .edge
        .ask(context, CONNECTION, parsed("WHO #Room")?, question);
    assert!(asked.is_ok());
    let (command, own) = scene.asked().await?;
    assert_eq!(
        (command.line.as_str(), own.as_str()),
        ("WHO #Room", "WHO #Room")
    );
    assert_eq!((command.charged, command.cursor), (false, Some([47; 32])));
    Ok(())
}
