#![forbid(unsafe_code)]

//! Which lines of an event wait for the answer to the client's own command.

use agenc_relay_client_wire::{CapabilityState, MAX_MESSAGE_TARGETS};
use agenc_relay_domain::AccountLabelValue;
use agenc_relay_types::FederationOpcode;

use super::*;
use crate::federation::edge::echo::{Recipient, withhold};
use crate::test_support::negotiated_capabilities;

const AMY: UserId = UserId::from_bytes([5; 16]);
const REQUEST: RequestId = RequestId::from_bytes([7; 16]);
const CONNECTION: ConnectionGeneration = ConnectionGeneration::new(1);
const LABELLED: &str = "@label=one PRIVMSG #room :hello";

struct Scene {
    fixture: StateCoreFixture,
    edge: EdgeFederation,
    capabilities: CapabilityState,
}

impl Scene {
    /// An edge that waits for the answer to a line of amy.
    fn waiting_for(line: &str) -> TestResult<Self> {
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
            opcode: FederationOpcode::Command,
        };
        let mut edge = resync_edge();
        let pending = waiting_command(line, header, vec![1])?;
        edge.pending.insert(REQUEST, pending);
        Ok(Self {
            fixture: StateCoreFixture::new(Vec::new())?,
            edge,
            capabilities: negotiated_capabilities(&["message-tags", "echo-message"])?,
        })
    }

    fn pending(&mut self) -> TestResult<&mut request::PendingRequest> {
        Ok(self.edge.pending.get_mut(&REQUEST).ok_or("pending")?)
    }

    /// Reads an event of `AMY` for one of the clients, and says whether that client gets its line
    /// at once.
    fn read(
        &mut self,
        number: u8,
        event: &ProjectedEvent,
        reader: (UserId, ConnectionGeneration),
    ) -> TestResult<Result<bool, Violation>> {
        let mut lines = vec![note(&format!("line {number}"))?];
        let outcome = self.read_lines(number, event, reader, &mut lines)?;
        Ok(outcome.map(|()| !lines.is_empty()))
    }

    /// Reads an event that has these lines for the client, and leaves those that it gets at once.
    fn read_lines(
        &mut self,
        number: u8,
        event: &ProjectedEvent,
        (user, connection): (UserId, ConnectionGeneration),
        lines: &mut Vec<WireMessage>,
    ) -> TestResult<Result<(), Violation>> {
        let header = EventHeader {
            network_id: NETWORK,
            target_server_id: EDGE,
            projection_generation: 1,
            coordinator_state_generation: 20,
            delivery_sequence: u64::from(number),
            event_id: EventId::from_bytes([number; 16]),
            event_kind: event.kind(),
        };
        let recipient = Recipient {
            user,
            generation: connection,
            capabilities: Some(&self.capabilities),
        };
        let context = self.fixture.context_mut()?;
        let edge = &mut self.edge;
        Ok(withhold(edge, context, (&header, event), recipient, lines))
    }

    /// Reads the delivery of a message of amy for herself.
    fn read_own(&mut self, number: u8) -> TestResult<Result<bool, Violation>> {
        self.read(number, &delivered()?, (AMY, CONNECTION))
    }

    /// The bytes that the memory budget has charged.
    fn charged(&mut self) -> TestResult<u64> {
        let context = self.fixture.context_mut()?;
        Ok(context.backing_budget_for_test().charged())
    }
}

fn note(text: &str) -> TestResult<WireMessage> {
    Ok(WireMessage::new("amy!u@h", "NOTE", &[], Some(text))?)
}

/// The account of amy has a new label.
fn label_changed(label: &str) -> TestResult<ProjectedEvent> {
    let mut source = source(AMY, "amy", 1)?;
    source.account_label = Some(AccountLabelValue::parse(label)?);
    Ok(ProjectedEvent::AccountLabelChanged(SessionEventView {
        source,
        home_projection: None,
        channels: Vec::new(),
    }))
}

fn delivered() -> TestResult<ProjectedEvent> {
    Ok(ProjectedEvent::MessageDelivered(
        agenc_relay_domain::federation::DeliveredMessageRecord {
            message_id: agenc_relay_types::MessageId::from_bytes([64; 16]),
            kind: agenc_relay_domain::MessageKind::Privmsg,
            target: agenc_relay_domain::federation::DeliveryTarget::Channel(
                ChannelInstanceId::from_bytes([9; 16]),
            ),
            sender: source(AMY, "amy", 1)?,
            target_revision: Revision::new(1),
            received_unix_milliseconds: 1,
            tags: Vec::new(),
            body: "hello".to_owned(),
        },
    ))
}

#[tokio::test]
async fn only_the_echo_of_the_labelled_command_that_is_not_answered_yet_is_held() -> TestResult {
    let mut scene = Scene::waiting_for(LABELLED)?;
    let bob = (UserId::from_bytes([6; 16]), CONNECTION);
    let elsewhere = (AMY, ConnectionGeneration::new(2));
    for others in [bob, elsewhere] {
        assert_eq!(scene.read(1, &delivered()?, others)?, Ok(true));
    }
    assert_eq!(scene.read_own(1)?, Ok(false));
    assert_eq!(scene.pending()?.held.len(), 1);

    let mut without_label = Scene::waiting_for("PRIVMSG #room :hello")?;
    assert_eq!(without_label.read_own(1)?, Ok(true));
    assert!(without_label.pending()?.held.is_empty());
    // It reads the message only because it has written to itself.
    let mut without_echo = Scene::waiting_for(LABELLED)?;
    without_echo.capabilities = negotiated_capabilities(&["message-tags"])?;
    assert_eq!(without_echo.read_own(1)?, Ok(true));
    let mut answered = Scene::waiting_for(LABELLED)?;
    answered.edge.pending.remove(&REQUEST);
    assert_eq!(answered.read_own(1)?, Ok(true));
    let mut abandoned = Scene::waiting_for(LABELLED)?;
    abandoned.pending()?.kind = request::PendingKind::Unattended;
    assert_eq!(abandoned.read_own(1)?, Ok(true));
    Ok(())
}

/// Another session of the account can change the label while this one waits for its own answer.
#[tokio::test]
async fn a_label_that_the_client_did_not_set_is_told_at_once() -> TestResult {
    for (line, label, is_told_at_once) in [
        ("ACCT LABEL first", "first", false),
        ("ACCT LABEL first", "second", true),
        ("ACCT PRESENCE PUBLIC", "first", true),
        ("WHO bob", "first", true),
    ] {
        let mut scene = Scene::waiting_for(line)?;
        let told = scene.read(1, &label_changed(label)?, (AMY, CONNECTION))?;
        assert_eq!(told, Ok(is_told_at_once), "{line}, {label}");
    }
    Ok(())
}

/// They are missed only if the answer is lost, so a relay without memory goes on without them.
#[tokio::test]
async fn all_lines_that_the_answer_repeats_are_held_if_there_is_memory() -> TestResult {
    let event = label_changed("first")?;
    for (has_memory, expected) in [(true, vec![Some("one"), Some("two")]), (false, vec![])] {
        let mut scene = Scene::waiting_for("ACCT LABEL first")?;
        let context = scene.fixture.context_mut()?;
        let exhausted = (!has_memory).then(|| exhaust_fixture_backing(context));
        let mut lines = vec![note("one")?, note("two")?];
        let outcome = scene.read_lines(1, &event, (AMY, CONNECTION), &mut lines)?;
        assert_eq!(outcome, Ok(()));
        assert!(lines.is_empty(), "the answer has them");
        let held = &scene.pending()?.held;
        let held: Vec<_> = held.iter().map(|held| held.line.trailing()).collect();
        assert_eq!(held, expected);
        drop(exhausted);
    }
    Ok(())
}

#[tokio::test]
async fn an_event_that_is_read_again_replaces_its_echo() -> TestResult {
    let mut scene = Scene::waiting_for(LABELLED)?;
    let before = scene.charged()?;
    assert_eq!(scene.read_own(1)?, Ok(false));
    let holding = scene.charged()?;
    assert!(holding > before);
    assert_eq!(scene.read_own(1)?, Ok(false));
    assert_eq!(scene.pending()?.held.len(), 1);
    assert_eq!(scene.charged()?, holding);
    scene.edge.pending.remove(&REQUEST);
    assert_eq!(scene.charged()?, before, "nothing is left of the echo");
    Ok(())
}

/// Its request stays, because the coordinator counts the requests of a connection.
#[tokio::test]
async fn nothing_is_held_for_a_client_that_has_left() -> TestResult {
    let mut scene = Scene::waiting_for(LABELLED)?;
    let before = scene.charged()?;
    assert_eq!(scene.read_own(1)?, Ok(false));
    assert!(scene.charged()? > before);
    request::abandon(&mut scene.edge, CONNECTION);
    assert!(scene.edge.pending.contains_key(&REQUEST));
    assert_eq!(scene.charged()?, before);
    Ok(())
}

#[tokio::test]
async fn a_command_has_no_more_echoes_than_a_message_has_targets() -> TestResult {
    let mut scene = Scene::waiting_for("@label=all PRIVMSG a,b,c,d :hello")?;
    let targets = u8::try_from(MAX_MESSAGE_TARGETS)?;
    for number in 0..targets {
        assert_eq!(scene.read_own(number)?, Ok(false));
    }
    let surplus = scene.read_own(targets)?;
    assert_eq!(surplus, Err(Violation::Ceiling));
    Ok(())
}

#[tokio::test]
async fn an_echo_without_memory_ends_the_link() -> TestResult {
    let mut scene = Scene::waiting_for(LABELLED)?;
    let exhausted = exhaust_fixture_backing(scene.fixture.context_mut()?);
    let refused = scene.read_own(1)?;
    assert_eq!(refused, Err(Violation::Ceiling));
    assert!(scene.pending()?.held.is_empty());
    drop(exhausted);
    Ok(())
}

#[tokio::test]
async fn an_answer_begins_with_the_echoes_and_keeps_their_memory() -> TestResult {
    let mut scene = Scene::waiting_for("@label=both PRIVMSG #room,bob :hello")?;
    let before = scene.charged()?;
    for number in [1, 2] {
        assert_eq!(scene.read_own(number)?, Ok(false));
    }
    let mut pending = scene.edge.pending.remove(&REQUEST).ok_or("pending")?;
    let request::PendingKind::Command { message } =
        std::mem::replace(&mut pending.kind, request::PendingKind::Unattended)
    else {
        return Err("expected a command".into());
    };
    let answer = pending.begin_answer(message);
    let texts: Vec<_> = answer.lines.iter().map(WireMessage::trailing).collect();
    assert_eq!(texts, [Some("line 1"), Some("line 2")]);
    drop(pending);
    assert!(scene.charged()? > before);
    drop(answer);
    assert_eq!(scene.charged()?, before);
    Ok(())
}
