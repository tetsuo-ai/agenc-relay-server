#![forbid(unsafe_code)]

//! Requests the edge refuses to build or transmit, and what each refusal leaves behind.

use agenc_relay_client_wire::{CapabilityState, ParsedMessage, RegisteredCommandKind};
use agenc_relay_domain::DomainError;
use agenc_relay_types::LoginMechanism;
use zeroize::Zeroizing;

use super::*;
use crate::federation::edge::command::{Routed, is_answered_here};
use crate::federation::edge::request::PendingKind;

pub(super) const CONNECTION: ConnectionGeneration = ConnectionGeneration::new(1);

/// An active edge whose one client has a session.
pub(super) fn registered_edge(context: &mut StateCoreContext) -> TestResult<EdgeFederation> {
    let mut edge = resync_edge();
    edge.phase = Phase::Active;
    assert_eq!(connect(&mut edge, context, CONNECTION.get())?, CONNECTION);
    let origin = edge.origins.get_mut(&CONNECTION).ok_or("origin")?;
    origin.session = Some((
        SessionId::from_bytes([41; 16]),
        UserId::from_bytes([42; 16]),
    ));
    Ok(edge)
}

pub(super) fn parsed(line: &str) -> TestResult<Box<ParsedMessage>> {
    Ok(Box::new(
        parse_message(FramedLine::new(line)?)?.ok_or("empty line")?,
    ))
}

/// What kind of command a line is.
fn kind_of(line: &str) -> TestResult<RegisteredCommandKind> {
    let message = parsed(line)?;
    let command = agenc_relay_client_wire::validate_post_registration_command(&message)?;
    Ok(RegisteredCommandKind::Public(command.kind()))
}

/// Gives the edge a line of the client. The error is why it cannot be answered.
pub(super) fn command(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    line: &str,
) -> TestResult<Result<(), DomainError>> {
    command_of(edge, context, CONNECTION, line)
}

pub(super) fn command_of(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    connection: ConnectionGeneration,
    line: &str,
) -> TestResult<Result<(), DomainError>> {
    let capabilities = CapabilityState::default();
    let routed = edge.send_command(
        context,
        connection,
        kind_of(line)?,
        parsed(line)?,
        &capabilities,
        0,
    );
    Ok(match routed {
        Routed::Forwarded | Routed::Answered { .. } => Ok(()),
        Routed::Refused { error, .. } => Err(error),
    })
}

pub(super) fn login() -> crate::accounts::Question {
    crate::accounts::Question {
        mechanism: LoginMechanism::Password,
        first: true,
        message: Zeroizing::new(vec![1; 1_648]),
        server: EDGE,
        channel_binding: None,
    }
}

#[tokio::test]
async fn a_login_needs_an_active_link_and_an_open_connection() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    let _queue = resync_snapshot_link(&mut edge);
    edge.phase = Phase::Origins;
    assert!(!edge.send_login(context, CONNECTION, 3, login()));
    edge.phase = Phase::Active;
    let nobody = ConnectionGeneration::new(9);
    assert!(!edge.send_login(context, nobody, 3, login()));
    assert_eq!(edge.pending.len(), 0);
    assert_eq!(edge.origins.get(&CONNECTION).ok_or("origin")?.sequence, 0);
    assert!(edge.send_login(context, CONNECTION, 3, login()));
    let (_, pending) = edge.pending.iter().next().ok_or("pending")?;
    assert!(matches!(pending.kind, PendingKind::Login { attempt: 3 }));
    Ok(())
}

#[tokio::test]
async fn a_session_open_names_its_refusal_and_consumes_no_sequence() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    let mut open = |edge: &mut EdgeFederation, connection, nickname| {
        request::send_session_open(edge, context, connection, 1, nickname, "Real", false)
    };
    assert_eq!(
        open(&mut edge, ConnectionGeneration::new(9), "nick"),
        Err(Violation::Phase)
    );
    assert_eq!(
        open(&mut edge, CONNECTION, "not a nick"),
        Err(Violation::Codec)
    );
    assert_eq!(edge.pending.len(), 0);
    assert_eq!(edge.origins.get(&CONNECTION).ok_or("origin")?.sequence, 0);
    assert_eq!(edge.counters.requests_sent, 0);
    Ok(())
}

#[tokio::test]
async fn an_exhausted_operation_sequence_refuses_the_request() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    edge.origins.get_mut(&CONNECTION).ok_or("origin")?.sequence = u64::MAX;
    assert_eq!(
        command(&mut edge, context, "WHO #bridge")?,
        Err(DomainError::InvariantViolation)
    );
    assert_eq!(edge.pending.len(), 0);
    assert_eq!(
        edge.origins.get(&CONNECTION).ok_or("origin")?.sequence,
        u64::MAX
    );
    Ok(())
}

#[tokio::test]
async fn a_command_from_an_unregistered_connection_requires_registration() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    edge.origins.get_mut(&CONNECTION).ok_or("origin")?.session = None;
    assert_eq!(
        command(&mut edge, context, "WHO #bridge")?,
        Err(DomainError::RegistrationRequired)
    );
    edge.phase = Phase::Down;
    assert_eq!(
        command(&mut edge, context, "WHO #bridge")?,
        Err(DomainError::ServerBusy)
    );
    assert_eq!(
        command(&mut edge, context, "MODE someone")?,
        Err(DomainError::RegistrationRequired),
        "the local mode read is admitted while down, then needs a session"
    );
    Ok(())
}

#[test]
fn an_edge_knows_the_modes_of_its_client_and_what_a_relay_says_of_itself() -> TestResult {
    for (line, is_known) in [
        ("MODE someone", true),
        ("MODE #channel", false),
        ("MODE someone +i", false),
        ("WHO someone", false),
        ("LINKS", true),
        ("TIME", true),
        ("LIST", false),
    ] {
        let message = parsed(line)?;
        assert_eq!(
            is_answered_here(kind_of(line)?, &message),
            is_known,
            "{line}"
        );
    }
    Ok(())
}
