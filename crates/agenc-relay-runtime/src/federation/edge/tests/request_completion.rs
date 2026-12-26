#![forbid(unsafe_code)]

//! What each finished request hands the router.

use agenc_relay_domain::DomainError;
use agenc_relay_types::PublicErrorCode;

use super::request_refusals::{CONNECTION, command, login, registered_edge};
use super::*;
use crate::client_render::Unanswered;
use crate::registration::session::NoSession;

/// An edge with a client whose one request is unanswered.
struct Scene {
    fixture: StateCoreFixture,
    edge: EdgeFederation,
    request_id: RequestId,
}

impl Scene {
    /// The client waits for the answer to a line.
    fn waiting_for(line: &str) -> TestResult<Self> {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let mut edge = registered_edge(fixture.context_mut()?)?;
        assert_eq!(command(&mut edge, fixture.context_mut()?, line)?, Ok(()));
        let request_id = *edge.pending.keys().next().ok_or("request")?;
        Ok(Self {
            fixture,
            edge,
            request_id,
        })
    }

    /// Takes the result of the request.
    fn complete(
        &mut self,
        result: &ResultArm,
        lines: &[WireMessage],
    ) -> TestResult<Vec<EdgeCompletion>> {
        let edge = &mut self.edge;
        assert!(edge.is_working(CONNECTION));
        let result = result_with(edge, self.request_id, result, lines)?;
        let completions = answer::complete(edge, self.fixture.context_mut()?, &result)
            .map_err(|violation| format!("{violation:?}"))?;
        assert!(!edge.pending.contains_key(&self.request_id));
        assert!(!edge.is_working(CONNECTION));
        assert_eq!(edge.counters.results_applied, 1);
        Ok(completions)
    }
}

/// The numbers of the requests that are still open, and what each says about the ones before it.
fn numbers(edge: &EdgeFederation) -> TestResult<Vec<(u64, u64)>> {
    let mut numbers = Vec::new();
    for (_, pending) in edge.pending.iter() {
        let mut budget = DecodeBudget::new(262_144, 64);
        let sent = SchemaObject::decode_exact("FederationRequest", &pending.bytes, &mut budget)?;
        let header = RequestHeader::from_object(&sent)?;
        numbers.push((
            header.replay_key.operation_sequence,
            header.first_unanswered,
        ));
    }
    numbers.sort_unstable();
    Ok(numbers)
}

#[tokio::test]
async fn a_request_says_which_results_the_edge_has() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    context.use_system_entropy_for_test();
    let mut edge = registered_edge(context)?;
    let answer = |edge: &mut EdgeFederation, context: &StateCoreContext, sequence: u64| {
        let mut requests = edge.pending.with(CONNECTION);
        let (request_id, _) = requests
            .find(|(_, pending)| pending.header.replay_key.operation_sequence == sequence)
            .ok_or("request")?;
        drop(requests);
        let result = result_of(edge, request_id, &ResultArm::Answered)?;
        answer::complete(edge, context, &result).map_err(|violation| format!("{violation:?}"))?;
        TestResult::Ok(())
    };
    for _ in 0..3 {
        assert_eq!(command(&mut edge, context, "WHO #bridge")?, Ok(()));
    }
    assert_eq!(numbers(&edge)?, [(0, 0), (1, 0), (2, 0)]);
    answer(&mut edge, context, 0)?;
    assert_eq!(command(&mut edge, context, "WHO #bridge")?, Ok(()));
    assert_eq!(numbers(&edge)?, [(1, 0), (2, 0), (3, 1)]);
    for sequence in 1..=3 {
        answer(&mut edge, context, sequence)?;
    }
    assert_eq!(command(&mut edge, context, "WHO #bridge")?, Ok(()));
    assert_eq!(numbers(&edge)?, [(4, 4)]);
    // Another client has requests of its own.
    let other = connect(&mut edge, context, 2)?;
    for _ in 0..2 {
        let sent = request::send_login(&mut edge, context, other, 1, login());
        sent.map_err(|refused| format!("refused: {refused:?}"))?;
    }
    assert_eq!(numbers(&edge)?, [(0, 0), (1, 0), (4, 4)]);
    Ok(())
}

fn end_of_who() -> TestResult<WireMessage> {
    Ok(agenc_relay_client_wire::numeric_reply(
        EDGE_NAME,
        315,
        "member",
        &["#bridge"],
        Some("End of WHO list"),
    )?)
}

#[tokio::test]
async fn the_next_line_of_a_client_can_run_once_its_command_is_answered() -> TestResult {
    let mut scene = Scene::waiting_for("WHO #bridge")?;
    let completions = scene.complete(&ResultArm::Answered, &[])?;
    assert!(matches!(
        completions.as_slice(),
        [
            EdgeCompletion::Answered(answer),
            EdgeCompletion::Ready { generation: CONNECTION },
        ] if answer.generation == CONNECTION
            && answer.message.command() == "WHO"
            && answer.lines.is_empty()
    ));
    Ok(())
}

#[tokio::test]
async fn an_answer_has_the_lines_of_the_result() -> TestResult {
    let mut scene = Scene::waiting_for("WHO #bridge")?;
    let completions = scene.complete(&ResultArm::Answered, &[end_of_who()?])?;
    assert!(matches!(
        completions.as_slice(),
        [EdgeCompletion::Answered(answer), _] if answer.lines == [end_of_who()?]
    ));
    Ok(())
}

#[tokio::test]
async fn a_part_of_an_answer_names_the_next_part() -> TestResult {
    for next in [Some([7; 32]), None] {
        let mut scene = Scene::waiting_for("WHO #bridge")?;
        let page = ResultArm::ReplyPage {
            snapshot_token: [6; 32],
            page_sequence: 2,
            next_cursor: next,
        };
        let completions = scene.complete(&page, &[end_of_who()?])?;
        let (answer, named) = match completions.as_slice() {
            [EdgeCompletion::PartAnswered { answer, next }, _] => (answer, Some(*next)),
            [EdgeCompletion::Answered(answer), _] => (answer, None),
            _ => return Err("expected an answer".into()),
        };
        assert_eq!(answer.lines, [end_of_who()?]);
        assert_eq!(named, next);
    }
    Ok(())
}

#[tokio::test]
async fn a_command_that_the_coordinator_has_not_carried_out_is_refused_with_the_reason()
-> TestResult {
    for (code, reason) in [
        (PublicErrorCode::SERVERBUSY, DomainError::ServerBusy),
        (PublicErrorCode::NOTALLOWED, DomainError::ServerBusy),
        (PublicErrorCode::ORIGINEXPIRED, DomainError::ServerBusy),
        (
            PublicErrorCode::UNAVAILABLE,
            DomainError::InvariantViolation,
        ),
    ] {
        let mut scene = Scene::waiting_for("WHO #bridge")?;
        let completions = scene.complete(&ResultArm::Failed(code), &[])?;
        assert!(matches!(
            completions.as_slice(),
            [EdgeCompletion::Refused { generation: CONNECTION, message, error }, _]
                if message.command() == "WHO" && *error == reason
        ));
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_that_cannot_go_on_ends_with_the_reason() -> TestResult {
    let mut scene = Scene::waiting_for("WHO #bridge")?;
    let expired = ResultArm::Failed(PublicErrorCode::QUERYEXPIRED);
    let completions = scene.complete(&expired, &[])?;
    let [EdgeCompletion::Unanswered { answer, reason }, _] = completions.as_slice() else {
        return Err("expected an answer without an end".into());
    };
    assert_eq!(answer.message.command(), "WHO");
    assert_eq!(*reason, Unanswered::QueryExpired);
    Ok(())
}

#[tokio::test]
async fn a_request_that_nobody_waits_for_ends_without_a_word() -> TestResult {
    let mut scene = Scene::waiting_for("WHO #bridge")?;
    let pending = scene.edge.pending.get_mut(&scene.request_id);
    pending.ok_or("pending")?.kind = request::PendingKind::Unattended;
    let completions = scene.complete(&ResultArm::Answered, &[])?;
    assert!(completions.iter().all(is_ready));
    Ok(())
}

#[tokio::test]
async fn a_refused_registration_says_why() -> TestResult {
    let busy = NoSession::Unanswered(Unanswered::Busy);
    for (code, expected) in [
        (PublicErrorCode::BADSTATE, NoSession::NicknameInUse),
        (PublicErrorCode::NOTALLOWED, NoSession::NotAllowed),
        (PublicErrorCode::SERVERBUSY, busy),
        (PublicErrorCode::UNAVAILABLE, busy),
    ] {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let mut edge = resync_edge();
        edge.phase = Phase::Active;
        let context = fixture.context_mut()?;
        connect(&mut edge, context, CONNECTION.get())?;
        request::send_session_open(&mut edge, context, CONNECTION, 5, "taken", "Taken", false)
            .map_err(|violation| format!("{violation:?}"))?;
        let request_id = *edge.pending.keys().next().ok_or("request")?;
        let mut scene = Scene {
            fixture,
            edge,
            request_id,
        };
        let completions = scene.complete(&ResultArm::Failed(code), &[])?;
        assert!(matches!(
            completions.as_slice(),
            [EdgeCompletion::RegistrationRefused {
                generation: CONNECTION,
                event_generation: 5,
                why,
            }, _] if *why == expected
        ));
        let origin = scene.edge.origins.get(&CONNECTION);
        assert!(origin.is_some_and(|origin| origin.session.is_none()));
    }
    Ok(())
}

#[tokio::test]
async fn a_mode_query_for_another_nickname_is_refused_without_a_request() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = registered_edge(context)?;
    let user_id = UserId::from_bytes([42; 16]);
    let record = session_record(SessionId::from_bytes([41; 16]), user_id, "member", 1, 42)?;
    let records = vec![agenc_relay_domain::federation::ProjectionRecord::Session(
        record,
    )];
    edge.replica.install_recovered(1, records)?;
    assert_eq!(
        command(&mut edge, context, "MODE someoneelse")?,
        Err(DomainError::Forbidden)
    );
    assert_eq!(command(&mut edge, context, "MODE member")?, Ok(()));
    assert_eq!(edge.pending.len(), 0, "the read never leaves the edge");
    Ok(())
}
