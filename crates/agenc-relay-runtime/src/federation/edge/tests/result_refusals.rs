#![forbid(unsafe_code)]

//! A result that does not belong to its line or to its request is refused, and the request keeps
//! waiting for its answer.

use agenc_relay_federation_wire::FederationHash32;

use super::scripted::run_with_quinn;
use super::*;
use crate::client_render::Unanswered;
use crate::federation::edge::link_loss::answer_waiting;
use crate::registration::session::NoSession;

type Forge = fn(&mut ResultHeader, &mut OperationDescriptor);

const HONEST: Forge = |_, _| {};
const OTHER_REQUEST: RequestId = RequestId::from_bytes([9; 16]);
const OTHER_HASH: FederationHash32 = FederationHash32::from_bytes([9; 32]);

/// An edge that has asked for a session.
struct Scene {
    fixture: StateCoreFixture,
    edge: EdgeFederation,
    request_id: RequestId,
}

impl Scene {
    fn new() -> TestResult<Self> {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let mut edge = resync_edge();
        let context = fixture.context_mut()?;
        let connection = connect(&mut edge, context, 1)?;
        request::send_session_open(
            &mut edge, context, connection, 1, "pending", "Pending", false,
        )
        .map_err(|error| format!("{error:?}"))?;
        let request_id = *edge.pending.keys().next().ok_or("request")?;
        Ok(Self {
            fixture,
            edge,
            request_id,
        })
    }

    fn result(&self, arm: &ResultArm, forge: Forge) -> TestResult<ReceivedResult> {
        let pending = self.edge.pending.get(&self.request_id).ok_or("pending")?;
        let mut header = ResultHeader {
            network_id: NETWORK,
            replay_key: pending.header.replay_key,
            request_id: self.request_id,
            request_object_id: federation_object_id(&pending.bytes),
            result_kind: arm.kind(),
        };
        let unnamed = federation_object_id(&[]);
        let mut descriptor = OperationDescriptor {
            addressed_server_id: EDGE,
            server_incarnation: EDGE_INCARNATION,
            origin_id: header.replay_key.origin_id,
            origin_generation: 0,
            operation_sequence: 0,
            request_id: self.request_id,
            object_id: unnamed,
        };
        forge(&mut header, &mut descriptor);
        let bytes = header
            .build(&arm.to_object()?, Vec::new())?
            .encode_canonical()?;
        if descriptor.object_id == unnamed {
            descriptor.object_id = federation_object_id(bytes.as_slice());
        }
        let object = resync_assembled(bytes.as_slice(), |fragment| FederationFrame::Result {
            descriptor,
            fragment,
        })?;
        Ok(ReceivedResult::new(descriptor, object, None))
    }

    fn receive(
        &mut self,
        result: ReceivedResult,
    ) -> TestResult<Result<Vec<EdgeCompletion>, Violation>> {
        let context = self.fixture.context_mut()?;
        Ok(arrivals::receive_result(&mut self.edge, context, result))
    }

    fn is_waiting(&self) -> bool {
        self.edge.pending.contains_key(&self.request_id)
    }
}

const fn registered() -> ResultArm {
    ResultArm::SessionRegistered(SessionRegistered {
        session_id: SessionId::from_bytes([77; 16]),
        user_id: UserId::from_bytes([78; 16]),
        account: None,
    })
}

#[tokio::test]
async fn a_result_has_to_be_the_one_that_its_line_names() -> TestResult {
    let forgeries: [Forge; 9] = [
        |_, descriptor| descriptor.request_id = OTHER_REQUEST,
        |_, descriptor| descriptor.origin_id = OriginId::from_bytes([9; 16]),
        |_, descriptor| descriptor.server_incarnation = ServerIncarnation::from_bytes([9; 16]),
        |_, descriptor| descriptor.object_id = OTHER_HASH,
        |_, descriptor| descriptor.addressed_server_id = COORDINATOR,
        |_, descriptor| descriptor.origin_generation = 1,
        |header, _| header.replay_key.operation_sequence = 9,
        |header, _| header.replay_key.home_server_id = COORDINATOR,
        |header, _| header.network_id = NetworkId::from_bytes([9; 32]),
    ];
    for (number, forge) in forgeries.into_iter().enumerate() {
        let mut scene = Scene::new()?;
        let result = scene.result(&registered(), forge)?;
        let refused = scene.receive(result)?.err();
        assert_eq!(refused, Some(Violation::Misaddressed), "{number}");
        assert!(scene.is_waiting());
    }
    Ok(())
}

#[tokio::test]
async fn a_result_has_to_answer_the_request_that_it_names() -> TestResult {
    let forgeries: [(ResultArm, Forge); 3] = [
        (registered(), |header, _| {
            header.request_object_id = OTHER_HASH;
        }),
        (registered(), |header, descriptor| {
            header.replay_key.operation_sequence = 9;
            descriptor.operation_sequence = 9;
        }),
        // No session is opened by a command.
        (ResultArm::Answered, HONEST),
    ];
    for (number, (arm, forge)) in forgeries.into_iter().enumerate() {
        let mut scene = Scene::new()?;
        let result = scene.result(&arm, forge)?;
        let refused = scene.receive(result)?.err();
        assert_eq!(refused, Some(Violation::Consistency), "{number}");
        assert!(scene.is_waiting());
    }
    Ok(())
}

#[tokio::test]
async fn a_result_that_does_not_answer_its_request_ends_the_link() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.client.line("WHO #edge").await?;
        let (header, _, bytes) = hub.next_request().await?;
        hub.result((&header, &bytes), &registered(), Vec::new())
            .await?;
        hub.expect_closed().await
    })
    .await
}

/// The coordinator gives the same answer again over each link.
#[tokio::test]
async fn a_result_that_does_not_fit_ends_one_link_and_not_the_next_one() -> TestResult {
    let mut scene = Scene::new()?;
    let wrong = |scene: &Scene| scene.result(&ResultArm::Answered, HONEST);
    let result = wrong(&scene)?;
    assert!(scene.receive(result)?.is_err());
    let completions = answer_waiting(&mut scene.edge);
    let unknown = NoSession::Unanswered(Unanswered::LinkLost);
    let is_lost = |completion: &&EdgeCompletion| matches!(completion, EdgeCompletion::RegistrationRefused { why, .. } if *why == unknown);
    assert_eq!(completions.iter().filter(is_lost).count(), 1);
    assert!(scene.is_waiting(), "it is asked again over the next link");
    let result = wrong(&scene)?;
    let answers = scene.receive(result)?;
    assert!(answers.is_ok_and(|answers| matches!(answers.as_slice(), [ready] if is_ready(ready))));
    assert!(!scene.is_waiting());
    Ok(())
}

#[tokio::test]
async fn a_result_for_a_request_the_edge_no_longer_holds_is_dropped_quietly() -> TestResult {
    let mut scene = Scene::new()?;
    let unknown = scene.result(&registered(), |header, descriptor| {
        header.request_id = OTHER_REQUEST;
        descriptor.request_id = OTHER_REQUEST;
    })?;
    let answers = scene.receive(unknown)?;
    assert!(answers.is_ok_and(|answers| answers.is_empty()));
    assert!(scene.is_waiting());

    let first = scene.result(&registered(), HONEST)?;
    let second = scene.result(&registered(), HONEST)?;
    let answers = scene.receive(first)?;
    assert!(answers.is_ok_and(|answers| matches!(
        answers.as_slice(),
        [
            EdgeCompletion::SessionRegistered { .. },
            EdgeCompletion::Ready { .. },
        ]
    )));
    assert!(!scene.is_waiting());
    let answers = scene.receive(second)?;
    assert!(answers.is_ok_and(|answers| answers.is_empty()));
    Ok(())
}
