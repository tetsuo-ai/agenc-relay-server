//! The encrypted chats of the clients of an edge: how much a connection may ask, and who hears what
//! comes from the coordinator.
#![forbid(unsafe_code)]

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::limits::{MAX_GUEST_REQUEST_BYTES, MAX_OBJECT_BYTES};
use agenc_relay_conversations::service::{Failure, Notice};
use agenc_relay_domain::federation::SessionRecord;
use agenc_relay_testkit::account_id;
use agenc_relay_types::{Generation, LoginMechanism, UserId};

use super::support::{Harness, Role, TestResult};
use super::*;
use crate::connection::{ClientRequest, ServiceObject, ServiceRequest};
use crate::conversations::BUSY;
use crate::federation::edge::EdgeCompletion;
use crate::test_support::FrameSink;

const CAPABILITY: &str = "agenc.ag/e2ee";

/// The session of the client with this connection.
const fn user(connection: u8) -> UserId {
    UserId::from_bytes([connection; 16])
}

const fn request(connection: u64, number: u32) -> ClientRequest {
    ClientRequest {
        generation: ConnectionGeneration::new(connection),
        number,
    }
}

/// Opens a connection whose client has logged in like this.
fn log_in(
    harness: &mut Harness,
    connection: u8,
    login: Option<LoginMechanism>,
    capabilities: &str,
) -> TestResult<Arc<FrameSink>> {
    let number = connection.into();
    let sink = harness.open(number, true)?;
    harness.line(number, &format!("CAP REQ :{capabilities}"))?;
    let generation = ConnectionGeneration::new(number);
    let state = harness.router.connections.get_mut(&generation);
    state.ok_or("no connection")?.login = login.map(Login::AtCoordinator);
    Ok(sink)
}

/// The coordinator gives the client a session.
fn register(harness: &mut Harness, connection: u8) -> TestResult {
    let number = connection.into();
    let nickname = format!("client-{connection}");
    harness.line(number, &format!("NICK {nickname}"))?;
    harness.line(number, "USER client 0 * :Real")?;
    let event_generation = harness.commit(number, "CAP END")?;
    let is_logged_in = harness.state(number)?.login.is_some();
    let session = SessionRecord {
        account: is_logged_in.then_some((account_id(connection), Generation::new(1))),
        ..harness.guest(connection, &nickname)?
    };
    harness.session_opened(number, event_generation, session)?;
    assert!(!harness.sink_gone(number)?);
    Ok(())
}

/// The same check as on a relay that has the accounts.
#[tokio::test]
async fn only_a_device_may_send_large_requests() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let logins = [
        (None, MAX_GUEST_REQUEST_BYTES),
        (Some(LoginMechanism::Password), MAX_GUEST_REQUEST_BYTES),
        (Some(LoginMechanism::Create), MAX_GUEST_REQUEST_BYTES),
        (Some(LoginMechanism::Device), MAX_OBJECT_BYTES),
    ];
    for (connection, (login, limit)) in (1..).zip(logins) {
        let sink = log_in(&mut harness, connection, login, CAPABILITY)?;
        assert_eq!(sink.objects().limit, 0);
        register(&mut harness, connection)?;
        assert_eq!(sink.objects().limit, limit, "{login:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_request_that_does_not_reach_the_coordinator_is_answered_at_once() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let device = Some(LoginMechanism::Device);
    let sink = log_in(&mut harness, 1, device, CAPABILITY)?;
    let ask = |harness: &mut Harness, number, has_memory: bool| -> TestResult {
        let object = has_memory.then(|| ServiceObject::new(*b"request", None));
        let context = harness.fixture.context_mut()?;
        let ClientRequest { generation, number } = request(1, number);
        let request = ServiceRequest {
            generation,
            number,
            object,
        };
        harness.router.requested(context, request);
        Ok(())
    };
    ask(&mut harness, 1, true)?;
    assert_eq!(sink.objects().answers, [], "it has no session yet");

    register(&mut harness, 1)?;
    ask(&mut harness, 1, true)?;
    ask(&mut harness, 2, false)?;
    let answers = [
        (1, Failure::Unavailable.encode()?.into()),
        (2, BUSY.encode()?.into()),
    ];
    assert_eq!(sink.objects().answers, answers);
    Ok(())
}

#[tokio::test]
async fn an_answer_of_the_coordinator_goes_to_the_client_that_asked() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let device = Some(LoginMechanism::Device);
    let first = log_in(&mut harness, 1, device, CAPABILITY)?;
    let second = log_in(&mut harness, 2, device, CAPABILITY)?;
    for connection in [1, 2] {
        register(&mut harness, connection)?;
    }
    // The connection with number 9 has ended.
    for request in [request(2, 7), request(9, 1)] {
        let answer = ServiceObject::new(*b"answer", None);
        let answered = EdgeCompletion::ServiceAnswered { request, answer };
        harness.complete(answered)?;
    }
    assert_eq!(first.objects().answers, []);
    let answers = [(7, Arc::from(*b"answer"))];
    assert_eq!(second.objects().answers, answers);
    Ok(())
}

#[tokio::test]
async fn a_notice_goes_to_the_sessions_that_it_names_or_to_all_devices() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let device = Some(LoginMechanism::Device);
    let named = log_in(&mut harness, 1, device, CAPABILITY)?;
    let other = log_in(&mut harness, 2, device, CAPABILITY)?;
    let without_capability = log_in(&mut harness, 3, device, "batch")?;
    let guest = log_in(&mut harness, 4, None, CAPABILITY)?;
    let not_registered = log_in(&mut harness, 5, device, CAPABILITY)?;
    for connection in 1..=4 {
        register(&mut harness, connection)?;
    }
    let notice: Arc<[u8]> = Notice::Changed.encode()?.into();
    let mut tell = |users: Vec<UserId>| {
        let notice = Arc::clone(&notice);
        harness.complete(EdgeCompletion::ServiceNotice { users, notice })
    };
    let sinks = [&named, &other, &without_capability, &guest, &not_registered];
    let heard = || sinks.map(|sink| sink.objects().notices.len());

    // The session with number 9 has ended.
    tell(vec![user(1), user(3), user(9)])?;
    assert_eq!(heard(), [1, 0, 0, 0, 0]);
    tell(Vec::new())?;
    assert_eq!(heard(), [2, 1, 0, 0, 0]);
    assert_eq!(other.objects().notices, [notice]);
    Ok(())
}
