//! What the state core tells the router apart from the lines of clients.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::LoginAnswer;
use agenc_relay_crypto::CryptoWorkerError;
use agenc_relay_domain::SessionSeed;
use agenc_relay_storage::StorageError;
use agenc_relay_types::{AccountId, Generation, RecoveryEpoch, ServerIncarnation};

use super::support::{Harness, NODE, Options, Role, TestResult, saw};
use super::*;
use crate::bridge::{
    CryptoCompletionMessage, CryptoJobId, StorageReadCompletionMessage, StorageReadId,
};
use crate::federation::link::link_queue;
use crate::federation::{FederationInbound, LinkEvent, LinkId, LinkSession};
use crate::test_support::{golden_snapshot, remote_session_seed};

const ALL_ROLES: [Role; 4] = [Role::Plain, Role::Hosted, Role::Edge, Role::Coordinator];
const PEER: ServerId = ServerId::from_bytes([90; 16]);

#[tokio::test]
async fn connections_that_the_router_does_not_know_change_nothing() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let context = harness.fixture.context_mut()?;
    let unknown = ConnectionGeneration::new(8);
    harness.router.connection_opened(context, unknown);
    assert!(harness.router.connections.is_empty());
    assert_eq!(context.timers_mut().next_deadline(), None);

    let sink = harness.open(1, true)?;
    harness.close(8)?;
    assert_eq!(harness.router.connections.len(), 1);
    assert!(harness.router.ended.is_empty());
    let context = harness.fixture.context_mut()?;
    let answer = LoginAnswer::Accepted(Vec::new());
    let router = &mut harness.router;
    router.login_answered(context, unknown, 1, answer, None);
    assert_eq!(router.connections.len(), 1);
    assert!(sink.lines().is_empty());
    Ok(())
}

/// The client has not asked, or has given up.
#[tokio::test]
async fn an_answer_that_the_client_does_not_wait_for_logs_nobody_in() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let sink = harness.open(1, true)?;
    let context = harness.fixture.context_mut()?;
    let generation = ConnectionGeneration::new(1);
    let answer = LoginAnswer::Accepted(Vec::new());
    let router = &mut harness.router;
    router.login_answered(context, generation, 1, answer, None);
    assert!(sink.lines().is_empty());
    assert!(harness.state(1)?.login.is_none());
    assert!(!harness.sink_gone(1)?);
    Ok(())
}

#[tokio::test]
async fn a_node_without_a_network_has_no_links() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let context = harness.fixture.context_mut()?;
    let closed = FederationInbound {
        link: LinkId::new(1),
        peer: PEER,
        event: LinkEvent::Closed,
        charge: None,
    };
    harness.router.federation_inbound(context, closed);
    assert!(harness.router.federation_stats().is_none());
    let (reply, mut answer) = oneshot::channel();
    harness.router.set_quarantine(context, PEER, true, reply);
    assert_eq!(answer.try_recv()?, Err(AdminCoreFailure::InvalidTarget));
    assert!(harness.router.peer_links().is_empty());
    Ok(())
}

#[tokio::test]
async fn the_figures_show_what_waits_for_a_link() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    assert_eq!(harness.router.link_queue_bytes(), [0, 0]);
    let (handle, _queue) = link_queue(1 << 20);
    let link = LinkId::new(1);
    let session = LinkSession {
        link,
        peer: PEER,
        peer_incarnation: ServerIncarnation::from_bytes([1; 16]),
        peer_recovery_epoch: RecoveryEpoch::from_bytes([2; 16]),
    };
    let established = FederationInbound {
        link,
        peer: PEER,
        event: LinkEvent::Established {
            session,
            handle: handle.clone(),
        },
        charge: None,
    };
    let context = harness.fixture.context_mut()?;
    harness.router.federation_inbound(context, established);
    // Nobody writes what the edge says first.
    let waiting = handle.queued_bytes();
    assert!(waiting > 0);
    assert_eq!(harness.router.link_queue_bytes(), [waiting, 1 << 20]);
    Ok(())
}

#[tokio::test]
async fn only_an_edge_answers_from_a_copy() -> TestResult {
    for role in ALL_ROLES {
        let harness = Harness::new(role)?;
        let has_copy = harness.router.edge_replica().is_some();
        assert_eq!(has_copy, role == Role::Edge);
    }
    Ok(())
}

#[tokio::test]
async fn a_changed_configuration_applies_to_the_next_client() -> TestResult {
    for role in [Role::Plain, Role::Hosted] {
        let mut harness = Harness::with(Options {
            allow_guests: false,
            ..Options::role(role)
        })?;
        let snapshot = golden_snapshot("Renamed", None)?;
        let context = harness.fixture.context_mut()?;
        harness.router.config_reloaded(context, &snapshot);
        let sink = harness.register(1, "guest").await?;
        assert!(saw(&sink, " 001 guest "), "{:?}", sink.lines());
        assert!(saw(&sink, " NETWORK=Renamed "), "{:?}", sink.lines());
    }
    Ok(())
}

#[tokio::test]
async fn a_stop_waits_for_a_registration_that_is_being_stored() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let _sink = harness.open(1, true)?;
    assert!(harness.router.is_settled());
    harness.line(1, "NICK pending")?;
    harness.line(1, "USER pending 0 * :Pending")?;
    assert!(!harness.router.is_settled());
    harness.settle().await?;
    assert!(harness.router.is_settled());
    Ok(())
}

/// Nothing would come of the key, and many of them can take longer than a stop may.
#[tokio::test]
async fn a_stop_does_not_wait_for_a_channel_key() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let sink = harness.register(1, "owner").await?;
    harness.line(1, "JOIN #locked")?;
    harness.settle().await?;
    harness.line(1, "MODE #locked +k secretkey")?;
    assert!(!harness.router.is_settled());
    let before = sink.lines().len();
    let context = harness.fixture.context_mut()?;
    harness.router.give_up_changes(context);
    assert!(harness.router.is_settled());
    let lines = sink.lines();
    let [refusal] = lines.get(before..).ok_or("lines are gone")? else {
        return Err(format!("{lines:?}").into());
    };
    assert!(refusal.contains(" 263 owner MODE "), "{refusal}");
    Ok(())
}

#[tokio::test]
async fn an_idle_node_stores_nothing() -> TestResult {
    for role in ALL_ROLES {
        let mut harness = Harness::new(role)?;
        let context = harness.fixture.context_mut()?;
        for event in [MaintenanceEvent::Minute, MaintenanceEvent::Hour] {
            harness.router.maintenance(context, event);
        }
        harness.router.batch_settled(context);
        assert!(!context.is_storing());
        assert!(harness.router.is_settled());
    }
    Ok(())
}

/// Stores a session that this account has on an edge.
async fn store_session_on_an_edge(
    harness: &mut Harness,
    edge: u8,
    (account, generation): (AccountId, Generation),
) -> TestResult<UserId> {
    let context = harness.fixture.context_mut()?;
    let nickname = format!("user{edge}");
    let guest = remote_session_seed(context, ServerId::from_bytes([edge; 16]), &nickname)?;
    let session = SessionSeed {
        account_id: Some(account),
        account_session_generation: generation,
        ..guest
    };
    let user = session.user_id;
    let plan = context.domain().plan_session_opened(session)?;
    harness.fixture.store_plan(plan).await?;
    Ok(user)
}

/// The last run has stored the suspension, but has not come to the sessions.
#[tokio::test]
async fn a_start_ends_the_sessions_that_a_suspended_account_has_on_edges() -> TestResult {
    let mut harness = Harness::new(Role::Coordinator)?;
    let suspended = harness.fixture.store_account(31).await?;
    let another = harness.fixture.store_account(32).await?;
    let first = store_session_on_an_edge(&mut harness, 41, suspended).await?;
    let second = store_session_on_an_edge(&mut harness, 42, suspended).await?;
    let stays = store_session_on_an_edge(&mut harness, 43, another).await?;
    let context = harness.fixture.context_mut()?;
    context.suspend_account_for_test(suspended.0, 60)?;
    harness.router.startup(context);
    while harness.fixture.context_mut()?.is_storing() {
        harness.settle().await?;
    }
    let domain = harness.fixture.context_mut()?.domain();
    assert!(domain.session(first).is_none());
    assert!(domain.session(second).is_none());
    assert!(domain.session(stays).is_some());
    Ok(())
}

/// Fires timers as if they had just become due.
fn fire(harness: &mut Harness, timers: &[(TimerKind, TimedId)]) -> TestResult {
    let context = harness.fixture.context_mut()?;
    let now = context.now();
    for (kind, id) in timers {
        context.timers_mut().schedule(now, *kind, *id)?;
    }
    assert_eq!(harness.fire_timers_at(now.get())?, timers.len());
    Ok(())
}

#[tokio::test]
async fn a_timer_that_nobody_waits_for_does_nothing() -> TestResult {
    let connection = TimedId::Connection(ConnectionGeneration::new(1));
    let unknown = TimedId::Connection(ConnectionGeneration::new(7));
    for role in ALL_ROLES {
        let mut harness = Harness::new(role)?;
        let sink = harness.open(1, true)?;
        let mut timers = vec![
            (TimerKind::SecretChannelFloor, TimedId::Global),
            (TimerKind::SecretChannelFloor, connection),
            (TimerKind::Ping, connection),
            (TimerKind::Pong, connection),
            (TimerKind::Pong, unknown),
        ];
        if role == Role::Coordinator {
            timers.push((TimerKind::FederationGrace, TimedId::Peer(PEER)));
        }
        fire(&mut harness, &timers)?;
        assert!(sink.lines().is_empty());
        assert!(!harness.sink_gone(1)?);
        let deadline = harness.state(1)?.deadline;
        assert!(matches!(deadline, DeadlineState::Registration));
        assert!(!harness.fixture.context_mut()?.is_storing());
    }
    Ok(())
}

#[tokio::test]
async fn work_that_nobody_waits_for_is_dropped() -> TestResult {
    for role in ALL_ROLES {
        let mut harness = Harness::new(role)?;
        let sink = harness.open(1, true)?;
        let context = harness.fixture.context_mut()?;
        let job = CryptoCompletionMessage {
            job_id: CryptoJobId::new(9_999),
            output: Err(CryptoWorkerError::QueueFull),
        };
        harness.router.crypto_completed(context, job);
        let read = StorageReadCompletionMessage {
            read_id: StorageReadId::new(9_999),
            result: Err(StorageError::Unavailable),
        };
        harness.router.storage_read_completed(context, read);
        assert!(sink.lines().is_empty());
        assert!(!harness.sink_gone(1)?);
    }
    Ok(())
}

/// Tells the router that storage has refused the staged batch.
fn reject(harness: &mut Harness, origin: Option<StagedOrigin>) -> TestResult {
    let context = harness.fixture.context_mut()?;
    context.discard_pending_for_test();
    let error = StorageError::Unavailable;
    harness.router.batch_rejected(context, origin, error);
    Ok(())
}

#[tokio::test]
async fn no_client_hears_of_a_refused_batch_that_none_has_caused() -> TestResult {
    for role in ALL_ROLES {
        let mut harness = Harness::new(role)?;
        let sink = harness.open(1, true)?;
        reject(&mut harness, None)?;
        assert!(sink.lines().is_empty());
        assert!(!harness.sink_gone(1)?);
    }
    Ok(())
}

/// Has the session of connection 1 stored and returns it before that is done.
fn stage_registration(harness: &mut Harness) -> TestResult<BoundSession> {
    harness.line(1, "NICK unlucky")?;
    harness.line(1, "USER unlucky 0 * :Real")?;
    let pending = harness.router.pending_registrations.values().next();
    Ok(pending.ok_or("the session is not staged")?.bound)
}

#[tokio::test]
async fn a_client_whose_session_cannot_be_stored_is_turned_away() -> TestResult {
    let generation = ConnectionGeneration::new(1);
    for is_bound in [true, false] {
        let mut harness = Harness::new(Role::Plain)?;
        let sink = harness.open(1, true)?;
        let bound = stage_registration(&mut harness)?;
        if !is_bound {
            let sessions = harness.fixture.context_mut()?.sessions_mut();
            sessions.unbind_session(generation, bound)?;
        }
        reject(&mut harness, Some(StagedOrigin::silent(generation)))?;
        let told = [
            ":server.example 263 unlucky USER :Server is busy",
            ":server.example ERROR :Registration rejected",
        ];
        assert_eq!(sink.lines(), told);
        assert!(harness.sink_gone(1)?);
        assert!(harness.router.pending_registrations.is_empty());
        assert!(harness.router.leases.is_empty());
        let context = harness.fixture.context_mut()?;
        assert!(context.domain().session(bound.user_id).is_none());
        let connection = context.sessions().connection(generation);
        assert!(connection.is_some_and(|connection| connection.session().is_none()));
    }
    Ok(())
}

#[tokio::test]
async fn a_client_that_is_gone_hears_nothing_of_its_refused_session() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.open(1, true)?;
    stage_registration(&mut harness)?;
    harness.close(1)?;
    let origin = StagedOrigin::silent(ConnectionGeneration::new(1));
    reject(&mut harness, Some(origin))?;
    assert!(sink.lines().is_empty());
    assert!(harness.router.pending_registrations.is_empty());
    assert!(harness.router.connections.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_client_reads_the_refusal_that_was_kept_for_its_command() -> TestResult {
    for is_there in [true, false] {
        let mut harness = Harness::new(Role::Hosted)?;
        let sink = harness.open(1, true)?;
        if !is_there {
            harness.drop_transport(1)?;
        }
        let middle = ["JOIN", "TEMPORARILY_UNAVAILABLE"];
        let refusal = WireMessage::new(NODE, "FAIL", &middle, Some("Try again"))?;
        let generation = ConnectionGeneration::new(1);
        let origin = StagedOrigin::with_rejection_frames(generation, vec![refusal]);
        reject(&mut harness, Some(origin))?;
        assert_eq!(saw(&sink, " FAIL JOIN TEMPORARILY_UNAVAILABLE :"), is_there);
        assert_eq!(harness.sink_gone(1)?, !is_there);
    }
    Ok(())
}
