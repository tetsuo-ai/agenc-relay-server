//! What the state owner cannot do for an operator it refuses with the exact failure, and nothing
//! of it is left behind.
#![forbid(unsafe_code)]

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditCheckpointTbs, AdminAuditPhase, RelayIdentity,
};
use agenc_relay_client_wire::CapabilityState;
use agenc_relay_domain::{CanonicalCommand, ChannelCommand};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{ServerId, SessionId, UserId, UtcSecond};

use super::support::{account_plan, change, join, observe};
use super::*;
use crate::state_core::admin::{
    AdminCoreFailure, AdminCoreRequest, AdminCoreResult, AdminMutation,
};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::CloseReason;
use crate::state_core::{CorruptionCause, StateCore};
use crate::test_support::audit::{audit_event, audit_key};
use crate::test_support::{bind_live_session, seed_account, seed_session};

/// The last line for a client whose session an operator ends.
const REMOVED: &str = ":server.example ERROR :removed by operator";

/// Steps one request and returns the core exit with the operator's answer.
fn ask(
    state: &mut StateCore,
    build: impl FnOnce(oneshot::Sender<AdminCoreResult>) -> TestResult<AdminCoreRequest>,
) -> TestResult<(Option<StateCoreExit>, Option<AdminCoreResult>)> {
    let (reply, mut response) = oneshot::channel();
    let exit = state.step_admin_request(build(reply)?, 0);
    Ok((exit, response.try_recv().ok()))
}

fn audit(reply: oneshot::Sender<AdminCoreResult>) -> TestResult<AdminCoreRequest> {
    Ok(AdminCoreRequest::CommitAudit {
        event: Box::new(audit_event(AdminAuditPhase::Observed, "MOTD")?),
        reply,
    })
}

fn retention(reply: oneshot::Sender<AdminCoreResult>) -> TestResult<AdminCoreRequest> {
    let audit_key = audit_key();
    let checkpoint = AdminAuditCheckpoint::sign(
        AdminAuditCheckpointTbs {
            relay: RelayIdentity {
                network_id: agenc_relay_types::NetworkId::from_bytes([1; 32]),
                server_id: ServerId::from_bytes([2; 16]),
            },
            audit_key_fingerprint: audit_key.public_key().fingerprint(),
            checkpoint_sequence: 0,
            created_at: 60,
            deleted_first_sequence: 0,
            deleted_last_sequence: 0,
            deleted_count: 1,
            deleted_last_event_hash: [7; 32],
            next_retained_sequence: 1,
            previous_checkpoint_hash: [0; 32],
        },
        &audit_key,
    )?;
    Ok(AdminCoreRequest::CommitRetention {
        checkpoint: Box::new(checkpoint),
        reply,
    })
}

fn is_projection_failure(exit: Option<StateCoreExit>) -> bool {
    matches!(
        exit,
        Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed))
    )
}

#[test]
fn kill_is_refused_while_quiescing() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let user = seed_session(fixture.context_mut()?, 5, "quill", None)?.user_id;
    let state = fixture.state_mut()?;
    state.context.quiescing = true;
    let (exit, answer) = ask(state, |reply| {
        Ok(AdminCoreRequest::Kill {
            user_id: user,
            reply,
        })
    })?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Quiescing)));
    Ok(())
}

#[test]
fn kill_of_a_session_without_a_live_connection_is_an_invalid_target() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let user = seed_session(fixture.context_mut()?, 5, "quill", None)?.user_id;
    let state = fixture.state_mut()?;
    assert_eq!(state.admin_kill(user), Err(AdminCoreFailure::InvalidTarget));
    assert_eq!(state.context.domain().session_count(), 1);
    Ok(())
}

#[test]
fn kill_closes_the_bound_connection_once_and_then_finds_no_target() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let identity = seed_session(fixture.context_mut()?, 5, "quill", None)?;
    let sink = bind_live_session(
        fixture.context_mut()?,
        1,
        identity,
        CapabilityState::default(),
        true,
    )?;
    let state = fixture.state_mut()?;
    let generation = ConnectionGeneration::new(1);
    assert_eq!(state.admin_kill(identity.user_id), Ok(()));
    assert_eq!(sink.closed(), Some(CloseReason::EndedByOperator));
    assert_eq!(sink.lines(), [REMOVED]);
    assert!(
        state
            .context
            .sessions()
            .sink_for_generation(generation)
            .is_none(),
        "a killed connection receives no later output"
    );
    assert_eq!(
        state.admin_kill(identity.user_id),
        Err(AdminCoreFailure::InvalidTarget)
    );
    Ok(())
}

/// The state of an edge has no sessions. It knows those of its clients from the coordinator.
#[test]
fn kill_closes_a_client_of_an_edge() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let client = DomainTestIdentity {
        session_id: SessionId::from_bytes([1; 16]),
        user_id: UserId::from_bytes([2; 16]),
        account_id: None,
    };
    let context = fixture.context_mut()?;
    let sink = bind_live_session(context, 1, client, CapabilityState::default(), true)?;
    let state = fixture.state_mut()?;
    assert_eq!(state.context.domain().session_count(), 0);
    assert_eq!(state.admin_kill(client.user_id), Ok(()));
    assert_eq!(sink.closed(), Some(CloseReason::EndedByOperator));
    assert_eq!(sink.lines(), [REMOVED]);
    Ok(())
}

#[test]
fn a_suspension_closes_every_connection_of_the_account_and_no_other() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let mut connect = |number: u8, nickname, account| {
        let client = seed_session(context, number, nickname, account)?;
        let capabilities = CapabilityState::default();
        bind_live_session(context, u64::from(number), client, capabilities, true)
    };
    let suspended = [
        connect(1, "quill", Some(account))?,
        connect(2, "quinn", Some(account))?,
    ];
    let bystander = connect(3, "guest", None)?;
    fixture
        .state_mut()?
        .apply_admin_mutation(AdminMutation::SuspendAccount {
            account_id: account.0,
            expires_at: UtcSecond::from_unix_seconds(1_900_000_000),
        })?;
    for sink in suspended {
        assert_eq!(sink.closed(), Some(CloseReason::EndedByOperator));
        assert_eq!(sink.lines(), [REMOVED]);
    }
    assert_eq!(bystander.closed(), None);
    Ok(())
}

#[test]
fn peer_quarantine_is_refused_while_quiescing_and_unknown_without_a_federation_role() -> TestResult
{
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let server = ServerId::from_bytes([4; 16]);
    for (quiescing, failure) in [
        (false, AdminCoreFailure::InvalidTarget),
        (true, AdminCoreFailure::Quiescing),
    ] {
        state.context.quiescing = quiescing;
        for is_locked_out in [true, false] {
            let (exit, answer) = ask(state, |reply| {
                Ok(AdminCoreRequest::PeerQuarantine {
                    server,
                    is_locked_out,
                    reply,
                })
            })?;
            assert!(exit.is_none());
            assert_eq!(answer, Some(Err(failure)));
        }
    }
    Ok(())
}

#[test]
fn an_account_can_be_suspended_until_later_and_restored_after_that() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (account_id, _) = seed_account(fixture.context_mut()?, 31, 1)?;
    let state = fixture.state_mut()?;
    let now = state.context.utc_now()?;
    let suspend = |account_id, seconds| AdminMutation::SuspendAccount {
        account_id,
        expires_at: UtcSecond::from_unix_seconds(now.get() + seconds),
    };
    let refused = Err(AdminCoreFailure::InvalidTarget);
    let restore = AdminMutation::RestoreAccount(account_id);
    let nobody = agenc_relay_testkit::account_id(200);
    for (mutation, expected) in [
        (suspend(account_id, 0), refused),
        (suspend(account_id, 1), Ok(())),
        (suspend(nobody, 1), refused),
        (restore, refused),
    ] {
        assert_eq!(state.validate_admin_mutation(mutation), expected);
    }
    state.apply_admin_mutation(suspend(account_id, 1))?;
    assert_eq!(state.validate_admin_mutation(restore), Ok(()));
    Ok(())
}

#[test]
fn a_relay_that_stops_takes_no_change_any_more() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (account_id, _) = seed_account(fixture.context_mut()?, 31, 1)?;
    let command = format!("ACCOUNT SUSPEND {} 60 :spam", account_id.to_text());
    let state = fixture.state_mut()?;
    state.context.quiescing = true;
    let (exit, answer) = ask(state, |reply| {
        let event = audit_event(AdminAuditPhase::CommittedMutation, &command)?;
        Ok(AdminCoreRequest::CommitMutation {
            event: Box::new(event),
            reply,
        })
    })?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Quiescing)));
    Ok(())
}

#[test]
fn an_event_that_stands_for_no_mutation_changes_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let (account_id, _) = seed_account(fixture.context_mut()?, 31, 1)?;
    let state = fixture.state_mut()?;
    let suspend = format!("ACCOUNT SUSPEND {} 3600 :test", account_id.to_text());
    for (phase, command) in [
        (AdminAuditPhase::CommittedMutation, "MOTD"),
        (AdminAuditPhase::CommittedMutation, "no command at all"),
        (AdminAuditPhase::Intent, suspend.as_str()),
    ] {
        let (exit, answer) = ask(state, |reply| {
            Ok(AdminCoreRequest::CommitMutation {
                event: Box::new(audit_event(phase, command)?),
                reply,
            })
        })?;
        assert!(exit.is_none());
        assert_eq!(answer, Some(Err(AdminCoreFailure::InvalidTarget)));
        assert!(state.context.admin_commit.is_none());
    }
    Ok(())
}

#[test]
fn an_audit_commit_is_refused_while_quiescing_and_busy_behind_a_staged_batch() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let plan = account_plan(&state.context, 7)?;
    state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None)
        .map_err(|refused| format!("{refused:?}"))?;
    let (exit, answer) = ask(state, audit)?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Busy)));
    let (exit, answer) = ask(state, retention)?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Busy)));

    state.context.quiescing = true;
    let (exit, answer) = ask(state, audit)?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Quiescing)));
    assert!(state.context.admin_commit.is_none());
    Ok(())
}

#[test]
fn an_audit_commit_is_busy_while_an_earlier_admin_commit_is_in_flight() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let (exit, answer) = ask(state, audit)?;
    assert!(exit.is_none());
    assert_eq!(answer, None, "the first commit waits for its receipt");
    let first = state
        .context
        .admin_commit
        .as_ref()
        .map(|pending| pending.transaction_id);
    let (exit, answer) = ask(state, audit)?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Busy)));
    let (exit, answer) = ask(state, retention)?;
    assert!(exit.is_none());
    assert_eq!(answer, Some(Err(AdminCoreFailure::Busy)));
    assert_eq!(
        state
            .context
            .admin_commit
            .as_ref()
            .map(|pending| pending.transaction_id),
        first
    );
    Ok(())
}

#[test]
fn admin_commits_without_transaction_entropy_end_the_core_before_submission() -> TestResult {
    for build in [audit, retention] {
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let state = fixture.state_mut()?;
        let (exit, answer) = ask(state, build)?;
        assert!(is_projection_failure(exit));
        assert_eq!(answer, None);
        assert!(state.context.admin_commit.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_retention_checkpoint_over_events_storage_never_held_is_refused() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![9; 4096])?;
    let state = fixture.state_mut()?;
    let observed = observe(state);
    let (exit, answer) = ask(state, retention)?;
    assert!(exit.is_none(), "{exit:?}");
    assert_eq!(answer, Some(Err(AdminCoreFailure::StorageUnavailable)));
    assert!(state.context.admin_commit.is_none());
    drop(fixture);
    let errors = observed.logged("storage_refused", "error").await;
    assert_eq!(errors, ["storage_damaged"]);
    Ok(())
}

/// A channel that ends with its last member cannot stay closed.
#[tokio::test]
async fn only_a_registered_channel_can_be_closed() -> TestResult {
    let (exit, (_open, refused)) = run_core_with(
        true,
        |fixture| {
            let context = fixture.context_mut()?;
            let member = seed_session(context, 1, "Warden", None)?;
            let channel = join(context, member, "#brief")?;
            Ok((fixture.install_admin_port()?, channel))
        },
        |inbox, lifecycle, _token, (port, channel)| async move {
            let command = format!("CHANNEL QUARANTINE {} :spam", channel.to_base64url());
            let event = audit_event(AdminAuditPhase::CommittedMutation, &command)?;
            let refused = port.commit_mutation(event).await;
            let _stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, refused))
        },
    )
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert_eq!(refused, Err(AdminCoreFailure::InvalidTarget));
    Ok(())
}

#[test]
fn a_channel_already_quarantined_is_an_invalid_quarantine_target() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    let channel_id = join(context, owner, "#quarantine")?;
    change(context, owner, &|| {
        Ok(CanonicalCommand::channel(ChannelCommand::Register(
            channel_id,
        )))
    })?;
    let state = fixture.state_mut()?;
    let quarantine = |state: &StateCore| {
        state.validate_admin_mutation(AdminMutation::QuarantineChannel(channel_id))
    };
    assert_eq!(quarantine(state), Ok(()));
    state.context.domain.admin_quarantine_channel(channel_id)?;
    assert_eq!(quarantine(state), Err(AdminCoreFailure::InvalidTarget));
    Ok(())
}
