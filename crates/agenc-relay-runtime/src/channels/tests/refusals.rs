//! Refusals of the executor, and what it does with timers, closed connections and finished work
//! that belong to no command.

use agenc_relay_client_wire::{ChannelControlCommand, PostRegistrationCommandKind};

use super::support::{decision, keys, locked_channel, parsed};
use super::*;
use crate::bridge::crypto::ChannelKeyVerdict;
use crate::test_support::{StateCoreFixture, TestResult, bind_live_session, bound, seed_session};

fn executor() -> RegisteredCommandExecutor {
    let ChannelKeys { verifier, dummy } = keys();
    RegisteredCommandExecutor::new(verifier, dummy)
}

fn guest(context: &mut StateCoreContext) -> TestResult<BoundSession> {
    Ok(bound(seed_session(context, 35, "Guest", None)?))
}

fn deadline(
    context: &mut StateCoreContext,
    kind: TimerKind,
    id: TimedId,
) -> Result<TimerEntry, RuntimeError> {
    let deadline = context.now();
    let generation = context.timers_mut().schedule(deadline, kind, id)?;
    Ok(TimerEntry {
        deadline,
        kind,
        id,
        generation,
    })
}

#[tokio::test]
async fn a_timer_owned_elsewhere_is_not_claimed() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    let connection = TimedId::Connection(ConnectionGeneration::new(5));
    let other_owner = deadline(context, TimerKind::CommandDeadline, connection)?;
    assert!(matches!(
        executor.timer_fired(context, other_owner),
        Ok(false)
    ));
    let other_kind = deadline(context, TimerKind::Ping, TimedId::Sequence(5))?;
    assert!(matches!(
        executor.timer_fired(context, other_kind),
        Ok(false)
    ));
    Ok(())
}

#[tokio::test]
async fn a_command_deadline_without_a_continuation_is_consumed() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    let unknown = deadline(context, TimerKind::CommandDeadline, TimedId::Sequence(77))?;
    assert!(matches!(executor.timer_fired(context, unknown), Ok(true)));

    executor.by_sequence.insert(78, CryptoJobId::new(9));
    let orphaned = deadline(context, TimerKind::CommandDeadline, TimedId::Sequence(78))?;
    assert!(matches!(executor.timer_fired(context, orphaned), Ok(true)));
    assert!(executor.pending.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_completion_for_an_unowned_job_is_ignored() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    let message = CryptoCompletionMessage {
        job_id: CryptoJobId::new(404),
        output: Ok(CryptoJobOutput::ChannelKey(ChannelKeyVerdict::for_test(
            true,
        ))),
    };
    assert!(executor.crypto_completed(context, message).is_ok());
    assert!(executor.reload_ready());
    Ok(())
}

#[tokio::test]
async fn closing_a_connection_without_a_continuation_cancels_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    executor.connection_closed(context, ConnectionGeneration::new(6));
    assert!(executor.reload_ready());

    let generation = ConnectionGeneration::new(7);
    executor
        .by_connection
        .insert(generation, CryptoJobId::new(9));
    executor.connection_closed(context, generation);
    assert!(executor.pending.is_empty());
    assert!(executor.by_sequence.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_refusal_with_no_reply_path_is_an_internal_error() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let actor = guest(context)?;
    assert_eq!(
        render_durable_stage_refusal(context, actor, None, StageRefused::Busy).err(),
        Some(RuntimeError::LimitExceeded)
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_command_is_answered_busy_unless_it_is_a_notice() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let identity = seed_session(context, 35, "Guest", None)?;
    let actor = bound(identity);
    let capabilities = CapabilityState::default();
    let sink = bind_live_session(context, 8, identity, CapabilityState::default(), true)?;
    let cases = [
        ("PRIVMSG Owner :hello", 1_usize),
        ("NOTICE Owner :hello", 0),
    ];
    for (line, answered) in cases {
        let message = parsed(line)?;
        let reply = ClientReply {
            generation: ConnectionGeneration::new(8),
            capabilities: &capabilities,
            request: TypedCommand {
                kind: RegisteredCommandKind::Public(PostRegistrationCommandKind::Privmsg),
                message: &message,
            },
        };
        let before = sink.lines().len();
        let staged = render_durable_stage_refusal(context, actor, Some(reply), StageRefused::Busy)?;
        assert_eq!(staged, ResultClass::Busy);
        assert_eq!(sink.lines().len() - before, answered, "{line}");
    }
    Ok(())
}

#[tokio::test]
async fn a_rejected_plan_without_a_reply_path_is_still_classified() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let owner = locked_channel(context)?;
    let stranger = guest(context)?;
    let rejected = decision(context, stranger, "JOIN #locked")?;
    assert!(matches!(rejected, PlanDecision::Rejected(_)));
    assert_eq!(
        complete_nonmutation(context, stranger, None, rejected)?,
        ResultClass::Rejected
    );
    let mutation = decision(context, owner, "MODE #locked +s")?;
    assert_eq!(
        complete_nonmutation(context, owner, None, mutation).err(),
        Some(RuntimeError::InvalidValue)
    );
    Ok(())
}

#[tokio::test]
async fn a_command_that_means_nothing_is_refused_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let identity = seed_session(context, 35, "Guest", None)?;
    let capabilities = CapabilityState::default();
    let sink = bind_live_session(context, 10, identity, CapabilityState::default(), true)?;
    let message = parsed("CHANCTL REGISTER #locked")?;
    let reply = ClientReply {
        generation: ConnectionGeneration::new(10),
        capabilities: &capabilities,
        request: TypedCommand {
            kind: RegisteredCommandKind::Public(PostRegistrationCommandKind::ChannelControl(
                ChannelControlCommand::Register,
            )),
            message: &message,
        },
    };
    let converted = convert_registered_command(context, bound(identity), reply)?;
    assert!(matches!(
        converted,
        ConvertedCommand::Rejected(ResultClass::Rejected)
    ));
    assert_eq!(sink.lines().len(), 1);
    Ok(())
}
