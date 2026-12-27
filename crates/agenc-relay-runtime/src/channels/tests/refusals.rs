//! Refusals of the executor, and what it does with timers, closed connections and finished work
//! that belong to no command.

use agenc_relay_client_wire::{ChannelControlCommand, PostRegistrationCommandKind};

use super::support::{decision, keys, locked_channel, parsed, typed};
use super::*;
use crate::bridge::crypto::ChannelKeyVerdict;
use crate::test_support::{StateCoreFixture, TestResult, bind_live_session, bound, seed_session};

fn executor() -> RegisteredCommandExecutor {
    let ChannelKeys { verifier, dummy } = keys();
    RegisteredCommandExecutor::new(verifier, dummy)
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
async fn a_timer_of_another_part_is_left_alone() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    let connection = TimedId::Connection(ConnectionGeneration::new(5));
    let of_connection = deadline(context, TimerKind::CommandDeadline, connection)?;
    assert!(matches!(
        executor.timer_fired(context, of_connection),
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
async fn the_time_of_a_command_that_no_longer_waits_does_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    let unknown = deadline(context, TimerKind::CommandDeadline, TimedId::Sequence(77))?;
    assert!(matches!(executor.timer_fired(context, unknown), Ok(true)));

    executor.by_sequence.insert(78, CryptoJobId::new(9));
    let without_command = deadline(context, TimerKind::CommandDeadline, TimedId::Sequence(78))?;
    assert!(matches!(
        executor.timer_fired(context, without_command),
        Ok(true)
    ));
    assert!(executor.pending.is_empty());
    Ok(())
}

#[tokio::test]
async fn work_on_a_key_that_nobody_waits_for_does_nothing() -> TestResult {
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
    assert!(executor.is_settled());
    Ok(())
}

#[tokio::test]
async fn a_client_can_leave_while_it_waits_for_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let mut executor = executor();
    executor.connection_closed(context, ConnectionGeneration::new(6));
    assert!(executor.is_settled());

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
async fn a_refused_command_is_answered_unless_it_is_a_notice() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let identity = seed_session(context, 35, "Guest", None)?;
    let actor = bound(identity);
    let sink = bind_live_session(context, 8, identity, CapabilityState::default(), true)?;
    for (enabled, line, answers) in [
        ("", "PRIVMSG Owner :hello", 2_usize),
        ("", "NOTICE Owner :hello", 0),
        ("standard-replies", "PRIVMSG Owner :hello", 2),
        ("standard-replies", "NOTICE Owner :hello", 0),
    ] {
        let capabilities = CapabilityState::with_enabled(enabled)?;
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
        let staged = render_durable_stage_refusal(context, actor, reply, StageRefused::Busy)?;
        assert_eq!(staged, ResultClass::Busy);
        let error = SessionCommandError::Public(DomainError::WallClockUnavailable);
        let planned = refuse(context, actor, reply, error)?;
        assert_eq!(planned, ResultClass::Rejected);
        assert_eq!(sink.lines().len() - before, answers, "{enabled} {line}");
    }
    Ok(())
}

/// A change is stored before it is answered.
#[tokio::test]
async fn a_plan_that_changes_nothing_is_answered_at_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let owner = locked_channel(context)?;
    let stranger = seed_session(context, 35, "Guest", None)?;
    let sink = bind_live_session(context, 8, stranger, CapabilityState::default(), true)?;
    let capabilities = CapabilityState::default();
    for (actor, line, expected) in [
        (bound(stranger), "JOIN #locked", Ok(ResultClass::Rejected)),
        (owner, "MODE #locked +s", Err(RuntimeError::InvalidValue)),
    ] {
        let decision = decision(context, actor, line)?;
        let (kind, message) = typed(line)?;
        let reply = ClientReply {
            generation: ConnectionGeneration::new(8),
            capabilities: &capabilities,
            request: TypedCommand {
                kind,
                message: &message,
            },
        };
        let answered = complete_nonmutation(context, actor, reply, decision);
        assert_eq!(answered, expected, "{line}");
    }
    let lines = sink.lines();
    assert!(
        matches!(&lines[..], [line] if line.contains(" 475 Guest #locked ")),
        "{lines:?}"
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
