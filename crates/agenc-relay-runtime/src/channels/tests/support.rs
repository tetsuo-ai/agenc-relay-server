//! Commands planned from the lines that clients type.

use agenc_relay_client_wire::{FramedLine, parse_message};

use super::super::keys::PendingCryptoKind;
use super::*;
use crate::bridge::crypto::ChannelKeyVerdict;
use crate::test_support::{
    TestChannelKeyVerifier, TestResult, apply_live_plan, bound, seed_account, seed_session,
};

pub(super) const SECRET: &str = "correct-horse-battery";

pub(super) fn record() -> ChannelKeyVerifierRecord {
    ChannelKeyVerifierRecord::new([17; 16], [18; 32])
}

pub(super) fn keys() -> ChannelKeys {
    ChannelKeys {
        verifier: Arc::new(TestChannelKeyVerifier),
        dummy: record(),
    }
}

pub(super) fn parsed(line: &str) -> TestResult<ParsedMessage> {
    Ok(parse_message(FramedLine::new(line)?)?.ok_or("empty line")?)
}

pub(super) fn typed(line: &str) -> TestResult<(RegisteredCommandKind, ParsedMessage)> {
    let command = RegisteredCommandHandoff::read(parsed(line)?);
    Ok(command
        .map_err(|error| format!("{line}: {error}"))?
        .into_parts())
}

/// Plans a command that costs nothing.
pub(super) fn plan(
    context: &mut StateCoreContext,
    actor: BoundSession,
    line: &str,
) -> TestResult<(PlannedCommand, ParsedMessage)> {
    let (kind, message) = typed(line)?;
    let command = TypedCommand {
        kind,
        message: &message,
    };
    let canonical = command.convert(context)?;
    let planned = plan_session_command(context, actor, canonical, Some(command), Metered::No);
    let planned = planned.map_err(|_| format!("{line} is refused before it is planned"))?;
    Ok((planned, message))
}

pub(super) fn decision(
    context: &mut StateCoreContext,
    actor: BoundSession,
    line: &str,
) -> TestResult<PlanDecision> {
    match plan(context, actor, line)?.0 {
        PlannedCommand::Ready(decision) => Ok(decision),
        PlannedCommand::Crypto(_) => Err(format!("{line} waits for a key").into()),
    }
}

/// Carries out a command that needs no work on keys.
pub(super) fn carry_out(
    context: &mut StateCoreContext,
    actor: BoundSession,
    line: &str,
) -> TestResult {
    apply(decision(context, actor, line)?, context)
}

pub(super) fn apply(decision: PlanDecision, context: &mut StateCoreContext) -> TestResult {
    let PlanDecision::Mutation(plan) = decision else {
        return Err("the command changes nothing".into());
    };
    apply_live_plan(context, plan)
}

/// A command up to the work on its keys.
pub(super) fn key_work(
    context: &mut StateCoreContext,
    actor: BoundSession,
    line: &str,
) -> TestResult<KeyWork> {
    let (PlannedCommand::Crypto(plan), mut message) = plan(context, actor, line)? else {
        return Err(format!("{line} needs no work on keys").into());
    };
    Ok(KeyWork::prepare(context, actor, &mut message, *plan, &keys())?.0)
}

/// Ends the work on a key that fits, or on a key that is to be stored.
pub(super) fn finished(
    mut work: KeyWork,
    context: &StateCoreContext,
) -> Result<PlanDecision, SessionCommandError> {
    let output = match work.current() {
        PendingCryptoKind::Verify(_) => {
            CryptoJobOutput::ChannelKey(ChannelKeyVerdict::for_test(true))
        }
        PendingCryptoKind::Construct => CryptoJobOutput::ChannelKeyConstruct(Ok(record())),
    };
    work.complete(Ok(output))?;
    work.finish(context)
}

pub(super) fn accepted(
    result: Result<PlanDecision, SessionCommandError>,
) -> TestResult<PlanDecision> {
    result.map_err(|error| match error {
        SessionCommandError::Public { error, .. } => format!("refused: {error:?}").into(),
        SessionCommandError::Internal(error) => format!("failed: {error:?}").into(),
    })
}

/// Creates `#locked`, gives it a key and returns its owner, who has an account.
pub(super) fn locked_channel(context: &mut StateCoreContext) -> TestResult<BoundSession> {
    let account = seed_account(context, 31, 1)?;
    let owner = bound(seed_session(context, 33, "Owner", Some(account))?);
    carry_out(context, owner, "JOIN #locked")?;
    let work = key_work(context, owner, &format!("MODE #locked +k {SECRET}"))?;
    let decision = accepted(finished(work, context))?;
    apply(decision, context)?;
    Ok(owner)
}
