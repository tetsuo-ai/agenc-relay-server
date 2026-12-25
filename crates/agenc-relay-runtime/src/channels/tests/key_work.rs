//! The jobs that a command with channel keys hands to the workers, and what they give back.

use agenc_relay_crypto::{CryptoError, CryptoWorkerError};
use agenc_relay_domain::{ChannelNameValue, ChannelTarget, ExternalInputRequest, ExternalInputs};

use super::super::keys::{
    PendingCryptoKind, PreparedCryptoJob, apply_crypto_output, channel_key_target, copy_secret,
    prepare_crypto_jobs,
};
use super::support::{SECRET, carry_out, key_work, keys, locked_channel, parsed, record, typed};
use super::*;
use crate::bridge::crypto::{
    ChannelKeyConstructJob, ChannelKeyTarget, ChannelKeyVerdict, ChannelKeyVerifyJob,
    RuntimeCryptoJob,
};
use crate::test_support::{StateCoreFixture, TestResult, bound, seed_account, seed_session};

const CONSTRUCTION: ExternalInputRequest = ExternalInputRequest::ChannelKeyConstruction {
    request_sequence: 0,
    change_index: 0,
};
const VERIFICATION: ExternalInputRequest = ExternalInputRequest::ChannelKeyVerification {
    request_sequence: 0,
    target_index: 0,
};

fn is_busy(result: Result<(), SessionCommandError>) -> bool {
    matches!(
        result,
        Err(SessionCommandError::Public {
            error: DomainError::ServerBusy,
            silent: false
        })
    )
}

fn is_internal(result: Result<(), SessionCommandError>) -> bool {
    matches!(
        result,
        Err(SessionCommandError::Internal(RuntimeError::InvalidValue))
    )
}

#[test]
fn only_the_awaited_kind_of_result_is_taken() {
    let mut external = ExternalInputs::default();
    let fits = || CryptoJobOutput::ChannelKey(ChannelKeyVerdict::for_test(true));
    let made = || CryptoJobOutput::ChannelKeyConstruct(Ok(record()));
    let too_much = || CryptoJobOutput::ChannelKeyConstruct(Err(CryptoError::LimitExceeded));
    let (verify, construct) = (PendingCryptoKind::Verify(3), PendingCryptoKind::Construct);

    assert!(apply_crypto_output(verify, &mut external, Ok(fits())).is_ok());
    assert_eq!(external.key_verdicts, BTreeMap::from([(3, true)]));
    assert!(apply_crypto_output(construct, &mut external, Ok(made())).is_ok());
    assert_eq!(external.key_verifiers.len(), 1);

    assert!(is_internal(apply_crypto_output(
        verify,
        &mut external,
        Ok(made())
    )));
    assert!(is_internal(apply_crypto_output(
        verify,
        &mut external,
        Ok(too_much())
    )));
    assert!(is_internal(apply_crypto_output(
        construct,
        &mut external,
        Ok(fits())
    )));
    assert_eq!(external.key_verdicts.len(), 1);
    assert_eq!(external.key_verifiers.len(), 1);

    assert!(is_busy(apply_crypto_output(
        construct,
        &mut external,
        Ok(too_much())
    )));
    let panicked = Err(CryptoWorkerError::WorkerPanicked);
    assert!(is_busy(apply_crypto_output(
        verify,
        &mut external,
        panicked
    )));
}

#[test]
fn a_job_keeps_its_kind_on_the_way_to_the_worker() -> TestResult {
    let ChannelKeys { verifier, dummy } = keys();
    let target = ChannelKeyTarget::Dummy(dummy);
    let secret = SECRET.as_bytes().to_vec();
    let verify = ChannelKeyVerifyJob::new(Arc::clone(&verifier), target, secret.clone())?;
    let verify = PreparedCryptoJob::Verify(3, verify);
    assert!(matches!(verify.kind(), PendingCryptoKind::Verify(3)));
    assert!(matches!(
        verify.into_runtime(),
        RuntimeCryptoJob::ChannelKeyVerify(_)
    ));
    let construct = ChannelKeyConstructJob::new(verifier, [4; 16], secret)?;
    let construct = PreparedCryptoJob::Construct(construct);
    assert!(matches!(construct.kind(), PendingCryptoKind::Construct));
    assert!(matches!(
        construct.into_runtime(),
        RuntimeCryptoJob::ChannelKeyConstruct(_)
    ));
    Ok(())
}

#[test]
fn a_secret_is_copied_as_it_is() -> TestResult {
    assert!(copy_secret(&[])?.is_empty());
    assert_eq!(copy_secret(b"secret")?, b"secret");
    Ok(())
}

/// Prepares the jobs for the work that `request` names, whatever the command asks for.
fn prepared(
    context: &mut StateCoreContext,
    actor: BoundSession,
    command: &str,
    line: &str,
    request: ExternalInputRequest,
) -> TestResult<Result<usize, RuntimeError>> {
    let (kind, message) = typed(command)?;
    let command = TypedCommand {
        kind,
        message: &message,
    };
    let command = command.convert(context)?;
    let mut message = parsed(line)?;
    let jobs = prepare_crypto_jobs(context, actor, &mut message, &command, &[request], &keys());
    Ok(jobs.map(|jobs| jobs.len()))
}

#[tokio::test]
async fn jobs_are_made_only_of_the_keys_that_the_command_needs() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let actor = locked_channel(context)?;
    let join = format!("JOIN #locked {SECRET}");
    let mode = format!("MODE #locked +k {SECRET}");
    let refused = Err(RuntimeError::InvalidValue);

    let fitting = prepared(context, actor, &join, &join, VERIFICATION)?;
    assert_eq!(fitting, Ok(1));
    let wrong_work = prepared(context, actor, &join, &join, CONSTRUCTION)?;
    assert_eq!(wrong_work, refused);
    let wrong_work = prepared(context, actor, &mode, &mode, VERIFICATION)?;
    assert_eq!(wrong_work, refused);
    let without_key = prepared(context, actor, &join, "JOIN #locked", VERIFICATION)?;
    assert_eq!(without_key, refused);
    let no_keys_at_all = prepared(context, actor, "AWAY", "AWAY", VERIFICATION)?;
    assert_eq!(no_keys_at_all, refused);
    Ok(())
}

#[tokio::test]
async fn a_guest_verifies_against_the_stored_key_only_on_an_open_channel() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let owner = locked_channel(context)?;
    let visitor = bound(seed_session(context, 35, "Guest", None)?);
    let named = |name| ChannelNameValue::parse(name).map(|name| ChannelTarget::new(name, true));
    let (locked, absent) = (named("#locked")?, named("#absent")?);
    let has_stored_key = |context: &StateCoreContext, actor, target| {
        let key = channel_key_target(context, actor, target, record());
        matches!(key, ChannelKeyTarget::Stored(_))
    };
    assert!(has_stored_key(context, visitor, &locked));
    assert!(!has_stored_key(context, visitor, &absent));

    carry_out(context, owner, "MODE #locked +s")?;
    assert!(!has_stored_key(context, visitor, &locked));
    assert!(has_stored_key(context, owner, &locked));
    Ok(())
}

#[tokio::test]
async fn each_job_is_handed_out_once_and_a_full_queue_leaves_the_command_busy() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let _owner = locked_channel(context)?;
    let account = seed_account(context, 51, 1)?;
    let joiner = bound(seed_session(context, 52, "Joiner", Some(account))?);
    let mut work = key_work(context, joiner, &format!("JOIN #locked {SECRET}"))?;
    assert!(matches!(work.submit_next(context), Ok(Some(_))));
    assert!(matches!(work.submit_next(context), Ok(None)));
    assert!(is_busy(work.complete(Err(CryptoWorkerError::QueueFull))));
    Ok(())
}
