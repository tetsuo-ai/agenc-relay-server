//! The slow work on channel keys: a JOIN has its keys compared, and a MODE that sets one has it
//! prepared for storage.

use std::collections::VecDeque;

use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_domain::{
    AuthorizedCommand, CanonicalCommand, CanonicalCommandView, ChannelState, ChannelTarget,
    ExternalInputRequest, ExternalInputs, ModeCommand, PlanDecision, Visibility,
};
use zeroize::Zeroizing;

use super::deferred_authority::DeferredAuthority;
use super::plan::{DeferredPlan, SessionCommandError};
use crate::RuntimeError;
use crate::bridge::CryptoJobId;
use crate::bridge::crypto::{
    ChannelKeyConstructJob, ChannelKeyTarget, ChannelKeyVerifier, ChannelKeyVerifierRecord,
    ChannelKeyVerifyJob, CryptoJobOutput, RuntimeCryptoJob,
};
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;
use crate::sync::Arc;

/// How channel keys are compared.
#[derive(Clone)]
pub(crate) struct ChannelKeys {
    pub(crate) verifier: Arc<dyn ChannelKeyVerifier>,
    /// Fits no key: a key for a channel that has none takes the same work.
    pub(crate) dummy: ChannelKeyVerifierRecord,
}

/// A command that waits until the work on its keys is done.
pub(crate) struct KeyWork {
    authorized: AuthorizedCommand,
    external: ExternalInputs,
    authority: DeferredAuthority,
    current: PendingCryptoKind,
    remaining: VecDeque<PreparedCryptoJob>,
}

impl KeyWork {
    /// Takes the keys out of `message`. The second result is the command as it is to be shown.
    pub(crate) fn prepare(
        context: &mut StateCoreContext,
        bound: BoundSession,
        message: &mut ParsedMessage,
        plan: DeferredPlan,
        keys: &ChannelKeys,
    ) -> Result<(Self, CanonicalCommand), RuntimeError> {
        let DeferredPlan {
            authorized,
            external,
            requests,
            render_command,
        } = plan;
        let authority = DeferredAuthority::capture(context, bound, &render_command)?;
        let remaining =
            prepare_crypto_jobs(context, bound, message, &render_command, &requests, keys)?;
        let first = remaining.front().ok_or(RuntimeError::InvalidValue)?;
        let work = Self {
            authorized,
            external,
            authority,
            current: first.kind(),
            remaining,
        };
        Ok((work, render_command))
    }

    /// Hands the next job to a worker, or tells that all are done.
    pub(crate) fn submit_next(
        &mut self,
        context: &mut StateCoreContext,
    ) -> Result<Option<CryptoJobId>, SessionCommandError> {
        let Some(job) = self.remaining.pop_front() else {
            return Ok(None);
        };
        self.current = job.kind();
        let submitted = context.crypto_mut().submit(job.into_runtime());
        submitted.map(Some).map_err(|_| SessionCommandError::busy())
    }

    /// Keeps what a job has found out.
    pub(crate) fn complete(
        &mut self,
        output: Result<CryptoJobOutput, agenc_relay_crypto::CryptoWorkerError>,
    ) -> Result<(), SessionCommandError> {
        apply_crypto_output(self.current, &mut self.external, output)
    }

    /// The kind of the job that is being done.
    #[cfg(test)]
    pub(super) const fn current(&self) -> PendingCryptoKind {
        self.current
    }

    /// Plans the command once every job is done.
    pub(crate) fn finish(
        self,
        context: &StateCoreContext,
    ) -> Result<PlanDecision, SessionCommandError> {
        self.authority
            .finish(context, self.authorized, self.external)
    }
}

pub(super) enum PreparedCryptoJob {
    /// The place of the channel in the JOIN, and the work on its key.
    Verify(u8, ChannelKeyVerifyJob),
    Construct(ChannelKeyConstructJob),
}

impl PreparedCryptoJob {
    pub(super) const fn kind(&self) -> PendingCryptoKind {
        match self {
            Self::Verify(place, _) => PendingCryptoKind::Verify(*place),
            Self::Construct(_) => PendingCryptoKind::Construct,
        }
    }

    pub(super) fn into_runtime(self) -> RuntimeCryptoJob {
        match self {
            Self::Verify(_, job) => RuntimeCryptoJob::ChannelKeyVerify(job),
            Self::Construct(job) => RuntimeCryptoJob::ChannelKeyConstruct(job),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PendingCryptoKind {
    Verify(u8),
    Construct,
}

pub(super) fn prepare_crypto_jobs(
    context: &mut StateCoreContext,
    bound: BoundSession,
    message: &mut ParsedMessage,
    command: &CanonicalCommand,
    requests: &[ExternalInputRequest],
    keys: &ChannelKeys,
) -> Result<VecDeque<PreparedCryptoJob>, RuntimeError> {
    match command.view() {
        CanonicalCommandView::Join(targets) => {
            prepare_join_key_jobs(context, bound, message, targets, requests, keys)
        }
        CanonicalCommandView::Mode(ModeCommand::ChannelChange(_, _)) => {
            prepare_mode_key_jobs(context, message, requests, keys)
        }
        _ => Err(RuntimeError::InvalidValue),
    }
}

fn prepare_join_key_jobs(
    context: &StateCoreContext,
    bound: BoundSession,
    message: &mut ParsedMessage,
    targets: &[ChannelTarget],
    requests: &[ExternalInputRequest],
    keys: &ChannelKeys,
) -> Result<VecDeque<PreparedCryptoJob>, RuntimeError> {
    let typed = message
        .take_parameter(1)
        .ok_or(RuntimeError::InvalidValue)?;
    let typed = Zeroizing::new(typed);
    let channels = message.parameters().first();
    let channels = channels.ok_or(RuntimeError::InvalidValue)?;
    let mut jobs = VecDeque::new();
    jobs.try_reserve_exact(requests.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for request in requests {
        let ExternalInputRequest::ChannelKeyVerification { target_index, .. } = request else {
            return Err(RuntimeError::InvalidValue);
        };
        let target = targets
            .get(usize::from(*target_index))
            .ok_or(RuntimeError::InvalidValue)?;
        let canonical = target.name().canonical();
        let candidate = crate::command_convert::channels_with_keys(channels, &typed)
            .find_map(|(name, key)| key.filter(|_| name.eq_ignore_ascii_case(canonical)))
            .ok_or(RuntimeError::InvalidValue)?;
        let job = ChannelKeyVerifyJob::new(
            Arc::clone(&keys.verifier),
            channel_key_target(context, bound, target, keys.dummy),
            copy_secret(candidate.as_bytes())?,
        )?;
        jobs.push_back(PreparedCryptoJob::Verify(*target_index, job));
    }
    Ok(jobs)
}

fn prepare_mode_key_jobs(
    context: &mut StateCoreContext,
    message: &mut ParsedMessage,
    requests: &[ExternalInputRequest],
    keys: &ChannelKeys,
) -> Result<VecDeque<PreparedCryptoJob>, RuntimeError> {
    let positions = crate::command_convert::channel_key_parameter_positions(message)?;
    let mut jobs = VecDeque::new();
    jobs.try_reserve_exact(requests.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for request in requests {
        let ExternalInputRequest::ChannelKeyConstruction { change_index, .. } = request else {
            return Err(RuntimeError::InvalidValue);
        };
        let parameter_index = positions
            .iter()
            .find_map(|(index, parameter)| (index == change_index).then_some(*parameter))
            .ok_or(RuntimeError::InvalidValue)?;
        let candidate = message
            .take_parameter(parameter_index)
            .ok_or(RuntimeError::InvalidValue)?;
        let candidate = Zeroizing::new(candidate);
        let job = ChannelKeyConstructJob::new(
            Arc::clone(&keys.verifier),
            context.random()?,
            copy_secret(candidate.as_bytes())?,
        )?;
        jobs.push_back(PreparedCryptoJob::Construct(job));
    }
    Ok(jobs)
}

pub(super) fn channel_key_target(
    context: &StateCoreContext,
    bound: BoundSession,
    target: &ChannelTarget,
    dummy: ChannelKeyVerifierRecord,
) -> ChannelKeyTarget {
    let stored = context
        .domain()
        .resolve_channel(target.name())
        .and_then(|channel_id| context.domain().channel(channel_id))
        .filter(|channel| channel_key_route_available(context, bound, channel))
        .and_then(ChannelState::key_verifier)
        .copied();
    stored.map_or(ChannelKeyTarget::Dummy(dummy), ChannelKeyTarget::Stored)
}

fn channel_key_route_available(
    context: &StateCoreContext,
    bound: BoundSession,
    channel: &ChannelState,
) -> bool {
    context
        .domain()
        .session(bound.user_id)
        .is_some_and(|session| {
            session.account_id().is_some() || channel.visibility() == Visibility::Listed
        })
}

pub(super) fn copy_secret(value: &[u8]) -> Result<Vec<u8>, RuntimeError> {
    let mut copied = Vec::new();
    copied
        .try_reserve_exact(value.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    copied.extend_from_slice(value);
    Ok(copied)
}

/// Keeps what a job has found out. A job that has failed leaves the command busy.
pub(super) fn apply_crypto_output(
    current: PendingCryptoKind,
    external: &mut ExternalInputs,
    output: Result<CryptoJobOutput, agenc_relay_crypto::CryptoWorkerError>,
) -> Result<(), SessionCommandError> {
    let output = output.map_err(|_| SessionCommandError::busy())?;
    match (current, output) {
        (PendingCryptoKind::Verify(place), CryptoJobOutput::ChannelKey(verdict)) => {
            external.key_verdicts.insert(place, verdict.matches());
            Ok(())
        }
        (PendingCryptoKind::Construct, CryptoJobOutput::ChannelKeyConstruct(Ok(verifier))) => {
            external.key_verifiers.push(verifier);
            Ok(())
        }
        (PendingCryptoKind::Construct, CryptoJobOutput::ChannelKeyConstruct(Err(_))) => {
            Err(SessionCommandError::busy())
        }
        _ => Err(RuntimeError::InvalidValue.into()),
    }
}
