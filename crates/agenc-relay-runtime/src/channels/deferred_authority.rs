//! Carries out a command after the work on its channel keys. A JOIN is refused if a channel has
//! another key by then.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    AuthorizedCommand, CanonicalCommand, CanonicalCommandView, ChannelKeyVerifier as StoredKey,
    ChannelNameValue, DomainError, DomainState, ExternalInputs, ModeCommand, PlanDecision,
};
use agenc_relay_types::ChannelInstanceId;

use super::plan::{SessionCommandError, authorize_command, domain_plan_error, plan_completed};
use crate::RuntimeError;
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;

pub(super) struct DeferredAuthority {
    bound: BoundSession,
    /// The keys with which those of a JOIN were compared. The command is planned against the
    /// current state afterwards, so the channels may differ in everything else.
    compared: Vec<(ChannelNameValue, ChannelKey)>,
}

/// The key of a channel. There is nothing for one that does not exist.
type ChannelKey = Option<(ChannelInstanceId, Option<StoredKey>)>;

impl DeferredAuthority {
    pub(super) fn capture(
        context: &StateCoreContext,
        bound: BoundSession,
        command: &CanonicalCommand,
    ) -> Result<Self, RuntimeError> {
        let domain = context.domain();
        let compared = match command.view() {
            CanonicalCommandView::Join(targets) => targets
                .iter()
                .map(|target| (target.name().clone(), key_of(domain, target.name())))
                .collect(),
            // The hash of a new key depends on nothing else.
            CanonicalCommandView::Mode(ModeCommand::ChannelChange(..)) => Vec::new(),
            _ => return Err(RuntimeError::InvalidValue),
        };
        Ok(Self { bound, compared })
    }

    pub(super) fn finish(
        self,
        context: &StateCoreContext,
        authorized: AuthorizedCommand,
        mut external: ExternalInputs,
    ) -> Result<PlanDecision, SessionCommandError> {
        let domain = context.domain();
        let is_same = |(name, key): &(_, _)| key_of(domain, name) == *key;
        if !self.compared.iter().all(is_same) {
            return Err(domain_plan_error(DomainError::StaleRevision));
        }
        let authorized = authorize_command(context, self.bound, authorized.into_command())?;
        if external.utc_now.is_some() {
            let now = context.utc_milliseconds();
            external.utc_now = Some(now.map_err(|_| RuntimeError::InvalidValue)?);
        }
        if external.monotonic_now.is_some() {
            external.monotonic_now = Some(context.now());
        }
        plan_completed(context, authorized, external)
    }
}

fn key_of(domain: &DomainState, name: &ChannelNameValue) -> ChannelKey {
    let id = domain.resolve_channel(name)?;
    Some((id, domain.channel(id)?.key_verifier().copied()))
}
