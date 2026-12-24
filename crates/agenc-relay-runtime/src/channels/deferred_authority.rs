//! Carries out a command after its channel-key work, if what the work was
//! done for is still the same.
#![forbid(unsafe_code)]

use super::*;
use agenc_relay_domain::{ChannelKeyVerifier as StoredKey, ChannelNameValue, ModeCommand};
use agenc_relay_types::{Generation, Revision};

pub(super) struct DeferredAuthority {
    bound: BoundSession,
    session_generation: Generation,
    basis: Vec<Basis>,
}

/// What the work for one channel was based on; nothing for a channel that
/// did not exist. The command is planned against the current state
/// afterwards, so it may differ in everything else.
enum Basis {
    /// The key that a join was compared with.
    Key(
        ChannelNameValue,
        Option<(ChannelInstanceId, Option<StoredKey>)>,
    ),
    /// The state that a mode change was made for.
    State(ChannelNameValue, Option<(ChannelInstanceId, Revision)>),
}

impl DeferredAuthority {
    pub(super) fn capture(
        context: &StateCoreContext,
        bound: BoundSession,
        command: &CanonicalCommand,
    ) -> Result<Self, RuntimeError> {
        let domain = context.domain();
        let session_generation = domain
            .session(bound.user_id)
            .ok_or(RuntimeError::InvalidValue)?
            .generation();
        let basis = match command.view() {
            CanonicalCommandView::Join(targets) => targets
                .iter()
                .map(|target| Basis::Key(target.name().clone(), key_of(domain, target.name())))
                .collect(),
            CanonicalCommandView::Mode(ModeCommand::ChannelChange(name, _)) => {
                vec![Basis::State(name.clone(), state_of(domain, name))]
            }
            _ => return Err(RuntimeError::InvalidValue),
        };
        Ok(Self {
            bound,
            session_generation,
            basis,
        })
    }

    pub(super) fn finish(
        self,
        context: &StateCoreContext,
        authorized: AuthorizedCommand,
        mut external: ExternalInputs,
    ) -> Result<PlanDecision, SessionCommandError> {
        let session = context
            .domain()
            .session(self.bound.user_id)
            .ok_or_else(|| domain_plan_error(DomainError::NotFound))?;
        if session.generation() != self.session_generation
            || !self.basis.iter().all(|basis| basis.holds(context.domain()))
        {
            return Err(domain_plan_error(DomainError::StaleRevision));
        }
        let (authorized, _) =
            authorize_unmetered_command(context, self.bound, authorized.into_command())?;
        if external.utc_now.is_some() {
            external.utc_now = Some(context.utc_now().map_err(|_| RuntimeError::InvalidValue)?);
        }
        if external.monotonic_now.is_some() {
            external.monotonic_now = Some(context.now());
        }
        context
            .domain()
            .plan_authorized(authorized, Some(external))
            .map_err(domain_plan_error)
    }
}

impl Basis {
    fn holds(&self, domain: &DomainState) -> bool {
        match self {
            Self::Key(name, key) => key_of(domain, name) == *key,
            Self::State(name, state) => state_of(domain, name) == *state,
        }
    }
}

fn key_of(
    domain: &DomainState,
    name: &ChannelNameValue,
) -> Option<(ChannelInstanceId, Option<StoredKey>)> {
    let id = domain.resolve_channel(name)?;
    Some((id, domain.channel(id)?.key_verifier().copied()))
}

fn state_of(
    domain: &DomainState,
    name: &ChannelNameValue,
) -> Option<(ChannelInstanceId, Revision)> {
    let id = domain.resolve_channel(name)?;
    Some((id, domain.channel(id)?.revision()))
}
