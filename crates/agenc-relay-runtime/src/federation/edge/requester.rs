//! The client that sent a request, as it was when the request was admitted,
//! and the refusals of single targets worded for it.
use agenc_relay_client_wire::{CapabilityState, ParsedMessage, StandardReplies, WireMessage};
use agenc_relay_domain::{DomainError, FailedTarget};

use super::{ResultArm, Violation};
use crate::client_render::{logical_frames, projected_failure, reports_errors};
use crate::federation::refusals::{requested_targets, stated_refusals};

#[cfg(test)]
#[path = "tests/requester.rs"]
mod tests;

pub(crate) struct ReplyRequester {
    nickname: [u8; 32],
    nickname_len: usize,
    dialect: StandardReplies,
    /// The targets, by position in canonical order, that this edge does not
    /// know. It refuses them itself, together with those of the coordinator.
    unknown: u32,
}

impl ReplyRequester {
    pub(in crate::federation::edge) fn new(
        nick: &str,
        caps: &CapabilityState,
        unknown: u32,
    ) -> Result<Self, DomainError> {
        // The registered IRC nickname is at most 32 ASCII bytes.
        let mut nickname = [0; 32];
        nickname
            .get_mut(..nick.len())
            .ok_or(DomainError::InvariantViolation)?
            .copy_from_slice(nick.as_bytes());
        Ok(Self {
            nickname,
            nickname_len: nick.len(),
            dialect: StandardReplies::negotiated(caps),
            unknown,
        })
    }

    fn nickname(&self) -> Result<&str, Violation> {
        self.nickname
            .get(..self.nickname_len)
            .and_then(|bytes| str::from_utf8(bytes).ok())
            .ok_or(Violation::Consistency)
    }

    /// Replaces the refusals of a result with the lines for this client. A
    /// failure without lines refuses the command as a whole.
    pub(super) fn project(
        &self,
        prefix: &str,
        request: &ParsedMessage,
        arm: &ResultArm,
        replies: &mut Vec<WireMessage>,
    ) -> Result<(), Violation> {
        let reports_errors = reports_errors(request.command());
        let failed = match arm {
            ResultArm::Failed { .. } if replies.is_empty() => return Ok(()),
            ResultArm::Committed { .. } | ResultArm::NoContent
                if !reports_errors && replies.is_empty() =>
            {
                return Ok(());
            }
            _ if !reports_errors => return Err(Violation::Consistency),
            ResultArm::Failed { code, context } => Some((code.as_str(), context.as_str())),
            ResultArm::Committed { .. } => None,
            _ => return Err(Violation::Consistency),
        };
        let targets = requested_targets(request).map_err(|_| Violation::Consistency)?;
        let forwarded = targets
            .iter()
            .enumerate()
            .filter(|(index, _)| !self.is_unknown(*index))
            .map(|(_, target)| target);
        let nickname = self.nickname()?;
        let mut stated = stated_refusals(request, nickname, forwarded, replies.iter(), failed)
            .map_err(|_| Violation::Consistency)?
            .into_iter();
        let mut lines = Vec::new();
        lines
            .try_reserve_exact(targets.len())
            .map_err(|_| Violation::Ceiling)?;
        for (index, target) in targets.iter().enumerate() {
            let error = if self.is_unknown(index) {
                Some(DomainError::NotFound)
            } else {
                stated.next().flatten()
            };
            if let Some(error) = error {
                lines.push(self.refusal(prefix, request, target, error)?);
            }
        }
        *replies = lines;
        Ok(())
    }

    /// The whole answer to a request when this edge knows none of its
    /// targets.
    pub(super) fn unknown_targets(
        &self,
        prefix: &str,
        request: &ParsedMessage,
    ) -> Result<Vec<WireMessage>, DomainError> {
        let refusals = if reports_errors(request.command()) {
            requested_targets(request)
                .map_err(|_| DomainError::InvariantViolation)?
                .iter()
                .map(|target| self.refusal(prefix, request, target, DomainError::NotFound))
                .collect::<Result<_, _>>()
                .map_err(|_| DomainError::InvariantViolation)?
        } else {
            Vec::new()
        };
        logical_frames(prefix, request, refusals).map_err(|_| DomainError::InvariantViolation)
    }

    const fn is_unknown(&self, index: usize) -> bool {
        self.unknown & (1 << index) != 0
    }

    fn refusal(
        &self,
        prefix: &str,
        request: &ParsedMessage,
        target: &FailedTarget,
        error: DomainError,
    ) -> Result<WireMessage, Violation> {
        projected_failure(
            self.dialect,
            prefix,
            self.nickname()?,
            request,
            error,
            Some(target),
        )
        .map_err(|_| Violation::Codec)
    }
}
