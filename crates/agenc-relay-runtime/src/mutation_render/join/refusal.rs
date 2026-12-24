//! Projection of a JOIN result to the original physical requester.
use crate::RuntimeError;
use crate::federation::refusals::{requested_targets, stated_refusals};
use agenc_relay_client_wire::{ParsedMessage, StandardReplies, WireMessage};
use agenc_relay_domain::{FailedTarget, NicknameValue};

/// The nickname and public response dialect at the original request's admission.
pub(crate) struct JoinRequester {
    pub(crate) nickname: NicknameValue,
    pub(crate) replies: StandardReplies,
}

impl JoinRequester {
    /// Validate the complete result before publishing any of it. Topic replies and failures
    /// each retain original target order.
    pub(crate) fn project_covered(
        &self,
        prefix: &str,
        request: &ParsedMessage,
        frames: &mut [WireMessage],
        first_failure: Option<(&str, &str)>,
    ) -> Result<(), RuntimeError> {
        let targets = requested_targets(request)?;
        let accepted = self.accepted(&targets, frames)?;
        let nickname = self.nickname.presentation();
        let lines = frames.iter().filter(|frame| !is_topic(frame));
        let stated = stated_refusals(request, nickname, targets.iter(), lines, first_failure)?;
        let mut lines = frames.iter_mut().filter(|frame| !is_topic(frame));
        for (index, (target, error)) in targets.iter().zip(stated).enumerate() {
            if error.is_some() == (accepted & (1 << index) != 0) {
                return Err(RuntimeError::InvalidValue);
            }
            if let Some(error) = error {
                *lines.next().ok_or(RuntimeError::InvalidValue)? =
                    crate::client_render::projected_failure(
                        self.replies,
                        prefix,
                        nickname,
                        request,
                        error,
                        Some(target),
                    )?;
            }
        }
        Ok(())
    }

    fn accepted(
        &self,
        targets: &[FailedTarget],
        frames: &[WireMessage],
    ) -> Result<u32, RuntimeError> {
        let mut accepted = 0_u32;
        let mut next = 0;
        let mut metadata = None;
        for frame in frames {
            let (nick, params) = frame
                .middle()
                .split_first()
                .ok_or(RuntimeError::InvalidValue)?;
            if !nick.eq_ignore_ascii_case(self.nickname.presentation()) {
                return Err(RuntimeError::InvalidValue);
            }
            let preceding_topic = metadata.take();
            if frame.command() == "333" {
                check_metadata(
                    frame,
                    params,
                    preceding_topic.ok_or(RuntimeError::InvalidValue)?,
                )?;
                continue;
            }
            if is_topic(frame) {
                let [channel] = params else {
                    return Err(RuntimeError::InvalidValue);
                };
                if frame.trailing().is_none() {
                    return Err(RuntimeError::InvalidValue);
                }
                let index = targets
                    .iter()
                    .enumerate()
                    .skip(next)
                    .find(|(_, target)| channel.eq_ignore_ascii_case(target.name()))
                    .map(|(index, _)| index)
                    .ok_or(RuntimeError::InvalidValue)?;
                accepted |= 1 << index;
                next = index + 1;
                // A setter row belongs to the immediately preceding 332.
                if frame.command() == "332" {
                    metadata = Some(channel.as_str());
                }
            }
        }
        Ok(accepted)
    }
}

fn check_metadata(frame: &WireMessage, params: &[String], name: &str) -> Result<(), RuntimeError> {
    if matches!(params, [channel, _, _] if channel.eq_ignore_ascii_case(name))
        && frame.trailing().is_none()
    {
        Ok(())
    } else {
        Err(RuntimeError::InvalidValue)
    }
}

fn is_topic(frame: &WireMessage) -> bool {
    matches!(frame.command(), "331" | "332" | "333")
}

#[cfg(test)]
#[path = "tests/refusal.rs"]
mod tests;
