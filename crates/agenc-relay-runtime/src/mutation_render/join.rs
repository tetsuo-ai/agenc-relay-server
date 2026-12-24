//! Replies to the requester of a federated JOIN.

use super::*;
use crate::federation::refusals::{refusal_line, refused_request};

mod refusal;
pub(crate) use refusal::JoinRequester;

pub(crate) fn join_result_replies(
    context: &StateCoreContext,
    bound: BoundSession,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<Vec<agenc_relay_federation_wire::SchemaObject>, RuntimeError> {
    join_result_frames(context, bound, command, plan)?
        .iter()
        .map(crate::federation::codec::results::reply_object)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RuntimeError::InvalidValue)
}

fn join_result_frames(
    context: &StateCoreContext,
    bound: BoundSession,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let CanonicalCommandView::Join(targets) = command.view() else {
        return Ok(Vec::new());
    };
    if plan.expected_revision() != context.domain().revision() {
        return Err(RuntimeError::InvalidValue);
    }
    let request = refused_request(command)?.ok_or(RuntimeError::InvalidValue)?;
    let nickname = crate::client_render::requester_nickname(context, bound.user_id);
    let mut joined = plan.events().iter().filter_map(|event| match event {
        DomainEvent::Joined(channel, user) if *user == bound.user_id => Some(*channel),
        _ => None,
    });
    let mut frames = Vec::new();
    let frame_limit = targets.len().checked_mul(2).ok_or(RuntimeError::Overflow)?;
    frames
        .try_reserve_exact(frame_limit)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for (index, target) in targets.iter().enumerate() {
        if let Some(failure) = plan
            .failures()
            .iter()
            .find(|failure| usize::from(failure.target_index()) == index)
        {
            frames.push(refusal_line(context, &nickname, &request, failure)?);
            continue;
        }
        let channel_id = joined.next().ok_or(RuntimeError::InvalidValue)?;
        let channel = context.domain().channel(channel_id);
        if channel.is_some_and(|channel| channel.name() != target.name()) {
            return Err(RuntimeError::InvalidValue);
        }
        frames.extend(topic_frames(
            context,
            &nickname,
            target.name(),
            bound.user_id,
            channel,
        )?);
    }
    if joined.next().is_some() {
        return Err(RuntimeError::InvalidValue);
    }
    Ok(frames)
}

pub(super) fn topic_frames(
    context: &StateCoreContext,
    nickname: &str,
    name: &ChannelNameValue,
    _user_id: UserId,
    channel: Option<&agenc_relay_domain::ChannelState>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let prefix = context.server_prefix();
    let Some(topic) = channel.and_then(|channel| channel.topic()) else {
        return Ok(vec![numeric(
            prefix,
            331,
            nickname,
            &[name.presentation()],
            Some("No topic is set"),
        )?]);
    };
    let setter = context
        .domain()
        .session(topic.setter())
        .map(|session| session.nickname().presentation())
        .unwrap_or(prefix);
    Ok(vec![
        numeric(
            prefix,
            332,
            nickname,
            &[name.presentation()],
            Some(topic.text()),
        )?,
        numeric(
            prefix,
            333,
            nickname,
            &[
                name.presentation(),
                setter,
                &topic.set_at().get().to_string(),
            ],
            None,
        )?,
    ])
}
