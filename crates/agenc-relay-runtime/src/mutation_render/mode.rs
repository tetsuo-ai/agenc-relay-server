//! The lines that tell the members of a channel what changed in its modes.
//! A node and an edge show the same: what is different now, not what the
//! command says.

use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::federation::ProjectedModeChange;
use agenc_relay_domain::{DomainEvent, MutationPlan};
use agenc_relay_types::{ChannelInstanceId, ChannelMode, ModeDirection, TypedMask, UserId};

use super::{FanoutBuilder, require_event};
use crate::RuntimeError;
use crate::query_render::{HIDDEN_KEY, is_reconnectable_mask, weak_mask_notice};

/// The most changes that one line shows, as many as a command has.
const MAX_CHANGES_PER_LINE: usize = 6;

pub(super) fn render_channel_modes(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    source: &str,
    channel_id: ChannelInstanceId,
) -> Result<(), RuntimeError> {
    let context = builder.context;
    require_event(plan, DomainEvent::ChannelModesChanged(channel_id))?;
    let channel = context
        .domain()
        .channel(channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let name = channel.name().presentation();
    let members: Vec<UserId> = channel.members().collect();
    for changes in plan.mode_changes().chunks(MAX_CHANGES_PER_LINE) {
        let common = mode_lines(context.server_prefix(), source, name, changes)?;
        let answer = mode_lines(builder.relay(), source, name, changes)?;
        for (common, answer) in common.into_iter().zip(answer) {
            builder.add_pair(common, answer, &members)?;
        }
    }
    Ok(())
}

/// The `MODE` line for `changes`. A warning comes before one that concerns a
/// weak mask.
pub(crate) fn mode_lines(
    server: &str,
    source: &str,
    channel: &str,
    changes: &[ProjectedModeChange],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut lines = Vec::new();
    if changes.iter().any(concerns_weak_mask) {
        lines.push(weak_mask_notice(server, channel)?);
    }
    let (modes, arguments) = mode_text(changes);
    let mut middle = vec![channel, &modes];
    middle.extend(arguments.iter().map(String::as_str));
    let line = WireMessage::new(source, "MODE", &middle, None);
    lines.push(line.map_err(|_| RuntimeError::InvalidValue)?);
    Ok(lines)
}

/// Whether a change sets or removes a mask that connecting again avoids.
fn concerns_weak_mask(change: &ProjectedModeChange) -> bool {
    let ProjectedModeChange::List { mask, .. } = change else {
        return false;
    };
    TypedMask::parse(mask).is_ok_and(|mask| is_reconnectable_mask(&mask))
}

/// The mode string of `changes` and its arguments.
fn mode_text(changes: &[ProjectedModeChange]) -> (String, Vec<String>) {
    let mut modes = String::new();
    let mut arguments = Vec::new();
    let mut direction = None;
    for change in changes {
        if direction != Some(change.direction()) {
            direction = Some(change.direction());
            modes.push(match change.direction() {
                ModeDirection::Add => '+',
                ModeDirection::Remove => '-',
            });
        }
        modes.push(mode_letter(change.mode()));
        arguments.extend(mode_argument(change));
    }
    (modes, arguments)
}

fn mode_argument(change: &ProjectedModeChange) -> Option<String> {
    let is_added = change.direction() == ModeDirection::Add;
    match change {
        ProjectedModeChange::List { mask, .. } => Some(mask.clone()),
        ProjectedModeChange::Key { .. } => is_added.then(|| HIDDEN_KEY.to_owned()),
        ProjectedModeChange::Limit { limit, .. } => is_added.then(|| limit.to_string()),
        ProjectedModeChange::Simple { .. } => None,
        ProjectedModeChange::Prefix { view, .. } => {
            Some(view.source.nickname.presentation().to_owned())
        }
    }
}

const fn mode_letter(mode: ChannelMode) -> char {
    match mode {
        ChannelMode::Ban => 'b',
        ChannelMode::BanException => 'e',
        ChannelMode::InviteException => 'I',
        ChannelMode::Key => 'k',
        ChannelMode::MemberLimit => 'l',
        ChannelMode::InviteOnly => 'i',
        ChannelMode::Moderated => 'm',
        ChannelMode::Private => 'p',
        ChannelMode::Secret => 's',
        ChannelMode::TopicProtected => 't',
        ChannelMode::Owner => 'q',
        ChannelMode::Admin => 'a',
        ChannelMode::Operator => 'o',
        ChannelMode::Halfop => 'h',
        ChannelMode::Voice => 'v',
    }
}

#[cfg(test)]
#[path = "tests/mode.rs"]
mod tests;
