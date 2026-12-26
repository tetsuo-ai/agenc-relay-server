//! Client-visible lines rendered from projected events on the edge.
//!
//! Every event names its local recipients through the replica; each
//! recipient's own capability set decides the extended forms, exactly as
//! the coordinator's local renderer does for its own clients.

use agenc_relay_client_wire::{CapabilityState, WireMessage};
use agenc_relay_domain::federation::{
    ActorView, ApplyOutcome, DeliveredMessageRecord, DeliveryTarget, ProjectedEvent, SourceView,
};
use agenc_relay_domain::{MessageKind, Role};
use agenc_relay_types::{AccountLabel, ChannelInstanceId, UserId};

use super::EdgeFederation;
use super::echo::{self, HeldLine, Recipient};
use crate::RuntimeError;
use crate::connection::ConnectionGeneration;
use crate::mutation_render::{MessageTags, mode_lines};
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::{
    FanoutFrame, FanoutRequest, FanoutTarget, MAX_FANOUT_FRAMES, MAX_FANOUT_TARGETS,
};
use crate::state_core::presence::presence_lines;

#[cfg(test)]
#[path = "tests/fanout.rs"]
mod tests;

/// The lines of all events that are stored together.
#[derive(Default)]
pub(super) struct EventFanout {
    targets: Vec<FanoutTarget>,
    frames: std::collections::HashMap<(usize, WireMessage), Vec<usize>>,
    indices: std::collections::BTreeMap<ConnectionGeneration, (usize, usize)>,
    /// What clients read with the answers to their commands.
    pub(super) held: Vec<HeldLine>,
}

impl EventFanout {
    pub(super) fn append(
        &mut self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<(), RuntimeError> {
        if frames.is_empty() {
            return Ok(());
        }
        let Some((index, mut position)) = self.target_position(context, generation)? else {
            return Ok(());
        };
        for frame in frames {
            self.append_frame(index, position, frame)?;
            position = position.checked_add(1).ok_or(RuntimeError::Overflow)?;
        }
        self.indices.insert(generation, (index, position));
        Ok(())
    }

    fn target_position(
        &mut self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
    ) -> Result<Option<(usize, usize)>, RuntimeError> {
        if let Some(position) = self.indices.get(&generation) {
            return Ok(Some(*position));
        }
        let Some(sink) = context.sessions().sink_for_generation(generation) else {
            return Ok(None);
        };
        if self.targets.len() >= MAX_FANOUT_TARGETS {
            return Err(RuntimeError::LimitExceeded);
        }
        self.targets
            .try_reserve(1)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        let index = self.targets.len();
        self.targets.push(FanoutTarget { generation, sink });
        self.indices.insert(generation, (index, 0));
        Ok(Some((index, 0)))
    }

    /// Sharing by position preserves repeated equal frames and every sink's
    /// ordering, even when other sinks have different capability projections.
    fn append_frame(
        &mut self,
        target: usize,
        position: usize,
        frame: WireMessage,
    ) -> Result<(), RuntimeError> {
        let key = (position, frame);
        if !self.frames.contains_key(&key) {
            if self.frames.len() >= MAX_FANOUT_FRAMES {
                return Err(RuntimeError::LimitExceeded);
            }
            self.frames
                .try_reserve(1)
                .map_err(|_| RuntimeError::MemoryExhausted)?;
        }
        let recipients = self.frames.entry(key).or_default();
        if recipients.len() >= MAX_FANOUT_TARGETS {
            return Err(RuntimeError::LimitExceeded);
        }
        recipients
            .try_reserve(1)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        recipients.push(target);
        Ok(())
    }

    /// Takes the lines that are for the clients at once.
    pub(super) fn finish(&mut self) -> Result<FanoutRequest, RuntimeError> {
        let mut groups = Vec::new();
        groups
            .try_reserve_exact(self.frames.len())
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        groups.extend(std::mem::take(&mut self.frames));
        groups.sort_unstable_by_key(|((position, _), recipients)| {
            (*position, recipients.first().copied())
        });
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(groups.len())
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        for ((_, message), recipients) in groups {
            frames.push(FanoutFrame::new(message, recipients)?);
        }
        FanoutRequest::new(std::mem::take(&mut self.targets), frames)
    }
}

fn line(
    prefix: &str,
    command: &str,
    middle: &[&str],
    trailing: Option<&str>,
) -> Result<WireMessage, RuntimeError> {
    WireMessage::new(prefix, command, middle, trailing).map_err(|_| RuntimeError::InvalidValue)
}

fn numeric(
    prefix: &str,
    code: u16,
    target: &str,
    middle: &[&str],
    trailing: Option<&str>,
) -> Result<WireMessage, RuntimeError> {
    agenc_relay_client_wire::numeric_reply(prefix, code, target, middle, trailing)
        .map_err(|_| RuntimeError::InvalidValue)
}

/// The visible user mask of an event's source, from the shared
/// formatter the coordinator's own renderer uses.
pub(crate) fn prefix(source: &SourceView) -> Result<String, RuntimeError> {
    agenc_relay_client_wire::user_mask(source.nickname.presentation(), &source.public_cloak)
        .map_err(|_| RuntimeError::InvalidValue)
}

fn actor_prefix(edge: &EdgeFederation, actor: &ActorView) -> Result<String, RuntimeError> {
    match &actor.0 {
        Some(source) => prefix(source),
        None => Ok(edge.config.server_name.clone()),
    }
}

fn channel_name(edge: &EdgeFederation, channel_id: ChannelInstanceId) -> Option<String> {
    edge.replica
        .channel(channel_id)
        .map(|channel| channel.name.presentation().to_owned())
}

/// Adds the lines of one event for all clients that read it.
pub(super) fn render_event(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    event: &ProjectedEvent,
    outcome: &ApplyOutcome,
    fanout: &mut EventFanout,
) -> Result<(), RuntimeError> {
    let sessions = context.sessions();
    for user in outcome.local_recipients.iter().copied() {
        let Some(generation) = sessions.generation_for_user(user) else {
            continue;
        };
        let capabilities = sessions.capabilities_for_user(user);
        let mut frames = frames_for(edge, event, user, capabilities)?;
        let recipient = Recipient {
            user,
            generation,
            capabilities,
        };
        echo::withhold(
            edge,
            context,
            event,
            recipient,
            &mut frames,
            &mut fanout.held,
        )?;
        fanout.append(context, generation, frames)?;
    }
    Ok(())
}

fn enabled(capabilities: Option<&CapabilityState>, name: &str) -> bool {
    capabilities.is_some_and(|state| state.enabled(name))
}

/// Whether a member may invite to the channel itself and asked to be told
/// when others do.
fn hears_of_invites(
    edge: &EdgeFederation,
    channel_id: ChannelInstanceId,
    member: UserId,
    capabilities: Option<&CapabilityState>,
) -> bool {
    enabled(capabilities, "invite-notify")
        && edge
            .replica
            .membership(channel_id, member)
            .is_some_and(|membership| membership.role >= Role::Operator)
}

/// The lines one recipient receives for one event.
fn frames_for(
    edge: &EdgeFederation,
    event: &ProjectedEvent,
    recipient: UserId,
    capabilities: Option<&CapabilityState>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let server = edge.config.server_name.as_str();
    let frames = match event {
        ProjectedEvent::SessionHidden { source, reason, .. } => {
            if source.user_id == recipient {
                Vec::new()
            } else {
                vec![line(&prefix(source)?, "QUIT", &[], Some(reason))?]
            }
        }
        ProjectedEvent::NicknameChanged { old_nickname, view } => {
            let mut old = view.source.clone();
            old.nickname = old_nickname.clone();
            vec![line(
                &prefix(&old)?,
                "NICK",
                &[],
                Some(view.source.nickname.presentation()),
            )?]
        }
        ProjectedEvent::MemberJoined {
            view, display_name, ..
        } => {
            let Some(name) = channel_name(edge, view.membership.channel_id) else {
                return Ok(Vec::new());
            };
            let source = prefix(&view.source)?;
            if enabled(capabilities, "extended-join") {
                let account = view
                    .source
                    .account_label
                    .as_ref()
                    .map_or("*", |label| label.as_str());
                vec![line(
                    &source,
                    "JOIN",
                    &[&name, account],
                    Some(display_name.as_str()),
                )?]
            } else {
                vec![line(&source, "JOIN", &[&name], None)?]
            }
        }
        ProjectedEvent::MemberParted {
            channel_id,
            source,
            reason,
            ..
        } => {
            let Some(name) = channel_name(edge, *channel_id) else {
                return Ok(Vec::new());
            };
            vec![line(&prefix(source)?, "PART", &[&name], reason.as_deref())?]
        }
        ProjectedEvent::Kicked {
            channel_id,
            actor,
            target,
            reason,
            ..
        } => {
            let Some(name) = channel_name(edge, *channel_id) else {
                return Ok(Vec::new());
            };
            vec![line(
                &actor_prefix(edge, actor)?,
                "KICK",
                &[&name, target.nickname.presentation()],
                reason.as_deref(),
            )?]
        }
        ProjectedEvent::TopicChanged {
            channel_id,
            actor,
            topic,
            ..
        } => {
            let Some(name) = channel_name(edge, *channel_id) else {
                return Ok(Vec::new());
            };
            let text = topic.as_ref().map_or("", |(text, _, _)| text.as_str());
            vec![line(&prefix(actor)?, "TOPIC", &[&name], Some(text))?]
        }
        ProjectedEvent::ChannelModesChanged {
            channel_id,
            actor,
            changes,
            ..
        } => {
            let Some(name) = channel_name(edge, *channel_id) else {
                return Ok(Vec::new());
            };
            mode_lines(server, &actor_prefix(edge, actor)?, &name, changes)?
        }
        ProjectedEvent::Invited {
            channel_id,
            inviter,
            named_target,
            ..
        } => {
            let Some(name) = channel_name(edge, *channel_id) else {
                return Ok(Vec::new());
            };
            let people = [named_target.nickname.presentation(), &name];
            let own = inviter.0.as_ref().filter(|own| own.user_id == recipient);
            if let Some(own) = own {
                vec![numeric(
                    server,
                    341,
                    own.nickname.presentation(),
                    &people,
                    None,
                )?]
            } else if recipient == named_target.user_id
                || hears_of_invites(edge, *channel_id, recipient, capabilities)
            {
                vec![line(
                    &actor_prefix(edge, inviter)?,
                    "INVITE",
                    &people,
                    None,
                )?]
            } else {
                Vec::new()
            }
        }
        ProjectedEvent::AwayChanged { view, away } => {
            // A numeric tells the user itself.
            if view.source.user_id == recipient || !enabled(capabilities, "away-notify") {
                Vec::new()
            } else {
                vec![line(&prefix(&view.source)?, "AWAY", &[], away.as_deref())?]
            }
        }
        ProjectedEvent::DisplayNameChanged { view, display_name } => {
            if !enabled(capabilities, "setname") {
                Vec::new()
            } else {
                vec![line(
                    &prefix(&view.source)?,
                    "SETNAME",
                    &[],
                    Some(display_name.as_str()),
                )?]
            }
        }
        ProjectedEvent::AccountLabelChanged(view) => {
            if !enabled(capabilities, "account-notify") {
                Vec::new()
            } else {
                let label = view
                    .source
                    .account_label
                    .as_ref()
                    .map_or("*", |label| label.as_str());
                vec![line(&prefix(&view.source)?, "ACCOUNT", &[label], None)?]
            }
        }
        ProjectedEvent::MessageDelivered(record) => {
            message_frames(edge, record, recipient, capabilities)?
        }
        ProjectedEvent::PresenceChanged(change) => presence_lines(server, change)?,
        ProjectedEvent::SessionVisible(_)
        | ProjectedEvent::ChannelVisible(_)
        | ProjectedEvent::ChannelHidden { .. }
        | ProjectedEvent::ChannelDestroyed { .. }
        | ProjectedEvent::InviteRemoved { .. }
        | ProjectedEvent::ChannelPolicyChanged(_)
        | ProjectedEvent::AccountStateChanged(_) => Vec::new(),
    };
    Ok(frames)
}

/// The copies of one message that one client gets: the message itself as its
/// recipient, and after it the echo as its sender under `echo-message`.
fn message_frames(
    edge: &EdgeFederation,
    record: &DeliveredMessageRecord,
    recipient: UserId,
    capabilities: Option<&CapabilityState>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let is_sender = record.sender.user_id == recipient;
    let (target, is_addressed) = match &record.target {
        DeliveryTarget::Channel(channel_id) => (channel_name(edge, *channel_id), !is_sender),
        DeliveryTarget::User(user_id, nickname) => (
            Some(nickname.presentation().to_owned()),
            *user_id == recipient,
        ),
    };
    let Some(target) = target
        .filter(|_| record.kind != MessageKind::Tagmsg || enabled(capabilities, "message-tags"))
    else {
        return Ok(Vec::new());
    };
    let is_echoed = is_sender && enabled(capabilities, "echo-message");
    [is_addressed, is_echoed]
        .into_iter()
        .filter(|is_sent| *is_sent)
        .map(|_| message_frame(record, &target, capabilities))
        .collect()
}

fn message_frame(
    record: &DeliveredMessageRecord,
    target: &str,
    capabilities: Option<&CapabilityState>,
) -> Result<WireMessage, RuntimeError> {
    let command = match record.kind {
        MessageKind::Privmsg => "PRIVMSG",
        MessageKind::Notice => "NOTICE",
        MessageKind::Tagmsg => "TAGMSG",
    };
    let trailing = (record.kind != MessageKind::Tagmsg).then_some(record.body.as_str());
    let mut frame = line(&prefix(&record.sender)?, command, &[target], trailing)?;
    let Some(capabilities) = capabilities else {
        return Ok(frame);
    };
    let label = record.sender.account_label.as_ref();
    let tags = MessageTags {
        message_id: record.message_id,
        unix_milliseconds: record.received_unix_milliseconds,
        account_label: label.map(AccountLabel::as_str),
        client_only: &record.tags,
    };
    tags.add_to(&mut frame, capabilities)?;
    Ok(frame)
}
