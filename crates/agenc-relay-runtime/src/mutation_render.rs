//! Commit-coupled rendering for successful registered mutations.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_client_wire::{
    CapabilityState, ReplyKind, WireMessage, numeric_reply, standard_reply, user_mask,
};
use agenc_relay_domain::federation::{SessionHideKind, generic_reason, session_hide_kind};
use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, CanonicalCommandView, ChannelCommand, ChannelNameValue,
    DomainEvent, DomainState, MessageBatch, MessageKind, MessageRoute, ModeCommand, MutationPlan,
    NicknameValue, PresenceCommand, ResolvedMessageTarget,
};
use agenc_relay_types::{ChannelInstanceId, ChannelName, PublicErrorCode, UserId};

use crate::RuntimeError;
use crate::client_render::{Asker, ReplyInput, Unanswered, account_setting_updated, description};
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::{FanoutFrame, FanoutRequest, FanoutTarget};
use crate::state_core::session::BoundSession;

mod account_label;
mod mode;
use account_label::announce_account_label;
pub(crate) use mode::mode_lines;

/// What the clients at this relay hear of a command, its answer included.
pub(crate) fn render_mutation(
    context: &StateCoreContext,
    bound: BoundSession,
    reply: Option<ReplyInput<'_>>,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<FanoutRequest, RuntimeError> {
    let asker = reply.map(|reply| reply.asker(context));
    rendered(context, bound, asker, command, plan)?.finish()
}

/// What the clients at this relay hear of a `JOIN` if there is no room to keep the names that follow
/// it. An error ends the answer, and the client asks for the names later.
pub(crate) fn render_join_without_names(
    context: &StateCoreContext,
    bound: BoundSession,
    reply: ReplyInput<'_>,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<FanoutRequest, RuntimeError> {
    let asker = reply.asker(context);
    let nickname = crate::client_render::requester_nickname(context, asker.user);
    let missing = Unanswered::QueryExpired.lines(
        asker.capabilities,
        asker.relay,
        &nickname,
        asker.request.command(),
    )?;
    let mut builder = rendered(context, bound, Some(asker), command, plan)?;
    builder.answer.extend(missing);
    builder.finish()
}

/// What the clients at this relay hear of a command, and apart from it the answer to the one who
/// sent it. The answer to a message lacks its echo if the sender is at an edge: the answer is
/// stored for the edge, and a text is not. The edge has the message itself.
pub(crate) fn render_mutation_and_answer(
    context: &StateCoreContext,
    bound: BoundSession,
    asker: Asker<'_>,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<(FanoutRequest, Vec<WireMessage>), RuntimeError> {
    let builder = rendered(context, bound, Some(asker), command, plan)?;
    let fanout = FanoutRequest::new(builder.targets, builder.frames)?;
    Ok((fanout, builder.answer))
}

fn rendered<'context, 'asker>(
    context: &'context StateCoreContext,
    bound: BoundSession,
    asker: Option<Asker<'asker>>,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> Result<FanoutBuilder<'context, 'asker>, RuntimeError> {
    if plan.expected_revision() != context.domain().revision() {
        return Err(RuntimeError::InvalidValue);
    }
    let mut builder = FanoutBuilder::new(context, plan, asker)?;
    builder.render_plan(bound.user_id, command, plan)?;
    Ok(builder)
}

/// Tells everybody who sees a session that ends with `plan` about it, and the client of that session
/// as well. Its connection is closed when the plan is applied. `otherwise` is the reason if the plan
/// itself shows none.
pub(crate) fn render_ended_sessions(
    context: &StateCoreContext,
    plan: &MutationPlan,
    otherwise: SessionHideKind,
) -> Result<FanoutRequest, RuntimeError> {
    if plan.expected_revision() != context.domain().revision() {
        return Err(RuntimeError::InvalidValue);
    }
    let ended: BTreeSet<UserId> = plan
        .events()
        .iter()
        .filter_map(|event| match event {
            DomainEvent::SessionHidden(user) => Some(*user),
            _ => None,
        })
        .collect();
    let kind = session_hide_kind(plan.events()).unwrap_or(otherwise);
    let mut builder = FanoutBuilder::new(context, plan, None)?;
    let mut staying = BTreeMap::new();
    for user in &ended {
        let session = context
            .domain()
            .retained_session(*user)
            .ok_or(RuntimeError::InvalidValue)?;
        let mut peers = BTreeSet::new();
        for channel in session.joined_channels() {
            let members = staying
                .entry(channel)
                .or_insert_with(|| builder.members_here(channel, &ended));
            peers.extend(members.iter().copied());
        }
        let peers: Vec<UserId> = peers.into_iter().collect();
        let reason = Some(generic_reason(kind));
        builder.add_simple(&session_prefix(session)?, "QUIT", &[], reason, &peers)?;
        if let Some(notice) = session_end_notice(context, *user, kind)? {
            builder.push_to_user(notice, *user)?;
        }
    }
    builder.finish()
}

/// The last line for the client of a session that the relay ends, if it is connected here. A
/// client that was replaced hears so: it must not connect again, because it would replace the
/// other one.
pub(crate) fn session_end_notice(
    context: &StateCoreContext,
    user: UserId,
    kind: SessionHideKind,
) -> Result<Option<WireMessage>, RuntimeError> {
    let Some(capabilities) = context.sessions().capabilities_for_user(user) else {
        return Ok(None);
    };
    let prefix = context.server_prefix();
    let reason = match kind {
        SessionHideKind::SessionReplaced => "connection replaced",
        SessionHideKind::OperatorRemoved => "removed by operator",
        _ => generic_reason(kind),
    };
    let is_replaced = kind == SessionHideKind::SessionReplaced;
    let message = if is_replaced && capabilities.enabled("standard-replies") {
        let code = PublicErrorCode::SESSIONREPLACED;
        let text = description(reason)?;
        standard_reply(capabilities, prefix, ReplyKind::Note, "*", code, &[], text)
    } else {
        WireMessage::new(prefix, "ERROR", &[], Some(reason))
    };
    message.map(Some).map_err(|_| RuntimeError::InvalidValue)
}

fn render_command(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    command: CanonicalCommandView<'_>,
) -> Result<(), RuntimeError> {
    match command {
        CanonicalCommandView::Nick(nickname) => {
            render_nick(builder, plan, user_id, source, nickname.presentation())
        }
        CanonicalCommandView::Quit(reason) => render_quit(
            builder,
            plan,
            user_id,
            source,
            reason.map_or("connection closed", |value| value.as_str()),
        ),
        CanonicalCommandView::Join(_)
        | CanonicalCommandView::Part(_, _)
        | CanonicalCommandView::PartAll
        | CanonicalCommandView::Mode(_)
        | CanonicalCommandView::TopicSet(_, _)
        | CanonicalCommandView::Invite(_, _)
        | CanonicalCommandView::Kick(_, _, _) => {
            render_channel_command(builder, plan, user_id, source, command)
        }
        CanonicalCommandView::Message(_)
        | CanonicalCommandView::Presence(_)
        | CanonicalCommandView::Setname(_)
        | CanonicalCommandView::Account(_)
        | CanonicalCommandView::Channel(_) => {
            render_user_command(builder, plan, user_id, source, command)
        }
        CanonicalCommandView::TopicQuery(_)
        | CanonicalCommandView::Names(_)
        | CanonicalCommandView::List(_)
        | CanonicalCommandView::Information(_)
        | CanonicalCommandView::UserQuery(_)
        | CanonicalCommandView::AccountSettings
        | CanonicalCommandView::Chathistory(_, _) => Err(RuntimeError::InvalidValue),
    }
}

fn render_channel_command(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    command: CanonicalCommandView<'_>,
) -> Result<(), RuntimeError> {
    match command {
        CanonicalCommandView::Join(targets) => render_join(builder, plan, user_id, source, targets),
        CanonicalCommandView::Part(_, reason) => render_parts(
            builder,
            plan,
            user_id,
            source,
            reason.map(|value| value.as_str()),
        ),
        CanonicalCommandView::PartAll => render_parts(builder, plan, user_id, source, None),
        CanonicalCommandView::Mode(mode) => render_mode(builder, plan, source, mode),
        CanonicalCommandView::TopicSet(channel, topic) => {
            render_topic(builder, plan, user_id, source, channel, topic.as_str())
        }
        CanonicalCommandView::Invite(target, channel) => {
            render_invite(builder, plan, user_id, source, target, channel)
        }
        CanonicalCommandView::Kick(channel, _, reason) => render_kicks(
            builder,
            plan,
            user_id,
            source,
            channel,
            reason.map(|value| value.as_str()),
        ),
        _ => Err(RuntimeError::InvalidValue),
    }
}

fn render_user_command(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    command: CanonicalCommandView<'_>,
) -> Result<(), RuntimeError> {
    match command {
        CanonicalCommandView::Message(_) => render_messages(builder, plan, user_id, source),
        CanonicalCommandView::Presence(presence) => {
            render_presence(builder, plan, user_id, source, presence)
        }
        CanonicalCommandView::Setname(display_name) => {
            render_setname(builder, plan, user_id, source, display_name.as_str())
        }
        CanonicalCommandView::Account(account) => {
            if let AccountCommand::Label(label) = account {
                announce_account_label(builder, plan, user_id, label.as_ref())?;
            }
            render_account(builder)
        }
        CanonicalCommandView::Channel(channel) => {
            render_channel_control(builder, plan, source, channel)
        }
        _ => Err(RuntimeError::InvalidValue),
    }
}

struct FanoutBuilder<'context, 'asker> {
    context: &'context StateCoreContext,
    /// Who sent the command that is rendered; nobody if the relay ends a session itself.
    asker: Option<Asker<'asker>>,
    indices: BTreeMap<UserId, usize>,
    targets: Vec<FanoutTarget>,
    frames: Vec<FanoutFrame>,
    /// The lines that answer the command.
    answer: Vec<WireMessage>,
    /// The client-only tags of the message that is rendered.
    client_tags: Vec<(String, String)>,
}

impl<'context, 'asker> FanoutBuilder<'context, 'asker> {
    fn new(
        context: &'context StateCoreContext,
        plan: &MutationPlan,
        asker: Option<Asker<'asker>>,
    ) -> Result<Self, RuntimeError> {
        let mut users: BTreeSet<UserId> = plan.recipients().iter().collect();
        if let Some(asker) = asker {
            users.insert(asker.user);
        }
        let mut indices = BTreeMap::new();
        let mut targets = Vec::new();
        targets
            .try_reserve_exact(users.len())
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        for user_id in users {
            let Some((generation, sink)) = context.sessions().sink_for_user(user_id) else {
                continue;
            };
            let index = targets.len();
            targets.push(FanoutTarget { generation, sink });
            indices.insert(user_id, index);
        }
        Ok(Self {
            context,
            asker,
            indices,
            targets,
            frames: Vec::new(),
            answer: Vec::new(),
            client_tags: asker.map_or_else(Vec::new, |asker| asker.request.client_only_tags()),
        })
    }

    /// The name of the relay that the client of the command talks to.
    fn relay(&self) -> &str {
        self.asker
            .map_or_else(|| self.context.server_prefix(), |asker| asker.relay)
    }

    /// Whether `user` sent the command and hears its answer.
    fn answers(&self, user: UserId) -> bool {
        self.asker.is_some_and(|asker| asker.user == user)
    }

    /// Adds a numeric to the answer.
    fn answer_numeric(
        &mut self,
        code: u16,
        user: UserId,
        middle: &[&str],
        trailing: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let session = self.context.domain().session(user);
        let nickname = session.ok_or(RuntimeError::InvalidValue)?.nickname();
        let line = numeric(
            self.relay(),
            code,
            nickname.presentation(),
            middle,
            trailing,
        )?;
        self.push_answer(line)
    }

    /// The members of a channel that are connected here, without those who leave.
    fn members_here(&self, channel: ChannelInstanceId, leaving: &BTreeSet<UserId>) -> Vec<UserId> {
        let channel = self.context.domain().channel(channel);
        let members = channel.into_iter().flat_map(|channel| channel.members());
        members
            .filter(|user| self.indices.contains_key(user) && !leaving.contains(user))
            .collect()
    }

    /// Renders what `user_id` did with `command`.
    fn render_plan(
        &mut self,
        user_id: UserId,
        command: &CanonicalCommand,
        plan: &MutationPlan,
    ) -> Result<(), RuntimeError> {
        let session = self
            .context
            .domain()
            .session(user_id)
            .ok_or(RuntimeError::InvalidValue)?;
        let source = session_prefix(session)?;
        render_command(self, plan, user_id, &source, command.view())?;
        self.append_failures(plan)
    }

    fn add_simple(
        &mut self,
        prefix: &str,
        command: &str,
        middle: &[String],
        trailing: Option<&str>,
        users: &[UserId],
    ) -> Result<(), RuntimeError> {
        let parameters: Vec<&str> = middle.iter().map(String::as_str).collect();
        let common = WireMessage::new(prefix, command, &parameters, trailing)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let answer = WireMessage::new(prefix, command, &parameters, trailing)
            .map_err(|_| RuntimeError::InvalidValue)?;
        self.add_pair(common, answer, users)
    }

    /// Sends `common` to `users`; the one who sent the command gets `answer` instead.
    fn add_pair(
        &mut self,
        common: WireMessage,
        answer: WireMessage,
        users: &[UserId],
    ) -> Result<(), RuntimeError> {
        let (asker, others): (Vec<_>, Vec<_>) = users
            .iter()
            .copied()
            .partition(|user_id| self.answers(*user_id));
        self.push_to_users(common, &others)?;
        if !asker.is_empty() {
            self.push_answer(answer)?;
        }
        Ok(())
    }

    fn push_answer(&mut self, message: WireMessage) -> Result<(), RuntimeError> {
        self.answer
            .try_reserve(1)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        self.answer.push(message);
        Ok(())
    }

    fn push_to_user(&mut self, message: WireMessage, user_id: UserId) -> Result<(), RuntimeError> {
        self.push_to_users(message, &[user_id])
    }

    /// Sends one ordinary line to those of `users` that are here, the
    /// requester included.
    fn push_to_users(
        &mut self,
        message: WireMessage,
        users: &[UserId],
    ) -> Result<(), RuntimeError> {
        let recipients: BTreeSet<_> = users
            .iter()
            .filter_map(|user_id| self.indices.get(user_id).copied())
            .collect();
        if recipients.is_empty() {
            return Ok(());
        }
        self.frames
            .try_reserve(1)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        self.frames
            .push(FanoutFrame::new(message, recipients.into_iter().collect())?);
        Ok(())
    }

    /// The capabilities of a client at this relay, or of the one who sent the command.
    fn capabilities(&self, user_id: UserId) -> Option<&CapabilityState> {
        match self.asker {
            Some(asker) if asker.user == user_id => Some(asker.capabilities),
            _ => self.context.sessions().capabilities_for_user(user_id),
        }
    }

    fn users_with_capability(&self, users: &[UserId], capability: &str) -> Vec<UserId> {
        users
            .iter()
            .copied()
            .filter(|user_id| {
                self.capabilities(*user_id)
                    .is_some_and(|capabilities| capabilities.enabled(capability))
            })
            .collect()
    }

    fn append_failures(&mut self, plan: &MutationPlan) -> Result<(), RuntimeError> {
        let Some(asker) = self.asker else {
            return Ok(());
        };
        if plan
            .message_batch()
            .is_some_and(|batch| batch.kind() == MessageKind::Notice)
        {
            return Ok(());
        }
        for line in crate::client_render::refused_targets(self.context, asker, plan.failures())? {
            self.push_answer(line)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<FanoutRequest, RuntimeError> {
        if let Some(asker) = self.asker
            && let Some(index) = self.indices.get(&asker.user).copied()
        {
            let logical = crate::client_render::logical_frames(
                self.context.server_prefix(),
                asker.request,
                self.answer,
            )?;
            self.frames
                .try_reserve(logical.len())
                .map_err(|_| RuntimeError::MemoryExhausted)?;
            for message in logical {
                self.frames.push(FanoutFrame::new(message, vec![index])?);
            }
        }
        FanoutRequest::new(self.targets, self.frames)
    }
}

fn render_nick(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    nickname: &str,
) -> Result<(), RuntimeError> {
    require_event(plan, DomainEvent::NicknameChanged(user_id))?;
    let users: Vec<_> = plan.recipients().iter().collect();
    builder.add_simple(source, "NICK", &[], Some(nickname), &users)
}

fn render_quit(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    reason: &str,
) -> Result<(), RuntimeError> {
    require_event(plan, DomainEvent::SessionHidden(user_id))?;
    let users: Vec<_> = plan.recipients().iter().collect();
    builder.add_simple(source, "QUIT", &[], Some(reason), &users)
}

fn render_join(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    targets: &[agenc_relay_domain::ChannelTarget],
) -> Result<(), RuntimeError> {
    let failed: BTreeSet<usize> = plan
        .failures()
        .iter()
        .map(|failure| usize::from(failure.target_index()))
        .collect();
    let mut joined = plan.events().iter().filter_map(|event| match event {
        DomainEvent::Joined(channel_id, joined_user) if *joined_user == user_id => {
            Some(*channel_id)
        }
        _ => None,
    });
    for (index, target) in targets.iter().enumerate() {
        if failed.contains(&index) {
            continue;
        }
        let channel_id = joined.next().ok_or(RuntimeError::InvalidValue)?;
        let channel = builder.context.domain().channel(channel_id);
        let name = channel.map_or(target.name(), |channel| channel.name());
        if name != target.name() {
            return Err(RuntimeError::InvalidValue);
        }
        render_join_target(builder, user_id, source, name.presentation(), channel)?;
    }
    if joined.next().is_some() {
        return Err(RuntimeError::InvalidValue);
    }
    Ok(())
}

fn render_join_target(
    builder: &mut FanoutBuilder<'_, '_>,
    user_id: UserId,
    source: &str,
    name: &str,
    channel: Option<&agenc_relay_domain::ChannelState>,
) -> Result<(), RuntimeError> {
    let mut users: Vec<_> = channel
        .map(|channel| channel.members().collect())
        .unwrap_or_default();
    if !users.contains(&user_id) {
        users.push(user_id);
    }
    users.sort_unstable();
    let extended = builder.users_with_capability(&users, "extended-join");
    let base: Vec<_> = users
        .iter()
        .copied()
        .filter(|candidate| !extended.contains(candidate))
        .collect();
    if !base.is_empty() {
        builder.add_simple(source, "JOIN", &[name.to_owned()], None, &base)?;
    }
    if !extended.is_empty() {
        let session = builder
            .context
            .domain()
            .session(user_id)
            .ok_or(RuntimeError::InvalidValue)?;
        let account = public_account_label(builder.context.domain(), session).unwrap_or("*");
        builder.add_simple(
            source,
            "JOIN",
            &[name.to_owned(), account.to_owned()],
            Some(session.display_name().as_str()),
            &extended,
        )?;
    }
    if !builder.answers(user_id) {
        return Ok(());
    }
    // The names follow once the join is stored.
    let nickname = crate::client_render::requester_nickname(builder.context, user_id);
    let topic = channel.and_then(|channel| channel.topic());
    let domain = builder.context.domain();
    for line in topic_lines(domain, builder.relay(), &nickname, name, topic)? {
        builder.push_answer(line)?;
    }
    Ok(())
}

/// The topic of the channel `name`, or that it has none. A topic whose setter has left is named
/// after the relay.
pub(crate) fn topic_lines(
    domain: &DomainState,
    relay: &str,
    nickname: &str,
    name: &str,
    topic: Option<&agenc_relay_domain::ChannelTopic>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let Some(topic) = topic else {
        let line = numeric(relay, 331, nickname, &[name], Some("No topic is set"))?;
        return Ok(vec![line]);
    };
    let setter = domain
        .session(topic.setter())
        .map_or(relay, |session| session.nickname().presentation());
    let set_at = topic.set_at().get().to_string();
    Ok(vec![
        numeric(relay, 332, nickname, &[name], Some(topic.text()))?,
        numeric(relay, 333, nickname, &[name, setter, &set_at], None)?,
    ])
}

fn render_parts(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    reason: Option<&str>,
) -> Result<(), RuntimeError> {
    for event in plan.events() {
        let DomainEvent::Parted(channel_id, parted_user) = event else {
            continue;
        };
        if *parted_user != user_id {
            return Err(RuntimeError::InvalidValue);
        }
        let channel = builder
            .context
            .domain()
            .channel(*channel_id)
            .ok_or(RuntimeError::InvalidValue)?;
        let users: Vec<_> = channel.members().collect();
        builder.add_simple(
            source,
            "PART",
            &[channel.name().presentation().to_owned()],
            reason,
            &users,
        )?;
    }
    Ok(())
}

fn render_mode(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    source: &str,
    mode: &ModeCommand,
) -> Result<(), RuntimeError> {
    match mode {
        ModeCommand::ChannelChange(name, _) => {
            let channel_id = builder
                .context
                .domain()
                .resolve_channel(name)
                .ok_or(RuntimeError::InvalidValue)?;
            mode::render_channel_modes(builder, plan, source, channel_id)
        }
        ModeCommand::UserQuery(_)
        | ModeCommand::ChannelQuery(_)
        | ModeCommand::ChannelList(_, _) => Err(RuntimeError::InvalidValue),
    }
}

fn render_topic(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    _user_id: UserId,
    source: &str,
    name: &ChannelNameValue,
    topic: &str,
) -> Result<(), RuntimeError> {
    let channel_id = builder
        .context
        .domain()
        .resolve_channel(name)
        .ok_or(RuntimeError::InvalidValue)?;
    if !plan
        .events()
        .iter()
        .any(|event| matches!(event, DomainEvent::TopicChanged(id, _) if *id == channel_id))
    {
        return Err(RuntimeError::InvalidValue);
    }
    let channel = builder
        .context
        .domain()
        .channel(channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let users: Vec<_> = channel.members().collect();
    builder.add_simple(
        source,
        "TOPIC",
        &[channel.name().presentation().to_owned()],
        Some(topic),
        &users,
    )
}

fn render_invite(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    target: &agenc_relay_domain::NicknameValue,
    channel: &ChannelNameValue,
) -> Result<(), RuntimeError> {
    if !plan
        .events()
        .iter()
        .any(|event| matches!(event, DomainEvent::InviteCreated(_, _)))
    {
        return Err(RuntimeError::InvalidValue);
    }
    let domain = builder.context.domain();
    let target_user = domain
        .resolve_nickname(target)
        .ok_or(RuntimeError::InvalidValue)?;
    let channel = domain
        .resolve_channel(channel)
        .and_then(|channel_id| domain.channel(channel_id))
        .ok_or(RuntimeError::InvalidValue)?;
    let others: Vec<_> = plan
        .recipients()
        .iter()
        .filter(|user| ![user_id, target_user].contains(user))
        .collect();
    let mut told = builder.users_with_capability(&others, "invite-notify");
    told.push(target_user);
    let invited = domain
        .session(target_user)
        .ok_or(RuntimeError::InvalidValue)?
        .nickname();
    let names = [invited.presentation(), channel.name().presentation()];
    let invitation =
        WireMessage::new(source, "INVITE", &names, None).map_err(|_| RuntimeError::InvalidValue)?;
    builder.push_to_users(invitation, &told)?;
    if builder.answers(user_id) {
        builder.answer_numeric(341, user_id, &names, None)?;
    }
    Ok(())
}

fn render_kicks(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    _user_id: UserId,
    source: &str,
    name: &ChannelNameValue,
    reason: Option<&str>,
) -> Result<(), RuntimeError> {
    let channel_id = builder
        .context
        .domain()
        .resolve_channel(name)
        .ok_or(RuntimeError::InvalidValue)?;
    let channel = builder
        .context
        .domain()
        .channel(channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let users: Vec<_> = channel.members().collect();
    for event in plan.events() {
        let DomainEvent::Parted(event_channel, target_user) = event else {
            continue;
        };
        if *event_channel != channel_id {
            return Err(RuntimeError::InvalidValue);
        }
        let target = builder
            .context
            .domain()
            .session(*target_user)
            .ok_or(RuntimeError::InvalidValue)?
            .nickname()
            .presentation();
        builder.add_simple(
            source,
            "KICK",
            &[channel.name().presentation().to_owned(), target.to_owned()],
            reason,
            &users,
        )?;
    }
    Ok(())
}

fn render_messages(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    sender: UserId,
    source: &str,
) -> Result<(), RuntimeError> {
    let batch = plan.message_batch().ok_or(RuntimeError::InvalidValue)?;
    if batch.sender() != sender {
        return Err(RuntimeError::InvalidValue);
    }
    let client_tags = std::mem::take(&mut builder.client_tags);
    for route in batch.routes() {
        let input = MessageWireInput {
            domain: builder.context.domain(),
            batch,
            route,
            source,
            target: &message_target(builder.context.domain(), route.target())?,
            client_tags: &client_tags,
        };
        // A message to oneself is delivered like any other direct message.
        let to_oneself = route.target() == ResolvedMessageTarget::User(sender);
        let recipients = route
            .recipients()
            .iter()
            .filter(|recipient| *recipient != sender || to_oneself);
        deliver_message(builder, &input, recipients)?;
        echo_message(builder, &input)?;
    }
    Ok(())
}

/// Sends a message to its recipients on this server. A recipient on another
/// server has no capabilities here; its edge renders the projected event.
fn deliver_message(
    builder: &mut FanoutBuilder<'_, '_>,
    input: &MessageWireInput<'_>,
    recipients: impl Iterator<Item = UserId>,
) -> Result<(), RuntimeError> {
    let mut groups: BTreeMap<u8, Vec<UserId>> = BTreeMap::new();
    for user_id in recipients {
        let Some(capabilities) = builder.capabilities(user_id) else {
            continue;
        };
        if input.reaches(capabilities) {
            let key = message_capability_key(capabilities);
            groups.entry(key).or_default().push(user_id);
        }
    }
    for users in groups.values() {
        let capabilities = users
            .first()
            .and_then(|user_id| builder.capabilities(*user_id))
            .ok_or(RuntimeError::InvalidValue)?;
        let message = message_wire(input, capabilities)?;
        builder.push_to_users(message, users)?;
    }
    Ok(())
}

/// Sends a message back to its sender, as the answer to it, if the sender is at this relay.
fn echo_message(
    builder: &mut FanoutBuilder<'_, '_>,
    input: &MessageWireInput<'_>,
) -> Result<(), RuntimeError> {
    let sessions = builder.context.sessions();
    let Some(capabilities) = sessions
        .capabilities_for_user(input.batch.sender())
        .filter(|capabilities| capabilities.enabled("echo-message") && input.reaches(capabilities))
    else {
        return Ok(());
    };
    let echo = message_wire(input, capabilities)?;
    builder.push_answer(echo)
}

struct MessageWireInput<'a> {
    domain: &'a DomainState,
    batch: &'a MessageBatch,
    route: &'a MessageRoute,
    source: &'a str,
    target: &'a str,
    client_tags: &'a [(String, String)],
}

impl MessageWireInput<'_> {
    /// Whether the message means anything to a client with `capabilities`: a
    /// TAGMSG has nothing but its tags.
    fn reaches(&self, capabilities: &CapabilityState) -> bool {
        self.batch.kind() != MessageKind::Tagmsg || capabilities.enabled("message-tags")
    }
}

/// What goes with a message besides its text.
pub(crate) struct MessageTags<'a> {
    pub(crate) message_id: agenc_relay_types::MessageId,
    /// When the relay accepted it.
    pub(crate) unix_milliseconds: u64,
    pub(crate) account_label: Option<&'a str>,
    /// The tags its sender added.
    pub(crate) client_only: &'a [(String, String)],
}

impl MessageTags<'_> {
    /// Adds the tags that a client with `capabilities` wants to `message`.
    pub(crate) fn add_to(
        &self,
        message: &mut WireMessage,
        capabilities: &CapabilityState,
    ) -> Result<(), RuntimeError> {
        let message_id = self.message_id.to_base64url();
        let time = server_time(self.unix_milliseconds)?;
        for (capability, key, value) in [
            ("message-ids", "msgid", Some(message_id.as_str())),
            ("server-time", "time", Some(time.as_str())),
            ("account-tag", "account", self.account_label),
        ] {
            if value.is_some() && capabilities.enabled(capability) {
                message
                    .add_server_tag(key, value)
                    .map_err(|_| RuntimeError::InvalidValue)?;
            }
        }
        if capabilities.enabled("message-tags") {
            for (key, value) in self.client_only {
                let value = (!value.is_empty()).then_some(value.as_str());
                message
                    .add_client_only_tag(capabilities, key, value)
                    .map_err(|_| RuntimeError::InvalidValue)?;
            }
        }
        Ok(())
    }
}

fn message_wire(
    input: &MessageWireInput<'_>,
    capabilities: &CapabilityState,
) -> Result<WireMessage, RuntimeError> {
    let command = match input.batch.kind() {
        MessageKind::Privmsg => "PRIVMSG",
        MessageKind::Notice => "NOTICE",
        MessageKind::Tagmsg => "TAGMSG",
    };
    let mut message = WireMessage::new(input.source, command, &[input.target], input.batch.body())
        .map_err(|_| RuntimeError::InvalidValue)?;
    let tags = MessageTags {
        message_id: input.route.message_id(),
        unix_milliseconds: input.route.accepted_at().get(),
        account_label: sender_account_label(input.domain, input.batch.sender()),
        client_only: input.client_tags,
    };
    tags.add_to(&mut message, capabilities)?;
    Ok(message)
}

fn render_presence(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    presence: &PresenceCommand,
) -> Result<(), RuntimeError> {
    if let PresenceCommand::MonitorAdd(targets) = presence {
        let is_added = |target: &&NicknameValue| {
            let mut failures = plan.failures().iter();
            failures.all(|failure| failure.target().user() != Some(target))
        };
        let added: Vec<_> = targets.iter().filter(is_added).cloned().collect();
        return render_monitor_add(builder, user_id, &added);
    }
    let PresenceCommand::Away(away) = presence else {
        return Ok(());
    };
    require_event(plan, DomainEvent::AwayChanged(user_id))?;
    // The numeric below tells the user itself.
    let others: Vec<_> = plan
        .recipients()
        .iter()
        .filter(|recipient| *recipient != user_id)
        .collect();
    let notified = builder.users_with_capability(&others, "away-notify");
    if !notified.is_empty() {
        builder.add_simple(
            source,
            "AWAY",
            &[],
            away.as_ref().map(|value| value.as_str()),
            &notified,
        )?;
    }
    if builder.answers(user_id) {
        let (code, text) = if away.is_some() {
            (306, "You have been marked as being away")
        } else {
            (305, "You are no longer marked as being away")
        };
        builder.answer_numeric(code, user_id, &[], Some(text))?;
    }
    Ok(())
}

fn render_monitor_add(
    builder: &mut FanoutBuilder<'_, '_>,
    user_id: UserId,
    targets: &[NicknameValue],
) -> Result<(), RuntimeError> {
    if !builder.answers(user_id) {
        return Ok(());
    }
    let nickname = crate::client_render::requester_nickname(builder.context, user_id);
    let lines = crate::query_render::monitor_status_frames(
        builder.context.domain(),
        builder.relay(),
        &nickname,
        user_id,
        targets,
    )?;
    for line in lines {
        builder.push_answer(line)?;
    }
    Ok(())
}

fn render_setname(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    source: &str,
    display_name: &str,
) -> Result<(), RuntimeError> {
    require_event(plan, DomainEvent::DisplayNameChanged(user_id))?;
    let users: Vec<_> = plan.recipients().iter().collect();
    let notified = builder.users_with_capability(&users, "setname");
    if notified.is_empty() {
        return Ok(());
    }
    builder.add_simple(source, "SETNAME", &[], Some(display_name), &notified)
}

/// Tells the client that its setting is stored.
fn render_account(builder: &mut FanoutBuilder<'_, '_>) -> Result<(), RuntimeError> {
    let asker = builder.asker;
    let Some(asker) = asker.filter(|asker| asker.capabilities.enabled("standard-replies")) else {
        return Ok(());
    };
    let note = account_setting_updated(asker.capabilities, asker.relay)?;
    builder.push_answer(note)
}

fn render_channel_control(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    source: &str,
    command: ChannelCommand,
) -> Result<(), RuntimeError> {
    let channel_id = match command {
        ChannelCommand::Register(channel_id)
        | ChannelCommand::Unregister(channel_id)
        | ChannelCommand::History(channel_id, _) => channel_id,
        ChannelCommand::HistoryDefault(_) => return Err(RuntimeError::InvalidValue),
    };
    require_event(plan, DomainEvent::ChannelPolicyChanged(channel_id))?;
    // In a registered channel all sessions of an account have one role.
    if !plan.mode_changes().is_empty() {
        mode::render_channel_modes(builder, plan, source, channel_id)?;
    }
    let asker = builder.asker;
    let Some(asker) = asker.filter(|asker| asker.capabilities.enabled("standard-replies")) else {
        return Ok(());
    };
    let channel = builder
        .context
        .domain()
        .channel(channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let name = ChannelName::parse(channel.name().presentation())
        .map_err(|_| RuntimeError::InvalidValue)?;
    let note =
        crate::client_render::channel_setting_updated(asker.capabilities, asker.relay, &name)?;
    builder.push_answer(note)
}

fn require_event(plan: &MutationPlan, event: DomainEvent) -> Result<(), RuntimeError> {
    if plan.events().contains(&event) {
        Ok(())
    } else {
        Err(RuntimeError::InvalidValue)
    }
}

fn public_account_label<'a>(
    domain: &'a DomainState,
    session: &agenc_relay_domain::SessionState,
) -> Option<&'a str> {
    let account_id = session.account_id()?;
    domain
        .account(account_id)?
        .label()
        .map(agenc_relay_domain::AccountLabelValue::as_str)
}

fn sender_account_label(domain: &DomainState, sender: UserId) -> Option<&str> {
    public_account_label(domain, domain.session(sender)?)
}

fn message_target(
    domain: &DomainState,
    target: ResolvedMessageTarget,
) -> Result<String, RuntimeError> {
    match target {
        ResolvedMessageTarget::Channel(channel_id) => domain
            .channel(channel_id)
            .map(|channel| channel.name().presentation().to_owned())
            .ok_or(RuntimeError::InvalidValue),
        ResolvedMessageTarget::User(user_id) => domain
            .session(user_id)
            .map(|session| session.nickname().presentation().to_owned())
            .ok_or(RuntimeError::InvalidValue),
    }
}

fn message_capability_key(capabilities: &CapabilityState) -> u8 {
    u8::from(capabilities.enabled("message-tags"))
        | (u8::from(capabilities.enabled("message-ids")) << 1)
        | (u8::from(capabilities.enabled("server-time")) << 2)
        | (u8::from(capabilities.enabled("account-tag")) << 3)
}

/// The visible user mask of one session, from the shared
/// formatter that every other user renderer also uses.
fn session_prefix(session: &agenc_relay_domain::SessionState) -> Result<String, RuntimeError> {
    user_mask(session.nickname().presentation(), &session.public_cloak())
        .map_err(|_| RuntimeError::InvalidValue)
}

/// What a `900` says about a session: its public prefix, and the label of its account or `*`. It
/// is an error to ask about a session without an account.
pub(crate) fn logged_in(
    domain: &DomainState,
    user_id: UserId,
) -> Result<crate::client_render::LoggedIn, RuntimeError> {
    let session = domain.session(user_id).ok_or(RuntimeError::InvalidValue)?;
    let account = session
        .account_id()
        .and_then(|account_id| domain.account(account_id))
        .ok_or(RuntimeError::InvalidValue)?;
    Ok(crate::client_render::LoggedIn {
        mask: session_prefix(session)?,
        label: account
            .label()
            .map_or("*", agenc_relay_domain::AccountLabelValue::as_str)
            .to_owned(),
    })
}

fn server_time(unix_milliseconds: u64) -> Result<String, RuntimeError> {
    let seconds = unix_milliseconds / 1_000;
    let days = seconds / 86_400;
    let day_seconds = seconds % 86_400;
    let shifted = days.checked_add(719_468).ok_or(RuntimeError::Overflow)?;
    let era = shifted / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    year += u64::from(month <= 2);
    if year > 9_999 {
        return Err(RuntimeError::InvalidValue);
    }
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    let millisecond = unix_milliseconds % 1_000;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millisecond:03}Z"
    ))
}

fn numeric(
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
    trailing: Option<&str>,
) -> Result<WireMessage, RuntimeError> {
    numeric_reply(prefix, code, nickname, middle, trailing).map_err(|_| RuntimeError::InvalidValue)
}

#[cfg(test)]
mod tests {
    use agenc_relay_client_wire::{
        CapabilityProfile, CapabilitySpec, FramedLine, ParsedMessage, parse_message,
    };
    use agenc_relay_domain::ChannelTarget;

    use super::*;
    use crate::state_core::StageAccepted;

    fn parsed(line: &str) -> Result<ParsedMessage, Box<dyn core::error::Error>> {
        parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty message".into())
    }

    /// The source of a user's lines, built from what the session holds.
    fn user_mask(
        context: &StateCoreContext,
        identity: agenc_relay_testkit::DomainTestIdentity,
    ) -> Result<String, Box<dyn core::error::Error>> {
        let domain = context.domain();
        let session = domain.session(identity.user_id).ok_or("session")?;
        let cloak = session.public_cloak();
        Ok(format!(
            "{}!u-{}@h-{}.invalid",
            session.nickname().presentation(),
            std::str::from_utf8(cloak.user_component())?,
            std::str::from_utf8(cloak.host_component())?,
        ))
    }

    #[test]
    fn server_time_formats_epoch_and_leap_day() -> Result<(), RuntimeError> {
        assert_eq!(server_time(0)?, "1970-01-01T00:00:00.000Z");
        assert_eq!(server_time(1_582_934_400_025)?, "2020-02-29T00:00:00.025Z");
        Ok(())
    }

    #[test]
    fn capability_keys_partition_message_renderings() {
        assert_eq!(message_capability_key(&CapabilityState::default()), 0);
    }

    #[test]
    fn capability_key_sets_each_independent_message_bit() -> Result<(), Box<dyn core::error::Error>>
    {
        let profile = CapabilityProfile::new(
            ["message-tags", "message-ids", "server-time", "account-tag"]
                .into_iter()
                .map(|name| CapabilitySpec::new(name, None))
                .collect::<Result<Vec<_>, _>>()?,
        )?;
        let mut capabilities = CapabilityState::default();
        let _listed = capabilities.ls(true, &profile)?;
        let _reply =
            capabilities.request("message-tags message-ids server-time account-tag", &profile)?;
        assert_eq!(message_capability_key(&capabilities), 0b1111);
        Ok(())
    }

    #[test]
    fn the_timestamp_helper_fails_closed_at_its_outer_bounds() {
        assert_eq!(
            server_time(253_402_300_799_999),
            Ok("9999-12-31T23:59:59.999Z".to_owned())
        );
        for late in [253_402_300_800_000, u64::MAX] {
            assert_eq!(server_time(late), Err(RuntimeError::InvalidValue));
        }
    }

    #[test]
    fn join_topic_and_part_renderings_use_the_live_context()
    -> Result<(), Box<dyn core::error::Error>> {
        use agenc_relay_domain::{DomainError, PlanDecision, TopicText};
        use agenc_relay_types::ControlPolicy;

        use crate::connection::ConnectionGeneration;
        use crate::test_support::{
            StateCoreFixture, apply_live_plan, bound, negotiated_capabilities, plan_live,
            seed_account, seed_session,
        };

        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let context = fixture.context_mut()?;
        let account = seed_account(context, 1, 1)?;
        let owner = seed_session(context, 1, "LiveOwner", Some(account))?;
        let member = seed_session(context, 2, "LiveMember", None)?;
        let capabilities = negotiated_capabilities(&[
            "batch",
            "labeled-response",
            "userhost-in-names",
            "account-notify",
            "extended-join",
            "server-time",
            "message-tags",
            "account-tag",
            "multi-prefix",
        ])?;
        let name = ChannelNameValue::parse("#live")?;
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        let render = |context: &mut StateCoreContext,
                      identity: agenc_relay_testkit::DomainTestIdentity,
                      line: &str,
                      command: &dyn Fn() -> Result<CanonicalCommand, DomainError>|
         -> Result<(), Box<dyn core::error::Error>> {
            let request = parsed(line)?;
            let PlanDecision::Mutation(plan) = plan_live(context, identity, command)? else {
                return Err("command was not planned as a mutation".into());
            };
            let reply = ReplyInput {
                requester: identity.user_id,
                generation: ConnectionGeneration::new(1),
                capabilities: &capabilities,
                request: &request,
            };
            let command = command()?;
            let fanout = render_mutation(context, bound(identity), Some(reply), &command, &plan)?;
            assert_eq!(fanout.target_count(), 0);
            apply_live_plan(context, plan)
        };
        render(context, owner, "JOIN #live", &join)?;
        render(context, member, "JOIN #live", &join)?;
        render(context, owner, "TOPIC #live :hello", &|| {
            Ok(CanonicalCommand::topic_set(
                name.clone(),
                TopicText::try_from_str("hello", ControlPolicy::RejectAll)?,
            ))
        })?;
        render(context, member, "PART #live", &|| {
            CanonicalCommand::part(vec![name.clone()], None)
        })?;
        render(context, owner, "JOIN 0", &|| {
            Ok(CanonicalCommand::part_all())
        })?;
        Ok(())
    }

    #[test]
    fn monitor_add_replies_are_published_with_the_subscription_change()
    -> Result<(), Box<dyn core::error::Error>> {
        use crate::connection::ConnectionGeneration;
        use crate::test_support::{
            StateCoreFixture, bind_live_session, bound, negotiated_capabilities, plan_live,
            seed_session,
        };
        use agenc_relay_domain::{NicknameValue, PlanDecision};
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let context = fixture.context_mut()?;
        let owner = seed_session(context, 1, "MonitorOwner", None)?;
        let capabilities = negotiated_capabilities(&[])?;
        let sink = bind_live_session(context, 1, owner, negotiated_capabilities(&[])?, true)?;
        let command = || {
            CanonicalCommand::presence(PresenceCommand::MonitorAdd(vec![
                NicknameValue::parse("MonitorOwner")?,
                NicknameValue::parse("MissingMonitor")?,
            ]))
        };
        let PlanDecision::Mutation(plan) = plan_live(context, owner, &command)? else {
            return Err("MONITOR addition was not a mutation".into());
        };
        let request = parsed("MONITOR + MonitorOwner,MissingMonitor")?;
        let reply = ReplyInput {
            requester: owner.user_id,
            generation: ConnectionGeneration::new(1),
            capabilities: &capabilities,
            request: &request,
        };
        let fanout = render_mutation(context, bound(owner), Some(reply), &command()?, &plan)?;
        assert!(
            sink.lines().is_empty(),
            "no reply before subscription change"
        );
        // There is nothing to store.
        assert!(matches!(
            context.stage_durable(plan, fanout, None),
            Ok(StageAccepted::AppliedInStep(_))
        ));
        assert_eq!(
            sink.lines(),
            vec![
                ":server.example 731 MonitorOwner :MissingMonitor",
                ":server.example 730 MonitorOwner :MonitorOwner",
            ]
        );
        Ok(())
    }

    #[test]
    fn notifications_reach_bound_sessions_with_matching_capabilities()
    -> Result<(), Box<dyn core::error::Error>> {
        use agenc_relay_domain::{
            AccountCommand, AwayText, DisplayNameValue, DomainError, MaskList, MessageCommand,
            MessageKind, MessageTarget, MessageText, ModeChange, NicknameValue, PlanDecision,
            PresenceCommand, PresencePolicy,
        };
        use agenc_relay_types::{ControlPolicy, TypedMask};

        use crate::connection::ConnectionGeneration;
        use crate::test_support::{
            StateCoreFixture, apply_live_plan, bind_live_session, bound, negotiated_capabilities,
            plan_live, seed_account, seed_session,
        };

        const CAPABILITIES: &[&str] = &[
            "batch",
            "labeled-response",
            "account-notify",
            "extended-join",
            "away-notify",
            "setname",
            "invite-notify",
            "userhost-in-names",
            "multi-prefix",
            "message-tags",
            "server-time",
            "account-tag",
            "echo-message",
            "standard-replies",
        ];
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let context = fixture.context_mut()?;
        let account = seed_account(context, 1, 1)?;
        let owner = seed_session(context, 1, "NotifyOwner", Some(account))?;
        let member = seed_session(context, 2, "NotifyMember", None)?;
        let silent = seed_session(context, 3, "NotifySilent", None)?;
        let plain = seed_session(context, 4, "NotifyPlain", None)?;
        let owner_sink = bind_live_session(
            context,
            1,
            owner,
            negotiated_capabilities(CAPABILITIES)?,
            true,
        )?;
        let member_sink = bind_live_session(
            context,
            2,
            member,
            negotiated_capabilities(CAPABILITIES)?,
            true,
        )?;
        let _refused = bind_live_session(context, 3, silent, negotiated_capabilities(&[])?, false)?;
        let plain_sink = bind_live_session(context, 4, plain, negotiated_capabilities(&[])?, true)?;
        let owner_mask = user_mask(context, owner)?;
        let member_mask = user_mask(context, member)?;
        let plain_mask = user_mask(context, plain)?;
        let name = ChannelNameValue::parse("#notify")?;
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        let member_nick = NicknameValue::parse("NotifyMember")?;
        let drive = |context: &mut StateCoreContext,
                     identity: agenc_relay_testkit::DomainTestIdentity,
                     generation: u64,
                     line: &str,
                     command: &dyn Fn() -> Result<CanonicalCommand, DomainError>|
         -> Result<usize, Box<dyn core::error::Error>> {
            let request = parsed(line)?;
            let own_capabilities = if identity.user_id == plain.user_id {
                negotiated_capabilities(&[])?
            } else {
                negotiated_capabilities(CAPABILITIES)?
            };
            let decision = plan_live(context, identity, command)
                .map_err(|error| format!("{line}: {error}"))?;
            let PlanDecision::Mutation(plan) = decision else {
                return Err(format!("{line} was not planned as a mutation").into());
            };
            let reply = ReplyInput {
                requester: identity.user_id,
                generation: ConnectionGeneration::new(generation),
                capabilities: &own_capabilities,
                request: &request,
            };
            let command = command()?;
            let fanout = render_mutation(context, bound(identity), Some(reply), &command, &plan)?;
            let targets = fanout.target_count();
            context
                .fanout_now(fanout)
                .map_err(|_| format!("{line} fanout was refused"))?;
            apply_live_plan(context, plan)?;
            Ok(targets)
        };
        drive(context, owner, 1, "JOIN #notify", &join)?;
        drive(context, silent, 3, "JOIN #notify", &join)?;
        drive(context, plain, 4, "JOIN #notify", &join)?;
        assert!(drive(context, member, 2, "JOIN #notify", &join)? >= 2);
        drive(context, owner, 1, "MODE #notify +m", &|| {
            CanonicalCommand::mode(name.clone(), vec![ModeChange::Moderated(true)])
        })?;
        drive(context, owner, 1, "MODE #notify +b $n:baduser", &|| {
            CanonicalCommand::mode(
                name.clone(),
                vec![ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:baduser")
                        .map_err(|_| DomainError::InvalidArgument)?,
                }],
            )
        })?;
        drive(context, owner, 1, "PRIVMSG #notify :hello", &|| {
            Ok(CanonicalCommand::message(MessageCommand::new(
                MessageKind::Privmsg,
                vec![MessageTarget::Channel(name.clone())],
                Some(MessageText::parse("hello")?),
            )?))
        })?;
        let notice = || {
            Ok(CanonicalCommand::message(MessageCommand::new(
                MessageKind::Notice,
                vec![MessageTarget::User(member_nick.clone())],
                Some(MessageText::parse("psst")?),
            )?))
        };
        drive(context, owner, 1, "NOTICE NotifyMember :psst", &notice)?;
        drive(context, plain, 4, "NOTICE NotifyMember :psst", &notice)?;
        drive(
            context,
            owner,
            1,
            "@+draft/react=hi TAGMSG #notify",
            &|| {
                Ok(CanonicalCommand::message(MessageCommand::new(
                    MessageKind::Tagmsg,
                    vec![MessageTarget::Channel(name.clone())],
                    None,
                )?))
            },
        )?;
        drive(context, owner, 1, "AWAY :brb", &|| {
            let away = AwayText::try_from_str("brb", ControlPolicy::RejectAll)
                .map_err(|_| DomainError::InvalidArgument)?;
            CanonicalCommand::presence(PresenceCommand::Away(Some(away)))
        })?;
        drive(context, owner, 1, "AWAY", &|| {
            CanonicalCommand::presence(PresenceCommand::Away(None))
        })?;
        drive(context, owner, 1, "SETNAME :Fresh Name", &|| {
            Ok(CanonicalCommand::setname(DisplayNameValue::prepare(
                "Fresh Name",
            )?))
        })?;
        drive(context, owner, 1, "NICK NotifyOwner2", &|| {
            Ok(CanonicalCommand::nick(NicknameValue::parse(
                "NotifyOwner2",
            )?))
        })?;
        drive(context, owner, 1, "ACCT PRESENCE public", &|| {
            Ok(CanonicalCommand::account(AccountCommand::Presence(
                PresencePolicy::Public,
            )))
        })?;
        drive(context, owner, 1, "KICK #notify NotifyMember", &|| {
            CanonicalCommand::kick(name.clone(), vec![member_nick.clone()], None)
        })?;
        drive(context, owner, 1, "INVITE NotifyMember #notify", &|| {
            Ok(CanonicalCommand::invite(member_nick.clone(), name.clone()))
        })?;
        drive(context, member, 2, "JOIN #notify", &join)?;
        drive(context, member, 2, "QUIT", &|| {
            Ok(CanonicalCommand::quit(None))
        })?;

        let renamed = owner_mask.replacen("NotifyOwner", "NotifyOwner2", 1);
        let time = "time=2024-07-03T09:48:20.250Z";
        let weak = ":server.example NOTICE #notify :Nickname and cloak masks are weak, \
                    reconnectable rules";
        assert_eq!(
            member_sink.lines(),
            [
                format!(":{member_mask} JOIN #notify * :NotifyMember"),
                ":server.example 331 NotifyMember #notify :No topic is set".to_owned(),
                format!(":{owner_mask} MODE #notify +m"),
                weak.to_owned(),
                format!(":{owner_mask} MODE #notify +b $n:baduser"),
                format!("@{time} :{owner_mask} PRIVMSG #notify :hello"),
                format!("@{time} :{owner_mask} NOTICE NotifyMember :psst"),
                format!("@{time} :{plain_mask} NOTICE NotifyMember :psst"),
                format!("@{time};+draft/react=hi :{owner_mask} TAGMSG #notify"),
                format!(":{owner_mask} AWAY :brb"),
                format!(":{owner_mask} AWAY"),
                format!(":{owner_mask} SETNAME :Fresh Name"),
                format!(":{owner_mask} NICK :NotifyOwner2"),
                format!(":{renamed} KICK #notify NotifyMember"),
                format!(":{renamed} INVITE NotifyMember #notify"),
                format!(":{member_mask} JOIN #notify * :NotifyMember"),
                ":server.example 331 NotifyMember #notify :No topic is set".to_owned(),
                format!(":{member_mask} QUIT :connection closed"),
            ]
        );
        assert_eq!(
            plain_sink.lines(),
            [
                format!(":{plain_mask} JOIN #notify"),
                ":server.example 331 NotifyPlain #notify :No topic is set".to_owned(),
                format!(":{member_mask} JOIN #notify"),
                format!(":{owner_mask} MODE #notify +m"),
                weak.to_owned(),
                format!(":{owner_mask} MODE #notify +b $n:baduser"),
                format!(":{owner_mask} PRIVMSG #notify :hello"),
                format!(":{owner_mask} NICK :NotifyOwner2"),
                format!(":{renamed} KICK #notify NotifyMember"),
                format!(":{member_mask} JOIN #notify"),
                format!(":{member_mask} QUIT :connection closed"),
            ]
        );
        let echoes = [
            format!("@{time} :{owner_mask} PRIVMSG #notify :hello"),
            format!("@{time} :{owner_mask} NOTICE NotifyMember :psst"),
            format!("@{time};+draft/react=hi :{owner_mask} TAGMSG #notify"),
        ];
        let heard = owner_sink.lines();
        assert!(echoes.iter().all(|echo| heard.contains(echo)), "{heard:#?}");
        Ok(())
    }

    /// The source prefix of a user's line spells the public cloak in its
    /// user-mask framing. The expected text is built from the stored
    /// components, not the formatter.
    #[test]
    fn user_sources_render_the_framed_public_cloak() -> Result<(), Box<dyn core::error::Error>> {
        use agenc_relay_domain::{
            DomainError, MessageCommand, MessageKind, MessageTarget, MessageText, PlanDecision,
        };

        use crate::connection::ConnectionGeneration;
        use crate::test_support::{
            StateCoreFixture, apply_live_plan, bind_live_session, bound, negotiated_capabilities,
            plan_live, seed_session,
        };

        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let context = fixture.context_mut()?;
        let longest = format!("L{}", "o".repeat(31));
        let owner = seed_session(context, 1, &longest, None)?;
        let member = seed_session(context, 2, "FramedMember", None)?;
        let capabilities = || negotiated_capabilities(&[]);
        let owner_sink = bind_live_session(context, 1, owner, capabilities()?, true)?;
        let member_sink = bind_live_session(context, 2, member, capabilities()?, true)?;
        let owner_mask = user_mask(context, owner)?;
        let member_mask = user_mask(context, member)?;
        assert_eq!(
            owner_mask.len(),
            agenc_relay_client_wire::MAX_USER_MASK_BYTES
        );

        let capabilities = capabilities()?;
        let drive = |context: &mut StateCoreContext,
                     identity: agenc_relay_testkit::DomainTestIdentity,
                     generation: u64,
                     line: &str,
                     command: &dyn Fn() -> Result<CanonicalCommand, DomainError>|
         -> Result<(), Box<dyn core::error::Error>> {
            let request = parsed(line)?;
            let PlanDecision::Mutation(plan) = plan_live(context, identity, command)? else {
                return Err(format!("{line} was not planned as a mutation").into());
            };
            let reply = ReplyInput {
                requester: identity.user_id,
                generation: ConnectionGeneration::new(generation),
                capabilities: &capabilities,
                request: &request,
            };
            let fanout =
                render_mutation(context, bound(identity), Some(reply), &command()?, &plan)?;
            context
                .fanout_now(fanout)
                .map_err(|_| format!("{line} fanout was refused"))?;
            apply_live_plan(context, plan)
        };
        let name = ChannelNameValue::parse("#framed")?;
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        drive(context, owner, 1, "JOIN #framed", &join)?;
        drive(context, member, 2, "JOIN #framed", &join)?;
        drive(context, owner, 1, "PRIVMSG #framed :hello", &|| {
            Ok(CanonicalCommand::message(MessageCommand::new(
                MessageKind::Privmsg,
                vec![MessageTarget::Channel(name.clone())],
                Some(MessageText::parse("hello")?),
            )?))
        })?;

        let owner_lines = owner_sink.lines();
        let member_lines = member_sink.lines();
        for expected in [
            format!(":{owner_mask} JOIN #framed"),
            format!(":{member_mask} JOIN #framed"),
        ] {
            assert!(
                owner_lines.contains(&expected),
                "{expected}: {owner_lines:?}"
            );
        }
        for expected in [
            format!(":{member_mask} JOIN #framed"),
            format!(":{owner_mask} PRIVMSG #framed :hello"),
        ] {
            assert!(
                member_lines.contains(&expected),
                "{expected}: {member_lines:?}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/mutation_render_reach.rs"]
mod render_reach;
