//! Privacy-filtered rendering for read-only registered commands.

use agenc_relay_client_wire::{
    MAX_SEMANTIC_REPLIES, ParsedMessage, StandardReplies, VisibleCloak, WireMessage, numeric_reply,
    user_mask,
};
use agenc_relay_domain::{
    CanonicalCommandView, ChannelListProjection, ChannelProjection, DomainState, MaskList,
    ModeCommand, ProjectionDecision, QueryPlan, Role, UserQuery, Visibility,
};
use agenc_relay_types::{ChannelInstanceId, MaskSubject, PublicCloak, TypedMask, UserId};

use crate::RuntimeError;
use crate::client_render::{Asker, ReplyInput};
use crate::connection::ConnectionGeneration;
use crate::query_pages::{marks_bytes, rows_of};
use crate::state_core::StateCoreContext;

#[path = "query_render/information.rs"]
mod information;
#[path = "query_render/people.rs"]
mod people;

pub(crate) use information::{LusersForm, information_frames, render_lusers, render_motd};
pub(crate) use people::monitor_status_frames;
use people::{Viewer, render_presence_query, render_user_query, render_whowas};

const NAMES_CHUNK_BYTES: usize = 8_000;
const WEAK_MASK_NOTICE: &str = "Nickname and cloak masks are weak, reconnectable rules";
/// What everyone sees in place of a channel's join key.
pub(crate) const HIDDEN_KEY: &str = "*";

/// Returns whether one mask can be bypassed by reconnecting under a new
/// nickname or cloak.
pub(crate) const fn is_reconnectable_mask(mask: &TypedMask) -> bool {
    matches!(
        mask.subject(),
        MaskSubject::Nickname(_) | MaskSubject::Cloak(_)
    )
}

/// Builds the one fixed warning shown before a reconnectable mask is exposed.
pub(crate) fn weak_mask_notice(prefix: &str, target: &str) -> Result<WireMessage, RuntimeError> {
    WireMessage::new(prefix, "NOTICE", &[target], Some(WEAK_MASK_NOTICE))
        .map_err(|_| RuntimeError::InvalidValue)
}

/// Answers the query of a client that is connected here.
pub(crate) fn render_query(
    context: &mut StateCoreContext,
    reply: ReplyInput<'_>,
    plan: &QueryPlan,
) -> Result<(), RuntimeError> {
    let frames = query_frames(context, reply.asker(context), plan)?;
    send_or_keep(context, reply.generation, reply.request, frames)
}

/// Sends an answer that fits one response batch. A longer one is kept as a query snapshot. The
/// router delivers it in pages, as it delivers a local JOIN's NAMES, once it has the line that it
/// answers.
pub(crate) fn send_or_keep(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    request: &ParsedMessage,
    frames: Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let marks = marks_bytes(request.answer(), frames.len());
    if frames.len() <= MAX_SEMANTIC_REPLIES
        && encoded_bytes(&frames)?.saturating_add(marks) <= context.response_batch_bytes()
    {
        return crate::client_render::send_logical(context, generation, request, frames);
    }
    let rows = rows_of(&frames);
    let bytes = crate::state_core::local_join::kept_bytes(&frames)?;
    let permit = context
        .prepare_query_snapshot(generation, rows, bytes)?
        .finish(rows, bytes)?;
    context.retain_local_reply(generation, frames, permit)
}

/// The lines that answer a query, as the relay sends them that the client is connected to.
pub(crate) fn query_frames(
    context: &StateCoreContext,
    asker: Asker<'_>,
    plan: &QueryPlan,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let (domain, relay, user) = (context.domain(), asker.relay, asker.user);
    if plan.requester() != user || plan.expected_revision() != domain.revision() {
        return Err(RuntimeError::InvalidValue);
    }
    let nickname = crate::client_render::requester_nickname(context, user);
    match plan.command().view() {
        CanonicalCommandView::List(channels) => render_list(domain, relay, &nickname, channels),
        CanonicalCommandView::Names(channels) => {
            let userhost = asker.capabilities.enabled("userhost-in-names");
            render_names(domain, relay, &nickname, user, userhost, channels)
        }
        CanonicalCommandView::Mode(mode) => render_mode(domain, relay, &nickname, user, mode),
        CanonicalCommandView::TopicQuery(channel) => {
            render_topic(domain, relay, &nickname, user, channel)
        }
        CanonicalCommandView::Information(query) => {
            information_frames(context, &nickname, query, LusersForm::Counted)
        }
        CanonicalCommandView::UserQuery(UserQuery::Whowas(target, count)) => {
            render_whowas(context, relay, &nickname, user, target, *count)
        }
        CanonicalCommandView::UserQuery(query) => {
            let viewer = Viewer {
                relay,
                nickname: &nickname,
                user,
            };
            render_user_query(domain, viewer, query)
        }
        CanonicalCommandView::Presence(query) => {
            render_presence_query(domain, relay, &nickname, user, query)
        }
        CanonicalCommandView::AccountSettings => {
            let replies = StandardReplies::negotiated(asker.capabilities);
            crate::settings_render::account_settings(domain, relay, user, replies)
        }
        _ => Err(RuntimeError::InvalidValue),
    }
}

fn encoded_bytes(frames: &[WireMessage]) -> Result<usize, RuntimeError> {
    frames.iter().try_fold(0_usize, |total, frame| {
        let bytes = frame
            .measure()
            .map_err(|_| RuntimeError::InvalidValue)?
            .bytes();
        total.checked_add(bytes).ok_or(RuntimeError::Overflow)
    })
}

/// The modes of a user, who alone can ask for them.
pub(crate) fn render_user_modes(
    prefix: &str,
    nickname: &str,
) -> Result<Vec<WireMessage>, RuntimeError> {
    one_numeric_bare(prefix, 221, nickname, &["+i"])
}

fn render_mode(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    mode: &ModeCommand,
) -> Result<Vec<WireMessage>, RuntimeError> {
    match mode {
        ModeCommand::UserQuery(_) => render_user_modes(prefix, nickname),
        ModeCommand::ChannelQuery(name) => {
            let channel = visible_channel(domain, requester, name)?;
            render_channel_modes(prefix, nickname, channel)
        }
        ModeCommand::ChannelList(name, list) => {
            let channel = visible_channel(domain, requester, name)?;
            render_mask_list(prefix, nickname, channel, *list)
        }
        ModeCommand::ChannelChange(_, _) => Err(RuntimeError::InvalidValue),
    }
}

fn render_channel_modes(
    prefix: &str,
    nickname: &str,
    channel: &agenc_relay_domain::ChannelState,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let modes = channel_mode_text(channel);
    let key = channel.modes().join_key.then_some(HIDDEN_KEY);
    let limit = channel.member_limit().map(|value| value.to_string());
    let middle: Vec<&str> = [channel.name().presentation(), &modes]
        .into_iter()
        .chain(key)
        .chain(limit.as_deref())
        .collect();
    let mut frames = Vec::new();
    push_numeric_bare(&mut frames, prefix, 324, nickname, &middle)?;
    let created = channel.created_at().get().to_string();
    push_numeric_bare(
        &mut frames,
        prefix,
        329,
        nickname,
        &[channel.name().presentation(), &created],
    )?;
    Ok(frames)
}

fn channel_mode_text(channel: &agenc_relay_domain::ChannelState) -> String {
    let simple = channel.modes();
    let mut modes = String::from("+");
    if simple.invite_only {
        modes.push('i');
    }
    if simple.moderated {
        modes.push('m');
    }
    modes.push('n');
    if simple.topic_protected {
        modes.push('t');
    }
    if simple.join_key {
        modes.push('k');
    }
    if channel.member_limit().is_some() {
        modes.push('l');
    }
    match channel.visibility() {
        Visibility::Listed => {}
        Visibility::Unlisted => modes.push('p'),
        Visibility::Secret => modes.push('s'),
    }
    modes
}

fn render_mask_list(
    prefix: &str,
    nickname: &str,
    channel: &agenc_relay_domain::ChannelState,
    list: MaskList,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let (entry_code, end_code, end_text) = match list {
        MaskList::Ban => (367, 368, "End of channel ban list"),
        MaskList::Exception => (348, 349, "End of channel exception list"),
        MaskList::InviteException => (346, 347, "End of channel invite exception list"),
    };
    let entries = channel.mask_list(list);
    let warns = entries
        .iter()
        .any(|entry| is_reconnectable_mask(entry.mask()));
    let terminal_frames = if warns { 2 } else { 1 };
    let frame_count = entries
        .len()
        .checked_add(terminal_frames)
        .ok_or(RuntimeError::Overflow)?;
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(frame_count)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    if warns {
        frames.push(weak_mask_notice(prefix, nickname)?);
    }
    for entry in entries {
        let mask = typed_mask_text(entry.mask());
        let created = entry.created_at().get().to_string();
        let middle = if list == MaskList::Ban {
            vec![
                channel.name().presentation(),
                mask.as_str(),
                prefix,
                &created,
            ]
        } else {
            vec![channel.name().presentation(), mask.as_str()]
        };
        push_numeric_bare(&mut frames, prefix, entry_code, nickname, &middle)?;
    }
    push_numeric(
        &mut frames,
        prefix,
        end_code,
        nickname,
        &[channel.name().presentation()],
        end_text,
    )?;
    Ok(frames)
}

fn render_topic(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    name: &agenc_relay_domain::ChannelNameValue,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let channel = visible_channel(domain, requester, name)?;
    let projected = visible_projection(
        domain
            .project_channel(requester, channel.channel_id())
            .map_err(|_| RuntimeError::InvalidValue)?,
    )?;
    let topic = channel.topic().filter(|_| projected.topic().is_some());
    let name = channel.name().presentation();
    crate::mutation_render::topic_lines(domain, prefix, nickname, name, topic)
}

pub(crate) fn render_names(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    include_userhost: bool,
    selected: &[agenc_relay_domain::ChannelNameValue],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let channel_ids = selected_channel_ids(domain, requester, selected)?;
    let mut frames = Vec::new();
    let mut endings = Vec::new();
    endings
        .try_reserve_exact(channel_ids.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    if channel_ids.is_empty() {
        push_numeric(
            &mut frames,
            prefix,
            366,
            nickname,
            &["*"],
            "End of NAMES list",
        )?;
    }
    for channel_id in channel_ids {
        let projected = visible_projection(
            domain
                .project_channel(requester, channel_id)
                .map_err(|_| RuntimeError::InvalidValue)?,
        )?;
        render_names_channel(
            domain,
            prefix,
            nickname,
            include_userhost,
            &projected,
            &mut frames,
        )?;
        endings.push(frames.pop().ok_or(RuntimeError::InvalidValue)?);
    }
    // One logical NAMES snapshot ends only after every selected channel's
    // membership rows, including when that snapshot spans several pages.
    frames
        .try_reserve(endings.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    frames.extend(endings);
    Ok(frames)
}

/// The channels of a NAMES in the order of their names; without a name all that the client has
/// joined.
fn selected_channel_ids(
    domain: &DomainState,
    requester: UserId,
    selected: &[agenc_relay_domain::ChannelNameValue],
) -> Result<Vec<ChannelInstanceId>, RuntimeError> {
    if selected.is_empty() {
        let session = domain
            .session(requester)
            .ok_or(RuntimeError::InvalidValue)?;
        let joined = session.joined_channels();
        let mut joined: Vec<_> = joined.filter_map(|id| domain.channel(id)).collect();
        joined.sort_unstable_by_key(|channel| channel.name());
        return Ok(joined.iter().map(|channel| channel.channel_id()).collect());
    }
    let id_of = |name| {
        let id = domain.resolve_channel(name);
        id.ok_or(RuntimeError::InvalidValue)
    };
    selected.iter().map(id_of).collect()
}

fn render_names_channel(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    include_userhost: bool,
    channel: &ChannelProjection<'_>,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let symbol = match channel.visibility() {
        Visibility::Listed => "=",
        Visibility::Unlisted => "*",
        Visibility::Secret => "@",
    };
    let mut chunk = String::new();
    let mut chunk_users = 0_usize;
    for member in channel.members() {
        let entry = names_entry(
            domain,
            member.user_id(),
            member.nickname().presentation(),
            member.role(),
            include_userhost,
        )?;
        if !chunk.is_empty()
            && (chunk.len().saturating_add(entry.len()).saturating_add(1) > NAMES_CHUNK_BYTES
                || chunk_users >= crate::query_pages::MAX_NAMES_USERS)
        {
            push_numeric(
                frames,
                prefix,
                353,
                nickname,
                &[symbol, channel.name().presentation()],
                &chunk,
            )?;
            chunk.clear();
            chunk_users = 0;
        }
        if !chunk.is_empty() {
            chunk.push(' ');
        }
        chunk.push_str(&entry);
        chunk_users += 1;
    }
    if !chunk.is_empty() {
        push_numeric(
            frames,
            prefix,
            353,
            nickname,
            &[symbol, channel.name().presentation()],
            &chunk,
        )?;
    }
    push_numeric(
        frames,
        prefix,
        366,
        nickname,
        &[channel.name().presentation()],
        "End of NAMES list",
    )
}

fn names_entry(
    domain: &DomainState,
    user_id: UserId,
    nickname: &str,
    role: Role,
    include_userhost: bool,
) -> Result<String, RuntimeError> {
    let mut entry = String::new();
    if let Some(prefix) = role_prefix(role) {
        entry.push(prefix);
    }
    if include_userhost {
        let session = domain.session(user_id).ok_or(RuntimeError::InvalidValue)?;
        entry.push_str(
            &user_mask(nickname, &session.public_cloak())
                .map_err(|_| RuntimeError::InvalidValue)?,
        );
    } else {
        entry.push_str(nickname);
    }
    Ok(entry)
}

fn render_list(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    selected: &[agenc_relay_domain::ChannelNameValue],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let scan = domain
        .select_channel_list(selected)
        .map_err(|_| RuntimeError::InvalidValue)?;
    let mut frames = Vec::new();
    push_numeric(
        &mut frames,
        prefix,
        321,
        nickname,
        &["Channel"],
        "Users Name",
    )?;
    for channel in scan.rows() {
        render_list_row(prefix, nickname, channel, &mut frames)?;
    }
    push_numeric(&mut frames, prefix, 323, nickname, &[], "End of LIST")?;
    Ok(frames)
}

fn render_list_row(
    prefix: &str,
    nickname: &str,
    channel: &ChannelListProjection<'_>,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let count = channel.member_count_lower_bound().to_string();
    push_numeric(
        frames,
        prefix,
        322,
        nickname,
        &[channel.name().presentation(), &count],
        channel.topic().unwrap_or_default(),
    )
}

fn visible_channel<'a>(
    domain: &'a DomainState,
    requester: UserId,
    name: &agenc_relay_domain::ChannelNameValue,
) -> Result<&'a agenc_relay_domain::ChannelState, RuntimeError> {
    let channel_id = domain
        .resolve_channel(name)
        .ok_or(RuntimeError::InvalidValue)?;
    let channel = domain
        .channel(channel_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let _projection = visible_projection(
        domain
            .project_channel(requester, channel_id)
            .map_err(|_| RuntimeError::InvalidValue)?,
    )?;
    Ok(channel)
}

fn visible_projection<T>(decision: ProjectionDecision<T>) -> Result<T, RuntimeError> {
    match decision {
        ProjectionDecision::Visible(value) => Ok(value),
        ProjectionDecision::Hidden => Err(RuntimeError::InvalidValue),
    }
}

fn typed_mask_text(mask: &TypedMask) -> String {
    let subject = match mask.subject() {
        MaskSubject::Account(account) => format!("$a:{}", account.to_text()),
        MaskSubject::User(user_id) => format!("$u:{}", user_id.to_base64url()),
        MaskSubject::Nickname(glob) => format!("$n:{}", glob.pattern()),
        MaskSubject::Cloak(glob) => format!("$c:{}", glob.pattern()),
    };
    if mask.is_quiet() {
        format!("$q:{subject}")
    } else {
        subject
    }
}

const fn role_prefix(role: Role) -> Option<char> {
    match role {
        Role::Member => None,
        Role::Voice => Some('+'),
        Role::HalfOperator => Some('%'),
        Role::Operator => Some('@'),
        Role::Administrator => Some('&'),
        Role::Owner => Some('~'),
    }
}

/// The visible user and host fields of one public cloak, from the shared
/// formatter that every user renderer uses.
fn visible_cloak(cloak: &PublicCloak) -> Result<VisibleCloak, RuntimeError> {
    VisibleCloak::new(cloak).map_err(|_| RuntimeError::InvalidValue)
}

fn one_numeric(
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
    trailing: &str,
) -> Result<Vec<WireMessage>, RuntimeError> {
    Ok(vec![numeric(prefix, code, nickname, middle, trailing)?])
}

fn one_numeric_bare(
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
) -> Result<Vec<WireMessage>, RuntimeError> {
    Ok(vec![numeric_bare(prefix, code, nickname, middle)?])
}

fn push_numeric(
    frames: &mut Vec<WireMessage>,
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
    trailing: &str,
) -> Result<(), RuntimeError> {
    frames
        .try_reserve(1)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    frames.push(numeric(prefix, code, nickname, middle, trailing)?);
    Ok(())
}

fn push_numeric_bare(
    frames: &mut Vec<WireMessage>,
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
) -> Result<(), RuntimeError> {
    frames
        .try_reserve(1)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    frames.push(numeric_bare(prefix, code, nickname, middle)?);
    Ok(())
}

fn numeric(
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
    trailing: &str,
) -> Result<WireMessage, RuntimeError> {
    numeric_reply(prefix, code, nickname, middle, Some(trailing))
        .map_err(|_| RuntimeError::InvalidValue)
}

fn numeric_bare(
    prefix: &str,
    code: u16,
    nickname: &str,
    middle: &[&str],
) -> Result<WireMessage, RuntimeError> {
    numeric_reply(prefix, code, nickname, middle, None).map_err(|_| RuntimeError::InvalidValue)
}

#[cfg(test)]
#[path = "tests/query_render.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/query_render_reach.rs"]
mod reach;
