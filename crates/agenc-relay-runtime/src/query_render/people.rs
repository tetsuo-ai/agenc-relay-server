//! What clients see of each other.

use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::{DomainState, PresenceCommand, SessionProjection, UserQuery, WhoTarget};
use agenc_relay_types::{AccountLabel, ChannelName, Nickname, UserId};

use super::{
    NAMES_CHUNK_BYTES, one_numeric, push_numeric, role_prefix, visible_channel, visible_cloak,
};
use crate::RuntimeError;
use crate::state_core::StateCoreContext;
use crate::state_core::whowas::WhowasRecord;

/// Who has given up a nickname, the last one first.
pub(super) fn render_whowas(
    context: &StateCoreContext,
    relay: &str,
    nickname: &str,
    requester: UserId,
    target: &Nickname,
    count: u8,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut frames = Vec::new();
    let whowas = context.whowas();
    let records = whowas.visible(context.domain(), requester, target, context.now());
    for record in records.take(usize::from(count)) {
        render_whowas_row(relay, nickname, record, &mut frames)?;
    }
    let name = target.presentation();
    if frames.is_empty() {
        push_numeric(
            &mut frames,
            relay,
            406,
            nickname,
            &[name],
            "No WHOWAS history",
        )?;
    }
    push_numeric(&mut frames, relay, 369, nickname, &[name], "End of WHOWAS")?;
    Ok(frames)
}

fn render_whowas_row(
    prefix: &str,
    nickname: &str,
    record: &WhowasRecord,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let cloak = visible_cloak(&record.cloak)?;
    push_numeric(
        frames,
        prefix,
        314,
        nickname,
        &[
            record.nickname.presentation(),
            cloak.user(),
            cloak.host(),
            "*",
        ],
        record.label.as_ref().map_or("*", AccountLabel::as_str),
    )?;
    push_numeric(
        frames,
        prefix,
        312,
        nickname,
        &[record.nickname.presentation(), prefix],
        &record.given_up_at.get().to_string(),
    )
}

/// The client that asks about people.
#[derive(Clone, Copy)]
pub(super) struct Viewer<'a> {
    /// The relay it is connected to.
    pub(super) relay: &'a str,
    pub(super) nickname: &'a str,
    pub(super) user: UserId,
}

pub(super) fn render_user_query(
    domain: &DomainState,
    viewer: Viewer<'_>,
    query: &UserQuery,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let (prefix, nickname, requester) = (viewer.relay, viewer.nickname, viewer.user);
    match query {
        UserQuery::Who(target) => render_who(domain, viewer, target.as_ref()),
        UserQuery::Whois(target) => render_whois(domain, viewer, target),
        UserQuery::Whowas(_, _) => Err(RuntimeError::InvalidValue),
        UserQuery::Ison(targets) => render_ison(domain, prefix, nickname, requester, targets),
        UserQuery::Userhost(targets) => {
            render_userhost(domain, prefix, nickname, requester, targets)
        }
    }
}

fn render_who(
    domain: &DomainState,
    viewer: Viewer<'_>,
    target: Option<&WhoTarget>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let (prefix, nickname, requester) = (viewer.relay, viewer.nickname, viewer.user);
    let mut frames = Vec::new();
    let mask = match target {
        None => render_who_self(domain, prefix, nickname, requester, &mut frames)?,
        Some(WhoTarget::Nickname(target)) => {
            render_who_nickname(domain, prefix, nickname, requester, target, &mut frames)?
        }
        Some(WhoTarget::Channel(target)) => {
            render_who_channel(domain, viewer, target, &mut frames)?;
            target.presentation()
        }
    };
    push_numeric(
        &mut frames,
        prefix,
        315,
        nickname,
        &[mask],
        "End of WHO list",
    )?;
    Ok(frames)
}

fn render_who_self<'a>(
    domain: &DomainState,
    prefix: &str,
    nickname: &'a str,
    requester: UserId,
    frames: &mut Vec<WireMessage>,
) -> Result<&'a str, RuntimeError> {
    if let Some(session) = domain.project_session(requester, requester) {
        render_who_session(prefix, nickname, "*", &session, None, frames)?;
    }
    Ok(nickname)
}

fn render_who_nickname<'a>(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    target: &'a Nickname,
    frames: &mut Vec<WireMessage>,
) -> Result<&'a str, RuntimeError> {
    if let Some(user_id) = domain.resolve_nickname(target)
        && let Some(session) = domain.project_session(requester, user_id)
    {
        render_who_session(prefix, nickname, "*", &session, None, frames)?;
    }
    Ok(target.presentation())
}

fn render_who_channel(
    domain: &DomainState,
    viewer: Viewer<'_>,
    target: &ChannelName,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    // A hidden channel is answered like an unknown one, only with the end of the list.
    let Ok(channel) = visible_channel(domain, viewer.user, target) else {
        return Ok(());
    };
    for user_id in channel.members() {
        let Some(session) = domain.project_session(viewer.user, user_id) else {
            continue;
        };
        let role = channel.role_of(user_id).ok_or(RuntimeError::InvalidValue)?;
        render_who_session(
            viewer.relay,
            viewer.nickname,
            channel.name().presentation(),
            &session,
            role_prefix(role),
            frames,
        )?;
    }
    Ok(())
}

fn render_who_session(
    prefix: &str,
    nickname: &str,
    channel: &str,
    session: &SessionProjection<'_>,
    role: Option<char>,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let cloak = visible_cloak(&session.public_cloak())?;
    let mut flags = String::from(if session.away_text().is_some() {
        "G"
    } else {
        "H"
    });
    if let Some(role) = role {
        flags.push(role);
    }
    let realname = format!("0 {}", session.display_name().as_str());
    push_numeric(
        frames,
        prefix,
        352,
        nickname,
        &[
            channel,
            cloak.user(),
            cloak.host(),
            prefix,
            session.nickname().presentation(),
            &flags,
        ],
        &realname,
    )
}

fn render_whois(
    domain: &DomainState,
    viewer: Viewer<'_>,
    target: &Nickname,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let (prefix, nickname, requester) = (viewer.relay, viewer.nickname, viewer.user);
    let person = domain.resolve_nickname(target);
    let seen = person.and_then(|user| Some((user, domain.project_session(requester, user)?)));
    let Some((user_id, session)) = seen else {
        return missing_whois(prefix, nickname, target.presentation());
    };
    let cloak = visible_cloak(&session.public_cloak())?;
    let mut frames = Vec::new();
    push_numeric(
        &mut frames,
        prefix,
        311,
        nickname,
        &[
            session.nickname().presentation(),
            cloak.user(),
            cloak.host(),
            "*",
        ],
        session.display_name().as_str(),
    )?;
    push_numeric(
        &mut frames,
        prefix,
        312,
        nickname,
        &[session.nickname().presentation(), prefix],
        "AgenC Relay server",
    )?;
    if let Some(away) = session.away_text() {
        push_numeric(
            &mut frames,
            prefix,
            301,
            nickname,
            &[session.nickname().presentation()],
            away,
        )?;
    }
    render_whois_channels(domain, viewer, user_id, &session, &mut frames)?;
    push_numeric(
        &mut frames,
        prefix,
        318,
        nickname,
        &[session.nickname().presentation()],
        "End of WHOIS",
    )?;
    Ok(frames)
}

/// The channels of a person that the client can see, in the order of their names.
fn render_whois_channels(
    domain: &DomainState,
    viewer: Viewer<'_>,
    target: UserId,
    session: &SessionProjection<'_>,
    frames: &mut Vec<WireMessage>,
) -> Result<(), RuntimeError> {
    let state = domain.session(target).ok_or(RuntimeError::InvalidValue)?;
    let joined = state.joined_channels();
    let seen = joined.filter_map(|channel| domain.channel_seen_by(viewer.user, channel));
    let mut seen: Vec<_> = seen.collect();
    seen.sort_unstable_by_key(|channel| channel.name());
    let name = [session.nickname().presentation()];
    let mut channels = String::new();
    for channel in seen {
        let sign = channel.role_of(target).and_then(role_prefix);
        let entry = String::from_iter(sign) + channel.name().presentation();
        // Many long channel names overflow one line; split like NAMES does.
        if !channels.is_empty()
            && channels.len().saturating_add(entry.len()).saturating_add(1) > NAMES_CHUNK_BYTES
        {
            push_numeric(frames, viewer.relay, 319, viewer.nickname, &name, &channels)?;
            channels.clear();
        }
        if !channels.is_empty() {
            channels.push(' ');
        }
        channels.push_str(&entry);
    }
    push_numeric(frames, viewer.relay, 319, viewer.nickname, &name, &channels)
}

fn missing_whois(
    prefix: &str,
    nickname: &str,
    target: &str,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut frames = Vec::new();
    push_numeric(
        &mut frames,
        prefix,
        401,
        nickname,
        &[target],
        "No such nick",
    )?;
    push_numeric(
        &mut frames,
        prefix,
        318,
        nickname,
        &[target],
        "End of WHOIS",
    )?;
    Ok(frames)
}

fn render_ison(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    targets: &[Nickname],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let online = targets.iter();
    let online = online.filter(|target| is_seen_online(domain, requester, target));
    let online: Vec<_> = online.map(Nickname::presentation).collect();
    one_numeric(prefix, 303, nickname, &[], &online.join(" "))
}

/// Whether the client may know that somebody with this nickname is online.
fn is_seen_online(domain: &DomainState, requester: UserId, nickname: &Nickname) -> bool {
    let user = domain.resolve_nickname(nickname);
    user.is_some_and(|user| domain.project_session(requester, user).is_some())
}

fn render_userhost(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    targets: &[Nickname],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut users = Vec::new();
    for target in targets {
        let person = domain.resolve_nickname(target);
        let seen = person.and_then(|user| domain.project_session(requester, user));
        let Some(session) = seen else {
            continue;
        };
        let cloak = visible_cloak(&session.public_cloak())?;
        let presence = if session.away_text().is_some() {
            '-'
        } else {
            '+'
        };
        users.push(format!(
            "{}={presence}{}@{}",
            session.nickname().presentation(),
            cloak.user(),
            cloak.host(),
        ));
    }
    one_numeric(prefix, 302, nickname, &[], &users.join(" "))
}

pub(super) fn render_presence_query(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    query: &PresenceCommand,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let session = domain
        .session(requester)
        .ok_or(RuntimeError::InvalidValue)?;
    match query {
        PresenceCommand::MonitorList => {
            let mut frames = Vec::new();
            for target in session.monitored_nicknames() {
                push_numeric(
                    &mut frames,
                    prefix,
                    732,
                    nickname,
                    &[],
                    target.presentation(),
                )?;
            }
            push_numeric(
                &mut frames,
                prefix,
                733,
                nickname,
                &[],
                "End of MONITOR list",
            )?;
            Ok(frames)
        }
        PresenceCommand::MonitorStatus => {
            let monitored: Vec<_> = session.monitored_nicknames().cloned().collect();
            monitor_status_frames(domain, prefix, nickname, requester, &monitored)
        }
        _ => Err(RuntimeError::InvalidValue),
    }
}

/// Who of these is online. Somebody whom the client may not see is shown as offline.
pub(crate) fn monitor_status_frames(
    domain: &DomainState,
    prefix: &str,
    nickname: &str,
    requester: UserId,
    targets: &[Nickname],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut frames = Vec::new();
    for target in targets {
        let code = if is_seen_online(domain, requester, target) {
            730
        } else {
            731
        };
        push_numeric(
            &mut frames,
            prefix,
            code,
            nickname,
            &[],
            target.presentation(),
        )?;
    }
    Ok(frames)
}
