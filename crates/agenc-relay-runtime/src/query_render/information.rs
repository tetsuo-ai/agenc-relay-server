//! What a relay tells about itself and its network.

use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::InformationQuery;

use super::{one_numeric, push_numeric};
use crate::RuntimeError;
use crate::state_core::StateCoreContext;

/// The form of a node's `LUSERS` reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LusersForm {
    /// The counts of the node's own domain, as a single node and a
    /// coordinator answer.
    Counted,
    /// The fixed form an edge answers with: no count, the same on every edge
    /// in every state.
    Static,
}

/// Renders one information query from the node's own configuration and
/// clock, with `LUSERS` in the given form.
pub(crate) fn information_frames(
    context: &StateCoreContext,
    nickname: &str,
    query: InformationQuery,
    lusers: LusersForm,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let prefix = context.server_prefix();
    match query {
        InformationQuery::Motd => render_motd(context, nickname),
        InformationQuery::Lusers => render_lusers(context, nickname, lusers),
        InformationQuery::Version => info_lines(
            prefix,
            nickname,
            &[concat!("arcd-", env!("CARGO_PKG_VERSION"))],
        ),
        InformationQuery::Time => {
            let seconds = context
                .utc_now()
                .map_err(|_| RuntimeError::InvalidValue)?
                .get()
                .to_string();
            one_numeric(prefix, 391, nickname, &[prefix], &seconds)
        }
        InformationQuery::Admin => public_info_lines(
            context,
            nickname,
            &["AgenC network administration is available out of band"],
        ),
        InformationQuery::Info => public_info_lines(
            context,
            nickname,
            &["AgenC IRC daemon", "Privacy-preserving federated chat"],
        ),
        InformationQuery::Links => info_lines(
            prefix,
            nickname,
            &["Server topology is not publicly exposed"],
        ),
    }
}

/// The message of the day, as `MOTD` and the welcome show it.
pub(crate) fn render_motd(
    context: &StateCoreContext,
    nickname: &str,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let prefix = context.server_prefix();
    let Some(motd) = context.motd() else {
        return one_numeric(prefix, 422, nickname, &[], "MOTD File is missing");
    };
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(
            crate::runtime_config::public_text_chunks(motd)
                .count()
                .saturating_add(2),
        )
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    push_numeric(
        &mut frames,
        prefix,
        375,
        nickname,
        &[],
        "Message of the day",
    )?;
    for line in crate::runtime_config::public_text_chunks(motd) {
        push_numeric(&mut frames, prefix, 372, nickname, &[], line)?;
    }
    push_numeric(&mut frames, prefix, 376, nickname, &[], "End of MOTD")?;
    Ok(frames)
}

fn public_info_lines(
    context: &StateCoreContext,
    nickname: &str,
    fallback: &[&str],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let Some(public_info) = context.public_info() else {
        return info_lines(context.server_prefix(), nickname, fallback);
    };
    let prefix = context.server_prefix();
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(
            crate::runtime_config::public_text_chunks(public_info)
                .count()
                .saturating_add(1),
        )
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for line in crate::runtime_config::public_text_chunks(public_info) {
        push_numeric(&mut frames, prefix, 371, nickname, &[], line)?;
    }
    push_numeric(&mut frames, prefix, 374, nickname, &[], "End of INFO")?;
    Ok(frames)
}

/// How many users and channels there are, as `LUSERS` and the welcome tell it. Hidden channels are
/// not counted. No relay says how many users are connected to itself, because that would help to
/// find out at which relay somebody is.
pub(crate) fn render_lusers(
    context: &StateCoreContext,
    nickname: &str,
    form: LusersForm,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let prefix = context.server_prefix();
    let local = "Local counts are not published by this server";
    let mut lines = Vec::new();
    match form {
        LusersForm::Counted => {
            let users = context.domain().session_count();
            let channels = context.domain().listed_channel_count().to_string();
            let network = format!("There are {users} users on this network");
            push_numeric(&mut lines, prefix, 251, nickname, &[], &network)?;
            let formed = "channels formed";
            push_numeric(&mut lines, prefix, 254, nickname, &[&channels], formed)?;
            push_numeric(&mut lines, prefix, 255, nickname, &[], local)?;
            let global = format!("Current global users: {users}");
            push_numeric(&mut lines, prefix, 266, nickname, &[], &global)?;
        }
        LusersForm::Static => {
            let network = "User counts are not published by this server";
            push_numeric(&mut lines, prefix, 251, nickname, &[], network)?;
            push_numeric(&mut lines, prefix, 255, nickname, &[], local)?;
        }
    }
    Ok(lines)
}

fn info_lines(
    prefix: &str,
    nickname: &str,
    lines: &[&str],
) -> Result<Vec<WireMessage>, RuntimeError> {
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(lines.len().saturating_add(1))
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for line in lines {
        push_numeric(&mut frames, prefix, 371, nickname, &[], line)?;
    }
    push_numeric(&mut frames, prefix, 374, nickname, &[], "End of INFO")?;
    Ok(frames)
}
