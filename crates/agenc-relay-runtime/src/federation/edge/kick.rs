//! A KICK names its targets by nickname and the coordinator finds the
//! members. The edge matches their removals with the names its client sent.
use super::*;
use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::federation::SourceView;
use agenc_relay_types::ChannelInstanceId;

#[cfg(test)]
#[path = "tests/kick.rs"]
mod tests;

pub(crate) struct KickRequester {
    channel: ChannelInstanceId,
    revision: u64,
    pub(super) origin: ReplyRequester,
}

pub(super) fn route(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    identity: (SessionId, UserId),
    command: &CanonicalCommand,
    message: Box<ParsedMessage>,
) -> Result<Routed, (Box<ParsedMessage>, DomainError)> {
    let (requester, operation) = match admit(edge, context, identity, command) {
        Ok(admission) => admission,
        Err(error) => return Err((message, error)),
    };
    let Ok(prepared) = prepare_request(edge, context, generation, &operation) else {
        return Err((message, DomainError::ServerBusy));
    };
    register_request(
        edge,
        context,
        generation,
        prepared,
        PendingKind::Command {
            message,
            echo_channels: Some(EchoChannels::Kick(requester)),
        },
    );
    Ok(Routed::Forwarded)
}

fn admit(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    (session, actor): (SessionId, UserId),
    command: &CanonicalCommand,
) -> Result<(KickRequester, FederatedOperation), DomainError> {
    let CanonicalCommandView::Kick(channel, targets, reason) = command.view() else {
        return Err(DomainError::InvariantViolation);
    };
    let detail = edge
        .replica
        .channel_by_name(channel)
        .ok_or(DomainError::SecretUnavailable)?;
    let (source, caps) = edge
        .replica
        .session(actor)
        .zip(context.sessions().capabilities_for_user(actor))
        .ok_or(DomainError::RegistrationRequired)?;
    let requester = KickRequester {
        channel: detail.channel_id,
        revision: detail.channel_revision.get(),
        origin: ReplyRequester::new(source.nickname.presentation(), caps, 0)?,
    };
    let operation = FederatedOperation::Kick {
        session_id: session,
        channel_id: detail.channel_id,
        targets: targets
            .iter()
            .map(|target| target.canonical().to_owned())
            .collect(),
        expected_channel_revision: detail.channel_revision.get(),
        reason: reason.map_or_else(String::new, |text| text.as_str().to_owned()),
    };
    Ok((requester, operation))
}

impl KickRequester {
    /// How many removals the request can bring, when this is one of them.
    pub(in crate::federation::edge) fn echo_targets(
        &self,
        message: &ParsedMessage,
        channel: ChannelInstanceId,
        revision: u64,
        target: &SourceView,
        reason: &str,
    ) -> Option<usize> {
        if self.channel != channel
            || revision <= self.revision
            || message.trailing().unwrap_or("") != reason
        {
            return None;
        }
        let names = message.middle().get(1)?;
        names
            .split(',')
            .any(|name| name.eq_ignore_ascii_case(target.nickname.presentation()))
            .then(|| names.split(',').count())
    }
}

/// Every target of a KICK is removed or refused at most once, whichever
/// arrives first. A missing role names the channel, not the target.
pub(in crate::federation::edge) fn check_evidence<'a>(
    message: &ParsedMessage,
    echoes: impl Iterator<Item = &'a WireMessage>,
    replies: &[WireMessage],
) -> Result<(), Violation> {
    let [channel, names] = message.middle() else {
        return Err(Violation::Consistency);
    };
    let mut open: Vec<&str> = names.split(',').collect();
    for frame in echoes {
        settle(
            &mut open,
            confirmed_target(channel, message.trailing(), frame)?,
        )?;
    }
    let mut unnamed = 0;
    for reply in replies {
        match (reply.command(), reply.middle()) {
            ("441", [_, name, _]) => settle(&mut open, name)?,
            ("482", [_, _]) => unnamed += 1,
            _ => return Err(Violation::Consistency),
        }
    }
    if unnamed > open.len() {
        return Err(Violation::Consistency);
    }
    Ok(())
}

fn settle(open: &mut Vec<&str>, target: &str) -> Result<(), Violation> {
    let index = open
        .iter()
        .position(|name| name.eq_ignore_ascii_case(target))
        .ok_or(Violation::Consistency)?;
    open.swap_remove(index);
    Ok(())
}

fn confirmed_target<'a>(
    original: &str,
    reason: Option<&str>,
    frame: &'a WireMessage,
) -> Result<&'a str, Violation> {
    let [channel, name] = frame.middle() else {
        return Err(Violation::Consistency);
    };
    if frame.command() != "KICK"
        || !channel.eq_ignore_ascii_case(original)
        || frame.trailing().unwrap_or("") != reason.unwrap_or("")
    {
        return Err(Violation::Consistency);
    }
    Ok(name)
}
