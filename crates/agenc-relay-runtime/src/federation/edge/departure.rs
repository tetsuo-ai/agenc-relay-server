//! A PART can name channels that this edge does not know. They have no
//! instance to send, so the edge refuses them in the response to the others.
use super::*;
use agenc_relay_client_wire::WireMessage;

enum Admission {
    Local(Vec<WireMessage>),
    Forward {
        channels: Vec<agenc_relay_types::ChannelInstanceId>,
        reason: String,
        revision: u64,
        requester: ReplyRequester,
        backing: Option<MemoryPermitBatch>,
    },
}

pub(super) fn route(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    identity: (SessionId, UserId),
    command: &CanonicalCommand,
    message: Box<ParsedMessage>,
) -> Result<Routed, (Box<ParsedMessage>, DomainError)> {
    let (operation, requester, backing) = match admit(edge, context, identity.1, command, &message)
    {
        Err(error) => return Err((message, error)),
        Ok(Admission::Local(frames)) => return Ok(Routed::Local { frames, message }),
        Ok(Admission::Forward {
            channels,
            reason,
            revision,
            requester,
            backing,
        }) => (
            FederatedOperation::Part {
                channels,
                reason,
                session_id: identity.0,
                expected_session_revision: revision,
                all_channels: false,
            },
            requester,
            backing,
        ),
    };
    let Ok(prepared) = prepare_request(edge, context, generation, &operation) else {
        return Err((message, DomainError::ServerBusy));
    };
    let pending = PendingKind::for_operation(message, operation, Some((requester, backing)));
    register_request(edge, context, generation, prepared, pending);
    Ok(Routed::Forwarded)
}

fn admit(
    edge: &EdgeFederation,
    context: &mut StateCoreContext,
    user: UserId,
    command: &CanonicalCommand,
    message: &ParsedMessage,
) -> Result<Admission, DomainError> {
    let CanonicalCommandView::Part(targets, reason) = command.view() else {
        return Err(DomainError::InvariantViolation);
    };
    let mut channels = Vec::new();
    channels
        .try_reserve_exact(targets.len())
        .map_err(|_| DomainError::ServerBusy)?;
    let mut unknown = 0;
    for (index, target) in targets.iter().enumerate() {
        if let Some(channel) = edge.replica.channel_by_name(target) {
            channels.push(channel.channel_id);
        } else {
            unknown |= 1u32 << index;
        }
    }
    let session = edge
        .replica
        .session(user)
        .ok_or(DomainError::RegistrationRequired)?;
    let caps = context
        .sessions()
        .capabilities_for_user(user)
        .ok_or(DomainError::RegistrationRequired)?;
    let requester = ReplyRequester::new(session.nickname.presentation(), caps, unknown)?;
    if channels.is_empty() {
        return requester
            .unknown_targets(context.server_prefix(), message)
            .map(Admission::Local);
    }
    channels.sort_unstable();
    let reason = reason.map_or(String::new(), |reason| reason.as_str().to_owned());
    let backing = if message.answer().is_labelled() {
        Some(reserve_departure_backing(
            context,
            channels.capacity(),
            reason.capacity(),
        )?)
    } else {
        None
    };
    Ok(Admission::Forward {
        channels,
        reason,
        revision: session.session_revision.get(),
        requester,
        backing,
    })
}
