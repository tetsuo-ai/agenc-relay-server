//! A message to several targets is one request. The coordinator resolves the
//! nicknames. A channel that this edge does not know has no instance to
//! send, so the edge refuses it in the response to the others.
use super::*;
use agenc_relay_domain::MessageCommand;

pub(super) fn route(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    (session, user): (SessionId, UserId),
    command: &MessageCommand,
    message: Box<ParsedMessage>,
) -> Result<Routed, (Box<ParsedMessage>, DomainError)> {
    let (operation, unknown) = match message_operation(edge, session, &message, command) {
        Ok(parts) => parts,
        Err(error) => return Err((message, error)),
    };
    let Some((session, caps)) = edge
        .replica
        .session(user)
        .zip(context.sessions().capabilities_for_user(user))
    else {
        return Err((message, DomainError::RegistrationRequired));
    };
    let requester = match ReplyRequester::new(session.nickname.presentation(), caps, unknown) {
        Ok(requester) => requester,
        Err(error) => return Err((message, error)),
    };
    let Some(operation) = operation else {
        let frames = requester.unknown_targets(context.server_prefix(), &message);
        return Routed::local(frames, message);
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
            echo_channels: Some(EchoChannels::Message(requester)),
        },
    );
    Ok(Routed::Forwarded)
}
