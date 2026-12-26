//! The messages that a channel has kept, as a client reads them.

use agenc_relay_client_wire::{CapabilityState, WireMessage};
use agenc_relay_domain::MessageKind;
use agenc_relay_storage::history_records::HistoryMessageRecord;
use agenc_relay_types::ChannelName;

use crate::RuntimeError;
use crate::mutation_render::MessageTags;

/// The lines of the messages, each from the one who said it.
pub(crate) fn lines(
    capabilities: &CapabilityState,
    channel: &ChannelName,
    messages: &[HistoryMessageRecord],
) -> Result<Vec<WireMessage>, RuntimeError> {
    if !capabilities.enabled("draft/chathistory") || !capabilities.enabled("batch") {
        return Err(RuntimeError::InvalidValue);
    }
    messages
        .iter()
        .map(|message| {
            if &message.channel_name != channel {
                return Err(RuntimeError::InvalidValue);
            }
            message_frame(capabilities, message)
        })
        .collect()
}

fn message_frame(
    capabilities: &CapabilityState,
    message: &HistoryMessageRecord,
) -> Result<WireMessage, RuntimeError> {
    message.validate()?;
    let source = &message.sender;
    let prefix =
        agenc_relay_client_wire::user_mask(source.nickname.presentation(), &source.public_cloak)
            .map_err(|_| RuntimeError::InvalidValue)?;
    let command = match message.kind {
        MessageKind::Privmsg => "PRIVMSG",
        MessageKind::Notice => "NOTICE",
        MessageKind::Tagmsg => return Err(RuntimeError::InvalidValue),
    };
    let mut frame = WireMessage::new(
        &prefix,
        command,
        &[message.channel_name.presentation()],
        Some(&message.body),
    )
    .map_err(|_| RuntimeError::InvalidValue)?;
    let tags = MessageTags {
        message_id: message.message_id,
        unix_milliseconds: message.received_unix_milliseconds,
        account_label: source.account_label.as_ref().map(|label| label.as_str()),
        client_only: &message.tags,
    };
    tags.add_to(&mut frame, capabilities)?;
    Ok(frame)
}
