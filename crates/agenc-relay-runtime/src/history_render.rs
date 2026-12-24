//! Original public message identities rendered inside one bounded history batch.

use agenc_relay_client_wire::{Answer, CapabilityState, RenderError, WireMessage};
use agenc_relay_domain::{ChannelNameValue, MessageKind};
use agenc_relay_storage::history_records::HistoryMessageRecord;

use crate::RuntimeError;
use crate::mutation_render::MessageTags;

const MAX_PAGE_BYTES: usize = 65_536;

pub(crate) struct PageInput<'a> {
    pub(crate) prefix: &'a str,
    pub(crate) capabilities: &'a CapabilityState,
    pub(crate) channel: &'a ChannelNameValue,
    pub(crate) messages: &'a [HistoryMessageRecord],
    pub(crate) last: bool,
}

/// Renders one page into the batch of its answer, which the first page opens.
pub(crate) fn page(
    answer: &mut Answer,
    input: PageInput<'_>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    if !input.capabilities.enabled("draft/chathistory")
        || !input.capabilities.enabled("batch")
        || input.messages.len() > crate::state_core::history::HISTORY_PAGE_MESSAGES
    {
        return Err(RuntimeError::InvalidValue);
    }
    let invalid = |_: RenderError| RuntimeError::InvalidValue;
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(input.messages.len() + 2)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    if !answer.is_open() {
        frames.push(
            answer
                .open_history(input.prefix, input.channel.presentation())
                .map_err(invalid)?,
        );
    }
    let messages = input
        .messages
        .iter()
        .map(|message| {
            if &message.channel_name != input.channel {
                return Err(RuntimeError::InvalidValue);
            }
            message_frame(input.capabilities, message)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let messages = if input.last {
        answer.finish(input.prefix, messages)
    } else {
        answer.part(input.prefix, messages)
    };
    frames.extend(messages.map_err(invalid)?);
    check_bytes(&frames)?;
    Ok(frames)
}

fn check_bytes(frames: &[WireMessage]) -> Result<(), RuntimeError> {
    let bytes = frames.iter().try_fold(0_usize, |sum, frame| {
        sum.checked_add(
            frame
                .measure()
                .map_err(|_| RuntimeError::InvalidValue)?
                .bytes(),
        )
        .ok_or(RuntimeError::Overflow)
    })?;
    if bytes > MAX_PAGE_BYTES {
        return Err(RuntimeError::LimitExceeded);
    }
    Ok(())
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
