//! What a plan needs from outside: the clocks, random identifiers and the work on channel keys.
//!
//! The domain says what it needs, and whoever asked comes back with it.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    ChannelInstanceId, ChannelName, EntryId, InviteId, MessageId, MonotonicTick, UtcMillisecond,
};

use crate::command::CanonicalCommandData;
use crate::{CanonicalCommand, ChannelTarget, DomainError, DomainState, ModeChange, ModeCommand};

/// What a random identifier is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyPurpose {
    /// A channel that a JOIN makes.
    ChannelInstance,
    /// A message to one target, or a topic.
    Message,
    /// An invitation.
    Invite,
    /// An entry of a mask list.
    MaskEntry,
}

/// Something that a plan needs from outside.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalInputRequest {
    /// The time.
    UtcNow,
    /// The clock that is never set back. An invitation ends by it.
    MonotonicNow,
    /// Random bytes for an identifier.
    Entropy(EntropyPurpose),
    /// Whether the key fits that a JOIN has for the channel at this place.
    ChannelKeyVerification(u8),
    /// The verifier of the key that the mode change at this place sets.
    ChannelKeyConstruction(u8),
}

/// What whoever was asked comes back with. Identifiers are in the order of the requests.
#[derive(Default)]
pub struct ExternalInputs {
    /// The time.
    pub utc_now: Option<UtcMillisecond>,
    /// The clock that is never set back.
    pub monotonic_now: Option<MonotonicTick>,
    /// The identifiers of new channels.
    pub channel_ids: Vec<ChannelInstanceId>,
    /// The identifiers of messages.
    pub message_ids: Vec<MessageId>,
    /// The identifiers of invitations.
    pub invite_ids: Vec<InviteId>,
    /// The identifiers of entries in mask lists.
    pub entry_ids: Vec<EntryId>,
    /// Whether the keys of a JOIN fit, by the place of the channel. A key without a verdict was not
    /// tried, and the JOIN is refused for its channel.
    pub key_verdicts: BTreeMap<u8, bool>,
    /// The verifiers of the keys that mode changes set.
    pub key_verifiers: Vec<crate::ChannelKeyVerifier>,
    /// The names that encrypted channels have, of those that a JOIN names.
    pub encrypted_channels: BTreeSet<ChannelName>,
    /// The time of the last message that a channel keeps.
    pub last_messages: BTreeMap<ChannelInstanceId, UtcMillisecond>,
}

impl DomainState {
    pub(super) fn external_requests(
        &self,
        command: &CanonicalCommand,
    ) -> Result<Vec<ExternalInputRequest>, DomainError> {
        let requests = match command.data() {
            CanonicalCommandData::Join(targets) => self.join_requests(targets)?,
            CanonicalCommandData::TopicSet(_, _) => message_requests(1),
            CanonicalCommandData::Invite(_, _) => vec![
                ExternalInputRequest::MonotonicNow,
                ExternalInputRequest::UtcNow,
                ExternalInputRequest::Entropy(EntropyPurpose::Invite),
            ],
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(_, changes)) => {
                mode_requests(changes)?
            }
            CanonicalCommandData::Message(message) => message_requests(message.targets().len()),
            _ => Vec::new(),
        };
        Ok(requests)
    }

    fn join_requests(
        &self,
        targets: &[ChannelTarget],
    ) -> Result<Vec<ExternalInputRequest>, DomainError> {
        // Only an invitation needs the second clock. But while a key is compared somebody can be
        // invited, or the channel can be closed.
        let mut requests = vec![
            ExternalInputRequest::UtcNow,
            ExternalInputRequest::MonotonicNow,
        ];
        for (index, target) in targets.iter().enumerate() {
            if !self.channel_names.contains_key(target.name()) {
                let purpose = EntropyPurpose::ChannelInstance;
                requests.push(ExternalInputRequest::Entropy(purpose));
            }
            if target.key_supplied() {
                let place = place(index)?;
                requests.push(ExternalInputRequest::ChannelKeyVerification(place));
            }
        }
        Ok(requests)
    }
}

fn mode_requests(changes: &[ModeChange]) -> Result<Vec<ExternalInputRequest>, DomainError> {
    let new_entry = ExternalInputRequest::Entropy(EntropyPurpose::MaskEntry);
    let mut requests = Vec::new();
    for (index, change) in changes.iter().enumerate() {
        match change {
            ModeChange::JoinKey(true) => {
                let place = place(index)?;
                requests.push(ExternalInputRequest::ChannelKeyConstruction(place));
            }
            ModeChange::AddMask { .. } => requests.push(new_entry),
            _ => {}
        }
    }
    if requests.contains(&new_entry) {
        requests.push(ExternalInputRequest::UtcNow);
    }
    Ok(requests)
}

fn message_requests(targets: usize) -> Vec<ExternalInputRequest> {
    let mut requests = vec![ExternalInputRequest::Entropy(EntropyPurpose::Message); targets];
    requests.push(ExternalInputRequest::UtcNow);
    requests
}

fn place(index: usize) -> Result<u8, DomainError> {
    u8::try_from(index).map_err(|_| DomainError::Overflow)
}

/// Checks that somebody came back with what was asked for, and with nothing else.
pub(super) fn validate_external_inputs(
    requests: &[ExternalInputRequest],
    inputs: &ExternalInputs,
) -> Result<(), DomainError> {
    use ExternalInputRequest::{
        ChannelKeyConstruction, ChannelKeyVerification, Entropy, MonotonicNow, UtcNow,
    };
    let is_asked = |request| requests.contains(&request);
    let identifiers = |purpose| {
        let wanted = requests
            .iter()
            .filter(|request| **request == Entropy(purpose));
        wanted.count()
    };
    let new_keys = requests.iter();
    let new_keys = new_keys.filter(|request| matches!(request, ChannelKeyConstruction(_)));
    let mut verdicts = inputs.key_verdicts.keys();
    let fits = inputs.utc_now.is_some() == is_asked(UtcNow)
        && inputs.monotonic_now.is_some() == is_asked(MonotonicNow)
        && inputs.channel_ids.len() == identifiers(EntropyPurpose::ChannelInstance)
        && inputs.message_ids.len() == identifiers(EntropyPurpose::Message)
        && inputs.invite_ids.len() == identifiers(EntropyPurpose::Invite)
        && inputs.entry_ids.len() == identifiers(EntropyPurpose::MaskEntry)
        && inputs.key_verifiers.len() == new_keys.count()
        && verdicts.all(|place| is_asked(ChannelKeyVerification(*place)));
    if fits {
        Ok(())
    } else {
        Err(DomainError::ExternalInputMismatch)
    }
}

pub(super) fn contains_duplicate<Value: Eq>(values: &[Value]) -> bool {
    values.iter().enumerate().any(|(index, value)| {
        values
            .get(index + 1..)
            .is_some_and(|remaining| remaining.contains(value))
    })
}
