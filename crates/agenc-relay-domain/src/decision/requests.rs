//! What a plan needs from outside: the clocks, random identifiers and the verdicts on channel keys.
//!
//! The domain says what it needs, and whoever asked comes back with it.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    ChannelInstanceId, EntryId, InviteId, MessageId, MonotonicTick, UtcMillisecond,
};

use crate::command::CanonicalCommandData;
use crate::{
    CanonicalCommand, ChannelNameValue, DomainError, DomainState, ModeChange, ModeCommand,
};

/// Purpose bound to one fresh random identifier request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyPurpose {
    /// A new channel creation at this target index.
    ChannelInstance(u8),
    /// A message to the target at this index, or a new topic.
    Message(u8),
    /// One single-use channel invitation.
    Invite,
    /// One new typed mask-list entry.
    MaskEntry(u8),
}

/// One explicit clock, entropy, or expensive verification request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalInputRequest {
    /// Obtain one trusted UTC second for display or retention state.
    UtcNow {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
    },
    /// Obtain one process-local monotonic tick for expiry policy.
    MonotonicNow {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
    },
    /// Fill one purpose-bound identifier from operating-system entropy.
    Entropy {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Domain purpose that prevents substitution.
        purpose: EntropyPurpose,
        /// Exact number of requested bytes.
        bytes: u8,
    },
    /// Run the real-or-dummy channel-key verification class.
    ChannelKeyVerification {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Canonical JOIN target position.
        target_index: u8,
    },
    /// Derive and return one verifier for a `MODE +k` change.
    ChannelKeyConstruction {
        /// Stable position in this plan's external request vector.
        request_sequence: u16,
        /// Canonical MODE change position.
        change_index: u8,
    },
}

impl ExternalInputRequest {
    /// Returns this request's stable identity inside the plan.
    #[must_use]
    pub const fn request_sequence(self) -> u16 {
        match self {
            Self::UtcNow { request_sequence }
            | Self::MonotonicNow { request_sequence }
            | Self::Entropy {
                request_sequence, ..
            }
            | Self::ChannelKeyVerification {
                request_sequence, ..
            }
            | Self::ChannelKeyConstruction {
                request_sequence, ..
            } => request_sequence,
        }
    }
}

/// Complete caller-supplied results for one external request vector.
#[derive(Default)]
pub struct ExternalInputs {
    /// The wall clock, when requested.
    pub utc_now: Option<UtcMillisecond>,
    /// Reports that a requested wall-clock read failed.
    pub wall_clock_unavailable: bool,
    /// Monotonic policy time, when requested.
    pub monotonic_now: Option<MonotonicTick>,
    /// Fresh channel identities in request order.
    pub channel_ids: Vec<ChannelInstanceId>,
    /// Fresh message identities in request order.
    pub message_ids: Vec<MessageId>,
    /// Fresh invitation identities in request order.
    pub invite_ids: Vec<InviteId>,
    /// Fresh list-entry identities in request order.
    pub entry_ids: Vec<EntryId>,
    /// Whether the keys of a JOIN fit, by the place of the channel. A key without a verdict was not
    /// tried, and the JOIN is refused for its channel.
    pub key_verdicts: BTreeMap<u8, bool>,
    /// Derived channel-key verifiers in mode-change order.
    pub key_verifiers: Vec<crate::ChannelKeyVerifier>,
    /// The names that encrypted channels have, of those that a JOIN names.
    pub encrypted_channels: BTreeSet<ChannelNameValue>,
    /// The time of the last message that a channel keeps.
    pub last_messages: BTreeMap<ChannelInstanceId, UtcMillisecond>,
}

enum RequestShape {
    Utc,
    Monotonic,
    Entropy(EntropyPurpose, u8),
    Key(u8),
    KeyConstruction(u8),
}

fn push_request(
    requests: &mut Vec<ExternalInputRequest>,
    shape: RequestShape,
) -> Result<(), DomainError> {
    let request_sequence = u16::try_from(requests.len()).map_err(|_| DomainError::Overflow)?;
    let request = match shape {
        RequestShape::Utc => ExternalInputRequest::UtcNow { request_sequence },
        RequestShape::Monotonic => ExternalInputRequest::MonotonicNow { request_sequence },
        RequestShape::Entropy(purpose, bytes) => ExternalInputRequest::Entropy {
            request_sequence,
            purpose,
            bytes,
        },
        RequestShape::Key(target_index) => ExternalInputRequest::ChannelKeyVerification {
            request_sequence,
            target_index,
        },
        RequestShape::KeyConstruction(change_index) => {
            ExternalInputRequest::ChannelKeyConstruction {
                request_sequence,
                change_index,
            }
        }
    };
    requests
        .try_reserve(1)
        .map_err(|_| DomainError::AllocationFailed)?;
    requests.push(request);
    Ok(())
}

fn topic_requests(requests: &mut Vec<ExternalInputRequest>) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Utc)?;
    push_request(
        requests,
        RequestShape::Entropy(EntropyPurpose::Message(0), 16),
    )
}

fn invite_requests(requests: &mut Vec<ExternalInputRequest>) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Monotonic)?;
    push_request(requests, RequestShape::Utc)?;
    push_request(requests, RequestShape::Entropy(EntropyPurpose::Invite, 16))
}

pub(super) fn mode_requests(
    changes: &[ModeChange],
    requests: &mut Vec<ExternalInputRequest>,
) -> Result<(), DomainError> {
    let mut needs_utc = false;
    for (index, change) in changes.iter().enumerate() {
        if matches!(change, ModeChange::JoinKey(true)) {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            push_request(requests, RequestShape::KeyConstruction(index))?;
        }
        if matches!(change, ModeChange::AddMask { .. }) {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            push_request(
                requests,
                RequestShape::Entropy(EntropyPurpose::MaskEntry(index), 16),
            )?;
            needs_utc = true;
        }
    }
    if needs_utc {
        push_request(requests, RequestShape::Utc)?;
    }
    Ok(())
}

pub(super) fn message_requests(
    targets: usize,
    requests: &mut Vec<ExternalInputRequest>,
) -> Result<(), DomainError> {
    push_request(requests, RequestShape::Utc)?;
    for index in 0..targets {
        let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
        push_request(
            requests,
            RequestShape::Entropy(EntropyPurpose::Message(index), 16),
        )?;
    }
    Ok(())
}

pub(super) fn validate_external_inputs(
    requests: &[ExternalInputRequest],
    inputs: &ExternalInputs,
) -> Result<(), DomainError> {
    let expected_utc = requests
        .iter()
        .any(|request| matches!(request, ExternalInputRequest::UtcNow { .. }));
    let expected_monotonic = requests
        .iter()
        .any(|request| matches!(request, ExternalInputRequest::MonotonicNow { .. }));
    validate_requested_clocks(expected_utc, expected_monotonic, inputs)?;
    let counts = request_counts(requests);
    if inputs.channel_ids.len() != counts.channel_ids
        || inputs.message_ids.len() != counts.message_ids
        || inputs.invite_ids.len() != counts.invite_ids
        || inputs.entry_ids.len() != counts.entry_ids
        || inputs.key_verifiers.len() != counts.key_verifiers
        || !inputs
            .key_verdicts
            .keys()
            .all(|place| is_key_asked_for(requests, *place))
    {
        return Err(DomainError::ExternalInputMismatch);
    }
    Ok(())
}

fn is_key_asked_for(requests: &[ExternalInputRequest], place: u8) -> bool {
    requests.iter().any(|request| {
        matches!(
            request,
            ExternalInputRequest::ChannelKeyVerification { target_index, .. }
                if *target_index == place
        )
    })
}

pub(super) fn validate_requested_clocks(
    expected_utc: bool,
    expected_monotonic: bool,
    inputs: &ExternalInputs,
) -> Result<(), DomainError> {
    if inputs.wall_clock_unavailable {
        if !expected_utc || inputs.utc_now.is_some() {
            return Err(DomainError::ExternalInputMismatch);
        }
        return Err(DomainError::WallClockUnavailable);
    }
    if expected_utc != inputs.utc_now.is_some()
        || expected_monotonic != inputs.monotonic_now.is_some()
    {
        return Err(DomainError::ExternalInputMismatch);
    }
    Ok(())
}

#[derive(Default)]
struct RequestCounts {
    channel_ids: usize,
    message_ids: usize,
    invite_ids: usize,
    entry_ids: usize,
    key_verifiers: usize,
}

fn request_counts(requests: &[ExternalInputRequest]) -> RequestCounts {
    let mut counts = RequestCounts::default();
    for request in requests {
        match request {
            ExternalInputRequest::Entropy { purpose, .. } => match purpose {
                EntropyPurpose::ChannelInstance(_) => counts.channel_ids += 1,
                EntropyPurpose::Message(_) => counts.message_ids += 1,
                EntropyPurpose::Invite => counts.invite_ids += 1,
                EntropyPurpose::MaskEntry(_) => counts.entry_ids += 1,
            },
            ExternalInputRequest::ChannelKeyConstruction { .. } => counts.key_verifiers += 1,
            ExternalInputRequest::UtcNow { .. }
            | ExternalInputRequest::MonotonicNow { .. }
            | ExternalInputRequest::ChannelKeyVerification { .. } => {}
        }
    }
    counts
}

pub(super) fn take_one<Value>(values: &mut Vec<Value>) -> Result<Value, DomainError> {
    if values.len() != 1 {
        return Err(DomainError::ExternalInputMismatch);
    }
    values.pop().ok_or(DomainError::ExternalInputMismatch)
}

pub(super) fn contains_duplicate<Value: Eq>(values: &[Value]) -> bool {
    values.iter().enumerate().any(|(index, value)| {
        values
            .get(index + 1..)
            .is_some_and(|remaining| remaining.contains(value))
    })
}

impl DomainState {
    pub(super) fn external_requests(
        &self,
        command: &CanonicalCommand,
    ) -> Result<Vec<ExternalInputRequest>, DomainError> {
        let mut requests = Vec::new();
        match command.data() {
            CanonicalCommandData::Join(targets) => self.join_requests(targets, &mut requests)?,
            CanonicalCommandData::TopicSet(_, _) => topic_requests(&mut requests)?,
            CanonicalCommandData::Invite(_, _) => invite_requests(&mut requests)?,
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(_, changes)) => {
                mode_requests(changes, &mut requests)?;
            }
            CanonicalCommandData::Message(message) => {
                message_requests(message.targets().len(), &mut requests)?;
            }
            _ => {}
        }
        Ok(requests)
    }

    pub(super) fn join_requests(
        &self,
        targets: &[crate::ChannelTarget],
        requests: &mut Vec<ExternalInputRequest>,
    ) -> Result<(), DomainError> {
        if !targets.is_empty() {
            push_request(requests, RequestShape::Utc)?;
            // Only an invitation needs it. But while a key is compared somebody can be invited, or
            // the channel can be closed.
            push_request(requests, RequestShape::Monotonic)?;
        }
        for (index, target) in targets.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| DomainError::Overflow)?;
            if !self.channel_names.contains_key(target.name()) {
                push_request(
                    requests,
                    RequestShape::Entropy(EntropyPurpose::ChannelInstance(index), 16),
                )?;
            }
            if target.key_supplied() {
                push_request(requests, RequestShape::Key(index))?;
            }
        }
        Ok(())
    }
}
