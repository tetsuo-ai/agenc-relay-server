//! What the values of one structure have to be, and how its fields go together.
//!
//! What an object says about the copy of an edge, or about another object, is checked where these
//! are known.

use agenc_relay_types::{
    AccountId, AccountLabel, ChannelMode, ChannelName, DisplayName, FederationEventKind,
    FederationMessageKind, FederationOpcode, FederationProjectionKind, FederationResultKind,
    LoginMechanism, MAPPING_DESCRIPTORS, Nickname, PublicCloak, TargetKind, TypedMask,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::codec::{
    CodecError, DecodeBudget, FederationSemanticValidator, SchemaObject, SemanticValidator,
    WireValue, decode_one_without_embedded, measured_fields_len,
};
use crate::objects::{
    event_schema_name, operation_schema_name, projection_schema_name, result_schema_name,
};
use crate::schema::SchemaDescriptor;

const USER_ID_BYTES: usize = 16;
/// The most bytes of a result with a page of an answer.
const MAX_PAGE_BYTES: usize = 65_536;
/// The most bytes that the keys and values of one message's client tags have.
const MAX_CLIENT_TAG_BYTES: usize = 1_024;

impl SemanticValidator for FederationSemanticValidator {
    fn validate_schema(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
        validate_schema_semantics(schema, fields)
    }

    fn validate_embedded(
        schema: &SchemaDescriptor,
        fields: &[WireValue],
        budget: &mut DecodeBudget,
        depth: usize,
        pending: &mut Vec<(SchemaObject, usize)>,
    ) -> Result<(), CodecError> {
        validate_embedded_semantics(schema, fields, budget, depth, pending)
    }
}

pub(crate) fn validate_schema_semantics(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    if schema.name.starts_with("event.") {
        return validate_event_schema(schema, fields);
    }
    if schema.name.starts_with("operation.") {
        return validate_operation_schema(schema, fields);
    }
    if schema.name.starts_with("result.") {
        return validate_result_schema(schema, fields);
    }
    match schema.name {
        "FederationActorView" => {
            validate_presence_payload(schema, fields, "user_present", "source")
        }
        "FederationAccountProjection" => {
            validate_account(opaque_field(schema, fields, "account_id")?)
        }
        "FederationChannelDetail" => validate_channel_detail(schema, fields),
        "FederationChannelName" => validate_channel_name(schema, fields),
        "FederationClientTag" => validate_client_tag(schema, fields),
        "FederationDeliveredMessage" => validate_delivered_message(schema, fields),
        "FederationHistoryMessage" => validate_history_message(schema, fields),
        "FederationHistoryAuthorization" => validate_optional_account(schema, fields),
        "FederationMembershipView" => validate_membership_view(schema, fields),
        "FederationNickname" => validate_nickname(schema, fields),
        "FederationOrigin" => validate_origin(schema, fields),
        "FederationParameter" => validate_parameter(schema, fields),
        "FederationPublicCloak" => validate_public_cloak(schema, fields),
        "FederationReply" => validate_reply(schema, fields),
        "FederationRequest" => validate_request_envelope(schema, fields),
        "FederationResult" => validate_result_envelope(schema, fields),
        "FederationSessionEventView" => validate_channel_order(schema, fields, "value"),
        "FederationSessionProjection" => validate_session_projection(schema, fields),
        "FederationSourceView" => validate_account_label(schema, fields),
        "FederationTypedMask" => validate_typed_mask(schema, fields),
        "PrincipalRef" => validate_principal(schema, fields),
        _ => Ok(()),
    }
}

fn validate_event_schema(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    match schema.name {
        "event.away_changed" => validate_away_fields(schema, fields),
        "event.display_name_changed" | "event.member_joined" => {
            validate_display_name(schema, fields, "display_name")
        }
        "event.kicked" | "event.member_parted" => validate_departure(schema, fields),
        "event.presence_changed" => {
            validate_ordered_user_ids(opaque_field(schema, fields, "watcher_user_ids")?)
        }
        "event.session_hidden" => validate_session_hidden(schema, fields),
        "event.topic_changed" => validate_topic_change(schema, fields),
        _ => Ok(()),
    }
}

fn validate_operation_schema(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    match schema.name {
        "operation.command" => validate_command(schema, fields),
        "operation.session_close" => validate_line_text(opaque_field(schema, fields, "reason")?),
        "operation.session_open" => validate_session_open(schema, fields),
        "operation.login" => validate_login(schema, fields),
        _ => Ok(()),
    }
}

fn validate_result_schema(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    match schema.name {
        "result.failed" => validate_failed_result(schema, fields),
        "result.history_page" => validate_history_page(schema, fields),
        "result.session_registered" => validate_optional_account(schema, fields),
        _ => Ok(()),
    }
}

pub(crate) fn validate_embedded_semantics(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    match schema.name {
        "FederationActorView" => validate_optional_embedded(
            schema,
            fields,
            "source",
            "FederationSourceView",
            budget,
            depth,
            pending,
        ),
        "FederationSessionEventView" => validate_optional_embedded(
            schema,
            fields,
            "home_session_projection",
            "FederationSessionProjection",
            budget,
            depth,
            pending,
        ),
        "FederationEvent"
        | "FederationProjectionValue"
        | "FederationRequest"
        | "FederationResult" => {
            validate_discriminated_embedded(schema, fields, budget, depth, pending)
        }
        "FederationInviteEventView" => validate_optional_embedded(
            schema,
            fields,
            "local_invite_projection",
            "FederationInviteProjection",
            budget,
            depth,
            pending,
        ),
        "FederationProjectedModeChange" => {
            validate_projected_mode_embedded(schema, fields, budget, depth, pending)
        }
        _ => Ok(()),
    }
}

fn validate_discriminated_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    let (kind_field, value_field) = match schema.name {
        "FederationEvent" => ("event_kind", "event"),
        "FederationProjectionValue" => ("projection_kind", "value"),
        "FederationRequest" => ("opcode", "operation"),
        "FederationResult" => ("result_kind", "result"),
        _ => return Err(CodecError::SchemaMismatch),
    };
    let kind = unsigned_field(schema, fields, kind_field)?;
    let nested_schema = discriminated_arm(schema.name, kind)?;
    validate_embedded(
        schema,
        fields,
        value_field,
        nested_schema,
        budget,
        depth,
        pending,
    )
}

fn projected_mode(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<ChannelMode, CodecError> {
    let mode = unsigned_field(schema, fields, "mode")?;
    let mode = u16::try_from(mode).map_err(|_| CodecError::UnknownDiscriminant)?;
    ChannelMode::from_wire(mode).map_err(|_| CodecError::UnknownDiscriminant)
}

fn discriminated_arm(owner_schema: &str, kind: u64) -> Result<&'static str, CodecError> {
    let kind = u16::try_from(kind).map_err(|_| CodecError::UnknownDiscriminant)?;
    match owner_schema {
        "FederationEvent" => FederationEventKind::from_wire(kind).map(event_schema_name),
        "FederationProjectionValue" => {
            FederationProjectionKind::from_wire(kind).map(projection_schema_name)
        }
        "FederationRequest" => FederationOpcode::from_wire(kind).map(operation_schema_name),
        "FederationResult" => FederationResultKind::from_wire(kind).map(result_schema_name),
        _ => return Err(CodecError::SchemaMismatch),
    }
    .map_err(|_| CodecError::UnknownDiscriminant)
}

fn field<'a>(
    schema: &SchemaDescriptor,
    fields: &'a [WireValue],
    name: &str,
) -> Result<&'a WireValue, CodecError> {
    schema
        .fields
        .iter()
        .zip(fields)
        .find_map(|(descriptor, value)| (descriptor.name == name).then_some(value))
        .ok_or(CodecError::SchemaMismatch)
}

fn unsigned_field(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    name: &str,
) -> Result<u64, CodecError> {
    match field(schema, fields, name)? {
        WireValue::Unsigned(value) => Ok(*value),
        _ => Err(CodecError::TypeMismatch),
    }
}

fn opaque_field<'a>(
    schema: &SchemaDescriptor,
    fields: &'a [WireValue],
    name: &str,
) -> Result<&'a [u8], CodecError> {
    match field(schema, fields, name)? {
        WireValue::Opaque(value) => Ok(value),
        _ => Err(CodecError::TypeMismatch),
    }
}

fn structure_field<'a>(
    schema: &SchemaDescriptor,
    fields: &'a [WireValue],
    name: &str,
) -> Result<&'a SchemaObject, CodecError> {
    match field(schema, fields, name)? {
        WireValue::Structure(value) => Ok(value),
        _ => Err(CodecError::TypeMismatch),
    }
}

fn vector_field<'a>(
    schema: &SchemaDescriptor,
    fields: &'a [WireValue],
    name: &str,
) -> Result<&'a [SchemaObject], CodecError> {
    match field(schema, fields, name)? {
        WireValue::Vector(value) => Ok(value),
        _ => Err(CodecError::TypeMismatch),
    }
}

fn semantic(condition: bool) -> Result<(), CodecError> {
    if condition {
        return Ok(());
    }
    Err(CodecError::CrossReference)
}

fn text_of(bytes: &[u8]) -> Result<&str, CodecError> {
    std::str::from_utf8(bytes).map_err(|_| CodecError::CrossReference)
}

/// The value of `payload` is there exactly if `presence` says so.
fn validate_presence_payload(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    presence: &str,
    payload: &str,
) -> Result<(), CodecError> {
    let is_present = unsigned_field(schema, fields, presence)? == 1;
    semantic(is_present != opaque_field(schema, fields, payload)?.is_empty())
}

fn validate_channel_detail(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let canonical = parsed_channel_name(structure_field(schema, fields, "canonical_name")?)?;
    let display = parsed_channel_name(structure_field(schema, fields, "display_name")?)?;
    semantic(canonical.presentation() == display.canonical())
}

fn parsed_channel_name(object: &SchemaObject) -> Result<ChannelName, CodecError> {
    let value = opaque_field(object.schema, &object.fields, "value")?;
    ChannelName::parse(text_of(value)?).map_err(|_| CodecError::CrossReference)
}

fn validate_channel_name(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let value = opaque_field(schema, fields, "value")?;
    semantic(ChannelName::parse(text_of(value)?).is_ok())
}

fn validate_client_tag(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let key = text_of(opaque_field(schema, fields, "key")?)?;
    let value = text_of(opaque_field(schema, fields, "value")?)?;
    semantic(key.starts_with('+') && !key.contains(['\0', '\r', '\n', ' ', ';', '=']))?;
    semantic(!value.contains('\0'))
}

/// The client tags of a message are sorted by their keys, none is there twice, and a client can send
/// all of them on one line.
fn validate_client_tags(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let mut previous = None;
    let mut bytes = 0;
    for tag in vector_field(schema, fields, "tags")? {
        let key = opaque_field(tag.schema, &tag.fields, "key")?;
        semantic(previous.is_none_or(|previous| previous < key))?;
        previous = Some(key);
        bytes += key.len() + opaque_field(tag.schema, &tag.fields, "value")?.len();
    }
    semantic(bytes <= MAX_CLIENT_TAG_BYTES)
}

fn validate_delivered_message(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let message_kind = unsigned_field(schema, fields, "message_kind")?;
    let target_kind = unsigned_field(schema, fields, "target_kind")?;
    let target_nickname = opaque_field(schema, fields, "target_nickname")?;
    let body = opaque_field(schema, fields, "body")?;
    let is_tagmsg = message_kind == u64::from(FederationMessageKind::Tagmsg.wire_value());
    semantic(!is_tagmsg || body.is_empty())?;
    validate_client_tags(schema, fields)?;
    validate_line_text(body)?;
    let is_channel = target_kind == u64::from(TargetKind::ChannelTarget.wire_value());
    semantic(is_channel == target_nickname.is_empty())
}

fn validate_history_message(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let kind = unsigned_field(schema, fields, "message_kind")?;
    semantic(kind != u64::from(FederationMessageKind::Tagmsg.wire_value()))?;
    validate_client_tags(schema, fields)?;
    validate_line_text(opaque_field(schema, fields, "body")?)
}

/// The messages of a page are in the order of the history, and none is later than the answer.
fn validate_history_page(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let newest = unsigned_field(schema, fields, "snapshot_state_generation")?;
    let mut previous = None;
    for message in vector_field(schema, fields, "messages")? {
        let sequence = unsigned_field(message.schema, &message.fields, "channel_event_sequence")?;
        semantic(sequence <= newest && previous.is_none_or(|previous| previous < sequence))?;
        previous = Some(sequence);
    }
    Ok(())
}

fn validate_membership_view(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let membership = structure_field(schema, fields, "membership")?;
    let source = structure_field(schema, fields, "source")?;
    let member_user = opaque_field(membership.schema, &membership.fields, "user_id")?;
    let source_user = opaque_field(source.schema, &source.fields, "user_id")?;
    semantic(member_user == source_user)
}

fn validate_nickname(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_nickname_bytes(opaque_field(schema, fields, "value")?)
}

fn validate_nickname_bytes(bytes: &[u8]) -> Result<(), CodecError> {
    semantic(Nickname::parse(text_of(bytes)?).is_ok())
}

/// A connection has generation 0 without a session and generation 1 with it.
fn validate_origin(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_optional_account(schema, fields)?;
    let generation = unsigned_field(schema, fields, "generation")?;
    let session = opaque_field(schema, fields, "session_id")?;
    let user = opaque_field(schema, fields, "user_id")?;
    let account = opaque_field(schema, fields, "account_id")?;
    semantic(matches!(
        (generation, session.len(), user.len(), account.is_empty()),
        (0, 0, 0, true) | (1, 16, 16, _)
    ))
}

fn validate_parameter(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let value = opaque_field(schema, fields, "value")?;
    semantic(!value.starts_with(b":") && !value.contains(&b' '))?;
    validate_line_text(value)
}

fn validate_public_cloak(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let user = text_of(opaque_field(schema, fields, "user_component")?)?;
    let host = text_of(opaque_field(schema, fields, "host_component")?)?;
    semantic(PublicCloak::parse(user, host).is_ok())
}

fn validate_reply(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let source = opaque_field(schema, fields, "source")?;
    semantic(!source.contains(&b' '))?;
    validate_line_text(source)?;
    validate_optional_text(schema, fields, "trailing_presence", "trailing")
}

/// A request needs its own result.
fn validate_request_envelope(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let first_unanswered = unsigned_field(schema, fields, "first_unanswered")?;
    semantic(first_unanswered <= unsigned_field(schema, fields, "operation_sequence")?)
}

/// Only the lines of an answer are replies, and a page of an answer has a limit.
fn validate_result_envelope(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let kind = u16::try_from(unsigned_field(schema, fields, "result_kind")?)
        .ok()
        .and_then(|kind| FederationResultKind::from_wire(kind).ok())
        .ok_or(CodecError::UnknownDiscriminant)?;
    let has_replies = !vector_field(schema, fields, "replies")?.is_empty();
    let (may_have_replies, is_page) = match kind {
        FederationResultKind::Answered => (true, false),
        FederationResultKind::ReplyPage => (true, true),
        FederationResultKind::HistoryPage => (false, true),
        FederationResultKind::Failed
        | FederationResultKind::SessionRegistered
        | FederationResultKind::LoginAnswered
        | FederationResultKind::HistoryExpired => (false, false),
    };
    semantic(may_have_replies || !has_replies)?;
    semantic(!is_page || measured_fields_len(schema, fields)? <= MAX_PAGE_BYTES)
}

fn validate_session_projection(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_optional_account(schema, fields)?;
    let is_guest = opaque_field(schema, fields, "account_id")?.is_empty();
    semantic(!is_guest || opaque_field(schema, fields, "account_label")?.is_empty())?;
    validate_account_label(schema, fields)?;
    validate_display_name(schema, fields, "display_name")?;
    validate_away_fields(schema, fields)
}

fn validate_typed_mask(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let value = opaque_field(schema, fields, "value")?;
    let mask = match unsigned_field(schema, fields, "kind")? {
        1 => format!("$a:{}", text_of(value)?),
        2 => format!("$u:{}", URL_SAFE_NO_PAD.encode(value)),
        3 => format!("$n:{}", text_of(value)?),
        4 => format!("$c:{}", text_of(value)?),
        _ => return Err(CodecError::UnknownDiscriminant),
    };
    semantic(TypedMask::parse(&mask).is_ok())
}

fn validate_principal(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let identifier = opaque_field(schema, fields, "identifier")?;
    match unsigned_field(schema, fields, "kind")? {
        1 => validate_account(identifier),
        2 => semantic(identifier.len() == USER_ID_BYTES),
        _ => Err(CodecError::UnknownDiscriminant),
    }
}

/// Only somebody who is away has a text for it.
fn validate_away_fields(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_presence_payload(schema, fields, "away_kind", "away_text")?;
    validate_line_text(opaque_field(schema, fields, "away_text")?)
}

/// Someone left a channel, perhaps with a reason.
fn validate_departure(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_optional_text(schema, fields, "reason_presence", "reason")
}

/// A text that can be there and empty.
fn validate_optional_text(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    presence: &str,
    text: &str,
) -> Result<(), CodecError> {
    let text = opaque_field(schema, fields, text)?;
    semantic(unsigned_field(schema, fields, presence)? == 1 || text.is_empty())?;
    validate_line_text(text)
}

/// A real name in its normal form.
fn validate_display_name(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    name: &str,
) -> Result<(), CodecError> {
    let text = text_of(opaque_field(schema, fields, name)?)?;
    semantic(DisplayName::prepare(text).is_ok_and(|prepared| prepared.as_str() == text))
}

fn validate_session_hidden(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_channel_order(schema, fields, "channel_instance_id")?;
    validate_line_text(opaque_field(schema, fields, "reason")?)
}

/// Somebody has set a topic, which is not empty, or has removed it.
fn validate_topic_change(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let actor = structure_field(schema, fields, "actor")?;
    semantic(unsigned_field(actor.schema, &actor.fields, "user_present")? == 1)?;
    let presence = unsigned_field(schema, fields, "topic_presence")?;
    let topic = opaque_field(schema, fields, "topic")?;
    let set_at = unsigned_field(schema, fields, "set_at")?;
    let message_id = opaque_field(schema, fields, "message_id")?;
    validate_line_text(topic)?;
    semantic(matches!(
        (presence, topic.is_empty(), set_at, message_id.len()),
        (0, true, 0, 0) | (1, false, _, 16)
    ))
}

fn validate_session_open(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nickname_bytes(opaque_field(schema, fields, "nickname")?)?;
    validate_display_name(schema, fields, "realname")
}

/// The channels are sorted by their IDs, and none is there twice.
fn validate_channel_order(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    id_name: &str,
) -> Result<(), CodecError> {
    let mut previous = None;
    for channel in vector_field(schema, fields, "channels")? {
        let id = opaque_field(channel.schema, &channel.fields, id_name)?;
        semantic(previous.is_none_or(|previous| previous < id))?;
        previous = Some(id);
    }
    Ok(())
}

/// User IDs one behind the other, sorted, and none of them twice.
fn validate_ordered_user_ids(bytes: &[u8]) -> Result<(), CodecError> {
    let (user_ids, remainder) = bytes.as_chunks::<USER_ID_BYTES>();
    semantic(remainder.is_empty() && user_ids.is_sorted_by(|left, right| left < right))
}

fn validate_account(bytes: &[u8]) -> Result<(), CodecError> {
    semantic(AccountId::parse_wire_bytes(bytes).is_ok())
}

/// A command is one line.
fn validate_command(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_line_text(opaque_field(schema, fields, "line")?)?;
    validate_line_text(opaque_field(schema, fields, "capabilities")?)
}

/// Only a device signs for its connection, so only its login names the connection.
fn validate_login(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let device = unsigned_field(schema, fields, "mechanism")?
        == u64::from(LoginMechanism::Device.wire_value());
    let expected = if device { 32 } else { 0 };
    semantic(opaque_field(schema, fields, "channel_binding")?.len() == expected)
}

fn validate_failed_result(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let code = text_of(opaque_field(schema, fields, "reply_code")?)?;
    let codes = MAPPING_DESCRIPTORS
        .iter()
        .find(|descriptor| descriptor.name == "federation-failed-reply-codes")
        .ok_or(CodecError::UnknownSchema)?;
    semantic(codes.value.split(',').any(|candidate| candidate == code))
}

/// The generation is 0 for a guest, and only for a guest.
fn validate_optional_account(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let account = opaque_field(schema, fields, "account_id")?;
    let generation = unsigned_field(schema, fields, "account_session_generation")?;
    semantic(account.is_empty() == (generation == 0))?;
    if account.is_empty() {
        return Ok(());
    }
    validate_account(account)
}

/// The label is empty for a guest, and for an account without one.
fn validate_account_label(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let label = opaque_field(schema, fields, "account_label")?;
    semantic(label.is_empty() || AccountLabel::parse(text_of(label)?).is_ok())
}

/// A text that has a place on a line. Whoever reads the field decides about other control
/// characters, for example those of a CTCP `ACTION`.
fn validate_line_text(bytes: &[u8]) -> Result<(), CodecError> {
    semantic(!text_of(bytes)?.contains(['\0', '\r', '\n']))
}

fn validate_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    field_name: &str,
    nested_schema: &str,
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    let bytes = opaque_field(schema, fields, field_name)?;
    let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
    let object = decode_one_without_embedded(nested_schema, bytes, budget, child_depth)?;
    retain_embedded(pending, object, child_depth)
}

fn retain_embedded(
    pending: &mut Vec<(SchemaObject, usize)>,
    object: SchemaObject,
    depth: usize,
) -> Result<(), CodecError> {
    pending
        .try_reserve(1)
        .map_err(|_| CodecError::AllocationFailed)?;
    pending.push((object, depth));
    Ok(())
}

fn validate_optional_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    field_name: &str,
    nested_schema: &str,
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    if opaque_field(schema, fields, field_name)?.is_empty() {
        return Ok(());
    }
    validate_embedded(
        schema,
        fields,
        field_name,
        nested_schema,
        budget,
        depth,
        pending,
    )
}

fn validate_projected_mode_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    let mode = projected_mode(schema, fields)?;
    let argument = opaque_field(schema, fields, "argument")?;
    match mode {
        ChannelMode::Ban | ChannelMode::BanException | ChannelMode::InviteException => {
            let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
            let mask =
                decode_one_without_embedded("FederationTypedMask", argument, budget, child_depth)?;
            let quiet = unsigned_field(mask.schema, &mask.fields, "quiet")?;
            semantic(quiet == 0 || mode == ChannelMode::Ban)?;
            retain_embedded(pending, mask, child_depth)
        }
        ChannelMode::Key => semantic(matches!(argument, [0, 0] | [0, 1])),
        ChannelMode::MemberLimit => semantic(argument.len() == 4),
        ChannelMode::InviteOnly
        | ChannelMode::Moderated
        | ChannelMode::Private
        | ChannelMode::Secret
        | ChannelMode::TopicProtected => semantic(argument.is_empty()),
        ChannelMode::Owner
        | ChannelMode::Admin
        | ChannelMode::Operator
        | ChannelMode::Halfop
        | ChannelMode::Voice => {
            let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
            let object = decode_one_without_embedded(
                "FederationMembershipView",
                argument,
                budget,
                child_depth,
            )?;
            retain_embedded(pending, object, child_depth)
        }
    }
}

#[cfg(test)]
#[path = "tests/semantics.rs"]
mod tests;
