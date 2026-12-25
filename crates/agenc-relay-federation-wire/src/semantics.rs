//! Context-independent semantic and cross-field validation.

use agenc_relay_types::{
    AccountId, AccountLabel, ChannelMode, ChannelName, DisplayName, FederationEventKind,
    FederationOpcode, FederationProjectionKind, FederationResultKind, LoginMechanism,
    MAPPING_DESCRIPTORS, Nickname, PublicCloak, SERVER_COMMANDS, SERVER_NUMERICS, TargetKind,
    TypedMask,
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

const ACCOUNT_ID_BYTES: usize = 24;
const CHANNEL_INSTANCE_ID_BYTES: usize = 16;
const SERVER_ID_BYTES: usize = 16;
const SESSION_ID_BYTES: usize = 16;
const USER_ID_BYTES: usize = 16;
/// The most bytes that the keys and values of one message's client tags have.
const MAX_CLIENT_TAG_BYTES: usize = 1_024;
const SESSION_PROJECTION_HOME_SERVER_OFFSET: usize = SESSION_ID_BYTES + USER_ID_BYTES;
const SESSION_PROJECTION_HOME_SERVER_END: usize =
    SESSION_PROJECTION_HOME_SERVER_OFFSET + SERVER_ID_BYTES;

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
        "FederationAccountProjection" => validate_account_projection(schema, fields),
        "FederationChannelDetail" => validate_channel_detail(schema, fields),
        "FederationChannelName" => validate_channel_name(schema, fields),
        "FederationClientTag" => validate_client_tag(schema, fields),
        "FederationDeliveredMessage" => validate_delivered_message(schema, fields),
        "FederationDepartedChannel" => validate_nonzero_field(schema, fields, "resulting_revision"),
        "FederationEvent" => validate_nonzero_field(schema, fields, "coordinator_state_generation"),
        "FederationHistoryMessage" => validate_history_message(schema, fields),
        "FederationHistoryAuthorization" => validate_history_authorization(schema, fields),
        "FederationInviteProjection" => validate_invite_projection(schema, fields),
        "FederationMembership" => validate_membership(schema, fields),
        "FederationMembershipView" => validate_membership_view(schema, fields),
        "FederationNickname" => validate_nickname(schema, fields),
        "FederationOrigin" => validate_origin(schema, fields),
        "FederationParameter" => validate_parameter(schema, fields),
        "FederationPublicCloak" => validate_public_cloak(schema, fields),
        "FederationReply" => validate_reply(schema, fields),
        "FederationRequest" => validate_request_envelope(schema, fields),
        "FederationResult" => validate_result_envelope(schema, fields),
        "FederationSessionEventView" => validate_channel_order(schema, fields),
        "FederationSessionProjection" => validate_session_projection(schema, fields),
        "FederationSourceView" => validate_source_view(schema, fields),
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
        "event.channel_destroyed" => validate_nonzero_field(schema, fields, "final_revision"),
        "event.channel_hidden" => validate_nonzero_field(schema, fields, "last_revision"),
        "event.channel_modes_changed" | "event.invite_removed" => {
            validate_nonzero_field(schema, fields, "resulting_revision")
        }
        "event.display_name_changed" => validate_display_name(schema, fields, "display_name"),
        "event.member_joined" => validate_member_joined_event(schema, fields),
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
        "result.reply_page" => validate_reply_page(schema, fields),
        "result.history_page" => validate_history_page(schema, fields),
        "result.session_registered" => validate_registered_result(schema, fields),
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
        "FederationSessionEventView" => {
            validate_session_event_embedded(schema, fields, budget, depth, pending)
        }
        "FederationEvent"
        | "FederationProjectionValue"
        | "FederationRequest"
        | "FederationResult" => {
            validate_discriminated_embedded(schema, fields, budget, depth, pending)
        }
        "FederationInviteEventView" => {
            validate_invite_event_embedded(schema, fields, budget, depth, pending)
        }
        "FederationProjectedModeChange" => {
            validate_projected_mode_embedded(schema, fields, budget, depth, pending)
        }
        _ => Ok(()),
    }
}

fn validate_session_event_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    let bytes = opaque_field(schema, fields, "home_session_projection")?;
    if bytes.is_empty() {
        return Ok(());
    }
    let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
    let projection =
        decode_one_without_embedded("FederationSessionProjection", bytes, budget, child_depth)?;
    let source = structure_field(schema, fields, "source")?;
    validate_session_event_identity(source, &projection)?;
    retain_embedded(pending, projection, child_depth)
}

fn validate_session_event_identity(
    source: &SchemaObject,
    projection: &SchemaObject,
) -> Result<(), CodecError> {
    semantic(
        opaque_field(source.schema, &source.fields, "user_id")?
            == opaque_field(projection.schema, &projection.fields, "user_id")?,
    )?;
    semantic(
        opaque_field(source.schema, &source.fields, "account_label")?
            == opaque_field(projection.schema, &projection.fields, "account_label")?,
    )?;
    validate_matching_structure_fields(source, projection, "nickname", &["value"])?;
    validate_matching_structure_fields(
        source,
        projection,
        "public_cloak",
        &["user_component", "host_component"],
    )
}

fn validate_matching_structure_fields(
    first: &SchemaObject,
    second: &SchemaObject,
    field_name: &str,
    child_fields: &[&str],
) -> Result<(), CodecError> {
    let first = structure_field(first.schema, &first.fields, field_name)?;
    let second = structure_field(second.schema, &second.fields, field_name)?;
    for child_field in child_fields {
        semantic(
            opaque_field(first.schema, &first.fields, child_field)?
                == opaque_field(second.schema, &second.fields, child_field)?,
        )?;
    }
    Ok(())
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
    if schema.name != "FederationEvent" {
        return validate_embedded(
            schema,
            fields,
            value_field,
            nested_schema,
            budget,
            depth,
            pending,
        );
    }
    let (object, child_depth) =
        decode_embedded(schema, fields, value_field, nested_schema, budget, depth)?;
    validate_event_target_binding(schema, fields, &object)?;
    validate_event_projection_consistency(&object, budget, child_depth)?;
    retain_embedded(pending, object, child_depth)
}

fn validate_event_target_binding(
    envelope_schema: &SchemaDescriptor,
    envelope_fields: &[WireValue],
    event: &SchemaObject,
) -> Result<(), CodecError> {
    let target_server_id = opaque_field(envelope_schema, envelope_fields, "target_server_id")?;
    for value in &event.fields {
        let Some(home_server_id) = event_projection_home_server(value)? else {
            continue;
        };
        semantic(home_server_id == target_server_id)?;
    }
    Ok(())
}

fn event_projection_home_server(value: &WireValue) -> Result<Option<&[u8]>, CodecError> {
    let WireValue::Structure(session_view) = value else {
        return Ok(None);
    };
    if session_view.schema.name != "FederationSessionEventView" {
        return Ok(None);
    }
    let projection = opaque_field(
        session_view.schema,
        &session_view.fields,
        "home_session_projection",
    )?;
    if projection.is_empty() {
        return Ok(None);
    }
    projection
        .get(SESSION_PROJECTION_HOME_SERVER_OFFSET..SESSION_PROJECTION_HOME_SERVER_END)
        .ok_or(CodecError::CrossReference)
        .map(Some)
}

fn validate_event_projection_consistency(
    event: &SchemaObject,
    budget: &mut DecodeBudget,
    depth: usize,
) -> Result<(), CodecError> {
    match event.schema.name {
        "event.away_changed" => {
            let Some(projection) = decode_event_home_projection(event, budget, depth)? else {
                return Ok(());
            };
            semantic(
                unsigned_field(event.schema, &event.fields, "away_kind")?
                    == unsigned_field(projection.schema, &projection.fields, "away_kind")?,
            )?;
            semantic(
                opaque_field(event.schema, &event.fields, "away_text")?
                    == opaque_field(projection.schema, &projection.fields, "away_text")?,
            )
        }
        "event.display_name_changed" => {
            let Some(projection) = decode_event_home_projection(event, budget, depth)? else {
                return Ok(());
            };
            semantic(
                opaque_field(event.schema, &event.fields, "display_name")?
                    == opaque_field(projection.schema, &projection.fields, "display_name")?,
            )
        }
        "event.channel_modes_changed" => validate_projected_mode_channels(event),
        _ => Ok(()),
    }
}

fn decode_event_home_projection(
    event: &SchemaObject,
    budget: &mut DecodeBudget,
    depth: usize,
) -> Result<Option<SchemaObject>, CodecError> {
    let session = structure_field(event.schema, &event.fields, "session")?;
    let bytes = opaque_field(session.schema, &session.fields, "home_session_projection")?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let projection_depth = depth.checked_add(2).ok_or(CodecError::Overflow)?;
    decode_one_without_embedded(
        "FederationSessionProjection",
        bytes,
        budget,
        projection_depth,
    )
    .map(Some)
}

/// A member whose role changes is a member of the channel of the event.
fn validate_projected_mode_channels(event: &SchemaObject) -> Result<(), CodecError> {
    let event_channel = opaque_field(event.schema, &event.fields, "channel_instance_id")?;
    let changes = vector_field(event.schema, &event.fields, "changes")?;
    for change in changes {
        if !is_role(projected_mode(change.schema, &change.fields)?) {
            continue;
        }
        let argument = opaque_field(change.schema, &change.fields, "argument")?;
        let projected_channel = argument
            .get(..CHANNEL_INSTANCE_ID_BYTES)
            .ok_or(CodecError::CrossReference)?;
        semantic(projected_channel == event_channel)?;
    }
    Ok(())
}

fn projected_mode(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<ChannelMode, CodecError> {
    let mode = unsigned_field(schema, fields, "mode")?;
    let mode = u16::try_from(mode).map_err(|_| CodecError::UnknownDiscriminant)?;
    ChannelMode::from_wire(mode).map_err(|_| CodecError::UnknownDiscriminant)
}

const fn is_role(mode: ChannelMode) -> bool {
    matches!(
        mode,
        ChannelMode::Owner
            | ChannelMode::Admin
            | ChannelMode::Operator
            | ChannelMode::Halfop
            | ChannelMode::Voice
    )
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

fn validate_account_projection(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_required_account(schema, fields, "account_id")?;
    semantic(unsigned_field(schema, fields, "account_session_generation")? != 0)?;
    semantic(unsigned_field(schema, fields, "account_revision")? != 0)
}

fn validate_presence_payload(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    presence_name: &str,
    payload_name: &str,
) -> Result<(), CodecError> {
    let presence = unsigned_field(schema, fields, presence_name)?;
    let payload = opaque_field(schema, fields, payload_name)?;
    semantic(matches!(
        (presence, payload.is_empty()),
        (0, true) | (1, false)
    ))
}

fn validate_channel_detail(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_channel_detail_names(schema, fields)?;
    validate_nonzero_field(schema, fields, "channel_revision")?;
    let bits = unsigned_field(schema, fields, "simple_mode_bits")?;
    semantic(bits & !0x3f == 0 && bits & 0x04 != 0 && bits & 0x18 != 0x18)
}

fn validate_channel_detail_names(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let canonical = structure_field(schema, fields, "canonical_name")?;
    let display = structure_field(schema, fields, "display_name")?;
    let canonical = parsed_channel_name(canonical)?;
    let display = parsed_channel_name(display)?;
    semantic(
        canonical.presentation() == canonical.canonical()
            && canonical.canonical() == display.canonical(),
    )
}

fn parsed_channel_name(object: &SchemaObject) -> Result<ChannelName, CodecError> {
    let value = opaque_field(object.schema, &object.fields, "value")?;
    let text = std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?;
    ChannelName::parse(text).map_err(|_| CodecError::CrossReference)
}

fn validate_channel_name(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let value = opaque_field(schema, fields, "value")?;
    let text = std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?;
    semantic(ChannelName::parse(text).is_ok())
}

fn validate_client_tag(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let key = opaque_field(schema, fields, "key")?;
    let value = opaque_field(schema, fields, "value")?;
    std::str::from_utf8(key).map_err(|_| CodecError::CrossReference)?;
    std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?;
    let key_valid = key.first() == Some(&b'+')
        && key
            .iter()
            .all(|byte| !matches!(byte, 0 | b'\r' | b'\n' | b' ' | b';' | b'='));
    semantic(key_valid)?;
    semantic(!value.contains(&0))
}

/// The client tags of one message are sorted by key and unique, and a client
/// can send all of them on one line.
fn validate_client_tags(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let mut previous: Option<&[u8]> = None;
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
    let tags = vector_field(schema, fields, "tags")?;
    let body = opaque_field(schema, fields, "body")?;
    validate_nonzero_field(schema, fields, "target_revision")?;
    validate_message_shape(message_kind, tags.len(), body)?;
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
    let received = unsigned_field(schema, fields, "received_unix_milliseconds")?;
    let expires = unsigned_field(schema, fields, "expires_unix_milliseconds")?;
    let tags = vector_field(schema, fields, "tags")?;
    let body = opaque_field(schema, fields, "body")?;
    semantic(matches!(kind, 1 | 2) && received != 0 && expires > received)?;
    validate_nonzero_field(schema, fields, "channel_event_sequence")?;
    validate_message_shape(kind, tags.len(), body)?;
    validate_client_tags(schema, fields)?;
    validate_line_text(body)
}

fn validate_history_authorization(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "membership_revision")?;
    validate_nonzero_field(schema, fields, "history_authorization_generation")?;
    validate_optional_account(
        opaque_field(schema, fields, "account_id")?,
        unsigned_field(schema, fields, "account_session_generation")?,
    )
}

fn validate_history_page(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_reply_page(schema, fields)?;
    let rows = vector_field(schema, fields, "messages")?;
    let cursor = opaque_field(schema, fields, "next_cursor")?;
    let cut = unsigned_field(schema, fields, "snapshot_state_generation")?;
    semantic(cut != 0)?;
    semantic(cursor.is_empty() || !rows.is_empty())?;
    let mut previous: Option<(u64, &[u8])> = None;
    for row in rows {
        let sequence = unsigned_field(row.schema, &row.fields, "channel_event_sequence")?;
        semantic(sequence <= cut)?;
        let message_id = opaque_field(row.schema, &row.fields, "message_id")?;
        let position = (sequence, message_id);
        semantic(previous.is_none_or(|previous| previous < position))?;
        previous = Some(position);
    }
    Ok(())
}

fn validate_invite_projection(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "creation_revision")?;
    validate_nonzero_field(schema, fields, "expires_at")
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

fn validate_membership(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "membership_revision")
}

fn validate_nickname(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_nickname_bytes(opaque_field(schema, fields, "value")?, false)
}

fn validate_nickname_bytes(bytes: &[u8], require_canonical: bool) -> Result<(), CodecError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CodecError::CrossReference)?;
    let nickname = Nickname::parse(text).map_err(|_| CodecError::CrossReference)?;
    semantic(!require_canonical || nickname.presentation() == nickname.canonical())
}

/// A connection has generation 0 without a session and generation 1 with it.
fn validate_origin(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let generation = unsigned_field(schema, fields, "generation")?;
    let session = opaque_field(schema, fields, "session_id")?;
    let user = opaque_field(schema, fields, "user_id")?;
    let account = opaque_field(schema, fields, "account_id")?;
    let account_generation = unsigned_field(schema, fields, "account_session_generation")?;
    validate_optional_account(account, account_generation)?;
    semantic(matches!(
        (generation, session.len(), user.len(), account.is_empty()),
        (0, 0, 0, true) | (1, 16, 16, _)
    ))
}

fn validate_parameter(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let value = opaque_field(schema, fields, "value")?;
    std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?;
    semantic(
        value.first() != Some(&b':')
            && !value
                .iter()
                .any(|byte| matches!(byte, b'\0' | b'\r' | b'\n' | b' ')),
    )
}

fn validate_public_cloak(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let user = opaque_field(schema, fields, "user_component")?;
    let host = opaque_field(schema, fields, "host_component")?;
    let user = std::str::from_utf8(user).map_err(|_| CodecError::CrossReference)?;
    let host = std::str::from_utf8(host).map_err(|_| CodecError::CrossReference)?;
    PublicCloak::parse(user, host).map_err(|_| CodecError::CrossReference)?;
    Ok(())
}

fn validate_reply(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let command = opaque_field(schema, fields, "command")?;
    let command_text = std::str::from_utf8(command).map_err(|_| CodecError::CrossReference)?;
    let registered = if command.len() == 3 && command.iter().all(u8::is_ascii_digit) {
        command_text
            .parse::<u16>()
            .is_ok_and(|numeric| SERVER_NUMERICS.contains(&numeric))
    } else {
        SERVER_COMMANDS.contains(&command_text)
    };
    semantic(registered)?;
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

fn validate_result_envelope(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let kind = u16::try_from(unsigned_field(schema, fields, "result_kind")?)
        .ok()
        .and_then(|kind| FederationResultKind::from_wire(kind).ok())
        .ok_or(CodecError::UnknownDiscriminant)?;
    let replies = vector_field(schema, fields, "replies")?;
    let (replies_valid, is_page) = match kind {
        FederationResultKind::Answered => (true, false),
        FederationResultKind::ReplyPage => (!replies.is_empty(), true),
        FederationResultKind::HistoryPage | FederationResultKind::HistoryExpired => {
            (replies.is_empty(), true)
        }
        FederationResultKind::Failed
        | FederationResultKind::SessionRegistered
        | FederationResultKind::LoginAnswered => (replies.is_empty(), false),
    };
    let page_size_valid = !is_page || measured_fields_len(schema, fields)? <= 65_536;
    semantic(replies_valid && page_size_valid)
}

fn validate_session_projection(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "session_revision")?;
    let account = opaque_field(schema, fields, "account_id")?;
    let generation = unsigned_field(schema, fields, "account_session_generation")?;
    let label = opaque_field(schema, fields, "account_label")?;
    let display_name = opaque_field(schema, fields, "display_name")?;
    validate_optional_account(account, generation)?;
    validate_display_name_bytes(display_name)?;
    if account.is_empty() {
        semantic(label.is_empty())?;
    } else if !label.is_empty() {
        let label = std::str::from_utf8(label).map_err(|_| CodecError::CrossReference)?;
        AccountLabel::parse(label).map_err(|_| CodecError::CrossReference)?;
    }
    let away = unsigned_field(schema, fields, "away_kind")?;
    let away_text = opaque_field(schema, fields, "away_text")?;
    validate_line_text(away_text)?;
    semantic(matches!(
        (away, away_text.is_empty()),
        (0, true) | (1, false)
    ))
}

fn validate_source_view(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_optional_account_label(opaque_field(schema, fields, "account_label")?)
}

fn validate_typed_mask(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let kind = unsigned_field(schema, fields, "kind")?;
    let quiet = unsigned_field(schema, fields, "quiet")?;
    let value = opaque_field(schema, fields, "value")?;
    let prefix = match kind {
        1 => "$a:",
        2 => "$u:",
        3 => "$n:",
        4 => "$c:",
        _ => return Err(CodecError::UnknownDiscriminant),
    };
    let encoded_value_length = if kind == 2 {
        base64url_encoded_length(value.len())?
    } else {
        std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?;
        value.len()
    };
    let wrapper = if quiet == 1 { "$q:" } else { "" };
    let rendered_length = wrapper
        .len()
        .checked_add(prefix.len())
        .and_then(|length| length.checked_add(encoded_value_length))
        .ok_or(CodecError::Overflow)?;
    let mut rendered = String::new();
    rendered
        .try_reserve_exact(rendered_length)
        .map_err(|_| CodecError::AllocationFailed)?;
    rendered.push_str(wrapper);
    rendered.push_str(prefix);
    if kind == 2 {
        URL_SAFE_NO_PAD.encode_string(value, &mut rendered);
    } else {
        rendered.push_str(std::str::from_utf8(value).map_err(|_| CodecError::CrossReference)?);
    }
    if rendered.len() != rendered_length {
        return Err(CodecError::Overflow);
    }
    TypedMask::parse(&rendered).map_err(|_| CodecError::CrossReference)?;
    Ok(())
}

fn base64url_encoded_length(decoded: usize) -> Result<usize, CodecError> {
    let complete = decoded
        .checked_div(3)
        .and_then(|value| value.checked_mul(4))
        .ok_or(CodecError::Overflow)?;
    let remainder = match decoded % 3 {
        0 => 0,
        1 => 2,
        2 => 3,
        _ => return Err(CodecError::Overflow),
    };
    complete.checked_add(remainder).ok_or(CodecError::Overflow)
}

fn validate_principal(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let kind = unsigned_field(schema, fields, "kind")?;
    let identifier = opaque_field(schema, fields, "identifier")?;
    match kind {
        1 => {
            AccountId::parse_wire_bytes(identifier).map_err(|_| CodecError::CrossReference)?;
            Ok(())
        }
        2 => semantic(identifier.len() == USER_ID_BYTES),
        _ => Err(CodecError::UnknownDiscriminant),
    }
}

fn validate_away_fields(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let kind = unsigned_field(schema, fields, "away_kind")?;
    let text = opaque_field(schema, fields, "away_text")?;
    validate_line_text(text)?;
    semantic(matches!((kind, text.is_empty()), (0, true) | (1, false)))
}

fn validate_member_joined_event(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_display_name(schema, fields, "display_name")
}

/// Someone left a channel, perhaps with a reason.
fn validate_departure(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "resulting_revision")?;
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

fn validate_display_name(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    name: &str,
) -> Result<(), CodecError> {
    validate_display_name_bytes(opaque_field(schema, fields, name)?)
}

fn validate_session_hidden(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "last_revision")?;
    let hide_kind = unsigned_field(schema, fields, "hide_kind")?;
    let reason = opaque_field(schema, fields, "reason")?;
    validate_line_text(reason)?;
    semantic(hide_kind != 6 || reason == b"connection closed")
}

fn validate_topic_change(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nonzero_field(schema, fields, "resulting_revision")?;
    let actor = structure_field(schema, fields, "actor")?;
    semantic(unsigned_field(actor.schema, &actor.fields, "user_present")? == 1)?;
    let presence = unsigned_field(schema, fields, "topic_presence")?;
    let topic = opaque_field(schema, fields, "topic")?;
    let set_at = unsigned_field(schema, fields, "set_at")?;
    let message_id = opaque_field(schema, fields, "message_id")?;
    validate_line_text(topic)?;
    semantic(matches!(
        (presence, topic.is_empty(), set_at, message_id.len()),
        (0, true, 0, 0) | (1, false, 1..=u64::MAX, 16)
    ))
}

fn validate_session_open(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    validate_nickname_bytes(opaque_field(schema, fields, "nickname")?, false)?;
    validate_line_text(opaque_field(schema, fields, "realname")?)
}

fn validate_message_shape(kind: u64, tag_count: usize, body: &[u8]) -> Result<(), CodecError> {
    match kind {
        1 => semantic(!body.is_empty()),
        2 => Ok(()),
        3 => semantic(body.is_empty() && tag_count != 0),
        _ => Err(CodecError::UnknownDiscriminant),
    }
}

/// Checks that the listed channels are in strictly ascending order.
fn validate_channel_order(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let mut previous: Option<&[u8]> = None;
    for channel in vector_field(schema, fields, "channels")? {
        let id = opaque_field(channel.schema, &channel.fields, "value")?;
        semantic(previous.is_none_or(|previous| previous < id))?;
        previous = Some(id);
    }
    Ok(())
}

/// Checks concatenated User IDs, strictly ascending.
fn validate_ordered_user_ids(bytes: &[u8]) -> Result<(), CodecError> {
    let (user_ids, remainder) = bytes.as_chunks::<USER_ID_BYTES>();
    semantic(remainder.is_empty() && user_ids.is_sorted_by(|left, right| left < right))
}

fn validate_required_account(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    name: &str,
) -> Result<(), CodecError> {
    AccountId::parse_wire_bytes(opaque_field(schema, fields, name)?)
        .map_err(|_| CodecError::CrossReference)?;
    Ok(())
}

fn validate_nonzero_field(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    name: &str,
) -> Result<(), CodecError> {
    semantic(unsigned_field(schema, fields, name)? != 0)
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
    let code = opaque_field(schema, fields, "reply_code")?;
    let code = std::str::from_utf8(code).map_err(|_| CodecError::CrossReference)?;
    let descriptor = MAPPING_DESCRIPTORS
        .iter()
        .find(|descriptor| descriptor.name == "federation-failed-reply-codes")
        .ok_or(CodecError::UnknownSchema)?;
    semantic(
        descriptor
            .value
            .split(',')
            .any(|candidate| candidate == code),
    )
}

fn validate_registered_result(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
) -> Result<(), CodecError> {
    let account = opaque_field(schema, fields, "account_id")?;
    let generation = unsigned_field(schema, fields, "account_session_generation")?;
    validate_optional_account(account, generation)
}

fn validate_reply_page(schema: &SchemaDescriptor, fields: &[WireValue]) -> Result<(), CodecError> {
    let snapshot = opaque_field(schema, fields, "snapshot_token")?;
    semantic(snapshot.iter().any(|byte| *byte != 0))
}

fn validate_optional_account(account: &[u8], generation: u64) -> Result<(), CodecError> {
    if account.is_empty() {
        return semantic(generation == 0);
    }
    semantic(account.len() == ACCOUNT_ID_BYTES && generation != 0)?;
    AccountId::parse_wire_bytes(account).map_err(|_| CodecError::CrossReference)?;
    Ok(())
}

fn validate_optional_account_label(bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| CodecError::CrossReference)?;
    AccountLabel::parse(text).map_err(|_| CodecError::CrossReference)?;
    Ok(())
}

fn validate_display_name_bytes(bytes: &[u8]) -> Result<(), CodecError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CodecError::CrossReference)?;
    let prepared = DisplayName::prepare(text).map_err(|_| CodecError::CrossReference)?;
    semantic(prepared.as_str() == text)
}

/// Text that a client line can carry. The field's owner decides about the
/// control characters that remain, such as those of a CTCP `ACTION`.
fn validate_line_text(bytes: &[u8]) -> Result<(), CodecError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CodecError::CrossReference)?;
    semantic(!text.contains(['\0', '\r', '\n']))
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
    let (object, child_depth) =
        decode_embedded(schema, fields, field_name, nested_schema, budget, depth)?;
    retain_embedded(pending, object, child_depth)
}

fn decode_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    field_name: &str,
    nested_schema: &str,
    budget: &mut DecodeBudget,
    depth: usize,
) -> Result<(SchemaObject, usize), CodecError> {
    let bytes = opaque_field(schema, fields, field_name)?;
    let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
    let object = decode_one_without_embedded(nested_schema, bytes, budget, child_depth)?;
    Ok((object, child_depth))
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
    let bytes = opaque_field(schema, fields, field_name)?;
    if bytes.is_empty() {
        return Ok(());
    }
    let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
    let object = decode_one_without_embedded(nested_schema, bytes, budget, child_depth)?;
    retain_embedded(pending, object, child_depth)
}

fn validate_invite_event_embedded(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    budget: &mut DecodeBudget,
    depth: usize,
    pending: &mut Vec<(SchemaObject, usize)>,
) -> Result<(), CodecError> {
    let bytes = opaque_field(schema, fields, "local_invite_projection")?;
    if bytes.is_empty() {
        return Ok(());
    }
    let child_depth = depth.checked_add(1).ok_or(CodecError::Overflow)?;
    let invite =
        decode_one_without_embedded("FederationInviteProjection", bytes, budget, child_depth)?;
    let outer_channel = opaque_field(schema, fields, "channel_instance_id")?;
    let outer_invite = opaque_field(schema, fields, "invite_id")?;
    let outer_revision = unsigned_field(schema, fields, "resulting_revision")?;
    let inner_channel = opaque_field(invite.schema, &invite.fields, "channel_instance_id")?;
    let inner_invite = opaque_field(invite.schema, &invite.fields, "invite_id")?;
    let inner_revision = unsigned_field(invite.schema, &invite.fields, "creation_revision")?;
    // An invite that follows its account to another edge is older than the
    // channel's last change.
    semantic(
        outer_channel == inner_channel
            && outer_invite == inner_invite
            && outer_revision >= inner_revision,
    )?;
    validate_invite_event_identity(schema, fields, &invite, budget, child_depth)?;
    retain_embedded(pending, invite, child_depth)
}

fn validate_invite_event_identity(
    schema: &SchemaDescriptor,
    fields: &[WireValue],
    invite: &SchemaObject,
    budget: &mut DecodeBudget,
    depth: usize,
) -> Result<(), CodecError> {
    let actor = structure_field(schema, fields, "inviter")?;
    let source = opaque_field(actor.schema, &actor.fields, "source")?;
    // The session that invited may have ended.
    if !source.is_empty() {
        let inviter = decode_one_without_embedded("FederationSourceView", source, budget, depth)?;
        let inviter_user = opaque_field(inviter.schema, &inviter.fields, "user_id")?;
        let recorded_inviter = opaque_field(invite.schema, &invite.fields, "inviter_user_id")?;
        semantic(inviter_user == recorded_inviter)?;
    }

    let target = structure_field(invite.schema, &invite.fields, "target_principal")?;
    if unsigned_field(target.schema, &target.fields, "kind")? != 2 {
        return Ok(());
    }
    let target_user = opaque_field(target.schema, &target.fields, "identifier")?;
    let named_target = structure_field(schema, fields, "named_target")?;
    let named_user = opaque_field(named_target.schema, &named_target.fields, "user_id")?;
    semantic(target_user == named_user)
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
        ChannelMode::MemberLimit => validate_projected_limit(argument),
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

fn validate_projected_limit(argument: &[u8]) -> Result<(), CodecError> {
    let value = argument.iter().try_fold(0_u32, |current, byte| {
        current
            .checked_shl(8)
            .map(|shifted| shifted | u32::from(*byte))
            .ok_or(CodecError::Overflow)
    })?;
    semantic(argument.len() == 4 && value <= 65_535)
}

#[cfg(test)]
#[path = "tests/semantics.rs"]
mod tests;
