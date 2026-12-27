//! What the values of one structure have to be, and how its fields go together.
//!
//! What an object says about the copy of an edge, or about another object, is checked where these
//! are known.

use agenc_relay_types::{
    AccountId, AccountLabel, ChannelMode, ChannelName, DisplayName, FederationMaskKind,
    FederationMessageKind, FederationResultKind, LoginMechanism, MAPPING_DESCRIPTORS, Nickname,
    PrincipalKind, PublicCloak, TargetKind, TypedMask,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::access::{
    opaque_field, optional_fixed, structure, text, unsigned, unsigned_u16, vector,
};
use crate::codec::{CodecError, DecodeBudget, SchemaObject};
use crate::objects::{
    decode_event_arm, decode_projection_value, decode_request_operation, decode_result_arm,
    registry_error,
};

const USER_ID_BYTES: usize = 16;
/// The bytes of the token for the next page of an answer.
const CURSOR_BYTES: usize = 32;
/// The most bytes of a result with a page of lines.
const MAX_PAGE_BYTES: usize = 65_536;
/// The most bytes that the keys and values of one message's client tags have.
const MAX_CLIENT_TAG_BYTES: usize = 1_024;

/// Checks the fields of a structure by the rules for it.
pub(crate) fn validate_rules(object: &SchemaObject) -> Result<(), CodecError> {
    match object.schema().name {
        "FederationAccountProjection" => validate_account(opaque_field(object, "account_id")?),
        "FederationActorView" => validate_presence(object, "user_present", "source"),
        "FederationChannelDetail" => validate_channel_detail(object),
        "FederationChannelName" => require(ChannelName::parse(text(object, "value")?).is_ok()),
        "FederationClientTag" => validate_client_tag(object),
        "FederationDeliveredMessage" => validate_delivered_message(object),
        "FederationHistoryAuthorization" | "result.session_registered" => {
            validate_optional_account(object)
        }
        "FederationHistoryMessage" => validate_history_message(object),
        "FederationMembershipView" => validate_membership_view(object),
        "FederationNickname" => require(Nickname::parse(text(object, "value")?).is_ok()),
        "FederationOrigin" => validate_origin(object),
        "FederationParameter" => validate_parameter(object),
        "FederationPublicCloak" => validate_public_cloak(object),
        "FederationReply" => validate_reply(object),
        "FederationRequest" => validate_request(object),
        "FederationResult" => validate_result(object),
        "FederationSessionEventView" => validate_channel_order(object, "value"),
        "FederationSessionProjection" => validate_session_projection(object),
        "FederationSourceView" => validate_account_label(object),
        "FederationTypedMask" => validate_typed_mask(object),
        "PrincipalRef" => validate_principal(object),
        "event.away_changed" => validate_away(object),
        "event.display_name_changed" | "event.member_joined" => {
            validate_real_name(object, "display_name")
        }
        "event.kicked" | "event.member_parted" => {
            validate_optional_line(object, "reason_presence", "reason")
        }
        "event.presence_changed" => validate_watchers(object),
        "event.session_hidden" => {
            validate_channel_order(object, "channel_instance_id")?;
            validate_line(object, "reason")
        }
        "event.topic_changed" => validate_topic_change(object),
        "operation.command" => {
            validate_line(object, "line")?;
            validate_line(object, "capabilities")?;
            optional_fixed::<CURSOR_BYTES>(object, "cursor").map(drop)
        }
        "operation.login" => validate_login(object),
        "operation.session_close" => validate_line(object, "reason"),
        "operation.session_open" => {
            require(Nickname::parse(text(object, "nickname")?).is_ok())?;
            validate_real_name(object, "realname")
        }
        "result.failed" => validate_failed_result(object),
        "result.history_page" => validate_history_page(object),
        "result.reply_page" => optional_fixed::<CURSOR_BYTES>(object, "next_cursor").map(drop),
        _ => Ok(()),
    }
}

/// Checks the object that a structure contains as bytes.
pub(crate) fn validate_embedded(
    object: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<(), CodecError> {
    match object.schema().name {
        "FederationEvent" => decode_event_arm(object, budget).map(drop),
        "FederationProjectionValue" => decode_projection_value(object, budget).map(drop),
        "FederationRequest" => decode_request_operation(object, budget).map(drop),
        "FederationResult" => decode_result_arm(object, budget).map(drop),
        "FederationActorView" => {
            validate_optional(object, "source", "FederationSourceView", budget)
        }
        "FederationInviteEventView" => {
            let field = "local_invite_projection";
            validate_optional(object, field, "FederationInviteProjection", budget)
        }
        "FederationSessionEventView" => {
            let field = "home_session_projection";
            validate_optional(object, field, "FederationSessionProjection", budget)
        }
        "FederationProjectedModeChange" => validate_mode_argument(object, budget),
        _ => Ok(()),
    }
}

fn validate_optional(
    object: &SchemaObject,
    field: &str,
    schema_name: &str,
    budget: &mut DecodeBudget,
) -> Result<(), CodecError> {
    match opaque_field(object, field)? {
        [] => Ok(()),
        encoded => SchemaObject::decode_exact(schema_name, encoded, budget).map(drop),
    }
}

/// The mode says what its argument is.
fn validate_mode_argument(
    change: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<(), CodecError> {
    let mode = ChannelMode::from_wire(unsigned_u16(change, "mode")?).map_err(registry_error)?;
    let argument = opaque_field(change, "argument")?;
    match mode {
        ChannelMode::Ban | ChannelMode::BanException | ChannelMode::InviteException => {
            let mask = SchemaObject::decode_exact("FederationTypedMask", argument, budget)?;
            require(mode == ChannelMode::Ban || unsigned(&mask, "quiet")? == 0)
        }
        ChannelMode::Key => require(matches!(argument, [0, 0] | [0, 1])),
        ChannelMode::MemberLimit => require(argument.len() == 4),
        ChannelMode::InviteOnly
        | ChannelMode::Moderated
        | ChannelMode::Private
        | ChannelMode::Secret
        | ChannelMode::TopicProtected => require(argument.is_empty()),
        ChannelMode::Owner
        | ChannelMode::Admin
        | ChannelMode::Operator
        | ChannelMode::Halfop
        | ChannelMode::Voice => {
            SchemaObject::decode_exact("FederationMembershipView", argument, budget).map(drop)
        }
    }
}

fn require(condition: bool) -> Result<(), CodecError> {
    if condition {
        return Ok(());
    }
    Err(CodecError::CrossReference)
}

/// The value is there exactly if `presence` says so.
fn validate_presence(object: &SchemaObject, presence: &str, value: &str) -> Result<(), CodecError> {
    require((unsigned(object, presence)? == 1) != opaque_field(object, value)?.is_empty())
}

/// A text that has a place on a line. Whoever reads the field decides about other control
/// characters, for example those of a CTCP `ACTION`.
fn validate_line(object: &SchemaObject, field: &str) -> Result<(), CodecError> {
    require(!text(object, field)?.contains(['\0', '\r', '\n']))
}

/// A line that can be there and empty.
fn validate_optional_line(
    object: &SchemaObject,
    presence: &str,
    field: &str,
) -> Result<(), CodecError> {
    require(unsigned(object, presence)? == 1 || opaque_field(object, field)?.is_empty())?;
    validate_line(object, field)
}

fn validate_account(account_id: &[u8]) -> Result<(), CodecError> {
    require(AccountId::parse_wire_bytes(account_id).is_ok())
}

/// The generation is 0 for a guest, and only for a guest.
fn validate_optional_account(object: &SchemaObject) -> Result<(), CodecError> {
    let account_id = opaque_field(object, "account_id")?;
    let is_guest = account_id.is_empty();
    require(is_guest == (unsigned(object, "account_session_generation")? == 0))?;
    if is_guest {
        return Ok(());
    }
    validate_account(account_id)
}

/// The label is empty for a guest, and for an account without one.
fn validate_account_label(object: &SchemaObject) -> Result<(), CodecError> {
    let label = text(object, "account_label")?;
    require(label.is_empty() || AccountLabel::parse(label).is_ok())
}

/// A real name in its normal form. It can be empty.
fn validate_real_name(object: &SchemaObject, field: &str) -> Result<(), CodecError> {
    let name = text(object, field)?;
    require(DisplayName::prepare(name).is_ok_and(|prepared| prepared.as_str() == name))
}

/// Only somebody who is away has a text for it.
fn validate_away(object: &SchemaObject) -> Result<(), CodecError> {
    validate_presence(object, "away_kind", "away_text")?;
    validate_line(object, "away_text")
}

fn validate_session_projection(session: &SchemaObject) -> Result<(), CodecError> {
    validate_optional_account(session)?;
    let is_guest = opaque_field(session, "account_id")?.is_empty();
    require(!is_guest || opaque_field(session, "account_label")?.is_empty())?;
    validate_account_label(session)?;
    validate_real_name(session, "display_name")?;
    validate_away(session)
}

fn validate_public_cloak(cloak: &SchemaObject) -> Result<(), CodecError> {
    let user = text(cloak, "user_component")?;
    require(PublicCloak::parse(user, text(cloak, "host_component")?).is_ok())
}

/// The canonical name is the display name in small letters.
fn validate_channel_detail(channel: &SchemaObject) -> Result<(), CodecError> {
    let display_name = ChannelName::parse(text(structure(channel, "display_name")?, "value")?)
        .map_err(|_| CodecError::CrossReference)?;
    let canonical_name = text(structure(channel, "canonical_name")?, "value")?;
    require(canonical_name == display_name.canonical())
}

fn validate_membership_view(view: &SchemaObject) -> Result<(), CodecError> {
    let member = opaque_field(structure(view, "membership")?, "user_id")?;
    require(member == opaque_field(structure(view, "source")?, "user_id")?)
}

/// The channels are sorted by their IDs, and none is there twice.
fn validate_channel_order(object: &SchemaObject, id: &str) -> Result<(), CodecError> {
    let mut previous = None;
    for channel in vector(object, "channels")? {
        let id = opaque_field(channel, id)?;
        require(previous.is_none_or(|previous| previous < id))?;
        previous = Some(id);
    }
    Ok(())
}

/// The user IDs stand one behind the other. They are sorted, and none is there twice.
fn validate_watchers(event: &SchemaObject) -> Result<(), CodecError> {
    let (user_ids, rest) = opaque_field(event, "watcher_user_ids")?.as_chunks::<USER_ID_BYTES>();
    require(rest.is_empty() && user_ids.is_sorted_by(|left, right| left < right))
}

fn validate_principal(principal: &SchemaObject) -> Result<(), CodecError> {
    let identifier = opaque_field(principal, "identifier")?;
    match PrincipalKind::from_wire(unsigned_u16(principal, "kind")?).map_err(registry_error)? {
        PrincipalKind::AccountPrincipal => validate_account(identifier),
        PrincipalKind::GuestPrincipal => require(identifier.len() == USER_ID_BYTES),
    }
}

/// The mask is one that a client could have written.
fn validate_typed_mask(mask: &SchemaObject) -> Result<(), CodecError> {
    let kind =
        FederationMaskKind::from_wire(unsigned_u16(mask, "kind")?).map_err(registry_error)?;
    let written = match kind {
        FederationMaskKind::AccountMask => format!("$a:{}", text(mask, "value")?),
        FederationMaskKind::UserMask => {
            let user_id = URL_SAFE_NO_PAD.encode(opaque_field(mask, "value")?);
            format!("$u:{user_id}")
        }
        FederationMaskKind::NicknameGlob => format!("$n:{}", text(mask, "value")?),
        FederationMaskKind::CloakGlob => format!("$c:{}", text(mask, "value")?),
    };
    require(TypedMask::parse(&written).is_ok())
}

/// Somebody has set a topic, which is not empty, or has removed it.
fn validate_topic_change(event: &SchemaObject) -> Result<(), CodecError> {
    require(unsigned(structure(event, "actor")?, "user_present")? == 1)?;
    validate_line(event, "topic")?;
    require(matches!(
        (
            unsigned(event, "topic_presence")?,
            opaque_field(event, "topic")?.is_empty(),
            unsigned(event, "set_at")?,
            optional_fixed::<16>(event, "message_id")?,
        ),
        (0, true, 0, None) | (1, false, _, Some(_))
    ))
}

fn validate_client_tag(tag: &SchemaObject) -> Result<(), CodecError> {
    let key = text(tag, "key")?;
    require(key.starts_with('+') && !key.contains(['\0', '\r', '\n', ' ', ';', '=']))?;
    require(!text(tag, "value")?.contains('\0'))
}

/// The client tags of a message are sorted by their keys, none is there twice, and a client can send
/// all of them on one line.
fn validate_client_tags(message: &SchemaObject) -> Result<(), CodecError> {
    let mut previous = None;
    let mut bytes = 0;
    for tag in vector(message, "tags")? {
        let key = opaque_field(tag, "key")?;
        require(previous.is_none_or(|previous| previous < key))?;
        previous = Some(key);
        bytes += key.len() + opaque_field(tag, "value")?.len();
    }
    require(bytes <= MAX_CLIENT_TAG_BYTES)
}

/// Whether the message has only client tags.
fn is_tagmsg(message: &SchemaObject) -> Result<bool, CodecError> {
    let tagmsg = u64::from(FederationMessageKind::Tagmsg.wire_value());
    Ok(unsigned(message, "message_kind")? == tagmsg)
}

fn validate_delivered_message(message: &SchemaObject) -> Result<(), CodecError> {
    require(!is_tagmsg(message)? || opaque_field(message, "body")?.is_empty())?;
    validate_client_tags(message)?;
    validate_line(message, "body")?;
    let channel = u64::from(TargetKind::ChannelTarget.wire_value());
    let is_for_channel = unsigned(message, "target_kind")? == channel;
    require(is_for_channel == opaque_field(message, "target_nickname")?.is_empty())
}

fn validate_history_message(message: &SchemaObject) -> Result<(), CodecError> {
    require(!is_tagmsg(message)?)?;
    validate_client_tags(message)?;
    validate_line(message, "body")
}

/// The messages of a page are in the order of the history, and none is later than the answer.
fn validate_history_page(page: &SchemaObject) -> Result<(), CodecError> {
    optional_fixed::<CURSOR_BYTES>(page, "next_cursor")?;
    let newest = unsigned(page, "snapshot_state_generation")?;
    let mut previous = None;
    for message in vector(page, "messages")? {
        let sequence = unsigned(message, "channel_event_sequence")?;
        require(sequence <= newest && previous.is_none_or(|previous| previous < sequence))?;
        previous = Some(sequence);
    }
    Ok(())
}

/// A connection has generation 0 without a session and generation 1 with it.
fn validate_origin(origin: &SchemaObject) -> Result<(), CodecError> {
    validate_optional_account(origin)?;
    require(matches!(
        (
            unsigned(origin, "generation")?,
            optional_fixed::<16>(origin, "session_id")?,
            optional_fixed::<USER_ID_BYTES>(origin, "user_id")?,
            opaque_field(origin, "account_id")?.is_empty(),
        ),
        (0, None, None, true) | (1, Some(_), Some(_), _)
    ))
}

/// Only a device signs for its connection, so only its login names the connection.
fn validate_login(login: &SchemaObject) -> Result<(), CodecError> {
    let device = u64::from(LoginMechanism::Device.wire_value());
    let is_device = unsigned(login, "mechanism")? == device;
    require(is_device == optional_fixed::<32>(login, "channel_binding")?.is_some())
}

/// A request needs its own result.
fn validate_request(request: &SchemaObject) -> Result<(), CodecError> {
    require(unsigned(request, "first_unanswered")? <= unsigned(request, "operation_sequence")?)
}

/// Only the lines of an answer are replies, and a page of them has a limit.
fn validate_result(result: &SchemaObject) -> Result<(), CodecError> {
    let kind = FederationResultKind::from_wire(unsigned_u16(result, "result_kind")?)
        .map_err(registry_error)?;
    match kind {
        FederationResultKind::Answered => Ok(()),
        FederationResultKind::ReplyPage => require(result.encoded_len()? <= MAX_PAGE_BYTES),
        FederationResultKind::Failed
        | FederationResultKind::SessionRegistered
        | FederationResultKind::LoginAnswered
        | FederationResultKind::HistoryPage
        | FederationResultKind::HistoryExpired => require(vector(result, "replies")?.is_empty()),
    }
}

fn validate_failed_result(result: &SchemaObject) -> Result<(), CodecError> {
    let code = text(result, "reply_code")?;
    let codes = MAPPING_DESCRIPTORS
        .iter()
        .find(|descriptor| descriptor.name == "federation-failed-reply-codes")
        .ok_or(CodecError::UnknownSchema)?;
    require(codes.value.split(',').any(|candidate| candidate == code))
}

fn validate_parameter(parameter: &SchemaObject) -> Result<(), CodecError> {
    let value = opaque_field(parameter, "value")?;
    require(!value.starts_with(b":") && !value.contains(&b' '))?;
    validate_line(parameter, "value")
}

fn validate_reply(reply: &SchemaObject) -> Result<(), CodecError> {
    require(!opaque_field(reply, "source")?.contains(&b' '))?;
    validate_line(reply, "source")?;
    validate_optional_line(reply, "trailing_presence", "trailing")
}

#[cfg(test)]
#[path = "tests/semantics.rs"]
mod tests;
