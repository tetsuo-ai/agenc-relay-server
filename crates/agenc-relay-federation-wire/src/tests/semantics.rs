#![forbid(unsafe_code)]

//! Focused alternatives and malformed cases of the object semantics.

use agenc_relay_types::ModeDirection;

use super::*;
use crate::codec::CanonicalEncode;
use crate::schema::{FieldDescriptor, FieldKind, schema_by_name};

const ACCOUNT: &[u8] = b"a_AAECAwQFBgcICQoLDA0ODw";
const ANSWERED: u64 = FederationResultKind::Answered.wire_value() as u64;
const AWAY: u64 = FederationEventKind::AwayChanged.wire_value() as u64;
const CHANNEL_MODES: u64 = FederationEventKind::ChannelModesChanged.wire_value() as u64;
const DISPLAY_NAME: u64 = FederationEventKind::DisplayNameChanged.wire_value() as u64;
const HISTORY_EXPIRED: u64 = FederationResultKind::HistoryExpired.wire_value() as u64;
const HISTORY_PAGE: u64 = FederationResultKind::HistoryPage.wire_value() as u64;
const REPLY_PAGE: u64 = FederationResultKind::ReplyPage.wire_value() as u64;
const MISSING_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "missing-test-schema",
    fields: &[],
};

fn schema(name: &str) -> &'static SchemaDescriptor {
    schema_by_name(name).unwrap_or(&MISSING_SCHEMA)
}

fn fields(
    schema: &'static SchemaDescriptor,
    mut value_for: impl FnMut(&str) -> Option<WireValue>,
) -> Vec<WireValue> {
    schema
        .fields
        .iter()
        .map(|descriptor| value_for(descriptor.name).unwrap_or(WireValue::Unsigned(0)))
        .collect()
}

fn validate(
    schema_name: &str,
    value_for: impl FnMut(&str) -> Option<WireValue>,
) -> Result<(), CodecError> {
    let descriptor = schema(schema_name);
    let values = fields(descriptor, value_for);
    validate_schema_semantics(descriptor, &values)
}

fn opaque(value: impl AsRef<[u8]>) -> WireValue {
    WireValue::Opaque(value.as_ref().to_vec())
}

fn unsigned(value: u64) -> WireValue {
    WireValue::Unsigned(value)
}

fn raw_object(schema_name: &str, values: Vec<WireValue>) -> SchemaObject {
    SchemaObject::raw_for_test(schema(schema_name), values)
}

fn client_tag(key: &str, value_length: usize) -> SchemaObject {
    let descriptor = schema("FederationClientTag");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "key" => Some(opaque(key)),
            "value" => Some(opaque(vec![b'x'; value_length])),
            _ => None,
        }),
    )
}

fn federation_reply(trailing_length: usize) -> SchemaObject {
    let descriptor = schema("FederationReply");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "source" => Some(opaque([])),
            "command" => Some(opaque("FAIL")),
            "parameters" => Some(WireValue::Vector(Vec::new())),
            "trailing_presence" => Some(unsigned(1)),
            "trailing" => Some(opaque(vec![b'a'; trailing_length])),
            _ => None,
        }),
    )
}

fn federation_result_fields(kind: u64, replies: Vec<SchemaObject>) -> Vec<WireValue> {
    let descriptor = schema("FederationResult");
    let mut replies = Some(replies);
    fields(descriptor, |name| match name {
        "profile_version" => Some(unsigned(1)),
        "network_id" | "request_object_id" => Some(opaque([0; 32])),
        "home_server_id" | "server_incarnation" | "origin_id" | "request_id" => {
            Some(opaque([0; 16]))
        }
        "origin_generation" | "operation_sequence" => Some(unsigned(0)),
        "result_kind" => Some(unsigned(kind)),
        "result" if kind == HISTORY_PAGE => Some(opaque([1; 37])),
        "result" => Some(opaque([])),
        "replies" => replies.take().map(WireValue::Vector),
        _ => None,
    })
}

fn typed_mask(quiet: u64) -> SchemaObject {
    let descriptor = schema("FederationTypedMask");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "kind" => Some(unsigned(3)),
            "quiet" => Some(unsigned(quiet)),
            "value" => Some(opaque("nick*")),
            _ => None,
        }),
    )
}

fn channel_name(value: &[u8]) -> SchemaObject {
    let descriptor = schema("FederationChannelName");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| (name == "value").then(|| opaque(value))),
    )
}

fn nickname(value: &[u8]) -> SchemaObject {
    let descriptor = schema("FederationNickname");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| (name == "value").then(|| opaque(value))),
    )
}

fn public_cloak() -> SchemaObject {
    let descriptor = schema("FederationPublicCloak");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "user_component" => Some(opaque("abcdefghij")),
            "host_component" => Some(opaque("abcdefghijklmnop")),
            _ => None,
        }),
    )
}

fn source_view(user: u8, nickname_value: &[u8], label: &[u8]) -> SchemaObject {
    let descriptor = schema("FederationSourceView");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "user_id" => Some(opaque([user; 16])),
            "nickname" => Some(WireValue::Structure(nickname(nickname_value))),
            "public_cloak" => Some(WireValue::Structure(public_cloak())),
            "account_label" => Some(opaque(label)),
            _ => None,
        }),
    )
}

fn actor_view(user_present: bool) -> SchemaObject {
    let descriptor = schema("FederationActorView");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "user_present" => Some(unsigned(if user_present { 1 } else { 0 })),
            "source" if user_present => Some(opaque("encoded-source")),
            "source" => Some(opaque([])),
            _ => None,
        }),
    )
}

fn session_projection(user: u8, nickname_value: &[u8], label: &[u8]) -> SchemaObject {
    let descriptor = schema("FederationSessionProjection");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "session_id" | "home_server_id" => Some(opaque([1; 16])),
            "user_id" => Some(opaque([user; 16])),
            "session_revision" => Some(unsigned(1)),
            "account_id" if label.is_empty() => Some(opaque([])),
            "account_id" => Some(opaque(ACCOUNT)),
            "account_session_generation" if label.is_empty() => Some(unsigned(0)),
            "account_session_generation" => Some(unsigned(1)),
            "nickname" => Some(WireValue::Structure(nickname(nickname_value))),
            "display_name" => Some(opaque([])),
            "public_cloak" => Some(WireValue::Structure(public_cloak())),
            "account_label" => Some(opaque(label)),
            "away_kind" => Some(unsigned(0)),
            "away_text" => Some(opaque([])),
            _ => None,
        }),
    )
}

fn membership_view(channel: u8, user: u8, revision: u64) -> SchemaObject {
    let membership_schema = schema("FederationMembership");
    let membership = raw_object(
        membership_schema.name,
        fields(membership_schema, |name| match name {
            "channel_instance_id" => Some(opaque([channel; 16])),
            "user_id" => Some(opaque([user; 16])),
            "role" => Some(unsigned(0)),
            "membership_revision" => Some(unsigned(revision)),
            "joined_at" => Some(unsigned(1)),
            _ => None,
        }),
    );
    raw_object(
        "FederationMembershipView",
        vec![
            WireValue::Structure(membership),
            WireValue::Structure(source_view(user, b"alice", b"")),
        ],
    )
}

fn session_projection_with_state(
    home_server: u8,
    display_name: &[u8],
    away_kind: u64,
    away_text: &[u8],
) -> SchemaObject {
    let descriptor = schema("FederationSessionProjection");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "session_id" => Some(opaque([1; 16])),
            "user_id" => Some(opaque([1; 16])),
            "home_server_id" => Some(opaque([home_server; 16])),
            "session_revision" => Some(unsigned(1)),
            "account_id" | "account_label" => Some(opaque([])),
            "account_session_generation" => Some(unsigned(0)),
            "nickname" => Some(WireValue::Structure(nickname(b"alice"))),
            "display_name" => Some(opaque(display_name)),
            "public_cloak" => Some(WireValue::Structure(public_cloak())),
            "away_kind" => Some(unsigned(away_kind)),
            "away_text" => Some(opaque(away_text)),
            _ => None,
        }),
    )
}

fn session_event_view_with_projection(
    projection: &SchemaObject,
) -> Result<SchemaObject, CodecError> {
    let projection = projection.encode_canonical()?;
    let descriptor = schema("FederationSessionEventView");
    let mut source = Some(source_view(1, b"alice", b""));
    Ok(raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "source" => source.take().map(WireValue::Structure),
            "home_session_projection" => Some(opaque(projection.as_slice())),
            "channels" => Some(WireValue::Vector(Vec::new())),
            _ => None,
        }),
    ))
}

fn federation_event_bytes(
    event_kind: u64,
    event: &SchemaObject,
    target_server: u8,
) -> Result<Vec<u8>, CodecError> {
    let event = event.encode_canonical()?;
    let descriptor = schema("FederationEvent");
    let envelope = raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "profile_version" => Some(unsigned(1)),
            "network_id" => Some(opaque([1; 32])),
            "target_server_id" => Some(opaque([target_server; 16])),
            "coordinator_state_generation" => Some(unsigned(1)),
            "event_id" => Some(opaque([2; 16])),
            "event_kind" => Some(unsigned(event_kind)),
            "event" => Some(opaque(event.as_slice())),
            _ => None,
        }),
    );
    let encoded = envelope.encode_canonical()?;
    Ok(encoded.as_slice().to_vec())
}

fn decode_federation_event(bytes: &[u8]) -> Result<(), CodecError> {
    let mut budget = DecodeBudget::new(65_536, 2_048);
    SchemaObject::decode_exact("FederationEvent", bytes, &mut budget).map(|_| ())
}

fn replace_last_bytes(
    bytes: &mut [u8],
    current: &[u8],
    replacement: &[u8],
) -> Result<(), CodecError> {
    if current.is_empty() || current.len() != replacement.len() {
        return Err(CodecError::CrossReference);
    }
    let start = bytes
        .windows(current.len())
        .rposition(|window| window == current)
        .ok_or(CodecError::CrossReference)?;
    let end = start
        .checked_add(replacement.len())
        .ok_or(CodecError::Overflow)?;
    let target = bytes
        .get_mut(start..end)
        .ok_or(CodecError::CrossReference)?;
    target.copy_from_slice(replacement);
    Ok(())
}

fn projected_mode_change(mode: ChannelMode, argument: &[u8]) -> SchemaObject {
    let descriptor = schema("FederationProjectedModeChange");
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "direction" => Some(unsigned(ModeDirection::Add.wire_value().into())),
            "mode" => Some(unsigned(mode.wire_value().into())),
            "argument" => Some(opaque(argument)),
            _ => None,
        }),
    )
}

fn channel_modes_event(channel: u8, change: SchemaObject) -> SchemaObject {
    let descriptor = schema("event.channel_modes_changed");
    let mut actor = Some(actor_view(false));
    let mut changes = Some(vec![change]);
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "channel_instance_id" => Some(opaque([channel; 16])),
            "resulting_revision" => Some(unsigned(1)),
            "actor" => actor.take().map(WireValue::Structure),
            "changes" => changes.take().map(WireValue::Vector),
            _ => None,
        }),
    )
}

fn invite_projection(target_kind: u64, target: &[u8], inviter: u8) -> SchemaObject {
    let principal_schema = schema("PrincipalRef");
    let principal = raw_object(
        principal_schema.name,
        fields(principal_schema, |name| match name {
            "kind" => Some(unsigned(target_kind)),
            "identifier" => Some(opaque(target)),
            _ => None,
        }),
    );
    let descriptor = schema("FederationInviteProjection");
    let mut principal = Some(principal);
    raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "channel_instance_id" => Some(opaque([1; 16])),
            "invite_id" => Some(opaque([2; 16])),
            "target_principal" => principal.take().map(WireValue::Structure),
            "inviter_user_id" => Some(opaque([inviter; 16])),
            "creation_revision" => Some(unsigned(1)),
            "expires_at" => Some(unsigned(2)),
            _ => None,
        }),
    )
}

#[test]
fn field_accessors_fail_closed_on_missing_or_wrong_types() {
    static ONLY: &[FieldDescriptor] = &[FieldDescriptor {
        name: "only",
        kind: FieldKind::Uint8,
    }];
    let descriptor = SchemaDescriptor {
        name: "test",
        fields: ONLY,
    };
    let unsigned_values = [unsigned(1)];
    let opaque_values = [opaque([])];

    assert_eq!(
        field(&descriptor, &unsigned_values, "missing").err(),
        Some(CodecError::SchemaMismatch)
    );
    assert_eq!(
        unsigned_field(&descriptor, &opaque_values, "only").err(),
        Some(CodecError::TypeMismatch)
    );
    assert_eq!(
        opaque_field(&descriptor, &unsigned_values, "only").err(),
        Some(CodecError::TypeMismatch)
    );
    assert_eq!(
        structure_field(&descriptor, &unsigned_values, "only").err(),
        Some(CodecError::TypeMismatch)
    );
    assert_eq!(
        vector_field(&descriptor, &unsigned_values, "only").err(),
        Some(CodecError::TypeMismatch)
    );
    assert_eq!(semantic(true), Ok(()));
    assert_eq!(semantic(false), Err(CodecError::CrossReference));
}

#[test]
fn only_a_device_login_names_the_connection() {
    let login = |mechanism: LoginMechanism, binding: &[u8]| {
        validate("operation.login", |name| match name {
            "mechanism" => Some(unsigned(u64::from(mechanism.wire_value()))),
            "channel_binding" => Some(opaque(binding)),
            _ => None,
        })
    };
    for mechanism in LoginMechanism::ALL {
        let device = mechanism == LoginMechanism::Device;
        assert_eq!(login(mechanism, &[1; 32]).is_ok(), device);
        assert_eq!(login(mechanism, &[]).is_ok(), !device);
        assert!(login(mechanism, &[1; 31]).is_err());
    }
}

#[test]
fn the_texts_of_an_operation_are_single_lines() {
    let session_open = |nickname: &[u8], realname: &[u8]| {
        validate("operation.session_open", |name| match name {
            "nickname" => Some(opaque(nickname)),
            "realname" => Some(opaque(realname)),
            _ => None,
        })
    };
    assert_eq!(session_open(b"Alice", "Alice Smith".as_bytes()), Ok(()));
    assert_eq!(
        session_open(b"Alice", &[0xff]),
        Err(CodecError::CrossReference)
    );

    let command = |line: &[u8], capabilities: &[u8]| {
        validate("operation.command", |name| match name {
            "line" => Some(opaque(line)),
            "capabilities" => Some(opaque(capabilities)),
            _ => None,
        })
    };
    assert_eq!(command(b"TOPIC #room :new", b"batch echo-message"), Ok(()));
    assert_eq!(command(b"MOTD", b""), Ok(()));
    for refused in [
        command(b"TOPIC #room :new\r\nQUIT", b""),
        command(b"MOTD", b"batch\n"),
        command(&[0xff], b""),
        command(b"MOTD", &[0xff]),
    ] {
        assert_eq!(refused, Err(CodecError::CrossReference));
    }

    let session_close = |reason: &[u8]| {
        validate("operation.session_close", |name| {
            (name == "reason").then(|| opaque(reason))
        })
    };
    assert_eq!(session_close(b"off to lunch"), Ok(()));
    assert_eq!(session_close(b""), Ok(()));
    assert_eq!(session_close(b"a\rb"), Err(CodecError::CrossReference));
}

#[test]
fn presence_channel_and_tag_rules_cover_alternatives() {
    let actor = |presence, source: &[u8]| {
        validate("FederationActorView", |name| match name {
            "user_present" => Some(unsigned(presence)),
            "source" => Some(opaque(source)),
            _ => None,
        })
    };
    assert_eq!(actor(0, b""), Ok(()));
    assert_eq!(actor(1, b"x"), Ok(()));
    assert_eq!(actor(0, b"x"), Err(CodecError::CrossReference));
    assert_eq!(actor(1, b""), Err(CodecError::CrossReference));

    let channel = |bits| {
        validate("FederationChannelDetail", |name| match name {
            "canonical_name" => Some(WireValue::Structure(channel_name(b"#room"))),
            "display_name" => Some(WireValue::Structure(channel_name(b"#Room"))),
            "channel_revision" => Some(unsigned(1)),
            "simple_mode_bits" => Some(unsigned(bits)),
            _ => None,
        })
    };
    assert_eq!(channel(0x04), Ok(()));
    assert_eq!(channel(0), Err(CodecError::CrossReference));
    assert_eq!(channel(0x40), Err(CodecError::CrossReference));
    assert_eq!(channel(0x1c), Err(CodecError::CrossReference));

    let channel_identity = |canonical: &[u8], display: &[u8], revision| {
        validate("FederationChannelDetail", |name| match name {
            "canonical_name" => Some(WireValue::Structure(channel_name(canonical))),
            "display_name" => Some(WireValue::Structure(channel_name(display))),
            "channel_revision" => Some(unsigned(revision)),
            "simple_mode_bits" => Some(unsigned(0x04)),
            _ => None,
        })
    };
    assert_eq!(channel_identity(b"#room", b"#Room", 1), Ok(()));
    assert_eq!(
        channel_identity(b"#Room", b"#Room", 1),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        channel_identity(b"#room", b"#other", 1),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        channel_identity(b"#room", b"#room", 0),
        Err(CodecError::CrossReference)
    );

    let channel_name = |value: &[u8]| {
        validate("FederationChannelName", |name| {
            (name == "value").then(|| opaque(value))
        })
    };
    assert_eq!(channel_name(b"#room"), Ok(()));
    assert_eq!(channel_name(b"&room"), Err(CodecError::CrossReference));
    assert_eq!(channel_name(&[0xff]), Err(CodecError::CrossReference));

    let tag = |key: &[u8], value: &[u8]| {
        validate("FederationClientTag", |name| match name {
            "key" => Some(opaque(key)),
            "value" => Some(opaque(value)),
            _ => None,
        })
    };
    assert_eq!(tag(b"+vendor/key-name", b"value"), Ok(()));
    assert_eq!(
        tag(b"vendor/key", b"value"),
        Err(CodecError::CrossReference)
    );
    assert_eq!(tag(b"+future:key?", b"value"), Ok(()));
    assert_eq!(tag(b"+bad key", b"value"), Err(CodecError::CrossReference));
    assert_eq!(tag(b"+bad;key", b"value"), Err(CodecError::CrossReference));
    assert_eq!(tag(b"+bad=key", b"value"), Err(CodecError::CrossReference));
    assert_eq!(tag(b"+key", &[0]), Err(CodecError::CrossReference));
}

#[test]
fn client_tags_accept_utf8_and_once_unescaped_line_breaks() {
    let tag = |key: &[u8], value: &[u8]| {
        validate("FederationClientTag", |name| match name {
            "key" => Some(opaque(key)),
            "value" => Some(opaque(value)),
            _ => None,
        })
    };

    assert_eq!(
        tag(
            "+métadonnée".as_bytes(),
            "première ligne\r\ndeuxième ligne".as_bytes(),
        ),
        Ok(())
    );
    assert_eq!(
        tag(&[b'+', 0xff], b"value"),
        Err(CodecError::CrossReference)
    );
    assert_eq!(tag(b"+key", &[0xff]), Err(CodecError::CrossReference));
    assert_eq!(
        tag(b"+key", b"before\0after"),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn the_client_tags_of_a_message_are_sorted_unique_and_fit_one_line() {
    for schema_name in ["FederationDeliveredMessage", "FederationHistoryMessage"] {
        let message = |tags: Vec<SchemaObject>| {
            let mut tags = Some(tags);
            validate(schema_name, |name| match name {
                "message_kind"
                | "target_kind"
                | "target_revision"
                | "channel_event_sequence"
                | "received_unix_milliseconds" => Some(unsigned(1)),
                "expires_unix_milliseconds" => Some(unsigned(2)),
                "target_nickname" => Some(opaque([])),
                "tags" => tags.take().map(WireValue::Vector),
                "body" => Some(opaque("body")),
                _ => None,
            })
        };
        let long = |last: usize| {
            vec![
                client_tag("+a", 254),
                client_tag("+b", 254),
                client_tag("+c", 254),
                client_tag("+d", last),
            ]
        };
        for tags in [Vec::new(), long(254)] {
            assert_eq!(message(tags), Ok(()), "{schema_name}");
        }
        for tags in [
            vec![client_tag("+b", 0), client_tag("+a", 0)],
            vec![client_tag("+a", 0), client_tag("+a", 1)],
            long(255),
        ] {
            assert_eq!(
                message(tags),
                Err(CodecError::CrossReference),
                "{schema_name}"
            );
        }
    }
}

#[test]
fn federation_parameters_accept_valid_non_ascii_utf8() {
    let parameter = |value: &[u8]| {
        validate("FederationParameter", |name| {
            (name == "value").then(|| opaque(value))
        })
    };

    assert_eq!(parameter("café:東京".as_bytes()), Ok(()));
    assert_eq!(parameter(&[0xc3, 0x28]), Err(CodecError::CrossReference));
}

#[test]
fn topic_changes_require_a_present_actor() {
    let topic = |user_present| {
        validate("event.topic_changed", |name| match name {
            "resulting_revision" => Some(unsigned(1)),
            "actor" => Some(WireValue::Structure(actor_view(user_present))),
            "topic_presence" => Some(unsigned(1)),
            "topic" => Some(opaque("topic")),
            "set_at" => Some(unsigned(1)),
            "message_id" => Some(opaque([1; 16])),
            _ => None,
        })
    };

    assert_eq!(topic(true), Ok(()));
    assert_eq!(topic(false), Err(CodecError::CrossReference));
}

#[test]
fn an_event_belongs_to_a_change() {
    let event = |state_generation| {
        validate("FederationEvent", |name| {
            (name == "coordinator_state_generation").then(|| unsigned(state_generation))
        })
    };
    assert_eq!(event(1), Ok(()));
    assert_eq!(event(0), Err(CodecError::CrossReference));
}

#[test]
fn names_origins_parameters_and_cloaks_cover_alternatives() {
    assert_eq!(validate_nickname_bytes(b"Alice", false), Ok(()));
    assert_eq!(validate_nickname_bytes(b"alice", true), Ok(()));
    assert_eq!(
        validate_nickname_bytes(b"Alice", true),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_nickname_bytes(&[0xff], false),
        Err(CodecError::CrossReference)
    );

    let origin = |generation, session: &[u8], user: &[u8], account: &[u8], account_generation| {
        validate("FederationOrigin", |name| match name {
            "generation" => Some(unsigned(generation)),
            "session_id" => Some(opaque(session)),
            "user_id" => Some(opaque(user)),
            "account_id" => Some(opaque(account)),
            "account_session_generation" => Some(unsigned(account_generation)),
            _ => None,
        })
    };
    let (session, user) = (&[1; 16][..], &[2; 16][..]);
    assert_eq!(origin(0, b"", b"", b"", 0), Ok(()));
    assert_eq!(origin(1, session, user, b"", 0), Ok(()));
    assert_eq!(origin(1, session, user, ACCOUNT, 1), Ok(()));
    for (generation, session, user, account, account_generation) in [
        (0, session, user, &b""[..], 0),
        (0, b"", b"", ACCOUNT, 1),
        (1, b"", b"", b"", 0),
        (1, session, b"", b"", 0),
        (1, b"", user, b"", 0),
        (1, session, user, ACCOUNT, 0),
        (1, session, user, b"", 1),
        (2, session, user, b"", 0),
    ] {
        assert_eq!(
            origin(generation, session, user, account, account_generation),
            Err(CodecError::CrossReference),
            "{generation} {session:?} {user:?} {account:?} {account_generation}"
        );
    }

    for valid in [b"value".as_slice(), b"a:b", b"a-b"] {
        assert_eq!(
            validate("FederationParameter", |name| (name == "value")
                .then(|| opaque(valid))),
            Ok(())
        );
    }
    for invalid in [b":bad".as_slice(), b"a b", b"a\n", &[0xff]] {
        assert_eq!(
            validate("FederationParameter", |name| (name == "value")
                .then(|| opaque(invalid))),
            Err(CodecError::CrossReference)
        );
    }

    let cloak = |user: &[u8], host: &[u8]| {
        validate("FederationPublicCloak", |name| match name {
            "user_component" => Some(opaque(user)),
            "host_component" => Some(opaque(host)),
            _ => None,
        })
    };
    assert_eq!(cloak(b"abcdefghij", b"abcdefghijklmnop"), Ok(()));
    assert_eq!(
        cloak(&[0xff; 10], b"abcdefghijklmnop"),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        cloak(b"abcdefghij", b"ABCDEFGHIJKLMNOQ"),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn reply_result_and_session_rules_cover_alternatives() {
    let reply = |command: &[u8], presence, trailing: &[u8]| {
        validate("FederationReply", |name| match name {
            "source" => Some(opaque([])),
            "command" => Some(opaque(command)),
            "trailing_presence" => Some(unsigned(presence)),
            "trailing" => Some(opaque(trailing)),
            _ => None,
        })
    };
    assert_eq!(reply(b"FAIL", 0, b""), Ok(()));
    assert_eq!(reply(b"001", 1, b"welcome"), Ok(()));
    assert_eq!(reply(b"999", 0, b""), Err(CodecError::CrossReference));
    assert_eq!(reply(b"FOO", 0, b""), Err(CodecError::CrossReference));
    assert_eq!(reply(b"fail", 0, b""), Err(CodecError::CrossReference));
    assert_eq!(reply(b"FAIL", 0, b"text"), Err(CodecError::CrossReference));
    assert_eq!(reply(b"FAIL", 1, &[0]), Err(CodecError::CrossReference));
    let source = |source: &[u8]| {
        validate("FederationReply", |name| match name {
            "source" => Some(opaque(source)),
            "command" => Some(opaque("JOIN")),
            "trailing" => Some(opaque([])),
            _ => None,
        })
    };
    assert_eq!(source(b""), Ok(()));
    assert_eq!(source(b"alice!u@cloak"), Ok(()));
    assert_eq!(source(b"alice JOIN"), Err(CodecError::CrossReference));
    assert_eq!(source(&[0xff]), Err(CodecError::CrossReference));

    let session = |account: &[u8], generation, label: &[u8], away, away_text: &[u8]| {
        validate("FederationSessionProjection", |name| match name {
            "session_revision" => Some(unsigned(1)),
            "account_id" => Some(opaque(account)),
            "account_session_generation" => Some(unsigned(generation)),
            "account_label" => Some(opaque(label)),
            "display_name" => Some(opaque([])),
            "away_kind" => Some(unsigned(away)),
            "away_text" => Some(opaque(away_text)),
            _ => None,
        })
    };
    assert_eq!(session(b"", 0, b"", 0, b""), Ok(()));
    assert_eq!(session(ACCOUNT, 1, b"Label", 1, b"away"), Ok(()));
    assert_eq!(
        session(b"", 0, b"Label", 0, b""),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        session(ACCOUNT, 1, b"-bad", 0, b""),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        session(ACCOUNT, 1, b"", 1, b""),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn masks_principals_topics_and_results_cover_alternatives() {
    let mask = |kind, quiet, value: &[u8]| {
        validate("FederationTypedMask", |name| match name {
            "kind" => Some(unsigned(kind)),
            "quiet" => Some(unsigned(quiet)),
            "value" => Some(opaque(value)),
            _ => None,
        })
    };
    assert_eq!(mask(1, 0, ACCOUNT), Ok(()));
    assert_eq!(mask(2, 0, &[0; 16]), Ok(()));
    assert_eq!(mask(3, 1, b"nick*"), Ok(()));
    assert_eq!(mask(4, 0, b"cloak*"), Ok(()));
    assert_eq!(mask(5, 0, b"x"), Err(CodecError::UnknownDiscriminant));
    assert_eq!(mask(3, 2, b"nick"), Ok(()));
    assert_eq!(mask(3, 0, b"bad!"), Err(CodecError::CrossReference));

    let principal = |kind, identifier: &[u8]| {
        validate("PrincipalRef", |name| match name {
            "kind" => Some(unsigned(kind)),
            "identifier" => Some(opaque(identifier)),
            _ => None,
        })
    };
    assert_eq!(principal(1, ACCOUNT), Ok(()));
    assert_eq!(principal(1, b"bad"), Err(CodecError::CrossReference));
    assert_eq!(principal(2, &[0; 16]), Ok(()));
    assert_eq!(principal(2, &[0; 15]), Err(CodecError::CrossReference));
    assert_eq!(principal(3, b""), Err(CodecError::UnknownDiscriminant));

    let topic = |presence, topic: &[u8], set_at, message: &[u8]| {
        validate("event.topic_changed", |name| match name {
            "resulting_revision" => Some(unsigned(1)),
            "actor" => Some(WireValue::Structure(actor_view(true))),
            "topic_presence" => Some(unsigned(presence)),
            "topic" => Some(opaque(topic)),
            "set_at" => Some(unsigned(set_at)),
            "message_id" => Some(opaque(message)),
            _ => None,
        })
    };
    assert_eq!(topic(0, b"", 0, b""), Ok(()));
    assert_eq!(topic(1, b"topic", 1, &[0; 16]), Ok(()));
    assert_eq!(topic(1, b"", 1, &[0; 16]), Err(CodecError::CrossReference));

    assert_eq!(
        validate_required_account(
            schema("FederationAccountProjection"),
            &fields(schema("FederationAccountProjection"), |name| (name
                == "account_id")
                .then(|| opaque(ACCOUNT))),
            "account_id"
        ),
        Ok(())
    );
    assert_eq!(validate_optional_account(b"", 0), Ok(()));
    assert_eq!(
        validate_optional_account(b"", 1),
        Err(CodecError::CrossReference)
    );
    assert_eq!(validate_optional_account(ACCOUNT, 1), Ok(()));
    assert_eq!(
        validate_optional_account(b"short", 1),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_optional_account(ACCOUNT, 0),
        Err(CodecError::CrossReference)
    );

    let registered = |account: &[u8], generation| {
        validate("result.session_registered", |name| match name {
            "account_id" => Some(opaque(account)),
            "account_session_generation" => Some(unsigned(generation)),
            _ => None,
        })
    };
    assert_eq!(registered(b"", 0), Ok(()));
    assert_eq!(registered(ACCOUNT, 1), Ok(()));
    assert_eq!(registered(b"", 1), Err(CodecError::CrossReference));
    assert_eq!(registered(ACCOUNT, 0), Err(CodecError::CrossReference));
}

#[test]
fn a_result_has_the_replies_that_its_kind_allows() {
    let result = |kind, reply_count, trailing_length| {
        let replies = (0..reply_count)
            .map(|_| federation_reply(trailing_length))
            .collect();
        let values = federation_result_fields(kind, replies);
        validate_result_envelope(schema("FederationResult"), &values)
    };
    let kinds = 1..=HISTORY_EXPIRED;
    let without: Vec<_> = kinds
        .clone()
        .filter(|kind| result(*kind, 0, 0).is_ok())
        .collect();
    let with_one: Vec<_> = kinds.filter(|kind| result(*kind, 1, 0).is_ok()).collect();
    assert!(!without.contains(&REPLY_PAGE) && without.len() == 6);
    assert_eq!(with_one, [ANSWERED, REPLY_PAGE]);

    assert_eq!(result(ANSWERED, 16, 4_096), Ok(()));
    assert_eq!(result(REPLY_PAGE, 15, 4_096), Ok(()));
    let too_long = result(REPLY_PAGE, 16, 4_096);
    assert_eq!(too_long, Err(CodecError::CrossReference));
    let unknown = result(HISTORY_EXPIRED + 1, 0, 0);
    assert_eq!(unknown, Err(CodecError::UnknownDiscriminant));
}

#[test]
fn every_registered_number_names_one_schema_and_no_other_number_does() {
    for (owner, last, name) in [
        ("FederationEvent", 20, "event.presence_changed"),
        (
            "FederationProjectionValue",
            5,
            "FederationAccountProjection",
        ),
        ("FederationRequest", 4, "operation.login"),
        (
            "FederationResult",
            HISTORY_EXPIRED,
            "result.history_expired",
        ),
    ] {
        let mut names: Vec<_> = (1..=last)
            .filter_map(|kind| discriminated_arm(owner, kind).ok())
            .collect();
        assert_eq!(names.last(), Some(&name));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len() as u64, last);
        for kind in [0, last + 1, 65_536 + last] {
            let refused = Err(CodecError::UnknownDiscriminant);
            assert_eq!(discriminated_arm(owner, kind), refused);
        }
    }
}

#[test]
fn embedded_dispatch_is_iterative_bounded_and_fail_closed() -> Result<(), CodecError> {
    let mut budget = DecodeBudget::new(4_096, 256);
    let mut pending = Vec::new();
    assert_eq!(
        validate_discriminated_embedded(&MISSING_SCHEMA, &[], &mut budget, 0, &mut pending),
        Err(CodecError::SchemaMismatch)
    );
    assert_eq!(
        discriminated_arm("missing", 1),
        Err(CodecError::SchemaMismatch)
    );

    let invite_schema = schema("FederationInviteEventView");
    let invite_fields = fields(invite_schema, |name| {
        (name == "local_invite_projection").then(|| opaque([]))
    });
    assert_eq!(
        validate_invite_event_embedded(invite_schema, &invite_fields, &mut budget, 0, &mut pending),
        Ok(())
    );

    Ok(())
}

/// A mode change alone, with its argument.
fn mode_change(mode: ChannelMode, argument: &[u8]) -> Result<(), CodecError> {
    let object = projected_mode_change(mode, argument);
    let mut pending = Vec::new();
    validate_projected_mode_embedded(
        object.schema,
        &object.fields,
        &mut DecodeBudget::new(4_096, 64),
        0,
        &mut pending,
    )
}

#[test]
fn the_mode_decides_what_its_argument_is() -> Result<(), CodecError> {
    use ChannelMode as Mode;
    let refused = Err(CodecError::CrossReference);
    let plain = typed_mask(0).encode_canonical()?;
    let quiet = typed_mask(1).encode_canonical()?;
    for (mode, quiet_is) in [
        (Mode::Ban, Ok(())),
        (Mode::BanException, refused),
        (Mode::InviteException, refused),
    ] {
        assert_eq!(mode_change(mode, plain.as_slice()), Ok(()), "{mode:?}");
        assert_eq!(mode_change(mode, quiet.as_slice()), quiet_is, "{mode:?}");
        assert!(mode_change(mode, &[]).is_err(), "{mode:?}");
    }
    for (argument, expected) in [
        (&[0, 0][..], Ok(())),
        (&[0, 1], Ok(())),
        (&[0, 2], refused),
        (&[], refused),
    ] {
        assert_eq!(mode_change(Mode::Key, argument), expected, "{argument:?}");
    }
    for (argument, expected) in [
        (&[0, 0, 0, 0][..], Ok(())),
        (&[0, 0, 0xff, 0xff], Ok(())),
        (&[0, 1, 0, 0], refused),
        (&[0, 0, 1], refused),
    ] {
        assert_eq!(
            mode_change(Mode::MemberLimit, argument),
            expected,
            "{argument:?}"
        );
    }
    for mode in [
        Mode::InviteOnly,
        Mode::Moderated,
        Mode::Private,
        Mode::Secret,
        Mode::TopicProtected,
    ] {
        assert_eq!(mode_change(mode, &[]), Ok(()), "{mode:?}");
        assert_eq!(mode_change(mode, &[0]), refused, "{mode:?}");
    }
    let view = membership_view(1, 1, 1).encode_canonical()?;
    for mode in [
        Mode::Owner,
        Mode::Admin,
        Mode::Operator,
        Mode::Halfop,
        Mode::Voice,
    ] {
        assert_eq!(mode_change(mode, view.as_slice()), Ok(()), "{mode:?}");
        assert!(mode_change(mode, plain.as_slice()).is_err(), "{mode:?}");
    }
    Ok(())
}

#[test]
fn home_session_projection_matches_its_event_source_identity() {
    let validate_view =
        |source_user, source_nick: &[u8], source_label: &[u8], projection: SchemaObject| {
            let encoded = projection.encode_canonical()?;
            let descriptor = schema("FederationSessionEventView");
            let mut source = Some(source_view(source_user, source_nick, source_label));
            let values = fields(descriptor, |name| match name {
                "source" => source.take().map(WireValue::Structure),
                "home_session_projection" => Some(opaque(encoded.as_slice())),
                _ => None,
            });
            let mut budget = DecodeBudget::new(4_096, 256);
            validate_session_event_embedded(descriptor, &values, &mut budget, 0, &mut Vec::new())
        };

    assert_eq!(
        validate_view(1, b"alice", b"", session_projection(1, b"alice", b"")),
        Ok(())
    );
    assert_eq!(
        validate_view(2, b"alice", b"", session_projection(1, b"alice", b"")),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_view(1, b"other", b"", session_projection(1, b"alice", b"")),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_view(
            1,
            b"alice",
            b"Other",
            session_projection(1, b"alice", b"Label")
        ),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn event_target_matches_the_embedded_home_session_projection() -> Result<(), CodecError> {
    let session_view = session_event_view_with_projection(&session_projection(1, b"alice", b""))?;
    let event = raw_object(
        "event.session_visible",
        vec![WireValue::Structure(session_view)],
    );
    let event_bytes = event.encode_canonical()?;

    let decode_for_target = |target: u8| {
        let descriptor = schema("FederationEvent");
        let envelope = raw_object(
            descriptor.name,
            fields(descriptor, |name| match name {
                "profile_version" => Some(unsigned(1)),
                "network_id" => Some(opaque([1; 32])),
                "target_server_id" => Some(opaque([target; 16])),
                "coordinator_state_generation" => Some(unsigned(1)),
                "event_id" => Some(opaque([2; 16])),
                "event_kind" => Some(unsigned(1)),
                "event" => Some(opaque(event_bytes.as_slice())),
                _ => None,
            }),
        );
        let encoded = envelope.encode_canonical()?;
        let mut budget = DecodeBudget::new(16_384, 256);
        SchemaObject::decode_exact("FederationEvent", encoded.as_slice(), &mut budget).map(|_| ())
    };

    assert_eq!(decode_for_target(1), Ok(()));
    assert_eq!(decode_for_target(2), Err(CodecError::CrossReference));
    Ok(())
}

#[test]
fn the_channels_of_a_changed_session_are_in_ascending_order() {
    let channels = |ids: &[u8]| {
        let channel = |id: &u8| {
            let value = vec![opaque([*id; CHANNEL_INSTANCE_ID_BYTES])];
            raw_object("FederationChannelId", value)
        };
        let mut channels = Some(ids.iter().map(channel).collect());
        validate("FederationSessionEventView", |name| match name {
            "channels" => channels.take().map(WireValue::Vector),
            _ => None,
        })
    };
    assert_eq!(channels(&[]), Ok(()));
    assert_eq!(channels(&[1, 2, 9]), Ok(()));
    for ids in [&[2, 1][..], &[1, 1]] {
        assert_eq!(channels(ids), Err(CodecError::CrossReference));
    }
}

#[test]
fn away_and_display_events_match_the_present_home_projection() -> Result<(), CodecError> {
    let away_projection = session_projection_with_state(1, b"", 1, b"gone");
    let away_session = session_event_view_with_projection(&away_projection)?;
    let away_event = raw_object(
        "event.away_changed",
        vec![
            WireValue::Structure(away_session),
            unsigned(1),
            opaque(b"gone"),
        ],
    );
    let mut away_bytes = federation_event_bytes(AWAY, &away_event, 1)?;
    assert_eq!(decode_federation_event(&away_bytes), Ok(()));
    replace_last_bytes(&mut away_bytes, b"gone", b"away")?;
    assert_eq!(
        decode_federation_event(&away_bytes),
        Err(CodecError::CrossReference)
    );

    let display_projection = session_projection_with_state(1, b"Alice", 0, b"");
    let display_session = session_event_view_with_projection(&display_projection)?;
    let display_event = raw_object(
        "event.display_name_changed",
        vec![WireValue::Structure(display_session), opaque(b"Alice")],
    );
    let mut display_bytes = federation_event_bytes(DISPLAY_NAME, &display_event, 1)?;
    assert_eq!(decode_federation_event(&display_bytes), Ok(()));
    replace_last_bytes(&mut display_bytes, b"Alice", b"Alicf")?;
    assert_eq!(
        decode_federation_event(&display_bytes),
        Err(CodecError::CrossReference)
    );
    Ok(())
}

#[test]
fn a_member_whose_role_changes_is_in_the_channel_of_the_event() -> Result<(), CodecError> {
    const EVENT_CHANNEL: u8 = 0xa1;
    const OTHER_CHANNEL: u8 = 0xa2;

    for mode in [
        ChannelMode::Owner,
        ChannelMode::Admin,
        ChannelMode::Operator,
        ChannelMode::Halfop,
        ChannelMode::Voice,
    ] {
        let view = membership_view(EVENT_CHANNEL, 1, 1).encode_canonical()?;
        let change = projected_mode_change(mode, view.as_slice());
        let event = channel_modes_event(EVENT_CHANNEL, change);
        let mut bytes = federation_event_bytes(CHANNEL_MODES, &event, 1)?;
        assert_eq!(decode_federation_event(&bytes), Ok(()), "{mode:?}");

        replace_last_bytes(
            &mut bytes,
            &[EVENT_CHANNEL; CHANNEL_INSTANCE_ID_BYTES],
            &[OTHER_CHANNEL; CHANNEL_INSTANCE_ID_BYTES],
        )?;
        assert_eq!(
            decode_federation_event(&bytes),
            Err(CodecError::CrossReference),
            "{mode:?}"
        );
    }
    Ok(())
}

#[test]
fn authenticated_origin_requires_a_registered_session_identity() {
    let origin = |session: &[u8], user: &[u8]| {
        validate("FederationOrigin", |name| match name {
            "generation" => Some(unsigned(1)),
            "session_id" => Some(opaque(session)),
            "user_id" => Some(opaque(user)),
            "account_id" => Some(opaque(ACCOUNT)),
            "account_session_generation" => Some(unsigned(1)),
            _ => None,
        })
    };

    assert_eq!(origin(&[1; 16], &[2; 16]), Ok(()));
    assert_eq!(origin(b"", b""), Err(CodecError::CrossReference));
}

#[test]
fn cross_field_regressions_fail_closed() {
    let account_projection = |generation, revision| {
        validate("FederationAccountProjection", |name| match name {
            "account_id" => Some(opaque(ACCOUNT)),
            "account_session_generation" => Some(unsigned(generation)),
            "account_revision" => Some(unsigned(revision)),
            _ => None,
        })
    };
    assert_eq!(account_projection(1, 1), Ok(()));
    assert_eq!(account_projection(0, 1), Err(CodecError::CrossReference));
    assert_eq!(account_projection(1, 0), Err(CodecError::CrossReference));

    let delivered = |message_kind, target_kind, nickname: &[u8], tag_count, body: &[u8]| {
        let mut tags = Some((0..tag_count).map(|_| client_tag("+example", 0)).collect());
        validate("FederationDeliveredMessage", |name| match name {
            "target_revision" => Some(unsigned(1)),
            "message_kind" => Some(unsigned(message_kind)),
            "target_kind" => Some(unsigned(target_kind)),
            "target_nickname" => Some(opaque(nickname)),
            "tags" => Some(WireValue::Vector(tags.take().unwrap_or_default())),
            "body" => Some(opaque(body)),
            _ => None,
        })
    };
    assert_eq!(delivered(1, 1, b"", 0, b"body"), Ok(()));
    assert_eq!(delivered(1, 2, b"bob", 0, b"body"), Ok(()));
    assert_eq!(delivered(3, 2, b"bob", 1, b""), Ok(()));
    assert_eq!(
        delivered(1, 2, b"bob", 0, b"\x01ACTION \x02waves\x02\tat you\x01"),
        Ok(())
    );
    for refused in [
        delivered(1, 1, b"bob", 0, b"body"),
        delivered(1, 2, b"", 0, b"body"),
        delivered(3, 2, b"bob", 0, b""),
        delivered(1, 2, b"bob", 0, &[0xff]),
        delivered(1, 2, b"bob", 0, b"two\0parts"),
        delivered(1, 2, b"bob", 0, b"two\rlines"),
        delivered(1, 2, b"bob", 0, b"two\nlines"),
    ] {
        assert_eq!(refused, Err(CodecError::CrossReference));
    }

    let membership = |member: u8, source: u8| {
        let membership = raw_object(
            "FederationMembership",
            fields(schema("FederationMembership"), |name| {
                (name == "user_id").then(|| opaque([member; 16]))
            }),
        );
        let source = raw_object(
            "FederationSourceView",
            fields(schema("FederationSourceView"), |name| {
                (name == "user_id").then(|| opaque([source; 16]))
            }),
        );
        validate_schema_semantics(
            schema("FederationMembershipView"),
            &[
                WireValue::Structure(membership),
                WireValue::Structure(source),
            ],
        )
    };
    assert_eq!(membership(1, 1), Ok(()));
    assert_eq!(membership(1, 2), Err(CodecError::CrossReference));

    assert_eq!(
        validate("event.session_hidden", |name| match name {
            "last_revision" => Some(unsigned(1)),
            "hide_kind" => Some(unsigned(6)),
            "reason" => Some(opaque("connection closed")),
            _ => None,
        }),
        Ok(())
    );
    assert_eq!(
        validate("event.session_hidden", |name| match name {
            "last_revision" => Some(unsigned(1)),
            "hide_kind" => Some(unsigned(6)),
            "reason" => Some(opaque("secret reason")),
            _ => None,
        }),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate("event.session_hidden", |name| match name {
            "last_revision" => Some(unsigned(1)),
            "hide_kind" => Some(unsigned(1)),
            "reason" => Some(opaque("ordinary reason")),
            _ => None,
        }),
        Ok(())
    );

    assert_eq!(
        validate_message_shape(3, 1, b"unexpected"),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn event_target_binding_skips_unrelated_fields_and_rejects_short_projections() {
    let envelope_schema = schema("FederationEvent");
    let envelope_fields = fields(envelope_schema, |name| {
        (name == "target_server_id").then(|| opaque([1; 16]))
    });
    let view_schema = schema("FederationSessionEventView");

    let empty_view = raw_object(
        view_schema.name,
        fields(view_schema, |name| {
            (name == "home_session_projection").then(|| opaque([]))
        }),
    );
    let unrelated_event = raw_object(
        "event.session_visible",
        vec![
            unsigned(1),
            WireValue::Structure(nickname(b"alice")),
            WireValue::Structure(empty_view),
        ],
    );
    assert_eq!(
        validate_event_target_binding(envelope_schema, &envelope_fields, &unrelated_event),
        Ok(())
    );

    let short_view = raw_object(
        view_schema.name,
        fields(view_schema, |name| {
            (name == "home_session_projection").then(|| opaque([0; 8]))
        }),
    );
    let short_event = raw_object(
        "event.session_visible",
        vec![WireValue::Structure(short_view)],
    );
    assert_eq!(
        validate_event_target_binding(envelope_schema, &envelope_fields, &short_event),
        Err(CodecError::CrossReference)
    );
}

#[test]
fn a_departure_names_an_existing_revision_and_its_reason_is_text() {
    for schema in ["event.kicked", "event.member_parted"] {
        let departure = |revision, presence, reason: &[u8]| {
            validate(schema, |name| match name {
                "resulting_revision" => Some(unsigned(revision)),
                "reason_presence" => Some(unsigned(presence)),
                "reason" => Some(opaque(reason)),
                _ => None,
            })
        };
        assert_eq!(departure(1, 1, b"reason"), Ok(()));
        assert_eq!(departure(1, 1, b""), Ok(()));
        assert_eq!(departure(1, 0, b""), Ok(()));
        for refused in [
            departure(0, 1, b"reason"),
            departure(1, 0, b"reason"),
            departure(1, 1, &[0xff]),
        ] {
            assert_eq!(refused, Err(CodecError::CrossReference));
        }
    }
}

#[test]
fn watchers_of_a_presence_change_are_fixed_width_strictly_ordered_and_unique() {
    let change = |watchers: &[u8]| {
        validate("event.presence_changed", |name| {
            (name == "watcher_user_ids").then(|| opaque(watchers))
        })
    };

    let ordered = [[1; USER_ID_BYTES], [2; USER_ID_BYTES]].concat();
    assert_eq!(change(&ordered), Ok(()));
    for refused in [
        [[1; USER_ID_BYTES], [1; USER_ID_BYTES]].concat(),
        [[2; USER_ID_BYTES], [1; USER_ID_BYTES]].concat(),
        vec![1; USER_ID_BYTES + 1],
    ] {
        assert_eq!(change(&refused), Err(CodecError::CrossReference));
    }
}

#[test]
fn optional_projection_paths_and_channel_names_are_explicit() -> Result<(), CodecError> {
    let empty_session = || {
        let descriptor = schema("FederationSessionEventView");
        let mut source = Some(source_view(1, b"alice", b""));
        raw_object(
            descriptor.name,
            fields(descriptor, |name| match name {
                "source" => source.take().map(WireValue::Structure),
                "home_session_projection" => Some(opaque([])),
                _ => None,
            }),
        )
    };

    let away = raw_object(
        "event.away_changed",
        vec![
            WireValue::Structure(empty_session()),
            unsigned(0),
            opaque([]),
        ],
    );
    let display = raw_object(
        "event.display_name_changed",
        vec![WireValue::Structure(empty_session()), opaque([])],
    );
    let mut budget = DecodeBudget::new(4_096, 128);
    assert_eq!(
        validate_event_projection_consistency(&away, &mut budget, 0),
        Ok(())
    );
    assert_eq!(
        validate_event_projection_consistency(&display, &mut budget, 0),
        Ok(())
    );

    let account_schema = schema("FederationAccountProjection");
    let account_projection = raw_object(
        account_schema.name,
        fields(account_schema, |name| match name {
            "account_id" => Some(opaque(ACCOUNT)),
            "account_session_generation" | "account_revision" => Some(unsigned(1)),
            _ => None,
        }),
    );
    let other_projection = WireValue::Structure(account_projection);
    assert_eq!(event_projection_home_server(&other_projection), Ok(None));

    let nonprojected_change = projected_mode_change(ChannelMode::Key, &[]);
    let nonprojected_event = channel_modes_event(1, nonprojected_change);
    assert_eq!(
        validate_event_projection_consistency(&nonprojected_event, &mut budget, 0),
        Ok(())
    );

    let detail_schema = schema("FederationChannelDetail");
    let mut canonical = Some(channel_name(b"&room"));
    let mut display = Some(channel_name(b"&room"));
    let detail_fields = fields(detail_schema, |name| match name {
        "canonical_name" => canonical.take().map(WireValue::Structure),
        "display_name" => display.take().map(WireValue::Structure),
        _ => None,
    });
    assert_eq!(
        validate_channel_detail_names(detail_schema, &detail_fields),
        Err(CodecError::CrossReference)
    );
    Ok(())
}

#[test]
fn embedded_invites_bind_outer_ids_and_both_target_principal_kinds() -> Result<(), CodecError> {
    let validate_invite =
        |outer_channel, outer_invite, outer_revision, target_kind, target: &[u8], named_target| {
            let projection = invite_projection(target_kind, target, 3).encode_canonical()?;
            let descriptor = schema("FederationInviteEventView");
            let mut inviter = Some(inviter_view(Some(3))?);
            let mut named = Some(source_view(named_target, b"target", b""));
            let values = fields(descriptor, |name| match name {
                "channel_instance_id" => Some(opaque([outer_channel; 16])),
                "invite_id" => Some(opaque([outer_invite; 16])),
                "resulting_revision" => Some(unsigned(outer_revision)),
                "local_invite_projection" => Some(opaque(projection.as_slice())),
                "inviter" => inviter.take().map(WireValue::Structure),
                "named_target" => named.take().map(WireValue::Structure),
                _ => None,
            });
            let mut budget = DecodeBudget::new(4_096, 128);
            validate_invite_event_embedded(descriptor, &values, &mut budget, 0, &mut Vec::new())
        };

    assert_eq!(validate_invite(1, 2, 1, 2, &[4; 16], 4), Ok(()));
    assert_eq!(validate_invite(1, 2, 1, 1, ACCOUNT, 4), Ok(()));
    assert_eq!(validate_invite(1, 2, 9, 1, ACCOUNT, 4), Ok(()));
    assert_eq!(
        validate_invite(9, 2, 1, 2, &[4; 16], 4),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_invite(1, 9, 1, 2, &[4; 16], 4),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_invite(1, 2, 0, 2, &[4; 16], 4),
        Err(CodecError::CrossReference)
    );
    assert_eq!(
        validate_invite(1, 2, 1, 2, &[4; 16], 5),
        Err(CodecError::CrossReference)
    );
    Ok(())
}

fn inviter_view(user: Option<u8>) -> Result<SchemaObject, CodecError> {
    let source = match user {
        Some(user) => source_view(user, b"inviter", b"")
            .encode_canonical()?
            .as_slice()
            .to_vec(),
        None => Vec::new(),
    };
    let descriptor = schema("FederationActorView");
    Ok(raw_object(
        descriptor.name,
        fields(descriptor, |name| match name {
            "user_present" => Some(unsigned(user.is_some().into())),
            "source" => Some(opaque(source.as_slice())),
            _ => None,
        }),
    ))
}

#[test]
fn an_invitation_names_the_session_that_sent_it_or_nobody() -> Result<(), CodecError> {
    let projection = invite_projection(2, &[4; 16], 3).encode_canonical()?;
    let descriptor = schema("FederationInviteEventView");
    for (user, expected) in [
        (Some(3), Ok(())),
        (Some(9), Err(CodecError::CrossReference)),
        (None, Ok(())),
    ] {
        let mut inviter = Some(inviter_view(user)?);
        let mut named = Some(source_view(4, b"target", b""));
        let values = fields(descriptor, |name| match name {
            "channel_instance_id" => Some(opaque([1; 16])),
            "invite_id" => Some(opaque([2; 16])),
            "resulting_revision" => Some(unsigned(1)),
            "local_invite_projection" => Some(opaque(projection.as_slice())),
            "inviter" => inviter.take().map(WireValue::Structure),
            "named_target" => named.take().map(WireValue::Structure),
            _ => None,
        });
        let mut budget = DecodeBudget::new(4_096, 128);
        let mut pending = Vec::new();
        assert_eq!(
            validate_invite_event_embedded(descriptor, &values, &mut budget, 0, &mut pending),
            expected
        );
    }
    Ok(())
}
