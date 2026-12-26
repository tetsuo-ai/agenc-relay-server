#![forbid(unsafe_code)]

//! The rules of each structure by itself.

use agenc_relay_types::ModeDirection;

use super::*;
use crate::codec::CanonicalEncode;
use crate::schema::{FieldDescriptor, FieldKind, schema_by_name};

const ACCOUNT: &[u8] = b"a_AAECAwQFBgcICQoLDA0ODw";
const ANSWERED: u64 = FederationResultKind::Answered.wire_value() as u64;
const HISTORY_EXPIRED: u64 = FederationResultKind::HistoryExpired.wire_value() as u64;
const HISTORY_PAGE: u64 = FederationResultKind::HistoryPage.wire_value() as u64;
const REPLY_PAGE: u64 = FederationResultKind::ReplyPage.wire_value() as u64;
const REFUSED: Result<(), CodecError> = Err(CodecError::CrossReference);
const MISSING_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "missing-test-schema",
    fields: &[],
};

fn schema(name: &str) -> &'static SchemaDescriptor {
    schema_by_name(name).unwrap_or(&MISSING_SCHEMA)
}

/// A structure with these fields. Those without a value are the number 0.
fn object(schema_name: &str, values: Vec<(&str, WireValue)>) -> SchemaObject {
    let descriptor = schema(schema_name);
    let mut values = values;
    let fields = descriptor.fields.iter().map(|field| {
        let given = values.iter().position(|(name, _)| *name == field.name);
        given.map_or(unsigned(0), |index| values.swap_remove(index).1)
    });
    let fields = fields.collect();
    assert!(values.is_empty(), "{schema_name} lacks a field");
    SchemaObject::raw_for_test(descriptor, fields)
}

/// Whether the fields of this structure go together. Those without a value are the number 0.
fn check(schema_name: &str, values: Vec<(&str, WireValue)>) -> Result<(), CodecError> {
    let object = object(schema_name, values);
    validate_schema_semantics(object.schema, &object.fields)
}

fn opaque(value: impl AsRef<[u8]>) -> WireValue {
    WireValue::Opaque(value.as_ref().to_vec())
}

fn unsigned(value: u64) -> WireValue {
    WireValue::Unsigned(value)
}

fn client_tag(key: &str, value_length: usize) -> SchemaObject {
    let value = vec![b'x'; value_length];
    object(
        "FederationClientTag",
        vec![("key", opaque(key)), ("value", opaque(value))],
    )
}

fn channel_name(value: &[u8]) -> WireValue {
    WireValue::Structure(object(
        "FederationChannelName",
        vec![("value", opaque(value))],
    ))
}

fn source_view(user: u8) -> SchemaObject {
    let nickname = object("FederationNickname", vec![("value", opaque("alice"))]);
    let cloak = object(
        "FederationPublicCloak",
        vec![
            ("user_component", opaque("abcdefghij")),
            ("host_component", opaque("abcdefghijklmnop")),
        ],
    );
    object(
        "FederationSourceView",
        vec![
            ("user_id", opaque([user; 16])),
            ("nickname", WireValue::Structure(nickname)),
            ("public_cloak", WireValue::Structure(cloak)),
            ("account_label", opaque([])),
        ],
    )
}

fn membership_view(member: u8, source: u8) -> SchemaObject {
    let membership = object(
        "FederationMembership",
        vec![
            ("channel_instance_id", opaque([1; 16])),
            ("user_id", opaque([member; 16])),
        ],
    );
    object(
        "FederationMembershipView",
        vec![
            ("membership", WireValue::Structure(membership)),
            ("source", WireValue::Structure(source_view(source))),
        ],
    )
}

#[test]
fn a_field_has_a_name_and_a_type() {
    static ONLY: &[FieldDescriptor] = &[FieldDescriptor {
        name: "only",
        kind: FieldKind::Uint16,
    }];
    let descriptor = SchemaDescriptor {
        name: "test",
        fields: ONLY,
    };
    let number = [unsigned(1)];
    let bytes = [opaque([])];
    let missing = field(&descriptor, &number, "missing").err();
    assert_eq!(missing, Some(CodecError::SchemaMismatch));
    let wrong = Some(CodecError::TypeMismatch);
    assert_eq!(unsigned_field(&descriptor, &bytes, "only").err(), wrong);
    assert_eq!(opaque_field(&descriptor, &number, "only").err(), wrong);
    assert_eq!(structure_field(&descriptor, &number, "only").err(), wrong);
    assert_eq!(vector_field(&descriptor, &number, "only").err(), wrong);
}

#[test]
fn only_a_device_login_names_the_connection() {
    let login = |mechanism: LoginMechanism, binding: &[u8]| {
        let mechanism = unsigned(u64::from(mechanism.wire_value()));
        check(
            "operation.login",
            vec![
                ("mechanism", mechanism),
                ("channel_binding", opaque(binding)),
            ],
        )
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
    let open = |nickname: &[u8], realname: &[u8]| {
        check(
            "operation.session_open",
            vec![
                ("nickname", opaque(nickname)),
                ("realname", opaque(realname)),
            ],
        )
    };
    let command = |line: &[u8], capabilities: &[u8]| {
        check(
            "operation.command",
            vec![
                ("line", opaque(line)),
                ("capabilities", opaque(capabilities)),
            ],
        )
    };
    let close = |reason: &[u8]| check("operation.session_close", vec![("reason", opaque(reason))]);
    for allowed in [
        open(b"Alice", b"Alice Smith"),
        open(b"Alice", b""),
        command(b"TOPIC #room :new", b"batch echo-message"),
        command(b"MOTD", b""),
        close(b"off to lunch"),
        close(b""),
    ] {
        assert_eq!(allowed, Ok(()));
    }
    for refused in [
        open(b"not a nickname", b""),
        open(b"Alice", &[0xff]),
        open(b"Alice", b"Alice\nSmith"),
        open(b"Alice", b" Alice  Smith"),
        command(b"TOPIC #room :new\r\nQUIT", b""),
        command(b"MOTD", b"batch\n"),
        command(&[0xff], b""),
        command(b"MOTD", &[0xff]),
        close(b"a\rb"),
    ] {
        assert_eq!(refused, REFUSED);
    }
}

#[test]
fn an_actor_is_a_user_or_nobody() {
    let actor = |presence, source: &[u8]| {
        check(
            "FederationActorView",
            vec![
                ("user_present", unsigned(presence)),
                ("source", opaque(source)),
            ],
        )
    };
    assert_eq!(actor(0, b""), Ok(()));
    assert_eq!(actor(1, b"x"), Ok(()));
    assert_eq!(actor(0, b"x"), REFUSED);
    assert_eq!(actor(1, b""), REFUSED);
}

#[test]
fn a_channel_has_one_name_in_two_forms() {
    let name = |value: &[u8]| check("FederationChannelName", vec![("value", opaque(value))]);
    assert_eq!(name(b"#room"), Ok(()));
    assert_eq!(name(b"&room"), REFUSED);
    assert_eq!(name(&[0xff]), REFUSED);

    let channel = |canonical: &[u8], display: &[u8]| {
        check(
            "FederationChannelDetail",
            vec![
                ("canonical_name", channel_name(canonical)),
                ("display_name", channel_name(display)),
            ],
        )
    };
    assert_eq!(channel(b"#room", b"#Room"), Ok(()));
    assert_eq!(channel(b"#room", b"#room"), Ok(()));
    assert_eq!(channel(b"#Room", b"#Room"), REFUSED);
    assert_eq!(channel(b"#room", b"#other"), REFUSED);
}

#[test]
fn a_client_tag_keeps_its_line_together_once_it_is_escaped() {
    let tag = |key: &[u8], value: &[u8]| {
        check(
            "FederationClientTag",
            vec![("key", opaque(key)), ("value", opaque(value))],
        )
    };
    for (key, value) in [
        ("+vendor/key-name", "value"),
        ("+future:key?", ""),
        ("+métadonnée", "première ligne\r\ndeuxième ligne"),
    ] {
        assert_eq!(tag(key.as_bytes(), value.as_bytes()), Ok(()), "{key}");
    }
    for key in [
        &b"vendor/key"[..],
        b"+bad key",
        b"+bad;key",
        b"+bad=key",
        b"+bad\0key",
        b"+bad\rkey",
        b"+bad\nkey",
        &[b'+', 0xff],
    ] {
        assert_eq!(tag(key, b"value"), REFUSED, "{key:?}");
    }
    assert_eq!(tag(b"+key", b"before\0after"), REFUSED);
    assert_eq!(tag(b"+key", &[0xff]), REFUSED);
}

#[test]
fn the_client_tags_of_a_message_are_sorted_unique_and_fit_one_line() {
    for schema_name in ["FederationDeliveredMessage", "FederationHistoryMessage"] {
        let message = |tags: Vec<SchemaObject>| {
            let mut values = vec![
                ("message_kind", unsigned(1)),
                ("tags", WireValue::Vector(tags)),
                ("body", opaque("body")),
            ];
            if schema_name == "FederationDeliveredMessage" {
                values.push(("target_kind", unsigned(1)));
                values.push(("target_nickname", opaque([])));
            }
            check(schema_name, values)
        };
        let long = |last: usize| {
            vec![
                client_tag("+a", 254),
                client_tag("+b", 254),
                client_tag("+c", 254),
                client_tag("+d", last),
            ]
        };
        assert_eq!(message(Vec::new()), Ok(()), "{schema_name}");
        assert_eq!(message(long(254)), Ok(()), "{schema_name}");
        for tags in [
            vec![client_tag("+b", 0), client_tag("+a", 0)],
            vec![client_tag("+a", 0), client_tag("+a", 1)],
            long(255),
        ] {
            assert_eq!(message(tags), REFUSED, "{schema_name}");
        }
    }
}

#[test]
fn a_direct_message_names_its_receiver_and_a_message_of_tags_has_no_text() {
    const CHANNEL: u64 = 1;
    const USER: u64 = 2;
    const PRIVMSG: u64 = 1;
    const TAGMSG: u64 = 3;
    let message = |kind, target, nickname: &[u8], body: &[u8]| {
        check(
            "FederationDeliveredMessage",
            vec![
                ("message_kind", unsigned(kind)),
                ("target_kind", unsigned(target)),
                ("target_nickname", opaque(nickname)),
                ("tags", WireValue::Vector(Vec::new())),
                ("body", opaque(body)),
            ],
        )
    };
    for allowed in [
        message(PRIVMSG, CHANNEL, b"", b"body"),
        message(PRIVMSG, USER, b"bob", b"body"),
        message(
            PRIVMSG,
            USER,
            b"bob",
            b"\x01ACTION \x02waves\x02\tat you\x01",
        ),
        message(TAGMSG, USER, b"bob", b""),
    ] {
        assert_eq!(allowed, Ok(()));
    }
    for refused in [
        message(PRIVMSG, CHANNEL, b"bob", b"body"),
        message(PRIVMSG, USER, b"", b"body"),
        message(TAGMSG, CHANNEL, b"", b"body"),
        message(PRIVMSG, USER, b"bob", &[0xff]),
        message(PRIVMSG, USER, b"bob", b"two\0parts"),
        message(PRIVMSG, USER, b"bob", b"two\rlines"),
        message(PRIVMSG, USER, b"bob", b"two\nlines"),
    ] {
        assert_eq!(refused, REFUSED);
    }
}

#[test]
fn a_nickname_and_a_cloak_are_valid_ones() {
    let nickname = |value: &[u8]| check("FederationNickname", vec![("value", opaque(value))]);
    assert_eq!(nickname(b"Alice"), Ok(()));
    assert_eq!(nickname(b"#alice"), REFUSED);
    assert_eq!(nickname(&[0xff]), REFUSED);

    let cloak = |user: &[u8], host: &[u8]| {
        check(
            "FederationPublicCloak",
            vec![
                ("user_component", opaque(user)),
                ("host_component", opaque(host)),
            ],
        )
    };
    assert_eq!(cloak(b"abcdefghij", b"abcdefghijklmnop"), Ok(()));
    assert_eq!(cloak(&[0xff; 10], b"abcdefghijklmnop"), REFUSED);
    assert_eq!(cloak(b"abcdefghij", b"ABCDEFGHIJKLMNOQ"), REFUSED);
}

#[test]
fn a_connection_has_a_session_with_generation_1_and_only_a_session_has_an_account() {
    let origin = |generation, session: &[u8], user: &[u8], account: &[u8], account_generation| {
        check(
            "FederationOrigin",
            vec![
                ("generation", unsigned(generation)),
                ("session_id", opaque(session)),
                ("user_id", opaque(user)),
                ("account_id", opaque(account)),
                ("account_session_generation", unsigned(account_generation)),
            ],
        )
    };
    let (session, user) = (&[1; 16][..], &[2; 16][..]);
    assert_eq!(origin(0, b"", b"", b"", 0), Ok(()));
    assert_eq!(origin(1, session, user, b"", 0), Ok(()));
    assert_eq!(origin(1, session, user, ACCOUNT, 1), Ok(()));
    for (generation, session, user, account, account_generation) in [
        (0, session, user, &b""[..], 0),
        (0, b"", b"", ACCOUNT, 1),
        (1, b"", b"", b"", 0),
        (1, b"", b"", ACCOUNT, 1),
        (1, session, b"", b"", 0),
        (1, b"", user, b"", 0),
        (1, session, user, ACCOUNT, 0),
        (1, session, user, b"", 1),
        (2, session, user, b"", 0),
    ] {
        assert_eq!(
            origin(generation, session, user, account, account_generation),
            REFUSED,
            "{generation} {session:?} {user:?} {account:?} {account_generation}"
        );
    }
}

#[test]
fn an_account_and_its_generation_come_together() {
    for schema_name in [
        "result.session_registered",
        "FederationHistoryAuthorization",
    ] {
        let account = |account: &[u8], generation| {
            check(
                schema_name,
                vec![
                    ("account_id", opaque(account)),
                    ("account_session_generation", unsigned(generation)),
                ],
            )
        };
        assert_eq!(account(b"", 0), Ok(()));
        assert_eq!(account(ACCOUNT, 1), Ok(()));
        assert_eq!(account(b"", 1), REFUSED);
        assert_eq!(account(ACCOUNT, 0), REFUSED);
        assert_eq!(account(b"a_short", 1), REFUSED);
    }
    let projection = |account: &[u8]| {
        let account = vec![("account_id", opaque(account))];
        check("FederationAccountProjection", account)
    };
    assert_eq!(projection(ACCOUNT), Ok(()));
    assert_eq!(projection(b"a_short"), REFUSED);
}

#[test]
fn a_reply_is_one_line_of_the_client_protocol() {
    let parameter = |value: &[u8]| check("FederationParameter", vec![("value", opaque(value))]);
    for valid in ["value", "a:b", "a-b", "café:東京"] {
        assert_eq!(parameter(valid.as_bytes()), Ok(()), "{valid}");
    }
    for invalid in [&b":bad"[..], b"a b", b"a\n", &[0xff], &[0xc3, 0x28]] {
        assert_eq!(parameter(invalid), REFUSED, "{invalid:?}");
    }

    let reply = |source: &[u8], presence, trailing: &[u8]| {
        check(
            "FederationReply",
            vec![
                ("source", opaque(source)),
                ("command", opaque("JOIN")),
                ("trailing_presence", unsigned(presence)),
                ("trailing", opaque(trailing)),
            ],
        )
    };
    assert_eq!(reply(b"", 0, b""), Ok(()));
    assert_eq!(reply(b"alice!u@cloak", 1, b""), Ok(()));
    assert_eq!(reply(b"", 1, b"welcome"), Ok(()));
    assert_eq!(reply(b"alice JOIN", 0, b""), REFUSED);
    assert_eq!(reply(&[0xff], 0, b""), REFUSED);
    assert_eq!(reply(b"", 0, b"text"), REFUSED);
    assert_eq!(reply(b"", 1, b"two\nlines"), REFUSED);
}

#[test]
fn a_guest_has_no_label_and_only_somebody_away_has_a_text_for_it() {
    let session = |account: &[u8], label: &[u8], display_name: &[u8], away, away_text: &[u8]| {
        check(
            "FederationSessionProjection",
            vec![
                ("account_id", opaque(account)),
                (
                    "account_session_generation",
                    unsigned(u64::from(!account.is_empty())),
                ),
                ("account_label", opaque(label)),
                ("display_name", opaque(display_name)),
                ("away_kind", unsigned(away)),
                ("away_text", opaque(away_text)),
            ],
        )
    };
    for allowed in [
        session(b"", b"", b"", 0, b""),
        session(ACCOUNT, b"", b"Alice", 0, b""),
        session(ACCOUNT, b"Label", b"", 1, b"away"),
    ] {
        assert_eq!(allowed, Ok(()));
    }
    for refused in [
        session(b"", b"Label", b"", 0, b""),
        session(ACCOUNT, b"-bad", b"", 0, b""),
        session(ACCOUNT, b"", b" padded ", 0, b""),
        session(ACCOUNT, b"", b"", 1, b""),
        session(ACCOUNT, b"", b"", 0, b"away"),
        session(ACCOUNT, b"", b"", 1, b"two\nlines"),
    ] {
        assert_eq!(refused, REFUSED);
    }

    let source = |label: &[u8]| {
        let label = vec![("account_label", opaque(label))];
        check("FederationSourceView", label)
    };
    assert_eq!(source(b""), Ok(()));
    assert_eq!(source(b"Label"), Ok(()));
    assert_eq!(source(b"-bad"), REFUSED);
}

#[test]
fn a_changed_away_text_or_display_name_is_a_valid_one() {
    let away = |kind, text: &[u8]| {
        check(
            "event.away_changed",
            vec![("away_kind", unsigned(kind)), ("away_text", opaque(text))],
        )
    };
    assert_eq!(away(0, b""), Ok(()));
    assert_eq!(away(1, b"lunch"), Ok(()));
    assert_eq!(away(0, b"lunch"), REFUSED);
    assert_eq!(away(1, b""), REFUSED);
    assert_eq!(away(1, b"two\nlines"), REFUSED);
    for schema_name in ["event.display_name_changed", "event.member_joined"] {
        let name = |name: &[u8]| check(schema_name, vec![("display_name", opaque(name))]);
        assert_eq!(name(b"Alice"), Ok(()));
        assert_eq!(name(b""), Ok(()));
        assert_eq!(name(b" padded "), REFUSED);
    }
}

#[test]
fn a_mask_has_the_form_of_its_kind() {
    let mask = |kind, value: &[u8]| {
        check(
            "FederationTypedMask",
            vec![("kind", unsigned(kind)), ("value", opaque(value))],
        )
    };
    assert_eq!(mask(1, ACCOUNT), Ok(()));
    assert_eq!(mask(1, b"a_short"), REFUSED);
    assert_eq!(mask(2, &[0; 16]), Ok(()));
    assert_eq!(mask(2, &[0; 15]), REFUSED);
    assert_eq!(mask(3, b"nick*"), Ok(()));
    assert_eq!(mask(3, b"bad!"), REFUSED);
    assert_eq!(mask(4, b"cloak*"), Ok(()));
    assert_eq!(mask(5, b"x"), Err(CodecError::UnknownDiscriminant));
}

#[test]
fn an_invited_principal_is_an_account_or_a_user() {
    let principal = |kind, identifier: &[u8]| {
        check(
            "PrincipalRef",
            vec![("kind", unsigned(kind)), ("identifier", opaque(identifier))],
        )
    };
    assert_eq!(principal(1, ACCOUNT), Ok(()));
    assert_eq!(principal(1, &[0; 16]), REFUSED);
    assert_eq!(principal(2, &[0; 16]), Ok(()));
    assert_eq!(principal(2, &[0; 15]), REFUSED);
    let unknown = principal(3, b"");
    assert_eq!(unknown, Err(CodecError::UnknownDiscriminant));
}

#[test]
fn a_user_sets_a_topic_or_removes_it() {
    let change = |by_user: bool, presence, topic: &[u8], set_at, message: &[u8]| {
        let actor = object(
            "FederationActorView",
            vec![("user_present", unsigned(u64::from(by_user)))],
        );
        check(
            "event.topic_changed",
            vec![
                ("actor", WireValue::Structure(actor)),
                ("topic_presence", unsigned(presence)),
                ("topic", opaque(topic)),
                ("set_at", unsigned(set_at)),
                ("message_id", opaque(message)),
            ],
        )
    };
    assert_eq!(change(true, 1, b"topic", 1, &[0; 16]), Ok(()));
    assert_eq!(change(true, 0, b"", 0, b""), Ok(()));
    for refused in [
        change(false, 1, b"topic", 1, &[0; 16]),
        change(true, 1, b"", 1, &[0; 16]),
        change(true, 1, b"topic", 1, b""),
        change(true, 1, b"two\nlines", 1, &[0; 16]),
        change(true, 0, b"topic", 0, b""),
        change(true, 0, b"", 1, b""),
        change(true, 0, b"", 0, &[0; 16]),
    ] {
        assert_eq!(refused, REFUSED);
    }
}

#[test]
fn only_answers_have_replies_and_a_page_has_a_limit() {
    let result = |kind, reply_count, trailing_length| {
        let reply = |_| {
            object(
                "FederationReply",
                vec![
                    ("source", opaque([])),
                    ("command", opaque("FAIL")),
                    ("parameters", WireValue::Vector(Vec::new())),
                    ("trailing", opaque(vec![b'a'; trailing_length])),
                ],
            )
        };
        let replies = (0..reply_count).map(reply).collect();
        let sixteen = || opaque([0; 16]);
        check(
            "FederationResult",
            vec![
                ("network_id", opaque([0; 32])),
                ("home_server_id", sixteen()),
                ("server_incarnation", sixteen()),
                ("origin_id", sixteen()),
                ("request_id", sixteen()),
                ("request_object_id", opaque([0; 32])),
                ("result_kind", unsigned(kind)),
                ("result", opaque(vec![0; trailing_length])),
                ("replies", WireValue::Vector(replies)),
            ],
        )
    };
    for kind in 1..=HISTORY_EXPIRED {
        assert_eq!(result(kind, 0, 0), Ok(()), "{kind}");
        let allowed = [ANSWERED, REPLY_PAGE].contains(&kind);
        assert_eq!(result(kind, 1, 0).is_ok(), allowed, "{kind}");
    }
    assert_eq!(result(ANSWERED, 17, 4_096), Ok(()));
    // The other fields of a result without replies have 153 bytes.
    for kind in [REPLY_PAGE, HISTORY_PAGE] {
        assert_eq!(result(kind, 0, 65_536 - 153), Ok(()), "{kind}");
        assert_eq!(result(kind, 0, 65_536 - 152), REFUSED, "{kind}");
    }
    let unknown = result(HISTORY_EXPIRED + 1, 0, 0);
    assert_eq!(unknown, Err(CodecError::UnknownDiscriminant));
}

#[test]
fn a_failed_request_names_a_code_of_the_registry() {
    let failed = |code: &[u8]| check("result.failed", vec![("reply_code", opaque(code))]);
    assert_eq!(failed(b"SERVER_BUSY"), Ok(()));
    // A client reads this code, but no edge does.
    assert_eq!(failed(b"NO_SUCH_CHANNEL"), REFUSED);
    assert_eq!(failed(b"SERVER_BUSY,"), REFUSED);
    assert_eq!(failed(&[0xff]), REFUSED);
}

#[test]
fn the_channels_of_a_session_are_sorted_and_none_is_there_twice() {
    let channels = |schema_name: &str, ids: &[u8]| {
        let hidden = schema_name == "event.session_hidden";
        let channel = |id: &u8| {
            if hidden {
                let id = vec![("channel_instance_id", opaque([*id; 16]))];
                return object("FederationDepartedChannel", id);
            }
            object("FederationChannelId", vec![("value", opaque([*id; 16]))])
        };
        let channels = WireValue::Vector(ids.iter().map(channel).collect());
        let mut values = vec![("channels", channels)];
        if hidden {
            values.push(("reason", opaque("bye")));
        }
        check(schema_name, values)
    };
    for schema_name in ["FederationSessionEventView", "event.session_hidden"] {
        assert_eq!(channels(schema_name, &[]), Ok(()));
        assert_eq!(channels(schema_name, &[1, 2, 215]), Ok(()));
        assert_eq!(channels(schema_name, &[2, 1]), REFUSED);
        assert_eq!(channels(schema_name, &[1, 1]), REFUSED);
    }
}

#[test]
fn a_reason_is_one_line_and_there_only_if_somebody_gave_one() {
    for schema_name in ["event.kicked", "event.member_parted"] {
        let departure = |presence, reason: &[u8]| {
            check(
                schema_name,
                vec![
                    ("reason_presence", unsigned(presence)),
                    ("reason", opaque(reason)),
                ],
            )
        };
        assert_eq!(departure(1, b"reason"), Ok(()));
        assert_eq!(departure(1, b""), Ok(()));
        assert_eq!(departure(0, b""), Ok(()));
        for refused in [
            departure(0, b"reason"),
            departure(1, &[0xff]),
            departure(1, b"two\nlines"),
        ] {
            assert_eq!(refused, REFUSED);
        }
    }
    let hidden = |reason: &[u8]| {
        check(
            "event.session_hidden",
            vec![
                ("channels", WireValue::Vector(Vec::new())),
                ("reason", opaque(reason)),
            ],
        )
    };
    assert_eq!(hidden(b"bye"), Ok(()));
    assert_eq!(hidden(b""), Ok(()));
    assert_eq!(hidden(b"two\nlines"), REFUSED);
}

#[test]
fn the_watchers_of_a_presence_change_are_sorted_and_none_is_there_twice() {
    let change = |watchers: &[u8]| {
        let watchers = vec![("watcher_user_ids", opaque(watchers))];
        check("event.presence_changed", watchers)
    };
    let users = |ids: [u8; 2]| ids.map(|id| [id; USER_ID_BYTES]).concat();
    assert_eq!(change(&users([1, 215])), Ok(()));
    assert_eq!(change(&users([1, 1])), REFUSED);
    assert_eq!(change(&users([2, 1])), REFUSED);
    assert_eq!(change(&[1; USER_ID_BYTES + 1]), REFUSED);
}

#[test]
fn the_source_of_a_membership_is_the_member() {
    let membership = |member, source| {
        let view = membership_view(member, source);
        validate_schema_semantics(view.schema, &view.fields)
    };
    assert_eq!(membership(1, 1), Ok(()));
    assert_eq!(membership(1, 2), REFUSED);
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

/// A mode change alone, with its argument.
fn mode_change(mode: ChannelMode, argument: &[u8]) -> Result<(), CodecError> {
    let change = object(
        "FederationProjectedModeChange",
        vec![
            (
                "direction",
                unsigned(ModeDirection::Add.wire_value().into()),
            ),
            ("mode", unsigned(mode.wire_value().into())),
            ("argument", opaque(argument)),
        ],
    );
    validate_projected_mode_embedded(
        change.schema,
        &change.fields,
        &mut DecodeBudget::new(4_096, 64),
        0,
        &mut Vec::new(),
    )
}

#[test]
fn the_mode_decides_what_its_argument_is() -> Result<(), CodecError> {
    use ChannelMode as Mode;
    let mask = |quiet| {
        let mask = object(
            "FederationTypedMask",
            vec![
                ("kind", unsigned(3)),
                ("quiet", unsigned(quiet)),
                ("value", opaque("nick*")),
            ],
        );
        mask.encode_canonical()
    };
    let (plain, quiet) = (mask(0)?, mask(1)?);
    for (mode, quiet_is) in [
        (Mode::Ban, Ok(())),
        (Mode::BanException, REFUSED),
        (Mode::InviteException, REFUSED),
    ] {
        assert_eq!(mode_change(mode, plain.as_slice()), Ok(()), "{mode:?}");
        assert_eq!(mode_change(mode, quiet.as_slice()), quiet_is, "{mode:?}");
        assert!(mode_change(mode, &[]).is_err(), "{mode:?}");
    }
    for (argument, expected) in [
        (&[0, 0][..], Ok(())),
        (&[0, 1], Ok(())),
        (&[0, 2], REFUSED),
        (&[], REFUSED),
    ] {
        assert_eq!(mode_change(Mode::Key, argument), expected, "{argument:?}");
    }
    for (argument, expected) in [
        (&[0, 0, 0, 0][..], Ok(())),
        (&[0, 0, 0xff, 0xff], Ok(())),
        (&[0, 0, 1], REFUSED),
        (&[], REFUSED),
    ] {
        let limit = mode_change(Mode::MemberLimit, argument);
        assert_eq!(limit, expected, "{argument:?}");
    }
    for mode in [
        Mode::InviteOnly,
        Mode::Moderated,
        Mode::Private,
        Mode::Secret,
        Mode::TopicProtected,
    ] {
        assert_eq!(mode_change(mode, &[]), Ok(()), "{mode:?}");
        assert_eq!(mode_change(mode, &[0]), REFUSED, "{mode:?}");
    }
    let view = membership_view(1, 1).encode_canonical()?;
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
