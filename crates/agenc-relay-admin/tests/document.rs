#![forbid(unsafe_code)]

//! The document for authors of other tools has the commands, the limits and the bytes of the code.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use agenc_relay_admin::{
    ADMIN_EXPORTER_LABEL, AdminAuditCheckpointTbs, AdminAuditEventTbs, AdminAuditPhase,
    AdminClient, AdminCloseReason, AdminCommand, AdminCommandTbs, AdminRefusal, AdminReply,
    AdminSessionId, AdminTransport, AuditContent, AuditRecord, MAX_ADMIN_COMMAND_BYTES,
    MAX_ADMIN_LINE_BYTES, MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_ADMIN_REASON_BYTES,
    MAX_ADMIN_TAG_PREFIX_BYTES, MAX_AUDIT_EXPORT_RECORDS, MaintenanceAuditEventTbs,
    MaintenanceAuditPosition, MaintenanceAuditScope, MaintenanceKeyState, MaintenanceOperation,
    MaintenanceTransition, RelayIdentity, SignedCommand, StatsSelector, SuspensionSeconds,
    decode_fixed_base64url, encode_base64url,
};
use agenc_relay_crypto::{
    PUBLIC_KEY_BYTES, SIGNATURE_BYTES, Sha256Stream, SignatureDomain, SigningKey,
    admin_confirmation_token_hash, sign,
};
use agenc_relay_types::{
    AdminPermission, DatabaseId, NetworkId, OperatorId, RecoveryEpoch, ServerId, ServerIncarnation,
};

type Test<T = ()> = Result<T, Box<dyn Error>>;

const DOCUMENT: &str = include_str!("../../../docs/administration-protocol.md");

const RELAY: RelayIdentity = RelayIdentity {
    network_id: NetworkId::from_bytes([1; 32]),
    server_id: ServerId::from_bytes([2; 16]),
};
const SESSION: AdminSessionId = AdminSessionId::from_bytes([3; 32]);

fn key() -> SigningKey {
    SigningKey::from_seed(&[5; 64])
}

/// The text between two marks.
fn between(start: &str, end: &str) -> Test<&'static str> {
    let (_, text) = DOCUMENT.split_once(start).ok_or(start)?;
    Ok(text.split_once(end).ok_or(end)?.0)
}

/// What stands between backticks in this text.
fn quoted(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// A number as the document writes it.
fn number(value: usize) -> String {
    let digits = value.to_string();
    match digits.split_at_checked(digits.len().saturating_sub(3)) {
        Some((thousands, rest)) if !thousands.is_empty() => format!("{thousands},{rest}"),
        _ => digits,
    }
}

#[test]
fn the_table_has_the_exact_form_the_permission_and_the_confirmation_of_a_command() -> Test {
    const ID: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
    let account = format!("a_{ID}");
    let examples = [
        ("<group>", "RUNTIME"),
        ("<nickname>", "Alice"),
        ("<account>", account.as_str()),
        ("<name>", "#lobby"),
        ("<channel>", ID),
        ("<user>", ID),
        ("<server>", ID),
        ("<seconds>", "2592000"),
        ("<from>", "7"),
        ("<to>", "7"),
        ("<reason>", "new disk"),
    ];
    let mut permissions = BTreeSet::new();
    for row in between("| `<command>` |", "\n\n")?.lines().skip(2) {
        let cells: Vec<_> = row.split('|').map(str::trim).collect();
        let &[_, commands, permission, confirm, _, _] = cells.as_slice() else {
            return Err(row.into());
        };
        let permission = quoted(permission).next();
        permissions.extend(permission);
        for form in quoted(commands) {
            let text = examples
                .iter()
                .fold(form.to_owned(), |text, (name, example)| {
                    text.replace(name, example)
                });
            let command =
                AdminCommand::parse_exact(&text).map_err(|error| format!("{text}: {error}"))?;
            let required = command.required_permission();
            assert_eq!(required.map(AdminPermission::as_str), permission, "{form}");
            assert_eq!(command.needs_confirmation(), confirm == "yes", "{form}");
            if confirm == "over 30 days" {
                let longer = AdminCommand::parse_exact(&text.replace("2592000", "2592001"))?;
                assert!(longer.needs_confirmation(), "{form}");
            }
        }
    }
    assert_eq!(
        permissions,
        AdminPermission::ALL.map(AdminPermission::as_str).into()
    );

    let groups = quoted(between("- `<group>` is ", "\n")?).collect::<BTreeSet<_>>();
    assert_eq!(groups, StatsSelector::ALL.map(StatsSelector::as_str).into());
    Ok(())
}

#[test]
fn the_refusals_and_the_last_lines_are_those_of_the_relay() -> Test {
    let codes = quoted(between("\n`<code>` is", "The [operator")?).collect::<BTreeSet<_>>();
    assert_eq!(codes, AdminRefusal::ALL.map(AdminRefusal::code).into());

    let texts = quoted(between("\n`ERROR` has the text", "A line of")?).collect::<BTreeSet<_>>();
    for reason in [
        AdminCloseReason::MalformedLine,
        AdminCloseReason::WrongCounter,
        AdminCloseReason::WrongSignature,
        AdminCloseReason::Revoked,
    ] {
        let line = reason.last_line();
        let text = line.trim_end().strip_prefix("ERROR :").ok_or("no error")?;
        assert!(texts.contains(text), "{text}");
    }
    let refused = AdminCloseReason::WrongLogin.last_line();
    assert!(quoted(DOCUMENT.replace("```", "").as_str()).any(|text| text == refused.trim_end()));
    Ok(())
}

#[test]
fn the_limits_are_those_of_the_code() -> Test {
    let line = MAX_ADMIN_TAG_PREFIX_BYTES + MAX_ADMIN_COMMAND_BYTES + 2;
    for sentence in [
        format!("a login has at most {} bytes", number(MAX_ADMIN_LINE_BYTES)),
        format!(
            "a command {}, of these {MAX_ADMIN_COMMAND_BYTES} for",
            number(line)
        ),
        format!("from the relay {}.", number(MAX_ADMIN_OUTPUT_LINE_BYTES)),
        format!("A line of more than {} bytes", number(MAX_ADMIN_LINE_BYTES)),
        format!("`<reason>` has 1 to {MAX_ADMIN_REASON_BYTES} bytes"),
        format!("a signature of {} bytes", number(SIGNATURE_BYTES)),
        format!("at most {} records", number(MAX_AUDIT_EXPORT_RECORDS)),
        format!("the label `{}`", std::str::from_utf8(ADMIN_EXPORTER_LABEL)?),
    ] {
        let words = DOCUMENT.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains(&sentence), "{sentence}");
    }
    assert!(DOCUMENT.contains("`<seconds>` is 1 to 31,536,000,"));
    assert!(SuspensionSeconds::new(31_536_000).is_ok());
    assert!(SuspensionSeconds::new(31_536_001).is_err());
    Ok(())
}

/// What stands between the braces of a structure or an enumeration of the document.
fn body(kind: &str, name: &str) -> Option<String> {
    let blocks: Vec<_> = DOCUMENT.split("```").skip(1).step_by(2).collect();
    let code = blocks.join("\n");
    let lines = code
        .lines()
        .map(|line| line.split("//").next().unwrap_or_default());
    let code = lines.collect::<Vec<_>>().join(" ");
    let (before, _) = code.split_once(&format!("}} {name};"))?;
    let (_, body) = before.rsplit_once('{')?;
    let opened = before.strip_suffix(body)?.strip_suffix('{')?;
    opened.trim_end().ends_with(kind).then(|| body.to_owned())
}

/// Cuts bytes into the fields of a structure of the document.
fn cut<'a>(structure: &str, mut bytes: &'a [u8]) -> Test<BTreeMap<String, &'a [u8]>> {
    let mut cut = BTreeMap::new();
    let body = body("struct", structure).ok_or(structure)?;
    for field in body
        .split(';')
        .map(str::trim)
        .filter(|field| !field.is_empty())
    {
        let (kind, name) = field.split_once(' ').ok_or(field)?;
        let (name, length) = match name.split_once('[') {
            Some((name, length)) => (name, length.trim_end_matches(']')),
            None => (name.split(' ').next().unwrap_or_default(), ""),
        };
        let length = match kind {
            "opaque" if length == "..." => bytes.len(),
            "opaque" => length.parse()?,
            "optional<opaque[32]>" if bytes.first() == Some(&1) => 33,
            "optional<opaque[32]>" => 1,
            _ => size(kind, bytes)?,
        };
        let (value, rest) = bytes.split_at_checked(length).ok_or(field)?;
        if let Some((_, constant)) = field.split_once(" = ") {
            assert_eq!(value, constant.parse::<u16>()?.to_be_bytes(), "{field}");
        }
        cut.insert(name.to_owned(), value);
        bytes = rest;
    }
    assert!(bytes.is_empty(), "{structure}");
    Ok(cut)
}

/// How many bytes a value of this type takes.
fn size(kind: &str, bytes: &[u8]) -> Test<usize> {
    if let Some(bits) = kind.strip_prefix("uint") {
        return Ok(bits.parse::<usize>()? / 8);
    }
    if let Some(values) = body("enum", kind) {
        return Ok(if values.contains("(65535)") { 2 } else { 1 });
    }
    // The command is the one structure without a fixed size, and the last field of its event.
    let sizes: &[(&str, usize)] = &[("Relay", 48), ("IndexKey", 36), ("IndexKeys", 80)];
    let fixed = sizes.iter().find(|(name, _)| *name == kind);
    let length = fixed.map_or(bytes.len(), |(_, length)| *length);
    cut(kind, bytes.get(..length).ok_or(kind)?)?;
    Ok(length)
}

/// Checks a record against its structure in the document, and the context that is named for it.
fn check_record<T: AuditContent>(
    structure: &str,
    record: &AuditRecord<T>,
    values: &[(&str, &[u8])],
) -> Test {
    let bytes = record.encode();
    let content = bytes
        .split_last_chunk::<SIGNATURE_BYTES>()
        .ok_or("short")?
        .0;
    let fields = cut(structure, content)?;
    for (name, value) in values {
        assert_eq!(fields.get(*name), Some(value), "{structure}: {name}");
    }
    // Besides these there are only the kind and the layout, which are constants.
    let constants = ["kind", "layout"]
        .iter()
        .filter(|name| fields.contains_key(**name));
    assert_eq!(
        fields.len(),
        values.len() + constants.count(),
        "{structure}"
    );

    let context = between(&format!("| `{structure}` | `"), "`")?;
    let mut hash = Sha256Stream::new();
    for part in [context.as_bytes(), b" v1", content] {
        hash.update(part);
    }
    assert_eq!(*hash.finish().as_bytes(), record.hash(), "{structure}");
    Ok(())
}

#[test]
fn the_structures_are_those_of_the_records() -> Test {
    let (operator, audit) = (key(), SigningKey::from_seed(&[4; 64]));
    let (operator_key, audit_key) = (
        operator.public_key().fingerprint(),
        audit.public_key().fingerprint(),
    );
    let relay = RELAY.to_bytes();
    let command = AdminCommandTbs {
        relay: RELAY,
        session_id: SESSION,
        counter: 7,
        confirmation_token_hash: Some([9; 32]),
        command: "DIE :new disk".to_owned(),
    };
    let signature = command.sign(&operator)?;
    let signed = [
        relay.as_slice(),
        &[3; 32],
        &7_u64.to_be_bytes(),
        &[1],
        &[9; 32],
        b"DIE :new disk",
    ]
    .concat();
    let fields = cut("Command", &signed)?;
    assert_eq!(fields.get("counter"), Some(&7_u64.to_be_bytes().as_slice()));
    assert_eq!(fields.get("text"), Some(&b"DIE :new disk".as_slice()));

    let event = AuditRecord::sign(
        AdminAuditEventTbs {
            audit_key_fingerprint: audit_key,
            audit_sequence: 10,
            created_at: 11,
            phase: AdminAuditPhase::OutcomeFailure,
            previous_event_hash: [12; 32],
            command: SignedCommand {
                operator_id: OperatorId::from_bytes([13; 16]),
                operator_key_fingerprint: operator_key,
                tbs: command,
                signature: signature.clone(),
            },
        },
        &audit,
    )?;
    check_record(
        "OperatorEvent",
        &event,
        &[
            ("audit_key", &audit_key),
            ("number", &10_u64.to_be_bytes()),
            ("time", &11_u64.to_be_bytes()),
            ("phase", &[4]),
            ("previous_event", &[12; 32]),
            ("operator_id", &[13; 16]),
            ("operator_key", &operator_key),
            ("operator_signature", signature.as_bytes()),
            ("command", &signed),
        ],
    )?;

    let event = AuditRecord::sign(
        MaintenanceAuditEventTbs {
            scope: MaintenanceAuditScope {
                relay: RELAY,
                database_instance_id: DatabaseId::from_bytes([14; 16]),
                server_incarnation: ServerIncarnation::from_bytes([15; 16]),
                recovery_epoch: RecoveryEpoch::from_bytes([16; 16]),
            },
            audit_key_fingerprint: audit_key,
            position: MaintenanceAuditPosition::new(17, 18, 19, 20, [21; 32])?,
            transition: MaintenanceTransition::new(
                MaintenanceOperation::LoginIndexRotateStart,
                MaintenanceKeyState::new(1, [22; 32], 0, [0; 32], 0)?,
                MaintenanceKeyState::new(2, [23; 32], 1, [22; 32], 24)?,
            )?,
        },
        &audit,
    )?;
    let index_key = |generation: u32, id: u8| [&generation.to_be_bytes()[..], &[id; 32]].concat();
    let (none, first, second) = (index_key(0, 0), index_key(1, 22), index_key(2, 23));
    let before = [first.as_slice(), &none, &0_u64.to_be_bytes()].concat();
    let after = [second.as_slice(), &first, &24_u64.to_be_bytes()].concat();
    check_record(
        "MaintenanceEvent",
        &event,
        &[
            ("relay", &relay),
            ("audit_key", &audit_key),
            ("number", &17_u64.to_be_bytes()),
            ("time", &18_u64.to_be_bytes()),
            ("database_id", &[14; 16]),
            ("server_incarnation", &[15; 16]),
            ("recovery_epoch", &[16; 16]),
            ("state_before", &19_u64.to_be_bytes()),
            ("state_after", &20_u64.to_be_bytes()),
            ("operation", &[0, 1]),
            ("keys_before", &before),
            ("keys_after", &after),
            ("previous_event", &[21; 32]),
        ],
    )?;
    let keys = cut("IndexKeys", &after)?;
    assert_eq!(keys.get("previous"), Some(&first.as_slice()));

    let checkpoint = AuditRecord::sign(
        AdminAuditCheckpointTbs {
            relay: RELAY,
            audit_key_fingerprint: audit_key,
            checkpoint_sequence: 25,
            created_at: 26,
            deleted_first_sequence: 27,
            deleted_last_sequence: 29,
            deleted_count: 3,
            deleted_last_event_hash: [31; 32],
            next_retained_sequence: 30,
            previous_checkpoint_hash: [32; 32],
        },
        &audit,
    )?;
    check_record(
        "Checkpoint",
        &checkpoint,
        &[
            ("relay", &relay),
            ("audit_key", &audit_key),
            ("number", &25_u64.to_be_bytes()),
            ("time", &26_u64.to_be_bytes()),
            ("first_deleted", &27_u64.to_be_bytes()),
            ("last_deleted", &29_u64.to_be_bytes()),
            ("deleted", &3_u64.to_be_bytes()),
            ("last_deleted_event", &[31; 32]),
            ("next_event", &30_u64.to_be_bytes()),
            ("previous_checkpoint", &[32; 32]),
        ],
    )
}

#[test]
fn the_enumerations_have_the_numbers_of_the_code() {
    let phases = body("enum", "Phase").unwrap_or_default();
    for (name, phase) in [
        ("change", AdminAuditPhase::CommittedMutation),
        ("intent", AdminAuditPhase::Intent),
        ("success", AdminAuditPhase::OutcomeSuccess),
        ("failure", AdminAuditPhase::OutcomeFailure),
        ("observed", AdminAuditPhase::Observed),
    ] {
        assert!(
            phases.contains(&format!("{name}({}),", phase as u8)),
            "{name}"
        );
    }
    let operations = body("enum", "Operation").unwrap_or_default();
    for (name, operation) in [
        ("rotate_start", MaintenanceOperation::LoginIndexRotateStart),
        (
            "rotate_finish",
            MaintenanceOperation::LoginIndexRotateFinish,
        ),
    ] {
        assert!(
            operations.contains(&format!("{name}({}),", operation as u16)),
            "{name}"
        );
    }
}

/// The value that the document gives under this name.
fn test_value(name: &str) -> Test<&'static str> {
    between(&format!("\n{name}\n    "), "\n")
}

#[test]
fn the_test_values_are_right() -> Test {
    let fingerprint = encode_base64url(&key().public_key().fingerprint());
    assert_eq!(test_value("fingerprint of the key")?, fingerprint);

    let half = |signature: &[u8]| {
        signature
            .last_chunk::<64>()
            .map(|half| encode_base64url(half))
    };
    let challenge = format!("NOTE OPER CHALLENGE {} :\r\n", encode_base64url(&[3; 32]));
    let key = key();
    let mut halves = vec![];
    for (transport, way, exporter) in [
        (AdminTransport::Local, "unix_socket(1)", [0; 32]),
        (AdminTransport::Tls { exporter: [4; 32] }, "tls(2)", [4; 32]),
    ] {
        assert!(
            body("enum", "Way").is_some_and(|ways| ways.contains(way)),
            "{way}"
        );
        let way = if way.contains('1') { 1 } else { 2 };
        let login = [RELAY.to_bytes().as_slice(), &[3; 32], &[way], &exporter].concat();
        assert_eq!(cut("Login", &login)?.get("way"), Some(&[way].as_slice()));
        let expected = half(sign(&key, SignatureDomain::AdminSession, &login)?.as_bytes());

        let (_, line) = AdminClient::log_in(challenge.as_bytes(), RELAY, transport, &key)?;
        let (_, signature) = line.trim_end().rsplit_once(' ').ok_or("no signature")?;
        let signature = decode_fixed_base64url::<SIGNATURE_BYTES>(signature.as_bytes())?;
        assert_eq!(half(&signature), expected);
        halves.extend(expected);
    }
    let given = test_value("login on the Unix socket")?;
    assert_eq!(halves.first().map(String::as_str), Some(given));

    let hash = *admin_confirmation_token_hash(&[1; 16])?.as_bytes();
    let given = test_value("hash of a token of bytes 01")?;
    assert_eq!(given, encode_base64url(&hash));
    let command = AdminCommandTbs {
        relay: RELAY,
        session_id: SESSION,
        counter: 1,
        confirmation_token_hash: Some(hash),
        command: "DIE :new disk".to_owned(),
    };
    let signature = command.sign(&key)?;
    let given = test_value("DIE :new disk with the counter 1 and this token")?;
    assert_eq!(half(signature.as_bytes()).as_deref(), Some(given));
    Ok(())
}

/// A line of the tool as the document shows it, without the key and the signature.
fn shown(line: &str) -> String {
    let parts = line.trim_end().split_inclusive([' ', '.', ';']);
    let shown = parts.map(|part| {
        let text = part.trim_end_matches([' ', '.', ';']);
        match text.len() * 3 / 4 {
            PUBLIC_KEY_BYTES => part.replace(text, "<public key>"),
            SIGNATURE_BYTES => part.replace(text, "<signature>"),
            _ => part.to_owned(),
        }
    });
    shown.collect()
}

#[test]
fn the_session_in_the_overview_follows_the_protocol() -> Test {
    let key = key();
    let mut lines = between("This session stops a relay:\n\n```text\n", "\n```")?.lines();
    let challenge = lines.next().and_then(|line| line.strip_prefix("S: "));
    let challenge = format!("{}\r\n", challenge.ok_or("no challenge")?);
    let transport = AdminTransport::Local;
    let (mut client, login) = AdminClient::log_in(challenge.as_bytes(), RELAY, transport, &key)?;
    let (mut login, mut token) = (Some(login), None);
    for line in lines {
        if let Some(reply) = line.strip_prefix("S: ") {
            if let AdminReply::Confirm(asked) = client.receive(format!("{reply}\r\n").as_bytes())? {
                token = Some(asked);
            }
            continue;
        }
        let line = line.strip_prefix("C: ").ok_or(line)?;
        let written = match (login.take(), token.take()) {
            (Some(login), _) => login,
            (None, Some(token)) => client.confirm(token)?,
            (None, None) => client.command(line.split_once("> ").ok_or(line)?.1)?,
        };
        assert_eq!(shown(&written), line);
    }
    Ok(())
}
