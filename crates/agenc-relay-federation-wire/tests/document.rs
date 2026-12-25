#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::panic)]

//! The document on the federation protocol says the same as the registry and the code.

use std::collections::BTreeSet;

use agenc_relay_federation_wire::{
    BASE_FEDERATION_PROFILE_SHA256, BASE_FEDERATION_PROFILE_TOKEN, DecodeBudget,
    FEDERATION_COMMAND_FORMS, FEDERATION_EXPORTER_LABEL, FEDERATION_FRAGMENT_TAG_NAME,
    FEDERATION_OBJECT_HASH_LABEL, FEDERATION_SNAPSHOT_HASH_LABEL, FederationCommandTag,
    FederationFrame, FederationLine, FragmentTagPolicy, OriginRecord, SchemaObject,
    federation_object_id, schema_by_name,
};
use agenc_relay_types::{
    BASE_FRAGMENT_BYTES, BASE_FRAGMENT_IDLE_SECONDS, BASE_FRAGMENT_TOTAL_SECONDS,
    BASE_INCOMPLETE_OBJECTS_PER_LINK, BASE_OBJECT_BYTES, BASE_REASSEMBLY_BYTES_PER_LINK,
    CLIENT_PHYSICAL_LINE_BYTES, FEDERATION_KEEPALIVE_IDLE_SECONDS,
    FEDERATION_KEEPALIVE_TIMEOUT_SECONDS, FHELLO_TIMEOUT_SECONDS, ORIGIN_DISCONNECT_GRACE_SECONDS,
    PROFILE_VERSION, QUERY_CURSOR_SECONDS, QUERY_SNAPSHOT_ABSOLUTE_SECONDS,
    SERVER_PREFIX_NAME_BYTES, SNAPSHOT_ENTRIES,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

const DOCUMENT: &str = include_str!("../../../docs/federation-protocol.md");
const GUIDE: &str = include_str!("../../../docs/operator-guide.md");
const REGISTRY: &str = include_str!("../../../protocol/federation.registry");

/// The entries of this kind in the registry: their names and what the names stand for.
fn registered(kind: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    let lines = REGISTRY.lines().filter_map(|line| line.split_once('|'));
    let entries = lines.filter_map(move |(first, entry)| (first == kind).then_some(entry));
    entries.filter_map(|entry| entry.split_once('|'))
}

/// The text from this heading to the next one.
fn section(heading: &str) -> &'static str {
    let (_, text) = DOCUMENT
        .split_once(&format!("\n{heading}\n"))
        .expect(heading);
    text.split("\n#").next().unwrap_or_default()
}

/// The rows of the tables in this text that begin with code.
fn rows(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    let rows = text.lines().filter(|line| line.starts_with("| `"));
    rows.map(|row| {
        let cells = row.trim_start_matches("| ").trim_end_matches('|');
        cells.split(" | ").map(str::trim).collect()
    })
}

/// What stands between backticks in this text.
fn quoted(text: &str) -> BTreeSet<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// What stands between backticks in the first column of the tables in this text.
fn first_column(text: &'static str) -> BTreeSet<&'static str> {
    let cells = rows(text).filter_map(|cells| cells.first().copied());
    cells.flat_map(quoted).collect()
}

/// The text of the document in one line.
fn flowing() -> String {
    let words: Vec<_> = DOCUMENT.split_whitespace().collect();
    words.join(" ")
}

/// The structures and enumerations in the document without their comments, each in one line.
fn declared() -> BTreeSet<String> {
    let mut declarations = BTreeSet::new();
    for block in DOCUMENT.split("```").skip(1).step_by(2) {
        let lines = block.lines().filter_map(|line| line.split("//").next());
        let mut declaration: Vec<&str> = Vec::new();
        for word in lines.flat_map(str::split_whitespace) {
            // The name follows the last brace.
            let is_name = declaration.last().is_some_and(|last| last.ends_with('}'));
            if matches!(word, "struct" | "enum") {
                declaration.clear();
            }
            declaration.push(word);
            if is_name {
                declarations.insert(declaration.join(" "));
            }
        }
    }
    declarations
}

/// A field of the registry in the presentation language.
fn field(field: &str) -> String {
    let (name, kind) = field.split_once(':').expect(field);
    let (kind, limits) = kind.split_at(kind.find(['[', '<']).unwrap_or(kind.len()));
    let kind = match kind.split_once('(') {
        Some((_, named)) => named.trim_end_matches(')'),
        None => kind,
    };
    format!("{kind} {name}{limits};")
}

/// The name that a structure of the registry has in the document.
fn type_name(schema: &str) -> String {
    let Some((_, arm)) = schema.split_once('.') else {
        return schema.to_owned();
    };
    let words = arm.split('_').map(|word| {
        let (first, rest) = word.split_at(1);
        first.to_uppercase() + rest
    });
    words.collect()
}

#[test]
fn the_document_has_every_structure_and_enumeration() {
    let structures = registered("schema").map(|(name, fields)| {
        let name = type_name(name);
        if fields == "empty" {
            return format!("struct {{}} {name};");
        }
        let fields: Vec<_> = fields.split(',').map(field).collect();
        format!("struct {{ {} }} {name};", fields.join(" "))
    });
    let enumerations = registered("enum").map(|(name, values)| {
        let values = values.replace('=', "(").replace(',', "), ");
        format!("enum {{ {values}), (65535) }} {name};")
    });
    let expected: BTreeSet<_> = structures.chain(enumerations).collect();
    let declared = declared();
    let missing: Vec<_> = expected.difference(&declared).collect();
    let unknown: Vec<_> = declared.difference(&expected).collect();
    assert!(
        missing.is_empty() && unknown.is_empty(),
        "missing: {missing:#?}\nunknown: {unknown:#?}"
    );
}

#[test]
fn the_document_has_every_line_with_its_sender() {
    let forms = registered("wire").filter(|(form, _)| *form != "fragment_tag");
    let expected: BTreeSet<_> = forms
        .map(|(form, parameters)| {
            let command = form.replace('_', " ");
            let line = format!("`{command} <{}>`", parameters.replace(',', "> <"));
            // The first parameter names the receiver.
            let sender = match parameters.split(',').next() {
                Some("coordinator-id") => "edge",
                Some("peer-server-id") => "both",
                _ => "coordinator",
            };
            let mut known = FEDERATION_COMMAND_FORMS.iter();
            let known = known.find(|known| known.form == form).expect(form);
            let has_object = known.fragment_tag == FragmentTagPolicy::Required;
            (line, sender, has_object)
        })
        .collect();
    let described: BTreeSet<_> = rows(section("### 3.2 All lines"))
        .map(|cells| {
            let [line, sender, object] = cells[..] else {
                panic!("{cells:?}");
            };
            let structure = object.trim_matches('`');
            let has_object = schema_by_name(structure).is_some();
            assert_eq!(has_object, !object.is_empty(), "{object}");
            (line.to_owned(), sender, has_object)
        })
        .collect();
    assert_eq!(described, expected);
}

#[test]
fn the_document_has_every_event_result_and_code() {
    let events: BTreeSet<_> = registered("schema")
        .filter_map(|(name, _)| name.strip_prefix("event."))
        .collect();
    let described = first_column(section("### 9.3 All events"));
    let missing: Vec<_> = events.difference(&described).collect();
    assert!(missing.is_empty(), "{missing:?}");

    let codes = registered("mapping").find(|(name, _)| *name == "federation-failed-reply-codes");
    let (_, codes) = codes.expect("the codes");
    assert_eq!(
        first_column(section("### 8.3 Results")),
        codes.split(',').collect()
    );

    let results: BTreeSet<_> = registered("mapping")
        .filter_map(|(name, results)| Some((name.strip_prefix("result.")?, results)))
        .map(|(operation, results)| (operation, results.split(',').collect()))
        .collect();
    let described: BTreeSet<_> = rows(section("### 8.2 Operations"))
        .map(|cells| {
            let [operation, _, results] = cells[..] else {
                panic!("{cells:?}");
            };
            (operation.trim_matches('`'), quoted(results))
        })
        .collect();
    assert_eq!(described, results);
}

/// A number as the document writes it: 1,024.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

#[test]
fn the_document_has_the_limits_of_the_registry() {
    let limits: BTreeSet<_> = registered("constant")
        .map(|(name, value)| (name, grouped(value.parse().expect(name))))
        .collect();
    let described: BTreeSet<_> = rows(section("## 13. The registry"))
        .map(|cells| {
            let [name, value, _] = cells[..] else {
                panic!("{cells:?}");
            };
            (name.trim_matches('`'), value.to_owned())
        })
        .collect();
    assert_eq!(described, limits);

    // What the text says, with `{}` in the place of each number.
    let statements: [(&str, &[u64]); 12] = [
        (
            "With them it has at most {} bytes.",
            &[CLIENT_PHYSICAL_LINE_BYTES],
        ),
        ("up to {} characters.", &[SERVER_PREFIX_NAME_BYTES]),
        (
            "The object is cut into parts of {} bytes",
            &[BASE_FRAGMENT_BYTES],
        ),
        (
            "An object has at most {} bytes. Up to {} objects of a link can be unfinished at a \
             time, with {} bytes together. The next part of an object must come within {} \
             seconds, and the last one within {}.",
            &[
                BASE_OBJECT_BYTES,
                BASE_INCOMPLETE_OBJECTS_PER_LINK,
                BASE_REASSEMBLY_BYTES_PER_LINK,
                BASE_FRAGMENT_IDLE_SECONDS,
                BASE_FRAGMENT_TOTAL_SECONDS,
            ],
        ),
        ("`profile_version` is {}", &[PROFILE_VERSION]),
        ("It waits {} seconds for each.", &[FHELLO_TIMEOUT_SECONDS]),
        (
            "A relay that has read nothing for {} seconds sends `FPING`",
            &[FEDERATION_KEEPALIVE_IDLE_SECONDS],
        ),
        (
            "If this answer is not there within {} seconds, the link ends.",
            &[FEDERATION_KEEPALIVE_TIMEOUT_SECONDS],
        ),
        ("A copy has at most {} entries", &[SNAPSHOT_ENTRIES]),
        (
            "A cursor can be used once and for {} seconds, and all pages must be read within {}.",
            &[QUERY_CURSOR_SECONDS, QUERY_SNAPSHOT_ABSOLUTE_SECONDS],
        ),
        (
            "The coordinator keeps the sessions of the edge for {} seconds.",
            &[ORIGIN_DISCONNECT_GRACE_SECONDS],
        ),
        (
            "the {} seconds begin anew.",
            &[ORIGIN_DISCONNECT_GRACE_SECONDS],
        ),
    ];
    let document = flowing();
    for (text, numbers) in statements {
        let statement = numbers.iter().fold(text.to_owned(), |text, number| {
            text.replacen("{}", &grouped(*number), 1)
        });
        assert!(document.contains(&statement), "{statement}");
    }
}

/// The guide for operators says of these reasons only that the relays do not understand each other.
#[test]
fn the_document_explains_the_reasons_that_the_guide_leaves_open() {
    let (_, reasons) = GUIDE
        .split_once("the relays do not understand each other:")
        .expect("the reasons");
    let (reasons, _) = reasons.split_once(". If").expect("their end");
    assert_eq!(
        first_column(section("## 12. Broken rules")),
        quoted(reasons)
    );
}

#[test]
fn the_example_is_a_line_that_the_code_reads_and_writes() {
    let example = section("### 3.3 Objects")
        .split("```text\n@")
        .find_map(|block| block.strip_prefix("agenc.ag/fed=v1.bw"))
        .and_then(|rest| rest.split("```").next())
        .expect("the example");
    // The tag has no spaces, so the breaks in it are only there to fit the page.
    let (tag, line) = example.split_once(':').expect("the line after the tag");
    let tag = format!("v1.bw{}", tag.split_whitespace().collect::<String>());
    let words: Vec<_> = line.split_whitespace().collect();
    let [sender, command, parameters @ ..] = words.as_slice() else {
        panic!("{words:?}");
    };
    let tags = [FederationCommandTag::new(
        FEDERATION_FRAGMENT_TAG_NAME,
        Some(&tag),
    )];
    let parsed = FederationLine::new(Some(sender), &tags, command, parameters);
    let frame = FederationFrame::parse(parsed, sender).expect("a line of the protocol");

    let FederationFrame::OriginAdd {
        descriptor,
        fragment,
    } = &frame
    else {
        panic!("another line");
    };
    let object = fragment.segment();
    assert_eq!(federation_object_id(object), descriptor.object_id);
    let mut budget = DecodeBudget::new(1_024, 32);
    let origin = SchemaObject::decode_exact("FederationOrigin", object, &mut budget)
        .and_then(|origin| OriginRecord::from_object(&origin))
        .expect("the object of the line");
    assert_eq!(origin.server_incarnation, descriptor.server_incarnation);
    assert_eq!(origin.origin_id, descriptor.origin_id);
    assert_eq!((origin.generation, descriptor.generation), (0, 0));

    let written = frame.render(sender).expect("the same line");
    let expected = format!(
        "@{FEDERATION_FRAGMENT_TAG_NAME}={tag} :{}\r\n",
        words.join(" ")
    );
    assert_eq!(written.as_str(), expected);
}

#[test]
fn the_hashes_are_made_as_the_document_says() {
    let label = "agenc-chat base federation profile registry v1";
    let mut hash = Sha256::new();
    hash.update(label);
    hash.update([0]);
    hash.update(REGISTRY);
    let hash: [u8; 32] = hash.finalize().into();
    assert_eq!(hash, BASE_FEDERATION_PROFILE_SHA256);
    assert_eq!(URL_SAFE_NO_PAD.encode(hash), BASE_FEDERATION_PROFILE_TOKEN);

    let document = flowing();
    let text = |label: &'static [u8]| str::from_utf8(label).expect("a text");
    for statement in [
        format!("SHA-256(\"{label}\" || 0x00 || file)"),
        format!(
            "SHA-256(\"{}\" || object)",
            text(FEDERATION_OBJECT_HASH_LABEL)
        ),
        format!(
            "SHA-256(\"{}\" || recovery_epoch || uint64 projection_generation || uint64 \
             state_generation || uint24 entry_count || the object IDs of all entries)",
            text(FEDERATION_SNAPSHOT_HASH_LABEL)
        ),
        format!("for the label `{}`", text(FEDERATION_EXPORTER_LABEL)),
    ] {
        assert!(document.contains(&statement), "{statement}");
    }
}
