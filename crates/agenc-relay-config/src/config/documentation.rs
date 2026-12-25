//! The tables of `docs/configuration.md` say what the parser does.

use std::collections::BTreeSet;

use toml::{Table, Value};

use super::{Config, IssueSink, PathResolver, ValidationDepth, parse_tables};
use crate::diff::ConfigDiff;
use crate::document::parse_document;
use crate::limits::{RATE_ROWS, RateSpec};
use crate::{accounts, conversations, federation, limits, network, privacy, server, storage};
use crate::{encode_base64url, listeners, moderation};

const DOCUMENT: &str = include_str!("../../../../docs/configuration.md");
const EXAMPLE: &str = include_str!("../../tests/golden/dual.toml");
/// The one kind of listener that the example does not have.
const WEBSOCKET: &str = r#"
[[listeners.endpoint]]
name = "browser"
enabled = true
purpose = "client_wss"
bind = "203.0.113.1:443"
max_connections = 1000
tls_private_key_file = "/etc/arcd/keys/browser.key"
"#;

/// Every table of the configuration that has settings of its own, with the keys that it may have.
const TABLES: [(&str, &[&str]); 12] = [
    ("network", network::NETWORK_KEYS),
    ("server", server::SERVER_KEYS),
    ("listeners.endpoint", listeners::LISTENER_KEYS),
    ("federation", federation::FEDERATION_KEYS),
    ("federation.peer", federation::FEDERATION_PEER_KEYS),
    ("storage", storage::STORAGE_KEYS),
    ("accounts", accounts::ACCOUNTS_KEYS),
    ("conversations", conversations::CONVERSATIONS_KEYS),
    ("limits", limits::LIMIT_KEYS),
    ("privacy", privacy::PRIVACY_KEYS),
    ("moderation", moderation::MODERATION_KEYS),
    ("moderation.operator", moderation::OPERATOR_KEYS),
];
/// The keys that are tables themselves.
const TABLES_BELOW: [&str; 3] = ["peer", "rate", "operator"];

/// The rows of the first table below the heading that names this table of the configuration.
fn rows(table: &str) -> Vec<Vec<&'static str>> {
    let section = DOCUMENT.split("\n### `").find(|section| {
        let heading = section.lines().next().unwrap_or_default();
        heading.trim_matches(['[', ']', '`']) == table
    });
    let rows: Vec<Vec<_>> = section
        .expect(table)
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
        .collect();
    assert!(!rows.is_empty(), "{table}");
    rows
}

fn in_backticks(cell: &str) -> Option<&str> {
    cell.strip_prefix('`')?.strip_suffix('`')
}

fn setting<'a>(row: &[&'a str]) -> &'a str {
    in_backticks(row[0]).expect(row[0])
}

/// The configuration in which this setting has another value, or is absent.
fn with(table: &str, setting: &str, value: Option<Value>) -> Option<Config> {
    let mut root = parse_document(&format!("{EXAMPLE}{WEBSOCKET}")).unwrap();
    let place = match table.split_once('.') {
        None => &mut root[table],
        Some((parent, child)) => {
            let position = match setting {
                "allowed_uids" | "allowed_gids" => 3,
                "allowed_origins" | "allow_missing_origin" => 5,
                _ => 0,
            };
            &mut root[parent][child][position]
        }
    };
    let place: &mut Table = place.as_table_mut().unwrap();
    match value {
        Some(value) => place.insert(setting.to_owned(), value),
        None => place.remove(setting),
    };
    let mut sink = IssueSink::default();
    let config = parse_tables(&root, &PathResolver::none(), &mut sink);
    config.filter(|_| !sink.has_structural_issue())
}

/// The value that a cell of the document names.
fn literal(cell: &str) -> Value {
    match in_backticks(cell) {
        Some("true") => Value::Boolean(true),
        Some("false") => Value::Boolean(false),
        Some(word) => Value::String(word.to_owned()),
        None => Value::Integer(cell.parse().expect(cell)),
    }
}

/// A list with so many different elements.
fn list(elements: &str, count: i64) -> Value {
    let element = |number| match elements {
        "origins" => Value::String(format!("https://chat{number}.example")),
        "addresses" => Value::String(format!("tcp:192.0.2.1:{number}")),
        _ => Value::Integer(number),
    };
    Value::Array((1..=count).map(element).collect())
}

/// The smallest and the largest value, and how to write a number or so many elements.
fn range(cell: &str) -> Option<(i64, i64, impl Fn(i64) -> Value + '_)> {
    let (low, rest) = cell.split_once("..")?;
    let (high, elements) = rest.split_once(' ').unwrap_or((rest, ""));
    let value = move |number| match elements {
        "" => Value::Integer(number),
        elements => list(elements, number),
    };
    Some((low.parse().ok()?, high.parse().ok()?, value))
}

/// Two values of the kind that the document names, a number and a higher one if it is a number.
fn two_values(cell: &str) -> Option<[Value; 2]> {
    let text = |values: [String; 2]| Some(values.map(Value::String));
    if let Some((low, high, value)) = range(cell) {
        let low = low.max(1);
        return (low < high).then(|| [value(low), value(low + 1)]);
    }
    if cell.starts_with('`') {
        let words: Vec<_> = cell.split(", ").map(literal).collect();
        return Some([words[0].clone(), words[1].clone()]);
    }
    match cell {
        "ID" => text([[1; 16], [2; 16]].map(|id| encode_base64url(&id))),
        "hash" | "43 characters" => text([[1; 32], [2; 32]].map(|hash| encode_base64url(&hash))),
        "label" => text(["a", "b"].map(str::to_owned)),
        "DNS name" => text(["a.example", "b.example"].map(str::to_owned)),
        "56 characters and `.onion`" => text(["a", "b"].map(|c| c.repeat(56) + ".onion")),
        "loopback address, path" => text(["127.0.0.1:9050", "/run/tor/socks"].map(str::to_owned)),
        "file" | "directory" => text(["/srv/a", "/srv/b"].map(str::to_owned)),
        "1 or more" => Some([Value::Integer(1), Value::Integer(2)]),
        "1,622 characters" | "see below" => None,
        other => panic!("what is {other}?"),
    }
}

/// Whether a reload accepts the step from the one to the other, which differ in this setting.
fn reloads(name: &str, from: &Config, to: &Config) -> bool {
    let diff = ConfigDiff::compute(from, to);
    let changed = [&*diff.reloadable, &*diff.restart_only].concat();
    let names: Vec<_> = changed
        .iter()
        .map(|key| format!("{}.{}", key.table(), key.field()))
        .collect();
    assert_eq!(names, [name]);
    diff.restart_only.is_empty()
}

#[test]
fn the_document_names_every_setting() {
    for (table, keys) in TABLES {
        let known: BTreeSet<_> = keys
            .iter()
            .copied()
            .filter(|key| !TABLES_BELOW.contains(key))
            .collect();
        let documented: BTreeSet<_> = rows(table).iter().map(|row| setting(row)).collect();
        assert_eq!(documented, known, "{table}");
    }
}

#[test]
fn the_parser_and_a_reload_do_what_the_tables_say() {
    for (table, _) in TABLES {
        for row in rows(table) {
            let change = match table {
                // This table says it only of those that a reload does not change.
                "limits" if row[3].ends_with("; restart") => "restart",
                "limits" => "reload",
                _ => row[3],
            };
            check(table, setting(&row), row[1], row[2], change);
        }
    }
}

fn check(table: &str, setting: &str, value: &str, default: &str, change: &str) {
    let name = format!("{table}.{setting}");
    let with = |value| with(table, setting, value);

    if let Some((low, high, number)) = range(value) {
        assert!(with(Some(number(low))).is_some(), "{name}: {low}");
        assert!(with(Some(number(high))).is_some(), "{name}: {high}");
        assert!(
            low == 0 || with(Some(number(low - 1))).is_none(),
            "{name}: {low}"
        );
        assert!(with(Some(number(high + 1))).is_none(), "{name}: {high}");
    }

    // A name and the key that belongs to it are there together or not at all.
    let in_pairs = ["dns_name", "onion_address", "onion_tls_spki_sha256"];
    match default {
        "required" => assert!(with(None).is_none(), "{name}"),
        "none" => assert!(
            in_pairs.contains(&setting) || with(None).is_some(),
            "{name}"
        ),
        "empty" => assert_eq!(with(None), Some(with(Some(list("", 0))).unwrap()), "{name}"),
        written => assert_eq!(
            with(None),
            Some(with(Some(literal(written))).unwrap()),
            "{name}"
        ),
    }

    let Some(values) = two_values(value) else {
        return;
    };
    let [first, second] = values.map(|value| with(Some(value)).expect(&name));
    let down = reloads(&name, &second, &first);
    let up = reloads(&name, &first, &second);
    match change {
        "reload" => assert!(down && up, "{name}"),
        "lower" => assert!(down && !up, "{name}"),
        "restart" => assert!(!down && !up, "{name}"),
        other => panic!("{name}: {other}"),
    }
}

#[test]
fn the_document_gives_every_rate() {
    let text = |rate: RateSpec| {
        let (tokens, seconds) = (rate.refill_tokens, rate.refill_seconds);
        format!("{tokens} per {seconds} s, burst {}", rate.burst)
    };
    let known: Vec<_> = RATE_ROWS
        .iter()
        .map(|row| [format!("`{}`", row.name), text(row.default), text(row.hard)])
        .collect();
    let documented: Vec<_> = rows("limits.rate.<name>")
        .iter()
        .map(|row| row[..3].to_vec())
        .collect();
    assert_eq!(documented, known);
}

#[test]
fn the_first_example_is_a_complete_configuration() {
    let example = DOCUMENT.split("```toml\n").nth(1).unwrap();
    let example = example.split("```").next().unwrap();
    let root = parse_document(EXAMPLE).unwrap();
    let key = root["accounts"]["account_service_public_key"]
        .as_str()
        .unwrap();
    let example = example.replace("<1,622 characters>", key);
    Config::parse_text(&example, &PathResolver::none(), ValidationDepth::Document).unwrap();
}
