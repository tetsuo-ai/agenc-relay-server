#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The description of the relay names the tables, files and tests that there are.

use std::fs;
use std::path::{Path, PathBuf};

use agenc_relay_storage::TableId;

const DOCUMENT: &str = include_str!("../../../docs/architecture.md");

/// The rows of the table in section 6.2, without its two header rows: number, name and kind.
fn documented_tables() -> Vec<(String, String, String)> {
    let (_, section) = DOCUMENT.split_once("\n### 6.2 Tables\n").unwrap();
    let rows = section.lines().skip_while(|line| !line.starts_with('|'));
    let rows = rows.take_while(|line| line.starts_with('|')).skip(2);
    rows.map(|row| {
        let cells: Vec<_> = row.trim_matches('|').split('|').map(str::trim).collect();
        let [number, name, kind, content] = cells[..] else {
            panic!("not four cells: {row}");
        };
        assert!(!content.is_empty(), "{row}");
        (number.to_owned(), name.to_owned(), kind.to_owned())
    })
    .collect()
}

#[test]
fn the_document_has_the_tables_of_the_database() {
    let tables = TableId::ALL.map(|table| {
        let kind = match (table.is_integrity_tracked(), table.is_bulk()) {
            (true, false) => "tracked",
            (false, true) => "bulk",
            (false, false) => "control",
            (true, true) => panic!("{table:?} is of two kinds"),
        };
        let name = format!("`{}`", table.name());
        (table.as_u16().to_string(), name, kind.to_owned())
    });
    assert_eq!(documented_tables(), tables);
}

/// The directory with the crates.
fn crates() -> PathBuf {
    let own = Path::new(env!("CARGO_MANIFEST_DIR"));
    own.parent().unwrap().to_owned()
}

/// The texts between backticks, without the blocks of code.
fn code_spans() -> Vec<&'static str> {
    let prose = DOCUMENT.split("\n```").step_by(2);
    prose
        .flat_map(|part| part.split('`').skip(1).step_by(2))
        .collect()
}

#[test]
fn every_source_file_that_the_document_names_is_there() {
    let is_source = |path: &str| {
        path.split_once('/')
            .is_some_and(|(_, rest)| rest.starts_with("src/") || rest.starts_with("tests/"))
    };
    let paths: Vec<_> = code_spans()
        .into_iter()
        .filter(|span| is_source(span))
        .collect();
    assert!(paths.len() > 50, "{}", paths.len());
    for path in paths {
        let file = crates().join(format!("agenc-relay-{path}"));
        assert!(file.exists(), "{path}");
    }
}

/// Adds the text of every Rust file below `directory`.
fn read_sources(directory: &Path, text: &mut String) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            read_sources(&path, text);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            text.push_str(&fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn every_test_that_the_document_names_is_there() {
    let (_, rules) = DOCUMENT.split_once("\n## 13. Rules").unwrap();
    let (rules, _) = rules.split_once("\n## 14. ").unwrap();
    let is_name = |span: &&str| span.contains('_') && !span.contains('/');
    let tests: Vec<_> = rules
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(is_name)
        .collect();
    assert!(tests.len() > 10, "{}", tests.len());
    let mut sources = String::new();
    read_sources(&crates(), &mut sources);
    for test in tests {
        assert!(sources.contains(&format!("fn {test}(")), "{test}");
    }
}
