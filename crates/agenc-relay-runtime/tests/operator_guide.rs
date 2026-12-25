#![forbid(unsafe_code)]

//! The operator guide explains every event of the log, every reason that it gives for the end of a
//! link and for a refused reload, and every figure of `STATS`, and no others.

use std::collections::BTreeSet;

use agenc_relay_admin::StatsSelector;
use agenc_relay_runtime::admission::OverloadClass;
use agenc_relay_runtime::observe::events::{LogEventCode, ReloadRefusalReason};

const GUIDE: &str = include_str!("../../../docs/operator-guide.md");

/// The text after a mark, up to the next one of another kind or to the end.
fn after<'a>(text: &'a str, mark: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(mark)?;
    rest.split(end).next()
}

/// Everything in this text that is written as code.
fn code(text: &str) -> BTreeSet<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The names in the first column of the tables in this text.
fn explained(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter(|line| line.starts_with("| `"))
        .filter_map(|line| line.split(" | ").next())
        .flat_map(code)
        .collect()
}

#[test]
fn the_guide_explains_every_event_of_the_log() {
    let table = after(GUIDE, "\n## Read the log\n", "\n### ").expect("the section");
    let events: BTreeSet<_> = LogEventCode::ALL.map(LogEventCode::label).into();
    assert_eq!(explained(table), events);
}

#[test]
fn the_guide_explains_how_full_the_memory_pool_can_be() {
    let section = after(GUIDE, "\n### Warnings and errors\n", "\n### ").expect("the section");
    let explained = code(section);
    for class in [
        OverloadClass::Normal,
        OverloadClass::NoGuests,
        OverloadClass::NoNewConnections,
        OverloadClass::Evict,
    ] {
        assert!(explained.contains(class.label()), "{class:?}");
    }
}

#[test]
fn the_guide_explains_every_reason_of_a_refused_reload() {
    let section = after(GUIDE, "\n## Change the configuration\n", "\n## ").expect("the section");
    let reasons = [
        ReloadRefusalReason::InvalidConfig,
        ReloadRefusalReason::RestartRequired,
        ReloadRefusalReason::LimitRaised,
        ReloadRefusalReason::BelowUse,
        ReloadRefusalReason::Busy,
        ReloadRefusalReason::StorageUnavailable,
    ];
    let reasons: BTreeSet<_> = reasons.map(ReloadRefusalReason::label).into();
    assert_eq!(explained(section), reasons);
}

/// Every word that the functions called `label` in this source text can return.
fn labels(source: &str) -> impl Iterator<Item = &str> {
    source
        .split("fn label(self) -> &'static str {")
        .skip(1)
        .filter_map(|function| function.split("\n    }\n").next())
        .flat_map(|body| body.split('"').skip(1).step_by(2))
}

#[test]
fn the_guide_explains_every_reason_for_the_end_of_a_link() {
    let sources = [
        include_str!("../src/federation/mod.rs"),
        include_str!("../src/federation/owner.rs"),
        include_str!("../src/federation/dial.rs"),
        include_str!("../src/federation/hello.rs"),
    ];
    let reasons: BTreeSet<_> = sources.into_iter().flat_map(labels).collect();
    let section = after(GUIDE, "\n### Links to other relays\n", "\n### ").expect("the section");
    let (table, codes) = section
        .split_once("do not understand each other:")
        .expect("the codes that have no row");
    let (codes, _) = codes.split_once(". If").expect("the end of the codes");
    let mut explained = explained(table);
    explained.extend(code(codes));
    assert_eq!(explained, reasons);
}

#[test]
fn the_guide_explains_every_figure_of_every_group() {
    let figures = after(GUIDE, "\n## Figures\n", "\n## ").expect("the section");
    for selector in StatsSelector::ALL {
        let command = format!("\n`STATS {}`:", selector.as_str());
        let group = after(figures, &command, "\n`STATS ").expect(&command);
        let fields: BTreeSet<_> = selector.fields().iter().copied().collect();
        let missing: Vec<_> = fields.difference(&code(group)).copied().collect();
        assert!(missing.is_empty(), "{command} does not explain {missing:?}");
        let unknown: Vec<_> = explained(group).difference(&fields).copied().collect();
        assert!(unknown.is_empty(), "{command} has no {unknown:?}");
    }
}
