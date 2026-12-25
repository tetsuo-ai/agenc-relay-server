#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The seeds in `test-data/fuzz-corpus` reach the code that their fuzz target is about: each is
//! accepted, or refused where a test says so. The storage and the conversations crate check the
//! seeds of their own formats.

mod accounts;
mod client;
mod operators;
mod relays;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The seeds of a target by their names.
fn seeds(target: &str) -> BTreeMap<String, Vec<u8>> {
    let directory = repository().join("test-data/fuzz-corpus").join(target);
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// Checks that the target accepts all seeds except these.
#[track_caller]
fn check(target: &str, refused: &[&str], is_accepted: impl Fn(&str, &[u8]) -> bool) {
    let seeds = seeds(target);
    assert!(refused.iter().all(|name| seeds.contains_key(*name)));
    for (name, seed) in seeds {
        let expected = !refused.contains(&name.as_str());
        assert_eq!(is_accepted(&name, &seed), expected, "{target}/{name}");
    }
}

#[test]
fn every_target_has_seeds() {
    let names = |directory: &str| -> BTreeSet<String> {
        fs::read_dir(repository().join(directory))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_none_or(|extension| extension != "md"))
            .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
            .collect()
    };
    let targets = names("fuzz/fuzz_targets");
    assert_eq!(names("test-data/fuzz-corpus"), targets);
    for target in targets {
        assert!(!seeds(&target).is_empty(), "{target}");
    }
}
