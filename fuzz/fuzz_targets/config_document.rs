#![forbid(unsafe_code)]
#![no_main]

//! A configuration file. It is accepted or refused with a reason, whatever is in it.

use agenc_relay_config::{Config, ConfigDiff, PathResolver, ValidationDepth};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Config::parse_text(text, &PathResolver::none(), ValidationDepth::Document) {
        Ok(config) => assert_eq!(ConfigDiff::compute(&config, &config), ConfigDiff::default()),
        Err(report) => assert!(!report.issues().is_empty()),
    }
});
