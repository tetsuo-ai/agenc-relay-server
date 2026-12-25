//! `arcd version`: which build this is.

use agenc_relay_federation_wire::BASE_FEDERATION_PROFILE_TOKEN;
use agenc_relay_storage::SCHEMA_GENERATION;

use crate::PROGRAM;
use crate::failure::{Failure, print};
use crate::options::{Command, Options, Spec};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("AGENC_BUILD_COMMIT");
const TARGET: &str = env!("AGENC_BUILD_TARGET");
const COMPILER: &str = env!("AGENC_BUILD_COMPILER");

const JSON: &str = "--json";

pub(crate) const COMMAND: Command = Command {
    name: "version",
    summary: "show which build this is",
    usage: "usage: arcd version [--json]",
    options: &[Spec::Flag(JSON)],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    print_version(options.has(JSON))
}

pub(crate) fn print_version(json: bool) -> Result<(), Failure> {
    // No value needs escaping: Cargo, build.rs or a constant fixes its alphabet.
    let text = if json {
        format!(
            "{{\"name\":\"{PROGRAM}\",\"version\":\"{VERSION}\",\"commit\":\"{COMMIT}\",\
             \"target\":\"{TARGET}\",\"compiler\":\"{COMPILER}\",\
             \"storage_format\":{SCHEMA_GENERATION},\
             \"base_profile\":\"{BASE_FEDERATION_PROFILE_TOKEN}\"}}\n"
        )
    } else {
        format!(
            "{PROGRAM} {VERSION}\n\
             commit: {COMMIT}\n\
             target: {TARGET}\n\
             compiler: {COMPILER}\n\
             storage format: {SCHEMA_GENERATION}\n\
             base profile: {BASE_FEDERATION_PROFILE_TOKEN}\n"
        )
    };
    print(&text)
}
