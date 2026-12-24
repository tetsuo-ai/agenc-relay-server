//! The `version` command.

use std::ffi::OsString;

use agenc_relay_federation_wire::BASE_FEDERATION_PROFILE_TOKEN;
use agenc_relay_storage::SCHEMA_GENERATION;

use super::{COMMAND_NAME, CliFailure};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("AGENC_BUILD_COMMIT");
const TARGET: &str = env!("AGENC_BUILD_TARGET");
const COMPILER: &str = env!("AGENC_BUILD_COMPILER");

pub(super) fn version(arguments: &[OsString]) -> Result<(), CliFailure> {
    match arguments {
        [] => print!(
            "{COMMAND_NAME} {VERSION}\n\
             commit: {COMMIT}\n\
             target: {TARGET}\n\
             compiler: {COMPILER}\n\
             storage format: {SCHEMA_GENERATION}\n\
             base profile: {BASE_FEDERATION_PROFILE_TOKEN}\n"
        ),
        // No value needs escaping: Cargo, build.rs or a constant fixes its alphabet.
        [argument] if argument == "--json" => println!(
            "{{\"name\":\"{COMMAND_NAME}\",\"version\":\"{VERSION}\",\"commit\":\"{COMMIT}\",\
             \"target\":\"{TARGET}\",\"compiler\":\"{COMPILER}\",\
             \"storage_format\":{SCHEMA_GENERATION},\"base_profile\":\"{BASE_FEDERATION_PROFILE_TOKEN}\"}}"
        ),
        _ => return Err(CliFailure::usage("usage: arcd version [--json]")),
    }
    Ok(())
}
