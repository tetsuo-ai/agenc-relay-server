//! Tests of a whole relay on real files, and of the parts that start and stop it.
#![forbid(unsafe_code)]

mod configuration;
mod handshake;
mod hardening;
mod large_channels;
mod links;
mod listeners;
mod live;
mod log;
mod maintenance;
mod messages;
mod recovery;
pub(super) mod relay;
mod reload;
mod shutdown;
mod signers;
mod watch;

use std::process::Command;

use agenc_relay_config::{Config, ValidationDepth};

use super::DaemonError;
use relay::{Relay, TestResult};

/// Only the process that a test started for itself has this variable.
const ALONE: &str = "AGENC_RELAY_TEST_ALONE";

/// What the operator reads when this is refused.
fn refusal<T>(result: Result<T, DaemonError>) -> TestResult<String> {
    match result {
        Ok(_) => Err("not refused".into()),
        Err(error) => Ok(error.to_string()),
    }
}

/// Runs a test in a process of its own, because it changes limits that hold for a whole process.
fn alone(name: &str, test: impl FnOnce() -> TestResult) -> TestResult {
    if std::env::var_os(ALONE).is_some() {
        return test();
    }
    let process = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(ALONE, "yes")
        .output()?;
    let output = String::from_utf8_lossy(&process.stdout);
    // With a wrong name no test would run, and the process would succeed.
    if process.status.success() && output.contains("1 passed") {
        return Ok(());
    }
    let errors = String::from_utf8_lossy(&process.stderr);
    Err(format!("{name}: {}\n{output}{errors}", process.status).into())
}
