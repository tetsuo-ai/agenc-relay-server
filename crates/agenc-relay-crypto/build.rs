//! Enforce the supported backend for the legacy Ristretto dependency in consumer builds.

#![forbid(unsafe_code)]

use std::{env, error::Error};

use rustc_version::{Channel, version_meta};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=CARGO_CFG_CURVE25519_DALEK_BACKEND");
    println!("cargo::rerun-if-env-changed=CARGO_CFG_NIGHTLY");
    if env::var("CARGO_CFG_TARGET_ARCH")? != "x86_64" {
        return Ok(());
    }
    // Dalek 4.1.3 detects nightly using rustc_version. Only an exact backend
    // value overrides its automatic selection, even if several cfgs were passed.
    let channel = version_meta()?.channel;
    if (matches!(channel, Channel::Nightly | Channel::Dev)
        || env::var_os("CARGO_CFG_NIGHTLY").is_some())
        && env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").as_deref() != Ok("serial")
    {
        return Err("RUSTSEC-2026-0620: x86_64 nightly builds require the sole backend setting --cfg=curve25519_dalek_backend=\"serial\" in RUSTFLAGS".into());
    }
    Ok(())
}
