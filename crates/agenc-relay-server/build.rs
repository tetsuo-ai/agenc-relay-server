#![forbid(unsafe_code)]

//! Provides the source commit, target and compiler that `arcd version` prints.
//! The commit comes from `AGENC_BUILD_COMMIT`; without it the commit is `unknown`.

use std::env;
use std::error::Error;
use std::process::Command;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    emit_commit()?;
    let target = env::var("TARGET")?;
    if !target
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err("invalid Cargo target identity".into());
    }
    println!("cargo:rustc-env=AGENC_BUILD_TARGET={target}");
    emit_compiler()
}

fn emit_commit() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=AGENC_BUILD_COMMIT");
    let commit = match env::var("AGENC_BUILD_COMMIT") {
        Ok(commit)
            if commit.len() == 40
                && commit
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            commit
        }
        Err(env::VarError::NotPresent) => "unknown".to_owned(),
        _ => return Err("AGENC_BUILD_COMMIT must be 40 lowercase hexadecimal digits".into()),
    };
    println!("cargo:rustc-env=AGENC_BUILD_COMMIT={commit}");
    Ok(())
}

fn emit_compiler() -> Result<(), Box<dyn Error>> {
    let compiler = Command::new(env::var_os("RUSTC").ok_or("Cargo omitted RUSTC")?)
        .arg("--version")
        .output()?;
    if !compiler.status.success() || compiler.stdout.len() > 1024 {
        return Err("cannot identify the Rust compiler".into());
    }
    let version = std::str::from_utf8(&compiler.stdout)?.trim();
    if !version
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b" .()-".contains(&byte))
    {
        return Err("invalid Rust compiler version output".into());
    }
    println!("cargo:rustc-env=AGENC_BUILD_COMPILER={version}");
    Ok(())
}
