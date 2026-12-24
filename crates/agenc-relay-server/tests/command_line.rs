#![forbid(unsafe_code)]

//! The command surface of `arcd` outside a running node: usage, `version`, and
//! arguments that are refused before any file is opened.

use std::error::Error;
use std::process::{Command, Output};

const USAGE: &str = "arcd: usage: arcd <command> [options]
commands:
  version [--json]
  serve --config <file>
  check-config --config <file> [--service-user <name>]
  init --config <file> --profile <public|onion|dual> [options]
  print-onboarding --config <file> [--service-user <name>]
  account-invite create --descriptor <file> --signing-key-file <file> --expires-in <seconds> [--service-user <name>]
  storage restore --config <file> --backup <file> [restore options]
  storage login-index-rotate-start --config <file> --new-key-file <file>
  storage login-index-rotate-finish --config <file>
";

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn arcd(arguments: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_arcd"))
        .args(arguments)
        .output()
}

fn assert_refused(arguments: &[&str]) -> TestResult<String> {
    let output = arcd(arguments)?;
    assert!(!output.status.success(), "{arguments:?}");
    assert!(output.stdout.is_empty(), "{arguments:?}");
    let message = String::from_utf8(output.stderr)?;
    assert!(
        message.starts_with("arcd: usage: "),
        "{arguments:?}: {message}"
    );
    Ok(message)
}

#[test]
fn a_missing_or_unknown_command_prints_the_usage() -> TestResult {
    for arguments in [
        &[][..],
        &["unknown"],
        &["storage"],
        &["storage", "unknown"],
        &["--version", "extra"],
    ] {
        let message = assert_refused(arguments)?;
        if arguments.first() != Some(&"--version") {
            assert_eq!(message, USAGE, "{arguments:?}");
        }
    }
    assert_refused(&["storage", "restore"])?;
    Ok(())
}

#[test]
fn version_prints_the_same_facts_as_text_and_as_json() -> TestResult {
    let text = arcd(&["version"])?;
    assert!(text.status.success() && text.stderr.is_empty());
    assert_eq!(arcd(&["--version"])?.stdout, text.stdout);
    let text = String::from_utf8(text.stdout)?;
    let mut lines = text.lines();
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(lines.next(), Some(format!("arcd {version}").as_str()));
    let mut json = format!("{{\"name\":\"arcd\",\"version\":\"{version}\"");
    for (label, field) in [
        ("commit", "commit"),
        ("target", "target"),
        ("compiler", "compiler"),
        ("storage format", "storage_format"),
        ("base profile", "base_profile"),
    ] {
        let value = lines
            .next()
            .and_then(|line| line.strip_prefix(label)?.strip_prefix(": "))
            .ok_or_else(|| format!("version does not print {label}"))?;
        assert!(!value.is_empty(), "{label}");
        json.push_str(&if field == "storage_format" {
            format!(",\"{field}\":{}", value.parse::<u32>()?)
        } else {
            format!(",\"{field}\":\"{value}\"")
        });
    }
    assert_eq!(lines.next(), None);
    json.push_str("}\n");

    let output = arcd(&["version", "--json"])?;
    assert!(output.status.success() && output.stderr.is_empty());
    assert_eq!(String::from_utf8(output.stdout)?, json);
    for arguments in [&["version", "--json", "extra"][..], &["version", "--yaml"]] {
        assert_refused(arguments)?;
    }
    Ok(())
}

#[test]
fn invite_expiry_rejects_noncanonical_decimal_before_opening_inputs() -> TestResult {
    let missing = std::env::temp_dir().join(format!(
        "agenc-invite-expiry-missing-{}",
        std::process::id()
    ));
    assert!(!missing.exists());
    let missing = missing.to_str().ok_or("temporary path is not UTF-8")?;
    for expiry in [
        "+1",
        "01",
        "-1",
        " 1",
        "1 ",
        "١",
        "18446744073709551616",
        "184467440737095516150",
    ] {
        assert_refused(&[
            "account-invite",
            "create",
            "--descriptor",
            missing,
            "--signing-key-file",
            missing,
            "--expires-in",
            expiry,
        ])?;
    }
    Ok(())
}
