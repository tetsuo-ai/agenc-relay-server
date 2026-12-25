//! What `arcd` does with its command line, before it opens anything.
#![forbid(unsafe_code)]

use std::error::Error;
use std::process::{Command, Output};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn arcd(arguments: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_arcd"))
        .args(arguments)
        .output()
}

/// What a command that has to succeed prints. It says nothing on standard error.
fn printed(arguments: &[&str]) -> TestResult<String> {
    let output = arcd(arguments)?;
    assert!(output.status.success(), "{arguments:?}");
    assert!(output.stderr.is_empty(), "{arguments:?}");
    Ok(String::from_utf8(output.stdout)?)
}

/// The mistake that a refused command line names, and the usage that follows.
fn refused(arguments: &[&str]) -> TestResult<(String, String)> {
    let output = arcd(arguments)?;
    assert_eq!(output.status.code(), Some(1), "{arguments:?}");
    assert!(output.stdout.is_empty(), "{arguments:?}");
    let message = String::from_utf8(output.stderr)?;
    let (mistake, usage) = message
        .split_once('\n')
        .ok_or_else(|| format!("{arguments:?}: no usage in {message}"))?;
    Ok((mistake.to_owned(), usage.to_owned()))
}

#[test]
fn a_mistake_is_named_together_with_the_usage_of_the_command() -> TestResult {
    let overview = printed(&["--help"])?;
    for (arguments, command, mistake) in [
        (&[][..], None, "a command is missing"),
        (&["serv"], None, "serv: there is no such command"),
        (
            &["storage", "restore"],
            Some("storage restore"),
            "--config is missing",
        ),
        (
            &["serve", "--config"],
            Some("serve"),
            "--config: a value is missing",
        ),
        (
            &["check-config", "/etc/arcd/config.toml"],
            Some("check-config"),
            "/etc/arcd/config.toml does not belong here",
        ),
        (
            &["init", "--config", "/c", "--profile", "private"],
            Some("init"),
            "--profile: ",
        ),
        (
            &["account-invite", "create", "--expires-in", "3600"],
            Some("account-invite create"),
            "--config is missing",
        ),
        (
            &["version", "--yaml"],
            Some("version"),
            "--yaml does not belong here",
        ),
    ] {
        let (first, usage) = refused(arguments)?;
        assert!(
            first.starts_with(&format!("arcd: {mistake}")),
            "{arguments:?}: {first}"
        );
        let expected = match command {
            None => overview.clone(),
            Some(command) => {
                let mut words = command.split(' ').collect::<Vec<_>>();
                words.push("--help");
                printed(&words)?
            }
        };
        assert_eq!(usage, expected, "{arguments:?}");
    }
    Ok(())
}

/// Root names the account to which the files of the relay belong.
#[test]
fn an_account_that_does_not_exist_is_refused_before_a_file_is_opened() -> TestResult {
    for command in [
        &["check-config", "--config"][..],
        &["identity", "--config"],
        &["identity", "--key-file"],
        &["account-invite", "create", "--config"],
    ] {
        let arguments = [
            command,
            &["/missing/file", "--service-user", "no-such-account"],
        ]
        .concat();
        let (mistake, _usage) = refused(&arguments)?;
        assert!(mistake.starts_with("arcd: --service-user: "), "{mistake}");
    }
    Ok(())
}

#[test]
fn a_file_that_does_not_exist_is_named_once() -> TestResult {
    let output = arcd(&["serve", "--config", "/missing/config.toml"])?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr)?,
        "arcd: cannot use /missing/config.toml:\n  the file or directory does not exist\n"
    );
    Ok(())
}

#[test]
fn version_prints_the_same_facts_as_text_and_as_json() -> TestResult {
    let text = printed(&["version"])?;
    assert_eq!(printed(&["--version"])?, text);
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
    assert_eq!(printed(&["version", "--json"])?, json);
    Ok(())
}
