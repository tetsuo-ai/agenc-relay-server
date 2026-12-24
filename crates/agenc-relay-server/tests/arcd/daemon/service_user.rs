//! `--service-user`: the account an offline command trusts besides its
//! caller.

use std::process::{Command, Output};

use crate::support::{NodeFixture, TestResult, arcd, failure};

fn caller() -> TestResult<String> {
    let output = Command::new("id").arg("-un").output()?;
    if !output.status.success() {
        return Err(failure("id -un failed"));
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn onboarding(fixture: &NodeFixture, service_user: Option<&str>) -> TestResult<Output> {
    let mut command = arcd();
    command
        .arg("print-onboarding")
        .arg("--config")
        .arg(&fixture.config_path);
    if let Some(name) = service_user {
        command.arg("--service-user").arg(name);
    }
    Ok(command.output()?)
}

/// The service account runs the offline commands against its own material
/// with or without naming itself; unrelated and unknown names are refused,
/// and serve does not accept the option.
#[test]
fn offline_commands_accept_the_caller_as_service_user_and_refuse_others() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let caller = caller()?;
    let plain = onboarding(&fixture, None)?;
    assert!(
        plain.status.success(),
        "unqualified invocation must succeed"
    );
    let named = onboarding(&fixture, Some(&caller))?;
    assert!(
        named.status.success(),
        "naming the caller's own account must succeed"
    );
    assert_eq!(plain.stdout, named.stdout);
    assert!(named.stderr.is_empty());

    let unknown = onboarding(&fixture, Some("agenc-no-such-account-zz"))?;
    assert!(!unknown.status.success());
    assert!(String::from_utf8(unknown.stderr)?.contains("service user rejected"));
    assert!(!onboarding(&fixture, Some("-root"))?.status.success());
    if caller != "root" {
        // An unprivileged caller cannot widen trust to another account,
        // root included.
        let widened = onboarding(&fixture, Some("root"))?;
        assert!(!widened.status.success());
        assert!(String::from_utf8(widened.stderr)?.contains("service user rejected"));
    }

    let serve = arcd()
        .arg("serve")
        .arg("--config")
        .arg(&fixture.config_path)
        .args(["--service-user", &caller])
        .output()?;
    assert!(!serve.status.success(), "serve must not accept the option");
    assert!(String::from_utf8(serve.stderr)?.contains("usage: arcd serve"));
    Ok(())
}

/// A root caller may name the service account. The command runs as the root
/// of a user namespace that maps the caller alone, which shows the
/// resolution and the acceptance but not trust of a second owner. A host
/// without user namespaces checks nothing.
#[test]
fn a_root_caller_names_the_service_account() -> TestResult {
    let namespace = Command::new("unshare").args(["-Ur", "id", "-u"]).output();
    if !namespace.is_ok_and(|output| output.status.success() && output.stdout.trim_ascii() == b"0")
    {
        eprintln!("not checked: this host offers no user namespace with a root mapping");
        return Ok(());
    }
    let fixture = NodeFixture::standalone()?;
    let output = Command::new("unshare")
        .arg("-Ur")
        .arg(arcd().get_program())
        .args(["check-config", "--config"])
        .arg(&fixture.config_path)
        .args(["--service-user", &caller()?])
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        !stderr.contains("service user rejected"),
        "root must accept the named service account: {stderr}"
    );
    // The host-control report describes the process that runs the command.
    let stdout = String::from_utf8(output.stdout)?;
    assert!(
        stdout.contains("unprivileged-account"),
        "the host-control report must be printed: {stdout}"
    );
    Ok(())
}
