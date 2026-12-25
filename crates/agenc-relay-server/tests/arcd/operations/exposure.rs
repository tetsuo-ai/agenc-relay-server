//! What a running network shows to the rest of its host.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::support::{Member, TestResult, run_network, stderr_text, user};

/// The mode bits of `path`.
fn mode(path: &Path) -> TestResult<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

/// State, keys, backups, logs and every key file belong to the service user
/// alone.
#[test]
fn a_node_keeps_its_files_private() -> TestResult {
    run_network(|network, _nodes| {
        for member in Member::ALL {
            let fixture = network.node(member);
            let keys = fixture.data_dir.join("keys");
            for directory in [
                &fixture.config_path_value("state_dir")?,
                &fixture.config_path_value("backup_dir")?,
                &fixture.log_dir,
                &keys,
            ] {
                assert_eq!(mode(directory)?, 0o700, "{}", directory.display());
                for entry in fs::read_dir(directory)? {
                    let path = entry?.path();
                    assert_eq!(mode(&path)? & 0o077, 0, "{}", path.display());
                }
            }
        }
        Ok(())
    })
}

/// Names, messages and topics never reach a log or standard error.
#[test]
fn no_node_logs_what_its_clients_say() -> TestResult {
    const CANARY: &str = "canary7319";
    run_network(|network, nodes| {
        let mut client = user(&network.edge_a, &format!("n{CANARY}"), "echo-message")?;
        let channel = format!("#c{CANARY}");
        client.join(&channel)?;
        client.send(&format!("PRIVMSG {channel} :secret body {CANARY}"))?;
        let topic = format!("TOPIC {channel} :topic {CANARY}");
        client.send_until(&topic, &topic)?;
        client.quit("canary done")?;
        nodes.stop_all()?;
        for member in Member::ALL {
            let fixture = network.node(member);
            assert!(!fixture.log_text().contains(CANARY), "{member:?} log");
            assert!(
                !stderr_text(fixture).contains(CANARY),
                "{member:?} standard error"
            );
        }
        Ok(())
    })
}

/// A second SIGTERM while a node drains neither hastens nor breaks its stop,
/// and a node that must lock its secrets in memory starts.
#[test]
fn a_node_stops_once_and_starts_with_locked_secrets() -> TestResult {
    run_network(|network, nodes| {
        let mut client = user(&network.edge_b, "guest", "batch")?;
        let edge = nodes.daemon(Member::EdgeB);
        edge.terminate()?;
        client.read_until(|line| line.contains(" ERROR :"))?;
        edge.terminate()?;
        assert!(edge.wait()?.success());
        network.edge_b.replace_in_config(
            "require_locked_secrets = false",
            "require_locked_secrets = true",
        )?;
        nodes.start_member(network, Member::EdgeB)
    })
}
