//! A relay under the limits that the operating system sets for a program.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};

use tokio::net::{TcpSocket, TcpStream};

use super::refusal;
use crate::support::{AdminClient, DaemonProcess, NodeFixture, TestResult, arcd, limited_arcd};

const STRANGERS: u8 = 100;

/// Opens connections that never say anything, each from another network.
fn connect_strangers(address: SocketAddr) -> TestResult<Vec<TcpStream>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    runtime.block_on(async {
        let mut connections = Vec::new();
        for network in 1..=STRANGERS {
            let source = Ipv4Addr::new(127, network, network, 1);
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((source, 0)))?;
            connections.push(socket.connect(address).await?);
        }
        Ok(connections)
    })
}

/// A write to the database opens files too, and the relay would stop if one failed halfway.
#[test]
fn a_relay_writes_its_database_with_more_connections_than_the_usual_limit_of_files() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start_limited(&node.config_path, "-S -n 48")?;
    let mut operator = AdminClient::connect(&node)?;
    let strangers = connect_strangers(node.public_address)?;
    operator.run("BACKUP CREATE while strangers wait")?;
    drop(strangers);
    daemon.shut_down(&node, "tested")
}

/// Otherwise strangers could use up the files that the database needs.
#[test]
fn a_relay_that_accepts_more_connections_than_it_may_have_files_does_not_start() -> TestResult {
    let node = NodeFixture::standalone()?;
    node.replace_in_config("max_connections = 32\n", "max_connections = 4000\n")?;
    does_not_start(&node, "-n 3000", "max_connections")?;
    node.replace_in_config("max_connections = 4000\n", "max_connections = 1000\n")?;
    let checked = limited_arcd("-n 3000")
        .args(["check-config", "--config"])
        .arg(&node.config_path)
        .output()?;
    assert_ne!(checked.status.code(), Some(1));
    Ok(())
}

/// A login shell may often lock an eighth of the memory of its host. A relay that locked its memory
/// under such a limit would end as soon as it needs more.
#[test]
fn a_relay_serves_where_it_may_lock_only_a_part_of_its_memory() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start_limited(&node.config_path, "-l 262144")?;
    let mut operator = AdminClient::connect(&node)?;
    operator.run("BACKUP CREATE with little locked memory")?;
    daemon.shut_down(&node, "tested")
}

#[test]
fn a_relay_that_has_to_lock_its_memory_does_not_start_where_it_may_not() -> TestResult {
    let node = NodeFixture::standalone()?;
    node.replace_in_config(
        "require_locked_secrets = false",
        "require_locked_secrets = true",
    )?;
    does_not_start(&node, "-l 2097152", "require_locked_secrets")
}

/// Port 1 is open only to root and to a program with the capability for it.
#[test]
fn a_relay_does_not_start_with_a_port_that_it_may_not_open() -> TestResult {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, 1)) {
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {}
        _ => return Ok(()),
    }
    let node = NodeFixture::standalone()?;
    let port = node.public_address.port();
    node.replace_in_config(&format!("127.0.0.1:{port}\""), "127.0.0.1:1\"")?;
    for (command, expected) in [
        ("check-config", "CAP_NET_BIND_SERVICE"),
        ("serve", "address=127.0.0.1:1 error=EACCES"),
    ] {
        let output = arcd()
            .args([command, "--config"])
            .arg(&node.config_path)
            .output()?;
        let refused = refusal(output, 1)?;
        assert!(refused.contains(expected), "{refused}");
    }
    Ok(())
}

/// Requires that a check and a start under this limit fail and name the setting to change.
fn does_not_start(node: &NodeFixture, limit: &str, setting: &str) -> TestResult {
    for command in ["check-config", "serve"] {
        let output = limited_arcd(limit)
            .args([command, "--config"])
            .arg(&node.config_path)
            .output()?;
        let refused = refusal(output, 1)?;
        assert!(refused.contains(setting), "{refused}");
    }
    Ok(())
}
