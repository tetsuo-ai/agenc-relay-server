//! What `arcd init` makes.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, symlink};

use agenc_relay_config::{NodeRole, encode_base64url};
use agenc_relay_runtime::offline::{InitRequest, check_relay, initialize_node};

use crate::support::{
    TestResult, TestRoot, config, coordinator, directory, edge, file, new_coordinator, refusal,
    snapshot,
};

#[test]
fn a_new_relay_can_be_started_without_editing_anything() -> TestResult {
    let root = TestRoot::create()?;
    let public = coordinator(&root, "public")?;
    let dual = InitRequest {
        onion: true,
        ..coordinator(&root, "dual")?
    };
    let onion = InitRequest {
        public: None,
        onion: true,
        ..coordinator(&root, "onion")?
    };
    for (request, listeners) in [
        (public, vec!["public-tls", "admin-local"]),
        (dual, vec!["public-tls", "onion", "admin-local"]),
        (onion, vec!["onion", "admin-local"]),
    ] {
        initialize_node(&request)?;
        let relay = check_relay(&request.config_file)?;
        assert!(!relay.needs_repair);
        let config = relay.config;
        let enabled = config.listeners.iter().filter(|listener| listener.enabled);
        let names: Vec<_> = enabled.map(|listener| listener.name.as_str()).collect();
        assert_eq!(names, listeners);
        let home = request.config_file.with_file_name("");
        for path in snapshot(&home)?.keys() {
            let path = path.to_string_lossy();
            assert!(!path.contains(".arcd-init-"), "{path} is left over");
        }
        assert_eq!(config.network.role, NodeRole::Coordinator);
        assert_eq!(
            config.network.coordinator_server_id,
            config.server.server_id
        );
    }
    Ok(())
}

#[test]
fn every_key_is_another_one_and_only_the_relay_can_read_it() -> TestResult {
    let root = TestRoot::create()?;
    let request = InitRequest {
        onion: true,
        ..coordinator(&root, "relay")?
    };
    initialize_node(&request)?;
    let config = fs::read_to_string(&request.config_file)?;
    let mut keys = vec![fs::read(&request.operator_key_file)?];
    let mut names = Vec::new();
    for entry in fs::read_dir(request.data_dir.join("keys"))? {
        let path = entry?.path();
        assert_eq!(fs::metadata(&path)?.mode() & 0o7777, 0o600, "{path:?}");
        keys.push(fs::read(&path)?);
        names.push(path.file_name().ok_or("no name")?.to_owned());
    }
    names.sort();
    assert_eq!(
        names,
        [
            "account-service.key",
            "audit-signing.key",
            "backup-signing.key",
            "client-tls.key",
            "federation-signing.key",
            "federation-tls.key",
            "invitation.key",
            "login-index-g1.key",
            "onion-tls.key",
            "opaque-fake-credential.key",
            "opaque-server-setup.key",
            "rollback-guard.key",
            "storage-master.key",
        ]
    );
    for key in &keys {
        assert_eq!(keys.iter().filter(|other| *other == key).count(), 1);
        assert!(!config.contains(&encode_base64url(key)));
    }
    assert_eq!(
        fs::metadata(&request.operator_key_file)?.mode() & 0o7777,
        0o600
    );
    assert_eq!(fs::metadata(&request.config_file)?.mode() & 0o7777, 0o640);
    for (directory, mode) in [
        (request.data_dir.clone(), 0o700),
        (request.data_dir.join("keys"), 0o700),
        (request.data_dir.join("state"), 0o700),
        (request.runtime_dir.clone(), 0o750),
    ] {
        assert_eq!(fs::metadata(&directory)?.mode() & 0o7777, mode);
    }
    Ok(())
}

#[test]
fn two_relays_have_nothing_in_common() -> TestResult {
    let root = TestRoot::create()?;
    let first = config(&new_coordinator(&root, "first")?)?;
    let second = config(&new_coordinator(&root, "second")?)?;
    assert_ne!(first.network.network_id, second.network.network_id);
    assert_ne!(first.server.server_id, second.server.server_id);
    assert_ne!(
        first.moderation.operators[0].operator_id,
        second.moderation.operators[0].operator_id
    );
    Ok(())
}

#[test]
fn a_relay_that_is_there_already_is_never_replaced() -> TestResult {
    let root = TestRoot::create()?;
    let request = coordinator(&root, "relay")?;
    initialize_node(&request)?;
    let before = snapshot(&root.path("relay"))?;
    let names_the_configuration = refusal(initialize_node(&request))?;
    assert!(names_the_configuration.contains("--config"));

    let beside = InitRequest {
        config_file: root.path("relay/other.toml"),
        operator_key_file: root.path("relay/other.key"),
        ..request
    };
    let names_the_data = refusal(initialize_node(&beside))?;
    assert!(names_the_data.contains("--data-dir"), "{names_the_data}");
    assert!(names_the_data.contains("data/keys"), "{names_the_data}");
    assert_eq!(snapshot(&root.path("relay"))?, before);
    Ok(())
}

#[test]
fn the_empty_directories_of_the_package_are_used() -> TestResult {
    let root = TestRoot::create()?;
    let request = coordinator(&root, "relay")?;
    directory(&request.data_dir, 0o700)?;
    for name in ["backups", "keys", "logs", "state", "trust"] {
        directory(&request.data_dir.join(name), 0o700)?;
    }
    directory(&request.runtime_dir, 0o750)?;
    initialize_node(&request)?;
    check_relay(&request.config_file)?;
    assert!(request.data_dir.join("logs").is_dir());
    Ok(())
}

#[test]
fn a_directory_with_something_in_it_is_left_alone() -> TestResult {
    let root = TestRoot::create()?;
    let request = coordinator(&root, "relay")?;
    directory(&request.data_dir, 0o700)?;
    let keys = request.data_dir.join("keys");
    directory(&keys, 0o700)?;
    file(&keys.join("old.key"), b"old", 0o600)?;
    let before = snapshot(&root.path("relay"))?;
    let message = refusal(initialize_node(&request))?;
    assert!(message.contains("data/keys is not an empty directory"));
    assert_eq!(snapshot(&root.path("relay"))?, before);

    fs::remove_dir_all(&keys)?;
    let elsewhere = root.path("elsewhere");
    directory(&elsewhere, 0o700)?;
    symlink(&elsewhere, &keys)?;
    let message = refusal(initialize_node(&request))?;
    assert!(message.contains("data/keys is not an empty directory"));
    assert_eq!(fs::read_dir(&elsewhere)?.count(), 0);
    Ok(())
}

#[test]
fn an_edge_joins_the_network_of_its_coordinator_and_keeps_no_accounts() -> TestResult {
    let root = TestRoot::create()?;
    let coordinator_file = new_coordinator(&root, "coordinator")?;
    let request = edge(&root, "edge", &coordinator_file)?;
    initialize_node(&request)?;

    let (coordinator, edge) = (config(&coordinator_file)?, config(&request.config_file)?);
    assert_eq!(edge.network.role, NodeRole::Edge);
    assert_eq!(edge.network.network_id, coordinator.network.network_id);
    assert_eq!(
        edge.network.coordinator_server_id,
        coordinator.server.server_id
    );
    assert_ne!(edge.server.server_id, coordinator.server.server_id);
    assert_eq!(
        edge.accounts.account_service_public_key,
        coordinator.accounts.account_service_public_key
    );
    for name in [
        "account-service.key",
        "invitation.key",
        "opaque-fake-credential.key",
        "opaque-server-setup.key",
    ] {
        assert!(!request.data_dir.join("keys").join(name).exists(), "{name}");
    }
    // It cannot serve before it knows where its coordinator is, and says so.
    let message = refusal(check_relay(&request.config_file))?;
    assert!(message.contains("[[federation.peer]]"), "{message}");
    Ok(())
}

#[test]
fn an_edge_needs_the_descriptor_of_its_coordinator() -> TestResult {
    let root = TestRoot::create()?;
    let request = edge(&root, "edge", &new_coordinator(&root, "coordinator")?)?;
    let descriptor = root.path("coordinator/descriptor-for-edge");
    let text = fs::read_to_string(&descriptor)?;
    let too_long = format!("{text}{}", " ".repeat(8_192));
    for (content, mode, reason) in [
        (
            text.replace("network-id=", "network="),
            0o600,
            "not the descriptor",
        ),
        (format!("{text}{text}"), 0o600, "not the descriptor"),
        (String::new(), 0o600, "not the descriptor"),
        (too_long, 0o600, "more than"),
        (text.clone(), 0o660, "chmod go-w"),
    ] {
        file(&descriptor, content.as_bytes(), mode)?;
        let message = refusal(initialize_node(&request))?;
        assert!(
            message.starts_with("--coordinator-descriptor "),
            "{message}"
        );
        assert!(message.contains(reason), "{message}");
        assert!(!request.data_dir.exists());
    }
    fs::remove_file(&descriptor)?;
    let message = refusal(initialize_node(&request))?;
    assert!(message.contains("does not exist"), "{message}");
    Ok(())
}
