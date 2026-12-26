//! Places where a new relay cannot be installed.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use agenc_relay_runtime::offline::{InitRequest, initialize_node};

use crate::support::{
    TestResult, TestRoot, coordinator, directory, file, refusal, set_mode, snapshot,
};

/// Expects a refusal that says all of `words`, and that nothing was touched.
fn expect(root: &TestRoot, request: &InitRequest, words: &[&str]) -> TestResult {
    let before = snapshot(&root.path(""))?;
    let message = refusal(initialize_node(request))?;
    for word in words {
        assert!(message.contains(word), "{word:?} is missing: {message}");
    }
    assert_eq!(snapshot(&root.path(""))?, before, "{message}");
    Ok(())
}

#[test]
fn a_path_is_absolute_and_has_no_way_up() -> TestResult {
    let root = TestRoot::create()?;
    let good = coordinator(&root, "relay")?;
    let relative = PathBuf::from("relay/config.toml");
    let upwards = root.path("relay/../relay/config.toml");
    for path in [relative, upwards] {
        let request = InitRequest {
            config_file: path,
            ..good.clone()
        };
        expect(&root, &request, &["--config", "absolute path"])?;
    }
    let request = InitRequest {
        data_dir: PathBuf::from("data"),
        ..good
    };
    expect(&root, &request, &["--data-dir", "absolute path"])
}

#[test]
fn the_relay_cannot_reach_its_configuration_or_the_key_of_its_operator() -> TestResult {
    let root = TestRoot::create()?;
    let good = coordinator(&root, "relay")?;
    directory(&good.data_dir, 0o700)?;
    directory(&good.runtime_dir, 0o750)?;
    let deep = good.data_dir.join("deep");
    directory(&deep, 0o700)?;
    for (option, place) in [
        ("--data-dir", &good.data_dir),
        ("--data-dir", &deep),
        ("--runtime-dir", &good.runtime_dir),
    ] {
        let configuration = InitRequest {
            config_file: place.join("config.toml"),
            ..good.clone()
        };
        expect(&root, &configuration, &["--config", option, "outside"])?;
        let key = InitRequest {
            operator_key_file: place.join("operator.key"),
            ..good.clone()
        };
        let words = ["--operator-signing-key-file", option, "outside"];
        expect(&root, &key, &words)?;
    }
    let one_file = InitRequest {
        operator_key_file: good.config_file.clone(),
        ..good
    };
    expect(&root, &one_file, &["--config", "the same file"])
}

#[test]
fn sockets_and_data_are_kept_apart() -> TestResult {
    let root = TestRoot::create()?;
    let good = coordinator(&root, "relay")?;
    directory(&good.data_dir, 0o700)?;
    directory(&good.runtime_dir, 0o750)?;
    for (data, runtime) in [
        (good.data_dir.clone(), good.data_dir.join("run")),
        (good.runtime_dir.join("data"), good.runtime_dir.clone()),
        (good.data_dir.clone(), good.data_dir.clone()),
        (root.path("relay/new"), root.path("relay/new")),
    ] {
        let request = InitRequest {
            data_dir: data,
            runtime_dir: runtime,
            ..good.clone()
        };
        expect(&root, &request, &["--data-dir and --runtime-dir"])?;
    }
    Ok(())
}

#[test]
fn directories_have_the_modes_that_the_relay_needs() -> TestResult {
    let root = TestRoot::create()?;
    let request = coordinator(&root, "relay")?;
    directory(&request.data_dir, 0o750)?;
    directory(&request.runtime_dir, 0o700)?;
    expect(&root, &request, &["--data-dir", "0700", "chmod 700"])?;
    set_mode(&request.data_dir, 0o700)?;
    expect(&root, &request, &["--runtime-dir", "0750", "chmod 750"])?;
    set_mode(&request.runtime_dir, 0o750)?;
    initialize_node(&request)?;
    Ok(())
}

#[test]
fn nobody_else_can_replace_a_file_of_the_relay() -> TestResult {
    let root = TestRoot::create()?;
    let good = coordinator(&root, "relay")?;
    let open = root.path("open");
    directory(&open, 0o770)?;
    directory(&open.join("closed"), 0o700)?;
    let configuration = InitRequest {
        config_file: open.join("closed/config.toml"),
        ..good.clone()
    };
    let open_name = format!("{} can be written", open.display());
    expect(&root, &configuration, &["--config", &open_name])?;
    set_mode(&open, 0o702)?;
    expect(&root, &configuration, &["--config", &open_name])?;
    let data = InitRequest {
        data_dir: open.join("data"),
        ..good.clone()
    };
    expect(&root, &data, &["--data-dir", &open_name, "chmod go-w"])?;

    let link = root.path("link");
    symlink(root.path("relay"), &link)?;
    let behind_link = InitRequest {
        operator_key_file: link.join("operator.key"),
        ..good
    };
    let link_name = format!("{} is a symbolic link", link.display());
    let words = ["--operator-signing-key-file", link_name.as_str()];
    expect(&root, &behind_link, &words)
}

#[test]
fn a_file_that_exists_stays_as_it_is() -> TestResult {
    let root = TestRoot::create()?;
    let request = coordinator(&root, "relay")?;
    file(&request.config_file, b"mine", 0o600)?;
    expect(&root, &request, &["--config", "exists already"])?;
    fs::remove_file(&request.config_file)?;
    symlink(root.path("nowhere"), &request.config_file)?;
    expect(&root, &request, &["--config", "exists already"])?;
    fs::remove_file(&request.config_file)?;
    directory(&request.operator_key_file, 0o700)?;
    let words = ["--operator-signing-key-file", "exists already"];
    expect(&root, &request, &words)
}

#[test]
fn the_directory_of_a_file_has_to_exist() -> TestResult {
    let root = TestRoot::create()?;
    let request = InitRequest {
        config_file: root.path("missing/config.toml"),
        ..coordinator(&root, "relay")?
    };
    let missing = root.path("missing");
    let missing = missing.to_str().ok_or("not text")?;
    expect(&root, &request, &["--config", missing])
}
