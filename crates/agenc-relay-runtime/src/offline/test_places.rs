//! The places of a new relay in a directory of its own.

use std::error::Error;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use agenc_relay_config::DisplayLabel;
use agenc_relay_types::ServerName;

use super::directory::Owner;
use super::files::create_directory;
use super::init::{InitRequest, InitRole};
use super::staging::temporary_name;
use super::targets::Targets;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The directory is removed when this is dropped.
pub(crate) struct Places {
    pub(crate) root: PathBuf,
    pub(crate) config_file: PathBuf,
    pub(crate) operator_key_file: PathBuf,
    pub(crate) data_dir: PathBuf,
}

impl Places {
    pub(crate) fn create() -> TestResult<Self> {
        let root = protected_base()?.join(temporary_name()?);
        create_directory(&root, 0o700)?;
        Ok(Self {
            config_file: root.join("config.toml"),
            operator_key_file: root.join("operator.key"),
            data_dir: root.join("data"),
            root,
        })
    }

    /// Asks for a coordinator that clients reach through Tor.
    pub(crate) fn request(&self) -> TestResult<InitRequest> {
        Ok(InitRequest {
            config_file: self.config_file.clone(),
            data_dir: self.data_dir.clone(),
            runtime_dir: self.root.join("run"),
            operator_key_file: self.operator_key_file.clone(),
            role: InitRole::Coordinator,
            server_name: ServerName::parse("relay.example")?,
            display_name: DisplayLabel::parse("Example")?,
            public: None,
            onion: true,
        })
    }

    /// The places without the checks of the directories above them.
    pub(super) fn targets(&self) -> Targets<'_> {
        let owner = Owner { uid: 0, gid: 0 };
        let missing = !self.data_dir.exists();
        Targets {
            config_file: &self.config_file,
            operator_key_file: &self.operator_key_file,
            data_dir: &self.data_dir,
            config_owner: owner,
            operator_key_owner: owner,
            data_owner: owner,
            missing: missing
                .then(|| (self.data_dir.clone(), 0o700))
                .into_iter()
                .collect(),
        }
    }

    /// What is there and in the data directory.
    pub(super) fn names(&self) -> TestResult<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.root)?.chain(fs::read_dir(&self.data_dir)?) {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }
}

impl Drop for Places {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The relay refuses its files below a directory that its group or others can write, such as `/tmp`.
fn protected_base() -> TestResult<PathBuf> {
    [
        Some(std::env::temp_dir()),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")),
    ]
    .into_iter()
    .flatten()
    .filter_map(|base| base.canonicalize().ok())
    .find(|base| {
        base.ancestors()
            .all(|above| fs::metadata(above).is_ok_and(|metadata| metadata.mode() & 0o022 == 0))
    })
    .ok_or_else(|| "no directory with protected ancestors is available".into())
}
