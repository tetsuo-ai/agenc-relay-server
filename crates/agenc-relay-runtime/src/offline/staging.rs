//! Putting a new relay into place in one go.
//!
//! All files are written under temporary names first, next to where they belong. When they are
//! complete they are renamed, the configuration last, so that a relay can only start when
//! everything else is there.

use std::fs;
use std::path::{Path, PathBuf};

use agenc_relay_crypto::OsEntropy;
use agenc_relay_storage::rename_path_no_replace;

use super::files::{create_directory, hand_over, sync_parent};
use super::targets::{DATA_DIRECTORIES, Targets};
use super::{OfflineError, Outcome};

const DIRECTORY_MODE: u32 = 0o700;

/// The files of a new relay under temporary names. Dropping it removes them.
pub(super) struct Staging<'a> {
    targets: &'a Targets<'a>,
    /// Holds what belongs into the data directory.
    data: PathBuf,
    config_file: PathBuf,
    operator_key_file: PathBuf,
    /// Directories that did not exist before.
    created: Vec<PathBuf>,
    /// What is at its place already.
    installed: Vec<PathBuf>,
}

impl<'a> Staging<'a> {
    /// Creates the empty directories.
    pub(super) fn create(targets: &'a Targets<'a>) -> Result<Self, OfflineError> {
        let name = temporary_name()?;
        let mut staging = Self {
            targets,
            data: targets.data_dir.join(&name),
            config_file: beside(targets.config_file, &name),
            operator_key_file: beside(targets.operator_key_file, &name),
            created: Vec::new(),
            installed: Vec::new(),
        };
        for (path, mode) in &targets.missing {
            create_directory(path, *mode)?;
            staging.created.push(path.clone());
        }
        create_directory(&staging.data, DIRECTORY_MODE)?;
        for name in DATA_DIRECTORIES {
            create_directory(&staging.data.join(name), DIRECTORY_MODE)?;
        }
        Ok(staging)
    }

    /// The temporary place of one of [`DATA_DIRECTORIES`].
    pub(super) fn directory(&self, name: &str) -> PathBuf {
        self.data.join(name)
    }

    pub(super) fn config_file(&self) -> &Path {
        &self.config_file
    }

    pub(super) fn operator_key_file(&self) -> &Path {
        &self.operator_key_file
    }

    /// Moves everything to its place.
    pub(super) fn install(mut self) -> Result<(), OfflineError> {
        let targets = self.targets;
        for name in DATA_DIRECTORIES {
            hand_over(&self.data.join(name), targets.data_owner)?;
        }
        hand_over(&self.operator_key_file, targets.operator_key_owner)?;
        hand_over(&self.config_file, targets.config_owner)?;
        self.move_all()
            .map_err(|error| describe_partial(error, &self.installed))
    }

    fn move_all(&mut self) -> Result<(), OfflineError> {
        let targets = self.targets;
        for name in DATA_DIRECTORIES {
            // Takes the place of an empty directory, and of nothing else.
            let target = targets.data_dir.join(name);
            let moved = fs::rename(self.data.join(name), &target);
            self.record(&target, moved)?;
        }
        for (source, target) in [
            (&self.operator_key_file.clone(), targets.operator_key_file),
            (&self.config_file.clone(), targets.config_file),
        ] {
            let moved = rename_path_no_replace(source, target).map_err(std::io::Error::other);
            self.record(target, moved)?;
        }
        Ok(())
    }

    fn record(&mut self, target: &Path, moved: std::io::Result<()>) -> Result<(), OfflineError> {
        let installed = moved.and_then(|()| {
            self.installed.push(target.to_path_buf());
            sync_parent(target)
        });
        installed.map_err(|error| OfflineError::file("install", target, &error))
    }
}

/// Tells what to do about the files that are at their places when a later one could not follow.
fn describe_partial(error: OfflineError, installed: &[PathBuf]) -> OfflineError {
    if installed.is_empty() {
        return error;
    }
    let installed = installed
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    OfflineError::new(
        Outcome::Incomplete,
        format!(
            "{error}\nthe relay is only partly installed: remove {installed} and run arcd init \
             again"
        ),
    )
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        // The files have moved away if everything went well, and what cannot be removed does no
        // harm.
        let _ = fs::remove_file(&self.config_file);
        let _ = fs::remove_file(&self.operator_key_file);
        let _ = fs::remove_dir_all(&self.data);
        if self.installed.is_empty() {
            for directory in self.created.iter().rev() {
                let _ = fs::remove_dir(directory);
            }
        }
    }
}

pub(super) fn temporary_name() -> Result<String, OfflineError> {
    let mut random = [0_u8; 8];
    OsEntropy::fill(&mut random).map_err(|_| OfflineError::no_entropy())?;
    Ok(format!(".arcd-init-{:016x}", u64::from_be_bytes(random)))
}

/// A temporary name in the directory of the file.
fn beside(file: &Path, name: &str) -> PathBuf {
    let own = file.file_name().unwrap_or_default().to_string_lossy();
    file.with_file_name(format!("{name}-{own}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline::test_places::{Places, TestResult};

    fn staged<'a>(targets: &'a Targets<'a>) -> TestResult<Staging<'a>> {
        let staging = Staging::create(targets)?;
        fs::write(staging.directory("keys").join("a.key"), "key")?;
        fs::write(staging.config_file(), "configuration")?;
        fs::write(staging.operator_key_file(), "operator key")?;
        Ok(staging)
    }

    #[test]
    fn a_configuration_that_appears_meanwhile_is_not_replaced() -> TestResult {
        let places = Places::create()?;
        let targets = places.targets();
        let staging = staged(&targets)?;
        fs::write(&places.config_file, "mine")?;
        let error = staging.install().err().ok_or("it was replaced")?;
        assert_eq!(error.outcome(), Outcome::Incomplete);
        // The message lists what has to go before the next try.
        let text = error.to_string();
        for path in [
            &places.operator_key_file,
            &places.data_dir.join("keys"),
            &places.data_dir.join("backups"),
        ] {
            assert!(text.contains(&path.display().to_string()), "{text}");
        }
        assert_eq!(fs::read_to_string(&places.config_file)?, "mine");
        assert_eq!(
            places.names()?,
            [
                "backups",
                "config.toml",
                "data",
                "keys",
                "operator.key",
                "state",
                "trust"
            ]
        );
        Ok(())
    }

    #[test]
    fn nothing_is_left_when_the_first_directory_is_taken_meanwhile() -> TestResult {
        let places = Places::create()?;
        let targets = places.targets();
        let staging = staged(&targets)?;
        fs::create_dir(places.data_dir.join("keys"))?;
        fs::write(places.data_dir.join("keys/other.key"), "other")?;
        let error = staging.install().err().ok_or("it was replaced")?;
        assert_eq!(error.outcome(), Outcome::NothingWritten);
        assert_eq!(places.names()?, ["data", "keys"]);
        Ok(())
    }

    #[test]
    fn an_abandoned_installation_removes_what_it_created() -> TestResult {
        let places = Places::create()?;
        let targets = places.targets();
        drop(staged(&targets)?);
        assert_eq!(fs::read_dir(&places.root)?.count(), 0);
        Ok(())
    }
}
