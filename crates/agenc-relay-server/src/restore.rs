//! `arcd storage restore`: a new database from a backup.

use agenc_relay_runtime::offline::{RestoreRequest, refuse_root, restore_backup};
use agenc_relay_storage::RestoreCommandReceipt;

use crate::failure::{Failure, print_done};
use crate::options::{Command, Options, Spec};

const CONFIG: &str = "--config";
const BACKUP: &str = "--backup";
const SOURCE_MASTER_KEY: &str = "--source-master-key-file";
const SOURCE_GUARD_KEY: &str = "--source-rollback-guard-key-file";
const OUTPUT: &str = "--output-state-directory";
const TARGET_GUARD_KEY: &str = "--target-rollback-guard-key-file";
const TARGET_MASTER_KEY: &str = "--target-master-key-file";
const RESUME: &str = "--resume";

pub(crate) const COMMAND: Command = Command {
    name: "storage restore",
    summary: "make a new database from a backup",
    usage: "\
usage: arcd storage restore --config <file> --backup <file>
         --source-master-key-file <file> --source-rollback-guard-key-file <file>
         --output-state-directory <new directory> --target-rollback-guard-key-file <file>
         [--target-master-key-file <file>] [--resume]
  --config <file>                          the configuration of the relay
  --backup <file>                          the backup
  --source-master-key-file <file>          storage.master_key_file when the backup was made
  --source-rollback-guard-key-file <file>  storage.rollback_guard_key_file at that time
  --output-state-directory <directory>     for the new database; it must not exist yet
  --target-rollback-guard-key-file <file>  a new key of 32 random bytes for the new database
  --target-master-key-file <file>          a new master key too [the old one stays in use]
  --resume                                 go on with a restore that was interrupted",
    options: &[
        Spec::Value(CONFIG),
        Spec::Value(BACKUP),
        Spec::Value(SOURCE_MASTER_KEY),
        Spec::Value(SOURCE_GUARD_KEY),
        Spec::Value(OUTPUT),
        Spec::Value(TARGET_GUARD_KEY),
        Spec::Value(TARGET_MASTER_KEY),
        Spec::Flag(RESUME),
    ],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    let request = read_request(&options)?;
    refuse_root()?;
    let receipt = restore_backup(&request)?;
    print_done(&next_steps(&request, &receipt))
}

fn read_request(options: &Options) -> Result<RestoreRequest, Failure> {
    Ok(RestoreRequest {
        config_file: options.required_path(CONFIG)?,
        backup: options.required_path(BACKUP)?,
        source_master_key_file: options.required_path(SOURCE_MASTER_KEY)?,
        source_guard_key_file: options.required_path(SOURCE_GUARD_KEY)?,
        output_state_dir: options.required_path(OUTPUT)?,
        target_guard_key_file: options.required_path(TARGET_GUARD_KEY)?,
        target_master_key_file: options.path(TARGET_MASTER_KEY)?,
        resume: options.has(RESUME),
    })
}

/// What was restored, and what the operator has to change before the relay uses it.
fn next_steps(request: &RestoreRequest, receipt: &RestoreCommandReceipt) -> String {
    let mut text = format!(
        "The backup is restored. What to do next:\n\
         1. Let [storage] in {config} have these values:\n\
         \x20    state_dir = \"{state}\"\n\
         \x20    rollback_guard_key_file = \"{guard}\"\n",
        config = request.config_file.display(),
        state = receipt.output_state_directory.display(),
        guard = request.target_guard_key_file.display(),
    );
    if let Some(master) = &request.target_master_key_file {
        text.push_str(&format!(
            "     master_key_file = \"{}\"\n",
            master.display()
        ));
    }
    text.push_str("2. Check the relay with arcd check-config and start it.\n");
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::*;

    const COMPLETE: [&str; 15] = [
        CONFIG,
        "/config.toml",
        BACKUP,
        "/backup.bin",
        SOURCE_MASTER_KEY,
        "/source-master.key",
        SOURCE_GUARD_KEY,
        "/source-guard.key",
        OUTPUT,
        "/restored",
        TARGET_GUARD_KEY,
        "/target-guard.key",
        TARGET_MASTER_KEY,
        "/target-master.key",
        RESUME,
    ];

    fn read(arguments: &[&str]) -> Result<RestoreRequest, String> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        Options::parse(&COMMAND, &arguments)
            .and_then(|options| read_request(&options))
            .map_err(|failure| failure.message)
    }

    #[test]
    fn every_option_reaches_the_restore() -> Result<(), String> {
        let request = read(&COMPLETE)?;
        assert_eq!(request.config_file, Path::new("/config.toml"));
        assert_eq!(request.backup, Path::new("/backup.bin"));
        assert_eq!(
            request.source_master_key_file,
            Path::new("/source-master.key")
        );
        assert_eq!(
            request.source_guard_key_file,
            Path::new("/source-guard.key")
        );
        assert_eq!(request.output_state_dir, Path::new("/restored"));
        assert_eq!(
            request.target_guard_key_file,
            Path::new("/target-guard.key")
        );
        assert_eq!(
            request.target_master_key_file.as_deref(),
            Some(Path::new("/target-master.key"))
        );
        assert!(request.resume);
        Ok(())
    }

    #[test]
    fn a_missing_option_is_named() {
        for option in [
            CONFIG,
            BACKUP,
            SOURCE_MASTER_KEY,
            SOURCE_GUARD_KEY,
            OUTPUT,
            TARGET_GUARD_KEY,
        ] {
            let mut arguments = COMPLETE.to_vec();
            let at = arguments.iter().position(|word| *word == option).unwrap();
            arguments.drain(at..at + 2);
            let expected = format!("{option} is missing\n{}", COMMAND.usage);
            assert_eq!(read(&arguments).err(), Some(expected));
        }
    }
}
