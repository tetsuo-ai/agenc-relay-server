//! `arcd identity`: what others have to know to recognise this relay.

use agenc_relay_runtime::offline::{describe_key_file, describe_relay};

use crate::failure::{Failure, print};
use crate::options::{Command, Options, SERVICE_USER, Spec};

const CONFIG: &str = "--config";
const KEY_FILE: &str = "--key-file";

pub(crate) const COMMAND: Command = Command {
    name: "identity",
    summary: "print the IDs, pins and fingerprints that other relays and operators need",
    usage: "\
usage: arcd identity --config <file> [--service-user <account>]
       arcd identity --key-file <file> [--service-user <account>]
  --config <file>           the configuration file
  --service-user <account>  the account of the relay, if root runs the command
  --key-file <file>         a single key: prints what others have to know of it, for a key of 32
                            bytes its pin as a TLS key and its public key as the key of the
                            account service, for a signing key of 64 bytes its fingerprint and
                            its public key",
    options: &[
        Spec::Value(CONFIG),
        Spec::Value(SERVICE_USER),
        Spec::Value(KEY_FILE),
    ],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    options.trust_service_user()?;
    if let Some(key_file) = options.path(KEY_FILE)? {
        if options.has(CONFIG) {
            return Err(options.refuse(KEY_FILE, "does not go together with --config"));
        }
        return print(&describe_key_file(&key_file)?);
    }
    let relay = describe_relay(&options.required_path(CONFIG)?)?;
    print(&relay.to_string())
}
