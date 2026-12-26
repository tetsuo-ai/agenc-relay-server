//! `arcd check-config`: would the relay start?

use agenc_relay_config::{
    HostReader as _, SystemHostReader, privileged_ports, probe_host_controls,
};
use agenc_relay_runtime::offline::check_relay;

use crate::failure::{Failure, print, warn};
use crate::options::{Command, Options, SERVICE_USER, Spec};

/// A protection by the operating system is missing.
const HOST_CONTROL_MISSING: u8 = 2;

const CONFIG: &str = "--config";

pub(crate) const COMMAND: Command = Command {
    name: "check-config",
    summary: "check the configuration, the keys and the database of a stopped relay",
    usage: "\
usage: arcd check-config --config <file> [--service-user <account>]
  --config <file>           the configuration file
  --service-user <account>  the account of the relay, if root runs the command",
    options: &[Spec::Value(CONFIG), Spec::Value(SERVICE_USER)],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    let config_file = options.required_path(CONFIG)?;
    options.trust_service_user()?;
    let relay = check_relay(&config_file)?;
    if relay.needs_repair {
        print("the database was not closed: the next start repairs it\n")?;
    }
    // Root may open every port, but the relay runs under another account.
    if SystemHostReader.euid() == 0 && options.has(SERVICE_USER) {
        for (setting, port) in privileged_ports(&relay.config, &SystemHostReader) {
            warn(&format!(
                "{setting}: the relay needs the capability CAP_NET_BIND_SERVICE for port {port}; \
                 the packaged service has it"
            ));
        }
    }
    let address_space = relay.config.server.address_space_bytes();
    let controls = probe_host_controls(&SystemHostReader, address_space);
    print(&controls.to_string())?;
    if controls.absent().is_empty() {
        return Ok(());
    }
    Err(Failure::with_code(
        HOST_CONTROL_MISSING,
        "the relay would start, but the operating system does not protect it as listed above",
    ))
}
