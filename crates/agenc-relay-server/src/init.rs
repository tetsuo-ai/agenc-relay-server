//! `arcd init`: makes a new relay and says what is left to do.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use agenc_relay_config::{DisplayLabel, DnsName, InitProfile};
use agenc_relay_runtime::offline::{InitRequest, InitRole, PublicEndpoint, initialize_node};
use agenc_relay_types::{ServerId, ServerName};

use crate::failure::{Failure, print_done};
use crate::options::{Command, Options, Spec};

const CONFIG: &str = "--config";
const PROFILE: &str = "--profile";
const LISTEN: &str = "--listen";
const SERVER_NAME: &str = "--server-name";
const DNS_NAME: &str = "--dns-name";
const DISPLAY_NAME: &str = "--display-name";
const DATA_DIR: &str = "--data-dir";
const RUNTIME_DIR: &str = "--runtime-dir";
const OPERATOR_KEY: &str = "--operator-signing-key-file";
const COORDINATOR_DESCRIPTOR: &str = "--coordinator-descriptor";
const COORDINATOR_ID: &str = "--coordinator-server-id";

pub(crate) const COMMAND: Command = Command {
    name: "init",
    summary: "make a new relay: its keys, its database and its configuration",
    usage: "\
usage: arcd init --config <file> --profile <public|onion|dual> [options]
  --config <file>                     the configuration file to write
  --profile <public|onion|dual>       clients connect directly, through Tor, or both ways
  --listen <address:port>             public and dual: the address of this machine for clients
  --server-name <name>                name of the relay, a DNS name or an IPv4 address
                                      [the address of --listen; with onion chat.local]
  --dns-name <name>                   public and dual: what clients connect to, a DNS name or an
                                      IPv4 address [the name of the relay]
  --display-name <name>               name of the network [AgenC]
  --data-dir <directory>              for keys, database and backups [/var/lib/arcd]
  --runtime-dir <directory>           for sockets [/run/arcd]
  --operator-signing-key-file <file>  the key of the operator to write
                                      [/var/lib/arcd-operator/operator-signing.key]
To join the network of another relay, its coordinator, give both of these:
  --coordinator-descriptor <file>     what arcd print-onboarding prints there
  --coordinator-server-id <id>        the server-id that arcd identity prints there",
    options: &[
        Spec::Value(CONFIG),
        Spec::Value(PROFILE),
        Spec::Value(LISTEN),
        Spec::Value(SERVER_NAME),
        Spec::Value(DNS_NAME),
        Spec::Value(DISPLAY_NAME),
        Spec::Value(DATA_DIR),
        Spec::Value(RUNTIME_DIR),
        Spec::Value(OPERATOR_KEY),
        Spec::Value(COORDINATOR_DESCRIPTOR),
        Spec::Value(COORDINATOR_ID),
    ],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    let request = read_request(&options)?;
    initialize_node(&request)?;
    print_done(&next_steps(&request, rustix::process::geteuid().is_root()))
}

fn read_request(options: &Options) -> Result<InitRequest, Failure> {
    let config_file = options.required_path(CONFIG)?;
    let profile = options
        .parsed(PROFILE, "give public, onion or dual", InitProfile::parse)?
        .ok_or_else(|| options.missing(PROFILE))?;
    let listen = read_listen_address(options, profile)?;
    let expected = "give a DNS name with a dot in lower case and at most 127 characters, or an \
                    IPv4 address";
    let server_name = match read_name(options, SERVER_NAME, expected, ServerName::parse)? {
        Some(name) => name,
        None => default_name(options, listen)?,
    };
    let expected = "give a DNS name with a dot in lower case, or an IPv4 address";
    let dns_name = read_name(options, DNS_NAME, expected, DnsName::parse)?;
    if dns_name.is_some() && listen.is_none() {
        return Err(options.refuse(DNS_NAME, "the profile onion has no use for it"));
    }
    let path = |option, default: &str| -> Result<PathBuf, Failure> {
        Ok(options.path(option)?.unwrap_or_else(|| default.into()))
    };
    Ok(InitRequest {
        config_file,
        data_dir: path(DATA_DIR, "/var/lib/arcd")?,
        runtime_dir: path(RUNTIME_DIR, "/run/arcd")?,
        operator_key_file: path(OPERATOR_KEY, "/var/lib/arcd-operator/operator-signing.key")?,
        role: read_role(options)?,
        display_name: read_display_name(options)?,
        public: listen.map(|listen| PublicEndpoint {
            dns_name: dns_name.unwrap_or_else(|| DnsName::from(&server_name)),
            listen,
        }),
        onion: profile.has_onion(),
        server_name,
    })
}

fn read_display_name(options: &Options) -> Result<DisplayLabel, Failure> {
    let name = options.text(DISPLAY_NAME)?.unwrap_or("AgenC");
    DisplayLabel::parse(name).map_err(|_| {
        let expected = "give 1 to 32 letters, digits, dots, hyphens and underscores";
        options.refuse(DISPLAY_NAME, expected)
    })
}

/// The address at which the relay listens for clients that connect directly.
fn read_listen_address(
    options: &Options,
    profile: InitProfile,
) -> Result<Option<SocketAddr>, Failure> {
    let expected = "give one address of this machine and a port, such as 192.0.2.7:6697";
    let listen = options.parsed(LISTEN, expected, |text| text.parse::<SocketAddr>())?;
    match listen {
        None if profile.has_public() => Err(options.missing(LISTEN)),
        Some(_) if !profile.has_public() => {
            Err(options.refuse(LISTEN, "the profile onion has no use for it"))
        }
        Some(listen) if !is_one_address(listen) => Err(options.refuse(LISTEN, expected)),
        listen => Ok(listen),
    }
}

/// The configuration names every address on its own, so that the relay never listens at one that
/// its operator did not think of.
fn is_one_address(listen: SocketAddr) -> bool {
    let address = listen.ip();
    listen.port() != 0
        && !address.is_unspecified()
        && !address.is_multicast()
        && address != IpAddr::V4(Ipv4Addr::BROADCAST)
}

fn read_name<T, E>(
    options: &Options,
    option: &'static str,
    expected: &str,
    parse: fn(&str) -> Result<T, E>,
) -> Result<Option<T>, Failure> {
    options.parsed(option, expected, |text| {
        let last = text.rsplit('.').next().unwrap_or_default();
        // No top-level domain is a number, so this was meant to be an address.
        let is_address = last.bytes().all(|byte| byte.is_ascii_digit());
        if is_address && text.parse::<Ipv4Addr>().is_err() {
            return Err(());
        }
        parse(text).map_err(|_| ())
    })
}

/// Without a domain, clients find the relay at its address.
fn default_name(options: &Options, listen: Option<SocketAddr>) -> Result<ServerName, Failure> {
    let name = match listen {
        None => "chat.local".to_owned(),
        Some(SocketAddr::V4(listen)) => listen.ip().to_string(),
        Some(SocketAddr::V6(_)) => {
            return Err(options.refuse(
                SERVER_NAME,
                "is missing; an IPv6 address cannot be the name of a relay",
            ));
        }
    };
    ServerName::parse(&name).map_err(|_| options.missing(SERVER_NAME))
}

fn read_role(options: &Options) -> Result<InitRole, Failure> {
    let descriptor = options.path(COORDINATOR_DESCRIPTOR)?;
    let server_id = options.parsed(
        COORDINATOR_ID,
        "this is not a server ID; arcd identity prints it on the coordinator",
        ServerId::parse,
    )?;
    match (descriptor, server_id) {
        (None, None) => Ok(InitRole::Coordinator),
        (Some(coordinator_descriptor), Some(coordinator_server_id)) => Ok(InitRole::Edge {
            coordinator_descriptor,
            coordinator_server_id,
        }),
        (Some(_), None) => Err(options.missing(COORDINATOR_ID)),
        (None, Some(_)) => Err(options.missing(COORDINATOR_DESCRIPTOR)),
    }
}

/// What the operator has to do before people can use the new relay, in this order.
fn next_steps(request: &InitRequest, by_root: bool) -> String {
    let config = request.config_file.display();
    let service_user = if by_root { " --service-user arcd" } else { "" };
    let mut steps = Vec::new();
    if request.onion {
        steps.push(format!(
            "Let Tor forward an onion service to the relay. Allow it to connect to the socket, as \
             deploy/README.md\n\
             \x20  describes, put this into the torrc, and restart Tor:\n\
             \x20    HiddenServiceDir /var/lib/tor/arcd\n\
             \x20    HiddenServiceVersion 3\n\
             \x20    HiddenServicePort 6697 unix:{runtime}/onion.sock\n\
             \x20  The address is then in /var/lib/tor/arcd/hostname. Put it into the three onion \
             lines in\n\
             \x20  [network] of {config} and remove their comment signs.",
            runtime = request.runtime_dir.display(),
        ));
    }
    if matches!(request.role, InitRole::Edge { .. }) {
        steps.push(format!(
            "Stop the coordinator. In its configuration set enabled = true in [federation], fill \
             in the\n\
             \x20  listener with purpose = \"federation\", and add the [[federation.peer]] table \
             that\n\
             \x20  arcd identity --config {config}{service_user} prints."
        ));
        steps.push(format!(
            "Before you start the coordinator again, run arcd identity there. Add the table that \
             it prints\n\
             \x20  to {config} and set enabled = true in [federation]."
        ));
    }
    steps.push(format!(
        "Check the relay: arcd check-config --config {config}{service_user}"
    ));
    steps.push(if by_root {
        "Start it: systemctl enable --now arcd".to_owned()
    } else {
        format!("Start it: arcd serve --config {config}")
    });
    steps.push(match request.role {
        InitRole::Coordinator => format!(
            "Invite people: arcd account-invite create --config {config}{service_user}\n\
             \x20  prints a text with which one person can create an account."
        ),
        InitRole::Edge { .. } => {
            format!("Give your users the text that arcd print-onboarding --config {config} prints.")
        }
    });
    steps.push(format!(
        "Administer the running relay: arcd admin --config {config} \\\n\
         \x20    --key-file {} INFO",
        request.operator_key_file.display()
    ));
    let mut text = "The relay is installed. What to do next:\n".to_owned();
    for (number, step) in (1..).zip(steps) {
        text.push_str(&format!("{number}. {step}\n"));
    }
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::*;

    const ID: &str = "AgICAgICAgICAgICAgICAg";

    fn read(more: &[&str]) -> Result<InitRequest, String> {
        let mut arguments = vec!["--config", "/etc/arcd/config.toml"];
        arguments.extend(more);
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        Options::parse(&COMMAND, &arguments)
            .and_then(|options| read_request(&options))
            .map_err(|failure| failure.message)
    }

    #[test]
    fn a_relay_without_a_domain_is_known_by_its_address() -> Result<(), String> {
        let request = read(&["--profile", "public", "--listen", "192.0.2.7:6697"])?;
        let public = request.public.ok_or("no public endpoint")?;
        assert_eq!(request.server_name.as_str(), "192.0.2.7");
        assert_eq!(public.dns_name.as_str(), "192.0.2.7");
        assert_eq!(public.listen.to_string(), "192.0.2.7:6697");
        assert!(!request.onion);
        assert!(matches!(request.role, InitRole::Coordinator));
        Ok(())
    }

    #[test]
    fn a_domain_names_the_relay_and_what_clients_connect_to() -> Result<(), String> {
        let listen = ["--profile", "dual", "--listen", "[2001:db8::7]:6697"];
        let mut arguments = listen.to_vec();
        arguments.extend(["--server-name", "hub.example"]);
        let request = read(&arguments)?;
        assert!(request.onion);
        let dns_name = |request: InitRequest| request.public.map(|public| public.dns_name);
        assert_eq!(dns_name(request), DnsName::parse("hub.example").ok());
        arguments.extend(["--dns-name", "chat.example"]);
        assert_eq!(
            dns_name(read(&arguments)?),
            DnsName::parse("chat.example").ok()
        );
        // An IPv6 address does not fit where a name has to be.
        let refused = read(&listen).err().unwrap_or_default();
        assert!(
            refused.starts_with("--server-name: is missing"),
            "{refused}"
        );
        Ok(())
    }

    #[test]
    fn the_name_of_a_relay_is_shorter_than_that_of_its_host() -> Result<(), String> {
        let name = format!("{}.{}.example", "a".repeat(60), "b".repeat(59));
        let arguments = ["--profile", "public", "--listen", "192.0.2.7:6697"];
        let with = |option| read(&[&arguments[..], &[option, &name]].concat());
        assert_eq!(name.len(), 128);
        let host = with("--dns-name")?.public.map(|public| public.dns_name);
        assert_eq!(host, DnsName::parse(&name).ok());
        let refused = with("--server-name").err().unwrap_or_default();
        assert!(refused.contains("at most 127 characters"), "{refused}");
        for option in ["--dns-name", "--server-name"] {
            let refused = read(&[&arguments[..], &[option, "192.0.2.256"]].concat());
            let refused = refused.err().unwrap_or_default();
            assert!(refused.contains("or an IPv4 address"), "{refused}");
        }
        Ok(())
    }

    #[test]
    fn the_places_of_the_package_are_the_default() -> Result<(), String> {
        let request = read(&["--profile", "onion"])?;
        assert_eq!(request.data_dir, Path::new("/var/lib/arcd"));
        assert_eq!(request.runtime_dir, Path::new("/run/arcd"));
        assert_eq!(
            request.operator_key_file,
            Path::new("/var/lib/arcd-operator/operator-signing.key")
        );
        assert_eq!(request.server_name.as_str(), "chat.local");
        assert!(request.public.is_none());
        Ok(())
    }

    #[test]
    fn a_wrong_value_names_its_option() {
        let public = ["--profile", "public", "--listen", "192.0.2.7:6697"];
        let with = |more: [&'static str; 2]| [public.as_slice(), &more].concat();
        for (arguments, option) in [
            (vec![], "--profile"),
            (vec!["--profile", "both"], "--profile"),
            (vec!["--profile", "public"], "--listen"),
            (vec!["--profile", "dual"], "--listen"),
            (
                vec!["--profile", "public", "--listen", "chat.example:6697"],
                "--listen",
            ),
            (
                vec!["--profile", "public", "--listen", "192.0.2.7"],
                "--listen",
            ),
            (
                vec!["--profile", "public", "--listen", "192.0.2.7:0"],
                "--listen",
            ),
            (
                vec!["--profile", "public", "--listen", "0.0.0.0:6697"],
                "--listen",
            ),
            (
                vec!["--profile", "public", "--listen", "[::]:6697"],
                "--listen",
            ),
            (
                vec!["--profile", "public", "--listen", "224.0.0.1:6697"],
                "--listen",
            ),
            (
                vec!["--profile", "onion", "--listen", "192.0.2.7:6697"],
                "--listen",
            ),
            (
                vec!["--profile", "onion", "--dns-name", "chat.example"],
                "--dns-name",
            ),
            (with(["--server-name", "localhost"]), "--server-name"),
            (with(["--server-name", "Chat.Example"]), "--server-name"),
            (with(["--server-name", "192.0.2.300"]), "--server-name"),
            (with(["--dns-name", "2001:db8::7"]), "--dns-name"),
            (with(["--display-name", "two words"]), "--display-name"),
            (
                with(["--coordinator-server-id", ID]),
                "--coordinator-descriptor",
            ),
            (
                with(["--coordinator-descriptor", "/x"]),
                "--coordinator-server-id",
            ),
            (
                with(["--coordinator-server-id", "short"]),
                "--coordinator-server-id",
            ),
        ] {
            let message = read(&arguments).err().unwrap_or_default();
            assert!(message.starts_with(option), "{arguments:?}: {message}");
            assert!(message.ends_with(COMMAND.usage), "{arguments:?}: {message}");
        }
    }

    #[test]
    fn the_next_steps_are_those_that_this_relay_needs() -> Result<(), String> {
        let public = ["--profile", "public", "--listen", "192.0.2.7:6697"];
        let text = next_steps(&read(&public)?, false);
        for absent in ["Tor", "federation", "--service-user", "systemctl"] {
            assert!(!text.contains(absent), "{text}");
        }
        let step = |text: &str, words: &str| {
            text.lines()
                .position(|line| line.contains(words))
                .ok_or_else(|| format!("no {words} in {text}"))
        };
        assert!(step(&text, "arcd check-config")? < step(&text, "arcd serve")?);
        assert!(step(&text, "arcd serve")? < step(&text, "arcd account-invite create")?);

        let mut edge = vec!["--profile", "onion"];
        edge.extend(["--coordinator-descriptor", "/connect.txt"]);
        edge.extend(["--coordinator-server-id", ID]);
        let text = next_steps(&read(&edge)?, true);
        assert!(step(&text, "unix:/run/arcd/onion.sock")? < step(&text, "arcd identity")?);
        assert!(step(&text, "arcd identity")? < step(&text, "arcd check-config")?);
        assert!(step(&text, "arcd check-config")? < step(&text, "systemctl")?);
        // Root names the account to which the keys belong.
        for command in ["identity", "check-config"] {
            let call = format!("arcd {command} --config /etc/arcd/config.toml --service-user arcd");
            assert!(text.contains(&call), "{text}");
        }
        assert!(!text.contains("account-invite"), "{text}");
        Ok(())
    }
}
