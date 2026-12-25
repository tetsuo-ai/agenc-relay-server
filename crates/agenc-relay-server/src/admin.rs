//! `arcd admin`: gives a command to a running relay.

mod console;
mod session;

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use agenc_relay_admin::{
    ADMIN_EXPORTER_LABEL, AdminCommand, AdminError, AdminTransport, RelayIdentity,
};
use agenc_relay_config::{
    Config, ListenerBind, ListenerPurpose, SecretLength, ValidationDepth, load_config,
    open_secret_file,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_runtime::offline::describe_report;
use agenc_relay_transport::{ADMIN_ALPN, ClientTlsStream, ServerTrust, TlsIdentity, client_config};
use agenc_relay_types::{NetworkId, ServerId};
use rustls::pki_types::ServerName;
use tokio::net::{TcpStream, UnixStream};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::failure::Failure;
use crate::options::{Command, Options, Spec};
use console::Terminal;
use session::{Session, Stream};

const CONFIG: &str = "--config";
const KEY_FILE: &str = "--key-file";
const CONNECT: &str = "--connect";
const TLS_PIN: &str = "--tls-pin";
const TLS_KEY_FILE: &str = "--tls-key-file";
const NETWORK_ID: &str = "--network-id";
const SERVER_ID: &str = "--server-id";
const YES: &str = "--yes";
const RECORDS: &str = "--records";

/// How long connecting and logging in may take.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const COMMAND: Command = Command {
    name: "admin",
    summary: "give a command to a running relay",
    usage: "\
usage: arcd admin --config <file> --key-file <file> [--yes] [--records] <command>
       arcd admin --connect <host:port> --tls-pin <pin> --tls-key-file <file>
                  --network-id <id> --server-id <id>
                  --key-file <file> [--yes] [--records] <command>
  --config <file>        a relay on this machine: its configuration file
  --connect <host:port>  a relay elsewhere: where it listens for operators
  --tls-pin <pin>        the pin of that listener, as arcd identity prints it there
  --network-id <id>      the network-id that arcd identity prints there
  --server-id <id>       the server-id that arcd identity prints there
  --tls-key-file <file>  the TLS key by which that relay knows the operator
  --key-file <file>      the signing key of the operator
  --yes                  confirm a dangerous command without asking
  --records              print the audit log as signed records, for an archive
commands:
  PING, MOTD, VERSION, TIME, INFO, LINKS
  STATS RUNTIME, STATS STORAGE, STATS FEDERATION, STATS QUEUES, STATS CONVERSATIONS, STATS RATES
  SHOW USER <nickname>, SHOW ACCOUNT <account>, SHOW CHANNEL <channel or '#name'>
  REHASH <reason>
  KILL <user> <reason>
  ACCOUNT SUSPEND <account> <seconds> <reason>, ACCOUNT RESTORE <account> <reason>
  CHANNEL QUARANTINE <channel> <reason>, CHANNEL HISTORY PURGE <channel> <reason>
  CHANNEL CLOSE <'#name'> <reason>
  CONNECT <server> <reason>, SQUIT <server> <reason>
  PEER QUARANTINE <server> <reason>, PEER RESTORE <server> <reason>
  BACKUP CREATE <reason>
  AUDIT EXPORT <first> <last>
  RESTART <reason>, DIE <reason>",
    options: &[
        Spec::Value(CONFIG),
        Spec::Value(KEY_FILE),
        Spec::Value(CONNECT),
        Spec::Value(TLS_PIN),
        Spec::Value(TLS_KEY_FILE),
        Spec::Value(NETWORK_ID),
        Spec::Value(SERVER_ID),
        Spec::Flag(YES),
        Spec::Flag(RECORDS),
    ],
    takes_words: true,
    run,
};

/// The relay to administer.
struct Target {
    relay: RelayIdentity,
    route: Route,
}

/// How to reach it.
enum Route {
    /// Over its socket on this machine, where the kernel names the user.
    Local(PathBuf),
    /// Over TLS, where both ends know each other's key.
    Remote {
        address: String,
        pin: [u8; 32],
        key: Zeroizing<[u8; 32]>,
    },
}

fn run(options: Options) -> Result<(), Failure> {
    let command = read_command(&options)?;
    let target = if options.has(CONNECT) {
        remote_target(&options)?
    } else {
        local_target(&options)?
    };
    let seed: Zeroizing<[u8; 64]> = read_key(&options, KEY_FILE)?;
    let key = SigningKey::from_seed(&seed);
    let mut console = Terminal {
        confirm_all: options.has(YES),
        records: options.has(RECORDS),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::new(format!("cannot start: {error}")))?
        .block_on(async {
            let mut session = within_time(connect(&target, &key)).await?;
            let result = session.run(&command, &mut console).await;
            session.close().await;
            result
        })
}

/// Checks the command before anything is opened.
fn read_command(options: &Options) -> Result<String, Failure> {
    let text = options.words()?;
    if text.is_empty() {
        return Err(options.wrong_usage("a command is missing"));
    }
    if text.split(' ').any(|word| word == YES || word == RECORDS) {
        return Err(options.wrong_usage("options belong before the command"));
    }
    match AdminCommand::parse(&text) {
        Ok(_) => Ok(text),
        Err(AdminError::Command) => {
            Err(options.wrong_usage(&format!("{text}: there is no such command")))
        }
        Err(_) => Err(options.wrong_usage(&format!(
            "{text}: something is missing behind the command, or is not of the right form"
        ))),
    }
}

fn local_target(options: &Options) -> Result<Target, Failure> {
    for option in [TLS_PIN, TLS_KEY_FILE, NETWORK_ID, SERVER_ID] {
        if options.has(option) {
            return Err(options.refuse(option, "goes together with --connect only"));
        }
    }
    let config_file = options.required_path(CONFIG)?;
    let config = load_config(&config_file, ValidationDepth::Document)
        .map_err(|report| Failure::new(describe_report(&config_file, &report)))?;
    let socket = admin_socket(&config).ok_or_else(|| {
        Failure::new(format!(
            "{} has no enabled listener with purpose = \"admin_local\"",
            config_file.display()
        ))
    })?;
    Ok(Target {
        relay: RelayIdentity {
            network_id: config.network.network_id,
            server_id: config.server.server_id,
        },
        route: Route::Local(socket),
    })
}

fn admin_socket(config: &Config) -> Option<PathBuf> {
    config
        .listeners
        .iter()
        .filter(|listener| listener.enabled && listener.purpose == ListenerPurpose::AdminLocal)
        .find_map(|listener| match &listener.bind {
            ListenerBind::Unix(path) => Some(path.clone()),
            ListenerBind::Socket(_) => None,
        })
}

fn remote_target(options: &Options) -> Result<Target, Failure> {
    if options.has(CONFIG) {
        return Err(options.refuse(CONFIG, "does not go together with --connect"));
    }
    let required = |option| move || options.missing(option);
    Ok(Target {
        relay: RelayIdentity {
            network_id: options
                .parsed(NETWORK_ID, "this is not a network ID", NetworkId::parse)?
                .ok_or_else(required(NETWORK_ID))?,
            server_id: options
                .parsed(SERVER_ID, "this is not a server ID", ServerId::parse)?
                .ok_or_else(required(SERVER_ID))?,
        },
        route: Route::Remote {
            address: options.required_text(CONNECT)?.to_owned(),
            pin: options
                .parsed(TLS_PIN, "this is not a pin of 43 characters", |text| {
                    agenc_relay_admin::decode_fixed_base64url(text.as_bytes())
                })?
                .ok_or_else(required(TLS_PIN))?,
            key: read_key(options, TLS_KEY_FILE)?,
        },
    })
}

fn read_key<const LENGTH: usize>(
    options: &Options,
    option: &'static str,
) -> Result<Zeroizing<[u8; LENGTH]>, Failure> {
    let path = options.required_path(option)?;
    let refused = |reason: &str| {
        Failure::new(format!(
            "{option} {}: {reason} (the key has {LENGTH} bytes, and only its owner may read it)",
            path.display()
        ))
    };
    let bytes = open_secret_file(&path, SecretLength::Exact(LENGTH))
        .map_err(|error| refused(&error.to_string()))?;
    <[u8; LENGTH]>::try_from(bytes.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| refused("the length is wrong"))
}

async fn within_time<T>(connect: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    timeout(LOGIN_TIMEOUT, connect).await.unwrap_or_else(|_| {
        Err(Failure::new(format!(
            "the relay did not answer within {} seconds",
            LOGIN_TIMEOUT.as_secs()
        )))
    })
}

/// Connects and logs in.
async fn connect<'a>(
    target: &Target,
    key: &'a SigningKey,
) -> Result<Session<'a, Box<dyn Stream>>, Failure> {
    let (stream, transport): (Box<dyn Stream>, _) = match &target.route {
        Route::Local(socket) => {
            let stream = UnixStream::connect(socket).await.map_err(|error| {
                Failure::new(format!(
                    "cannot connect to {}: {error}; does the relay run?",
                    socket.display()
                ))
            })?;
            (Box::new(stream), AdminTransport::Local)
        }
        Route::Remote { address, pin, key } => {
            let stream = connect_tls(address, *pin, key).await?;
            let mut exporter = [0; 32];
            stream
                .export_keying_material(
                    &mut exporter,
                    ADMIN_EXPORTER_LABEL,
                    &target.relay.to_bytes(),
                )
                .map_err(|error| Failure::new(format!("cannot use the connection: {error}")))?;
            (Box::new(stream), AdminTransport::Tls { exporter })
        }
    };
    Session::log_in(stream, target.relay, transport, key).await
}

async fn connect_tls(
    address: &str,
    pin: [u8; 32],
    key: &[u8; 32],
) -> Result<ClientTlsStream<TcpStream>, Failure> {
    let refused = |error: &dyn std::fmt::Display| {
        Failure::new(format!("cannot connect to {address}: {error}"))
    };
    let identity = TlsIdentity::self_signed(key).map_err(|error| refused(&error))?;
    let tls = client_config(ServerTrust::Key(pin), ADMIN_ALPN, Some(identity))
        .map_err(|error| refused(&error))?;
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| refused(&error))?;
    // The relay is known by its key. The address stands in for the name, which would be sent
    // without encryption.
    let peer = stream.peer_addr().map_err(|error| refused(&error))?;
    ClientTlsStream::handshake(stream, tls, ServerName::from(peer.ip()), ADMIN_ALPN)
        .await
        .map_err(|error| {
            refused(&format!(
                "{error}; is this an admin listener with the key of --tls-pin?"
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    fn options(arguments: &[&str]) -> Result<Options, String> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        Options::parse(&COMMAND, &arguments).map_err(|failure| failure.message)
    }

    #[test]
    fn a_command_is_checked_before_anything_is_opened() -> Result<(), String> {
        for (words, reason) in [
            (&[][..], "a command is missing"),
            (&["REBOOT"], "REBOOT: there is no such command"),
            (&["STATS"], "STATS: something is missing"),
            (&["DIE"], "DIE: something is missing"),
            (&["SHOW", "Alice"], "SHOW Alice: there is no such command"),
            (&["SHOW", "CHANNEL"], "SHOW CHANNEL: something is missing"),
            (&["KILL", "nobody", "spam"], "KILL nobody spam: something"),
            (&["DIE", "maintenance", "--yes"], "options belong before"),
        ] {
            let mut arguments = vec!["--config", "/missing", "--key-file", "/missing"];
            arguments.extend(words);
            let message = run(options(&arguments)?)
                .err()
                .map(|failure| failure.message);
            let message = message.unwrap_or_default();
            assert!(message.starts_with(reason), "{words:?}: {message}");
            assert!(message.ends_with(COMMAND.usage), "{words:?}: {message}");
        }
        Ok(())
    }

    #[test]
    fn a_relay_elsewhere_needs_its_address_its_names_and_both_keys() -> Result<(), String> {
        let id = "AgICAgICAgICAgICAgICAg";
        let long = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let complete = [
            (CONNECT, "192.0.2.7:7001"),
            (NETWORK_ID, long),
            (SERVER_ID, id),
            (TLS_PIN, long),
            (TLS_KEY_FILE, "/missing"),
        ];
        let failure = |pairs: &[(&'static str, &'static str)]| {
            let arguments = pairs.iter().flat_map(|(name, value)| [*name, *value]);
            let options = options(&arguments.collect::<Vec<_>>())?;
            let target = remote_target(&options).err();
            Ok::<_, String>(target.map(|failure| failure.message).unwrap_or_default())
        };
        // Everything is in order up to the file, which does not exist.
        assert!(failure(&complete)?.starts_with("--tls-key-file /missing: "));
        for left_out in [NETWORK_ID, SERVER_ID, TLS_PIN, TLS_KEY_FILE] {
            let rest = complete.map(|(name, value)| (name, value));
            let rest = rest.into_iter().filter(|(name, _)| *name != left_out);
            let message = failure(&rest.collect::<Vec<_>>())?;
            assert!(
                message.starts_with(&format!("{left_out} is missing")),
                "{message}"
            );
        }
        for wrong in [NETWORK_ID, SERVER_ID, TLS_PIN] {
            let pairs =
                complete.map(|(name, value)| (name, if name == wrong { "x" } else { value }));
            let message = failure(&pairs)?;
            assert!(
                message.starts_with(&format!("{wrong}: this is not")),
                "{message}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_relay_is_either_here_or_elsewhere() -> Result<(), String> {
        let both = options(&["--config", "/c", "--connect", "192.0.2.7:7001"])?;
        let message = remote_target(&both).err().map(|failure| failure.message);
        assert!(
            message
                .unwrap_or_default()
                .starts_with("--config: does not go together")
        );
        let pinned = options(&["--config", "/c", "--tls-pin", "x"])?;
        let message = local_target(&pinned).err().map(|failure| failure.message);
        assert!(
            message
                .unwrap_or_default()
                .starts_with("--tls-pin: goes together with --connect")
        );
        Ok(())
    }
}
