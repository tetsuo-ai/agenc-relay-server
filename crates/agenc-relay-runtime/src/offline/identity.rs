//! `arcd identity`: what others need to know about a relay.

use std::fmt;
use std::path::Path;

use agenc_relay_config::{
    Config, ListenerBind, ListenerPurpose, NodeRole, SecretLength, SecretSet, ValidationDepth,
    encode_base64url, open_secret_file,
};
use agenc_relay_crypto::{SealingKey, SigningKey};
use agenc_relay_types::{NetworkId, ServerId, ServerName};

use super::OfflineError;
use super::check::{load, load_secrets};
use super::keys::tls_pin;
use crate::daemon::listener_identity;

/// Who a relay is and which keys it has. Nothing of this is secret.
///
/// The text has one `name=value` line for each value and then, if the relay has the keys for it,
/// its record for the configuration of another relay.
pub struct RelayDescription {
    network_id: NetworkId,
    server_id: ServerId,
    server_name: ServerName,
    role: NodeRole,
    /// Names of listeners, and the pins of the TLS keys that they present.
    listeners: Vec<(String, [u8; 32])>,
    federation: Option<FederationKeys>,
    /// Where the coordinator listens for its edges.
    federation_endpoint: Option<String>,
    backup_signing: [u8; 32],
    audit_signing: [u8; 32],
}

struct FederationKeys {
    signing: [u8; 32],
    tls: [u8; 32],
}

/// Collects the description of the relay with this configuration, which may be running.
pub fn describe_relay(config_file: &Path) -> Result<RelayDescription, OfflineError> {
    let config = load(config_file, ValidationDepth::Document)?;
    let secrets = load_secrets(config_file, &config)?;
    let fingerprint = |key: SigningKey| key.public_key().fingerprint();
    let federation = match (secrets.federation_signing(), secrets.federation_tls()) {
        (Some(signing), Some(tls)) => Some(FederationKeys {
            signing: fingerprint(signing),
            tls: tls_pin(tls)?,
        }),
        _ => None,
    };
    Ok(RelayDescription {
        network_id: config.network.network_id,
        server_id: config.server.server_id,
        server_name: config.server.name.clone(),
        role: config.network.role,
        listeners: listener_pins(config_file, &config, &secrets)?,
        federation,
        federation_endpoint: federation_endpoint(&config),
        backup_signing: fingerprint(secrets.backup_signing()),
        audit_signing: fingerprint(secrets.audit_signing()),
    })
}

/// The pins of all listeners that present a key of their own.
fn listener_pins(
    config_file: &Path,
    config: &Config,
    secrets: &SecretSet,
) -> Result<Vec<(String, [u8; 32])>, OfflineError> {
    config
        .listeners
        .iter()
        .filter(|listener| secrets.listener_tls(&listener.name).is_some())
        .map(|listener| {
            let (identity, _) = listener_identity(secrets, listener)
                .map_err(|error| OfflineError::daemon(config_file, &error))?;
            Ok((listener.name.as_str().to_owned(), *identity.key_sha256()))
        })
        .collect()
}

fn federation_endpoint(config: &Config) -> Option<String> {
    config
        .listeners
        .iter()
        .filter(|listener| listener.enabled && listener.purpose == ListenerPurpose::Federation)
        .find_map(|listener| match &listener.bind {
            ListenerBind::Socket(address) => Some(format!("tcp:{address}")),
            ListenerBind::Unix(_) => None,
        })
}

impl RelayDescription {
    fn write_peer_record(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        keys: &FederationKeys,
    ) -> fmt::Result {
        write!(
            formatter,
            "\n# This relay in the configuration of another one:\n\
             [[federation.peer]]\n\
             server_id = \"{server_id}\"\n\
             server_name = \"{server_name}\"\n\
             role = \"{role}\"\n\
             signing_key_fingerprint = \"{signing}\"\n\
             tls_spki_sha256 = \"{tls}\"\n",
            server_id = self.server_id.to_base64url(),
            server_name = self.server_name.as_str(),
            role = self.role.as_str(),
            signing = encode_base64url(&keys.signing),
            tls = encode_base64url(&keys.tls),
        )?;
        // Edges connect to their coordinator, never the other way round.
        if self.role == NodeRole::Coordinator {
            match &self.federation_endpoint {
                Some(endpoint) => writeln!(formatter, "endpoints = [\"{endpoint}\"]")?,
                None => writeln!(
                    formatter,
                    "# Where this relay listens for edges. It has no enabled listener with\n\
                     # purpose = \"federation\" yet.\n\
                     endpoints = [\"tcp:<address>:<port>\"]"
                )?,
            }
        }
        writeln!(formatter, "enabled = true")
    }
}

impl fmt::Display for RelayDescription {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "network-id={}", self.network_id.to_base64url())?;
        writeln!(formatter, "server-id={}", self.server_id.to_base64url())?;
        writeln!(formatter, "server-name={}", self.server_name.as_str())?;
        writeln!(formatter, "role={}", self.role.as_str())?;
        for (listener, pin) in &self.listeners {
            let pin = encode_base64url(pin);
            writeln!(formatter, "listener.{listener}.tls-pin={pin}")?;
        }
        let mut fingerprints = vec![
            ("backup", self.backup_signing),
            ("audit", self.audit_signing),
        ];
        if let Some(keys) = &self.federation {
            let pin = encode_base64url(&keys.tls);
            writeln!(formatter, "federation.tls-pin={pin}")?;
            fingerprints.insert(0, ("federation", keys.signing));
        }
        for (key, fingerprint) in fingerprints {
            let fingerprint = encode_base64url(&fingerprint);
            writeln!(formatter, "{key}.signing-key-fingerprint={fingerprint}")?;
        }
        match &self.federation {
            Some(keys) => self.write_peer_record(formatter, keys),
            None => Ok(()),
        }
    }
}

/// What others have to know of a single key file. A key of 32 bytes has a pin if it is one for TLS,
/// and a public key if it is one of the account service; nothing in the file says which it is. A
/// signing key of 64 bytes has a fingerprint and, for a trust manifest, a public key.
pub fn describe_key_file(path: &Path) -> Result<String, OfflineError> {
    let refused =
        |reason: &str| OfflineError::refused(format!("--key-file {}: {reason}", path.display()));
    let bytes = open_secret_file(path, SecretLength::AtMost(64))
        .map_err(|error| refused(&error.to_string()))?;
    if let Ok(seed) = <&[u8; 32]>::try_from(bytes.as_slice()) {
        let public_key = SealingKey::from_bytes(*seed)
            .public_key()
            .map_err(|error| refused(&error.to_string()))?;
        return Ok(format!(
            "tls-pin={}\naccount-service-public-key={}\n",
            encode_base64url(&tls_pin(seed)?),
            encode_base64url(public_key.as_bytes()),
        ));
    }
    let seed = <&[u8; 64]>::try_from(bytes.as_slice())
        .map_err(|_| refused("a signing key has 64 bytes, and every other key 32"))?;
    let public_key = SigningKey::from_seed(seed).public_key();
    Ok(format!(
        "signing-key-fingerprint={}\npublic-key={}\n",
        encode_base64url(&public_key.fingerprint()),
        encode_base64url(public_key.as_bytes()),
    ))
}
