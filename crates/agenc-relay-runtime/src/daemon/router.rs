//! The router of this node: registration, accounts, commands and the part in the federation.

use agenc_relay_auth::{
    CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES, derive_channel_key_verifier,
};
use agenc_relay_config::{Config, LimitKey, NodeRole, SecretSet};
use agenc_relay_crypto::{CryptoError, OsEntropy};
use agenc_relay_types::EntropySource as _;
use zeroize::Zeroizing;

use super::DaemonError;
use super::links::FederationSetup;
use super::prepare::{account_policy, opaque_server};
use crate::StateCoreSeed;
use crate::accounts::AccountServiceConfig;
use crate::bridge::crypto::{ChannelKeyVerifier, ChannelKeyVerifierRecord};
use crate::channels::RegisteredCommandExecutor;
use crate::federation::coordinator::{CoordinatorConfig, FederationCoordinator};
use crate::federation::edge::{EdgeConfig, EdgeFederation};
use crate::registration::{RegistrationConfig, RegistrationRouter};
use crate::runtime_config::RuntimeConfigSnapshot;
use crate::state_core::reconstruct::AccountServiceReconstruction;
use crate::sync::Arc;

/// Builds the router from the configuration and the state that the storage holds.
pub(super) fn router(
    config: &Config,
    secrets: &SecretSet,
    runtime_config: &RuntimeConfigSnapshot,
    federation: Option<&FederationSetup>,
    seed: &StateCoreSeed,
    stored: &mut AccountServiceReconstruction,
) -> Result<RegistrationRouter, DaemonError> {
    let accounts = match config.network.role {
        NodeRole::Coordinator => Some(account_service(config, secrets, seed, stored)?),
        NodeRole::Edge => None,
    };
    let (verifier, dummy) = channel_key_verifier()?;
    let router = RegistrationRouter::new(
        RegistrationConfig {
            network_id: config.network.network_id,
            server_id: config.server.server_id,
            server_prefix: config.server.name.as_str().to_owned(),
            display_name: runtime_config.display_name(),
            policy: account_policy(config),
            access_token: secrets.access_token().map(|token| Zeroizing::new(*token)),
            has_history: config.privacy.history_enabled,
        },
        accounts,
        RegisteredCommandExecutor::new(verifier, dummy),
    )?;
    match federation {
        None => Ok(router),
        Some(setup) => match config.network.role {
            NodeRole::Coordinator => Ok(router.with_federation(coordinator(config, setup)?)),
            NodeRole::Edge => Ok(router.with_edge(edge(config, setup)?)),
        },
    }
}

fn account_service(
    config: &Config,
    secrets: &SecretSet,
    seed: &StateCoreSeed,
    stored: &mut AccountServiceReconstruction,
) -> Result<AccountServiceConfig, DaemonError> {
    let missing = DaemonError::MissingKey;
    let opaque = opaque_server(config, secrets)?;
    Ok(AccountServiceConfig {
        recovery_epoch: seed.storage().recovery_epoch(),
        sealing_key: secrets
            .account_service()
            .ok_or(missing("accounts.account_service_private_key_file"))?,
        opaque,
        fake_credential_key: secrets
            .opaque_fake_credential()
            .ok_or(missing("accounts.opaque_fake_credential_key_file"))?,
        invitation_key: secrets.invitation(),
        login_index_key: secrets.login_index(),
        previous_login_index_key: secrets.login_index_previous(),
        stored: stored.hand_over(),
    })
}

/// Derives with the parameters of the authentication crate.
struct Argon2ChannelKeys;

impl ChannelKeyVerifier for Argon2ChannelKeys {
    fn derive(
        &self,
        secret: &[u8],
        salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        derive_channel_key_verifier(secret, salt).map_err(|_| CryptoError::AuthenticationFailed)
    }
}

/// The verifier of channel keys with a record that fits no key: a join of a channel without a key
/// takes the same work.
fn channel_key_verifier()
-> Result<(Arc<dyn ChannelKeyVerifier>, ChannelKeyVerifierRecord), DaemonError> {
    let verifier: Arc<dyn ChannelKeyVerifier> = Arc::new(Argon2ChannelKeys);
    let salt = random()?;
    let secret = Zeroizing::new(random::<32>()?);
    let hash = verifier.derive(secret.as_ref(), &salt)?;
    Ok((verifier, ChannelKeyVerifierRecord::new(salt, hash)))
}

fn random<const N: usize>() -> Result<[u8; N], DaemonError> {
    let mut bytes = [0; N];
    OsEntropy
        .fill_exact(&mut bytes)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    Ok(bytes)
}

fn coordinator(
    config: &Config,
    setup: &FederationSetup,
) -> Result<FederationCoordinator, DaemonError> {
    let (verifier, dummy) = channel_key_verifier()?;
    Ok(FederationCoordinator::new(
        coordinator_config(config, setup)?,
        &setup.peers,
        verifier,
        dummy,
    ))
}

pub(super) fn coordinator_config(
    config: &Config,
    setup: &FederationSetup,
) -> Result<CoordinatorConfig, DaemonError> {
    let limits = &config.limits.values;
    Ok(CoordinatorConfig {
        network_id: config.network.network_id,
        server_id: config.server.server_id,
        server_name: config.server.name.as_str().to_owned(),
        recovery_epoch: setup.local.recovery_epoch(),
        query_cursor_key: random()?,
        process_nonce: random()?,
        outbox_bytes_per_edge: limits.get(LimitKey::BaseOutboxBytesPerEdge),
        outbox_objects_per_edge: limits.get(LimitKey::BaseOutboxObjectsPerEdge),
    })
}

fn edge(config: &Config, setup: &FederationSetup) -> Result<EdgeFederation, DaemonError> {
    let coordinator = setup.peers.first().ok_or(DaemonError::NoCoordinator)?;
    Ok(EdgeFederation::new(EdgeConfig {
        network_id: config.network.network_id,
        server_id: config.server.server_id,
        server_name: config.server.name.as_str().to_owned(),
        incarnation: setup.local.incarnation(),
        coordinator: coordinator.clone(),
    })
    .with_readiness(Arc::clone(&setup.readiness)))
}
