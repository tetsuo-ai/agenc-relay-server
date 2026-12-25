//! What a relay hands to its users: its descriptor, and invitations.

use std::path::Path;
use std::time::Duration;

use agenc_relay_auth::AccountCreationInvite;
use agenc_relay_config::{
    Config, NodeRole, RegistrationPolicy, SecretLength, ValidationDepth, open_secret_file,
};
use agenc_relay_crypto::{InvitationKey, OsEntropy};
use agenc_relay_types::{InviteId, UtcSecond, WallClock as _};
use zeroize::Zeroizing;

use super::OfflineError;
use super::check::load;
use crate::clock::SystemWallClock;

/// The longest time for which an invitation may be used.
pub const MAX_INVITATION_LIFETIME: Duration = Duration::from_hours(30 * 24);

/// Writes the descriptor of a relay: everything a client has to know to reach and recognise it.
/// It holds no secret.
pub fn render_onboarding(config_file: &Path) -> Result<String, OfflineError> {
    descriptor(config_file, &load(config_file, ValidationDepth::Document)?)
}

fn descriptor(config_file: &Path, config: &Config) -> Result<String, OfflineError> {
    // Ports and names were checked when the configuration was read. Only an address can be missing.
    config.onboarding_descriptor().render().map_err(|_| {
        OfflineError::refused(format!(
            "{} names no address for clients yet: set onion_address, onion_port and \
             onion_tls_spki_sha256 in [network], or dns_name and dns_port",
            config_file.display()
        ))
    })
}

/// Makes an invitation with which one person can create one account during `lifetime`. The text
/// contains the descriptor of the relay, so the person needs nothing else.
pub fn create_invitation(
    config_file: &Path,
    lifetime: Duration,
) -> Result<Zeroizing<String>, OfflineError> {
    let config = load(config_file, ValidationDepth::Document)?;
    let descriptor = descriptor(config_file, &config)?;
    let key = invitation_key(config_file, &config)?;
    let now = SystemWallClock
        .utc_now()
        .map_err(|_| OfflineError::refused("the clock of this machine is wrong"))?;
    let expires = UtcSecond::from_unix_seconds(now.get().saturating_add(lifetime.as_secs()));
    let id = InviteId::generate(&mut OsEntropy).map_err(|_| OfflineError::no_entropy())?;
    AccountCreationInvite::issue(config.network.network_id, id, now, expires, &key)
        .map(|invitation| invitation.to_text(&descriptor))
        .map_err(|_| {
            OfflineError::refused("--expires-in: an invitation is valid for 1 second to 30 days")
        })
}

fn invitation_key(config_file: &Path, config: &Config) -> Result<InvitationKey, OfflineError> {
    let refused = |reason: &str| {
        OfflineError::refused(format!(
            "cannot invite with {}: {reason}",
            config_file.display()
        ))
    };
    if config.network.role == NodeRole::Edge {
        return Err(refused(
            "this relay is an edge; make invitations on the coordinator, which keeps the accounts",
        ));
    }
    if config.accounts.registration == RegistrationPolicy::Closed {
        return Err(refused(
            "accounts.registration is \"closed\", so nobody could use an invitation",
        ));
    }
    let path = config
        .accounts
        .invitation_key_file
        .as_deref()
        .ok_or_else(|| refused("accounts.invitation_key_file is missing"))?;
    let bytes = open_secret_file(path, SecretLength::Exact(32))
        .map_err(|error| refused(&format!("accounts.invitation_key_file: {error}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map(InvitationKey::from_bytes)
        .map_err(|_| refused("accounts.invitation_key_file: a key has 32 bytes"))
}
