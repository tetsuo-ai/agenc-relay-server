//! The keys of a new relay.

use std::path::Path;

use agenc_relay_auth::OpaqueServer;
use agenc_relay_crypto::{OsEntropy, SealingKey, SigningKey};
use agenc_relay_transport::TlsIdentity;
use zeroize::Zeroizing;

use super::OfflineError;
use super::files::{SECRET_MODE, write_new};

type Key32 = Zeroizing<[u8; 32]>;

/// Every key of a new relay, and the one of its operator.
pub(super) struct NewKeys {
    pub(super) storage_master: Key32,
    pub(super) rollback_guard: Key32,
    pub(super) login_index: Key32,
    /// The TLS key for clients that connect directly.
    pub(super) client_tls: Option<Key32>,
    /// The TLS key for clients that connect through Tor.
    pub(super) onion_tls: Option<Key32>,
    pub(super) federation_tls: Key32,
    pub(super) federation_signing: SigningKey,
    pub(super) backup_signing: SigningKey,
    pub(super) audit_signing: SigningKey,
    pub(super) operator_signing: SigningKey,
    /// Only a coordinator has them.
    pub(super) accounts: Option<AccountKeys>,
}

/// The keys for creating accounts and for logging in.
pub(super) struct AccountKeys {
    pub(super) service: SealingKey,
    invitation: Key32,
    opaque_fake_credential: Key32,
    opaque_server: OpaqueServer,
}

/// Which keys a relay needs beyond those that every relay has.
#[derive(Clone, Copy)]
pub(super) struct KeyChoice {
    pub(super) client_tls: bool,
    pub(super) onion_tls: bool,
    pub(super) accounts: bool,
}

impl NewKeys {
    pub(super) fn generate(choice: KeyChoice) -> Result<Self, OfflineError> {
        Ok(Self {
            storage_master: random_key()?,
            rollback_guard: random_key()?,
            login_index: random_key()?,
            client_tls: choice.client_tls.then(random_key).transpose()?,
            onion_tls: choice.onion_tls.then(random_key).transpose()?,
            federation_tls: random_key()?,
            federation_signing: signing_key()?,
            backup_signing: signing_key()?,
            audit_signing: signing_key()?,
            operator_signing: signing_key()?,
            accounts: choice.accounts.then(AccountKeys::generate).transpose()?,
        })
    }

    /// Writes the keys of the relay into the files that its configuration names. The key of the
    /// operator is not among them.
    pub(super) fn write(&self, directory: &Path) -> Result<(), OfflineError> {
        let write = |name: &str, bytes: &[u8]| write_new(&directory.join(name), bytes, SECRET_MODE);
        write("storage-master.key", self.storage_master.as_slice())?;
        write("rollback-guard.key", self.rollback_guard.as_slice())?;
        write("login-index-g1.key", self.login_index.as_slice())?;
        if let Some(key) = &self.client_tls {
            write("client-tls.key", key.as_slice())?;
        }
        if let Some(key) = &self.onion_tls {
            write("onion-tls.key", key.as_slice())?;
        }
        write("federation-tls.key", self.federation_tls.as_slice())?;
        for (name, key) in [
            ("federation-signing.key", &self.federation_signing),
            ("backup-signing.key", &self.backup_signing),
            ("audit-signing.key", &self.audit_signing),
        ] {
            write(name, key.expose_seed().as_slice())?;
        }
        let Some(accounts) = &self.accounts else {
            return Ok(());
        };
        write("account-service.key", accounts.service.expose())?;
        write("invitation.key", accounts.invitation.as_slice())?;
        write(
            "opaque-fake-credential.key",
            accounts.opaque_fake_credential.as_slice(),
        )?;
        write(
            "opaque-server-setup.key",
            accounts.opaque_server.expose().as_slice(),
        )
    }
}

impl AccountKeys {
    fn generate() -> Result<Self, OfflineError> {
        Ok(Self {
            service: SealingKey::generate().map_err(|_| OfflineError::no_entropy())?,
            invitation: random_key()?,
            opaque_fake_credential: random_key()?,
            opaque_server: OpaqueServer::generate().map_err(|_| OfflineError::no_entropy())?,
        })
    }
}

/// The pin by which others recognise the TLS key that the relay makes from this seed.
pub(super) fn tls_pin(seed: &[u8; 32]) -> Result<[u8; 32], OfflineError> {
    TlsIdentity::self_signed(seed)
        .map(|identity| *identity.key_sha256())
        .map_err(|error| OfflineError::refused(format!("cannot make a TLS key: {error}")))
}

fn random_key() -> Result<Key32, OfflineError> {
    let mut key = Zeroizing::new([0_u8; 32]);
    OsEntropy::fill(key.as_mut_slice()).map_err(|_| OfflineError::no_entropy())?;
    Ok(key)
}

fn signing_key() -> Result<SigningKey, OfflineError> {
    SigningKey::generate().map_err(|_| OfflineError::no_entropy())
}
