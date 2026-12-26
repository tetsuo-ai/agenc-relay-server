//! The rules for secret files, and the secrets that the daemon reads at start.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use agenc_relay_crypto::{
    InvitationKey, LoginIndexKey, OpaqueFakeCredentialKey, RollbackGuardRootKey, SealingKey,
    Sha256Stream, SigningKey, StorageMasterKey,
};
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::error::{ConfigError, ConfigReport, FileFault, IssueSink, SchemaKey, ValidationStage};
use crate::listeners::ListenerName;
use crate::paths::{check_owner, is_unsafe_component, protected_ancestors};

/// The mode of a file with a secret.
pub const SECRET_FILE_MODE: u32 = 0o600;
/// The largest private key that comes with a certificate from an authority.
pub const MAX_TLS_PRIVATE_KEY_BYTES: usize = 16_384;

/// How long a file with a secret is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretLength {
    /// Exactly this many bytes.
    Exact(usize),
    /// At least one and at most this many bytes.
    AtMost(usize),
}

impl SecretLength {
    const fn maximum(self) -> usize {
        match self {
            Self::Exact(bytes) | Self::AtMost(bytes) => bytes,
        }
    }

    fn check(self, actual: usize) -> Result<(), FileFault> {
        match self {
            Self::Exact(bytes) if actual != bytes => Err(FileFault::WrongLength(bytes)),
            Self::AtMost(_) if actual == 0 => Err(FileFault::Empty),
            Self::AtMost(bytes) if actual > bytes => {
                Err(FileFault::TooLong(u64::try_from(bytes).unwrap_or(u64::MAX)))
            }
            Self::Exact(_) | Self::AtMost(_) => Ok(()),
        }
    }
}

/// Reads a file with a secret. Only the relay may be able to use it, and only under this name.
pub fn open_secret_file(
    path: &Path,
    length: SecretLength,
) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    open_secret_file_with_hook(path, length, || {})
}

/// The same as [`open_secret_file`]. With the hook a test changes the file after it was checked and
/// before it is opened.
pub fn open_secret_file_with_hook(
    path: &Path,
    length: SecretLength,
    between_stat_and_open: impl FnOnce(),
) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    if !path.is_absolute() || path.components().any(is_unsafe_component) {
        return Err(ConfigError::InvalidValue);
    }
    protected_ancestors(path)?;
    let before = fs::symlink_metadata(path).map_err(|error| FileFault::from_io(&error))?;
    check_metadata(&before, length)?;
    between_stat_and_open();
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| FileFault::from_io(&error.into()))?;
    let after = fstat(&fd).map_err(|error| FileFault::from_io(&error.into()))?;
    let same = FileType::from_raw_mode(after.st_mode) == FileType::RegularFile
        && Mode::from_raw_mode(after.st_mode) == Mode::from_raw_mode(SECRET_FILE_MODE)
        && after.st_nlink == 1
        && after.st_dev == before.dev()
        && after.st_ino == before.ino()
        && after.st_uid == before.uid()
        && u64::try_from(after.st_size).is_ok_and(|size| size == before.len());
    if !same {
        return Err(FileFault::Changed.into());
    }
    read_once(fs::File::from(fd), length)
}

fn check_metadata(metadata: &fs::Metadata, length: SecretLength) -> Result<(), FileFault> {
    if !metadata.is_file() {
        return Err(FileFault::WrongKind);
    }
    if metadata.nlink() != 1 {
        return Err(FileFault::SecondName);
    }
    check_owner(metadata.uid(), true)?;
    if metadata.permissions().mode() & 0o7777 != SECRET_FILE_MODE {
        return Err(FileFault::WrongMode(SECRET_FILE_MODE));
    }
    length.check(usize::try_from(metadata.len()).unwrap_or(usize::MAX))
}

fn read_once(file: impl Read, length: SecretLength) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    // One byte more shows that the file is too long.
    let limit = length.maximum().saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(limit)
        .map_err(|_| FileFault::Failed(Errno::NOMEM.raw_os_error()))?;
    file.take(u64::try_from(limit).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|error| FileFault::from_io(&error))?;
    length.check(bytes.len())?;
    Ok(bytes)
}

/// The TLS private key of a listener.
pub enum TlsPrivateKey {
    /// The seed of a key for which the relay makes the certificate itself.
    Seed(Zeroizing<[u8; 32]>),
    /// The PEM or DER document that belongs to the certificate from an authority.
    Document(Zeroizing<Vec<u8>>),
}

/// The secrets of this node.
///
/// They are kept as bytes, and every call makes a new typed key: whoever needs a key owns it.
pub struct SecretSet {
    storage_master: Zeroizing<[u8; 32]>,
    rollback_guard_root: Zeroizing<[u8; 32]>,
    login_index: Zeroizing<[u8; 32]>,
    login_index_previous: Option<Zeroizing<[u8; 32]>>,
    backup_signing: Zeroizing<[u8; 64]>,
    audit_signing: Zeroizing<[u8; 64]>,
    federation_signing: Option<Zeroizing<[u8; 64]>>,
    federation_tls: Option<Zeroizing<[u8; 32]>>,
    access_token: Option<Zeroizing<[u8; 32]>>,
    account_service: Option<Zeroizing<[u8; 32]>>,
    invitation: Option<Zeroizing<[u8; 32]>>,
    opaque_server_setup: Option<Zeroizing<[u8; 128]>>,
    opaque_fake_credential: Option<Zeroizing<[u8; 32]>>,
    listener_tls: Vec<(ListenerName, TlsPrivateKey)>,
}

impl SecretSet {
    /// Opens every configured secret file, except those of disabled listeners.
    ///
    /// The report names every file that is missing or wrong. No two files may hold the same
    /// secret, except those of client listeners, and the private key of the account service has to
    /// belong to its public key.
    pub fn load(config: &Config) -> Result<Self, ConfigReport> {
        let mut sink = IssueSink::default();
        match Loader::new(&mut sink).secrets(config) {
            Some(set) if sink.is_empty() => Ok(set),
            _ => Err(sink.into_report()),
        }
    }

    /// Loads the configured secrets and the key that a rotation of the login index introduces. The
    /// configured keys still open the storage. The new one is checked like all others.
    pub fn load_for_login_index_start(
        config: &Config,
        new_key_file: &Path,
    ) -> Result<(Self, LoginIndexKey), ConfigReport> {
        let mut sink = IssueSink::default();
        let mut loader = Loader::new(&mut sink);
        let set = loader.secrets(config);
        // The configuration does not name this file, only the option of the command does.
        let new_key = loader.key(SchemaKey::new("--new-key-file", ""), new_key_file);
        match (set, new_key) {
            (Some(set), Some(key)) if sink.is_empty() => Ok((set, LoginIndexKey::from_bytes(*key))),
            _ => Err(sink.into_report()),
        }
    }

    /// The key that encrypts the storage.
    #[must_use]
    pub fn storage_master(&self) -> StorageMasterKey {
        StorageMasterKey::from_bytes(*self.storage_master)
    }

    /// The key that protects the storage against an older copy of itself.
    #[must_use]
    pub fn rollback_guard_root(&self) -> RollbackGuardRootKey {
        RollbackGuardRootKey::from_bytes(*self.rollback_guard_root)
    }

    /// The key under which logins are stored.
    #[must_use]
    pub fn login_index(&self) -> LoginIndexKey {
        LoginIndexKey::from_bytes(*self.login_index)
    }

    /// The one before it, while a rotation is under way.
    #[must_use]
    pub fn login_index_previous(&self) -> Option<LoginIndexKey> {
        self.login_index_previous
            .as_deref()
            .copied()
            .map(LoginIndexKey::from_bytes)
    }

    /// The key that signs backups.
    #[must_use]
    pub fn backup_signing(&self) -> SigningKey {
        SigningKey::from_seed(&self.backup_signing)
    }

    /// The key that signs the audit log.
    #[must_use]
    pub fn audit_signing(&self) -> SigningKey {
        SigningKey::from_seed(&self.audit_signing)
    }

    /// The key with which this node signs towards its federation peers.
    #[must_use]
    pub fn federation_signing(&self) -> Option<SigningKey> {
        self.federation_signing
            .as_deref()
            .map(SigningKey::from_seed)
    }

    /// The seed of the TLS key that this node presents to its federation peers.
    #[must_use]
    pub fn federation_tls(&self) -> Option<&[u8; 32]> {
        self.federation_tls.as_deref()
    }

    /// The token that clients have to present with PASS.
    #[must_use]
    pub fn access_token(&self) -> Option<&[u8; 32]> {
        self.access_token.as_deref()
    }

    /// The key that opens account messages. Only a coordinator has it.
    #[must_use]
    pub fn account_service(&self) -> Option<SealingKey> {
        self.account_service
            .as_deref()
            .copied()
            .map(SealingKey::from_bytes)
    }

    /// The key that makes and checks invitations. Only a coordinator has it.
    #[must_use]
    pub fn invitation(&self) -> Option<InvitationKey> {
        self.invitation
            .as_deref()
            .copied()
            .map(InvitationKey::from_bytes)
    }

    /// The OPAQUE server keys. Only a coordinator has them.
    #[must_use]
    pub fn opaque_server_setup(&self) -> Option<&[u8; 128]> {
        self.opaque_server_setup.as_deref()
    }

    /// The key that invents credentials for unknown logins. Only a coordinator has it.
    #[must_use]
    pub fn opaque_fake_credential(&self) -> Option<OpaqueFakeCredentialKey> {
        self.opaque_fake_credential
            .as_deref()
            .copied()
            .map(OpaqueFakeCredentialKey::from_bytes)
    }

    /// The TLS private key of an enabled client or `admin_tls` listener.
    #[must_use]
    pub fn listener_tls(&self, listener: &ListenerName) -> Option<&TlsPrivateKey> {
        self.listener_tls
            .iter()
            .find(|(name, _)| name == listener)
            .map(|(_, key)| key)
    }

    /// A digest over all secrets except the private keys that belong to a certificate from an
    /// authority, which are renewed together with it. A daemon that keeps the digest notices at a
    /// reload that a secret file has changed, which takes a restart.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        fn bytes<const N: usize>(secret: &Option<Zeroizing<[u8; N]>>) -> &[u8] {
            secret.as_ref().map_or(&[], |secret| secret.as_slice())
        }
        let mut digest = Sha256Stream::new();
        // The length separates a secret from the next one and marks a missing one.
        let mut add = |bytes: &[u8]| {
            digest.update(&bytes.len().to_be_bytes());
            digest.update(bytes);
        };
        for secret in [
            self.storage_master.as_slice(),
            self.rollback_guard_root.as_slice(),
            self.login_index.as_slice(),
            bytes(&self.login_index_previous),
            self.backup_signing.as_slice(),
            self.audit_signing.as_slice(),
            bytes(&self.federation_signing),
            bytes(&self.federation_tls),
            bytes(&self.access_token),
            bytes(&self.account_service),
            bytes(&self.invitation),
            bytes(&self.opaque_server_setup),
            bytes(&self.opaque_fake_credential),
        ] {
            add(secret);
        }
        for (name, key) in &self.listener_tls {
            if let TlsPrivateKey::Seed(seed) = key {
                add(name.as_str().as_bytes());
                add(seed.as_slice());
            }
        }
        *digest.finish().as_bytes()
    }
}

/// Reads secret files and remembers what they hold, because every secret has one use.
struct Loader<'a> {
    sink: &'a mut IssueSink,
    seen: Vec<(Use, Zeroizing<Vec<u8>>)>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Use {
    /// The TLS key of a client listener. Listeners for the same name present the same key, because
    /// clients know the relay by it.
    ClientTls,
    /// Everything else, of which no two are the same.
    Other,
}

impl<'a> Loader<'a> {
    const fn new(sink: &'a mut IssueSink) -> Self {
        Self {
            sink,
            seen: Vec::new(),
        }
    }

    fn secrets(&mut self, config: &Config) -> Option<SecretSet> {
        let storage = &config.storage;
        let federation = &config.federation;
        let accounts = &config.accounts;
        let storage_master = self.key(
            SchemaKey::new("storage", "master_key_file"),
            &storage.master_key_file,
        );
        let rollback_guard_root = self.key(
            SchemaKey::new("storage", "rollback_guard_key_file"),
            &storage.rollback_guard_key_file,
        );
        let login_index = self.key(
            SchemaKey::new("storage", "login_index_key_file"),
            &storage.login_index_key_file,
        );
        let login_index_previous = self.optional_key(
            SchemaKey::new("storage", "login_index_previous_key_file"),
            storage.login_index_previous_key_file.as_deref(),
        );
        let backup_signing = self.key(
            SchemaKey::new("storage", "backup_signing_private_key_file"),
            &storage.backup_signing_private_key_file,
        );
        let audit_signing = self.key(
            SchemaKey::new("moderation", "audit_signing_private_key_file"),
            &config.moderation.audit_signing_private_key_file,
        );
        let federation_signing = self.optional_key(
            SchemaKey::new("federation", "signing_private_key_file"),
            federation.signing_private_key_file.as_deref(),
        );
        let federation_tls = self.optional_key(
            SchemaKey::new("federation", "tls_private_key_file"),
            federation.tls_private_key_file.as_deref(),
        );
        let access_token = self.optional_key(
            SchemaKey::new("accounts", "access_token_key_file"),
            accounts.access_token_key_file.as_deref(),
        );
        let account_service = self.account_service(config);
        let invitation = self.optional_key(
            SchemaKey::new("accounts", "invitation_key_file"),
            accounts.invitation_key_file.as_deref(),
        );
        let opaque_server_setup = self.optional_key(
            SchemaKey::new("accounts", "opaque_server_setup_file"),
            accounts.opaque_server_setup_file.as_deref(),
        );
        let opaque_fake_credential = self.optional_key(
            SchemaKey::new("accounts", "opaque_fake_credential_key_file"),
            accounts.opaque_fake_credential_key_file.as_deref(),
        );
        let listener_tls = self.listener_tls(config);
        Some(SecretSet {
            storage_master: storage_master?,
            rollback_guard_root: rollback_guard_root?,
            login_index: login_index?,
            login_index_previous: login_index_previous?,
            backup_signing: backup_signing?,
            audit_signing: audit_signing?,
            federation_signing: federation_signing?,
            federation_tls: federation_tls?,
            access_token: access_token?,
            account_service: account_service?,
            invitation: invitation?,
            opaque_server_setup: opaque_server_setup?,
            opaque_fake_credential: opaque_fake_credential?,
            listener_tls: listener_tls?,
        })
    }

    /// Clients seal to the public key, so with another private key no login would work.
    fn account_service(&mut self, config: &Config) -> Option<Option<Zeroizing<[u8; 32]>>> {
        let accounts = &config.accounts;
        let key = SchemaKey::new("accounts", "account_service_private_key_file");
        let secret =
            self.optional_key(key, accounts.account_service_private_key_file.as_deref())?;
        if let Some(secret) = &secret
            && !SealingKey::from_bytes(**secret)
                .public_key()
                .is_ok_and(|public| public == accounts.account_service_public_key)
        {
            self.sink.push(
                ValidationStage::KeyParsing,
                key,
                ConfigError::Conflict("this key does not belong to account_service_public_key"),
            );
            return None;
        }
        Some(secret)
    }

    fn listener_tls(&mut self, config: &Config) -> Option<Vec<(ListenerName, TlsPrivateKey)>> {
        let mut keys = Vec::new();
        let mut complete = true;
        for (index, listener, files) in config.enabled_tls_listeners() {
            let key = SchemaKey::indexed("listeners.endpoint", index, "tls_private_key_file");
            let purpose = if listener.purpose.is_client() {
                Use::ClientTls
            } else {
                Use::Other
            };
            let path = &files.private_key_file;
            let private_key = if files.certificate_file.is_some() {
                self.read(
                    key,
                    path,
                    SecretLength::AtMost(MAX_TLS_PRIVATE_KEY_BYTES),
                    purpose,
                )
                .map(TlsPrivateKey::Document)
            } else {
                self.array(key, path, purpose).map(TlsPrivateKey::Seed)
            };
            match private_key {
                Some(private_key) => keys.push((listener.name.clone(), private_key)),
                None => complete = false,
            }
        }
        // The order of the listeners in the document has no meaning.
        keys.sort_by(|(left, _), (right, _)| left.cmp(right));
        complete.then_some(keys)
    }

    fn key<const N: usize>(&mut self, key: SchemaKey, path: &Path) -> Option<Zeroizing<[u8; N]>> {
        self.array(key, path, Use::Other)
    }

    fn optional_key<const N: usize>(
        &mut self,
        key: SchemaKey,
        path: Option<&Path>,
    ) -> Option<Option<Zeroizing<[u8; N]>>> {
        match path {
            None => Some(None),
            Some(path) => self.key(key, path).map(Some),
        }
    }

    fn array<const N: usize>(
        &mut self,
        key: SchemaKey,
        path: &Path,
        purpose: Use,
    ) -> Option<Zeroizing<[u8; N]>> {
        let bytes = self.read(key, path, SecretLength::Exact(N), purpose)?;
        let mut array = Zeroizing::new([0; N]);
        array.copy_from_slice(&bytes);
        Some(array)
    }

    fn read(
        &mut self,
        key: SchemaKey,
        path: &Path,
        length: SecretLength,
        purpose: Use,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let result = open_secret_file(path, length).and_then(|secret| {
            let used = self.seen.iter().any(|(other, seen)| {
                *seen == secret && (purpose, *other) != (Use::ClientTls, Use::ClientTls)
            });
            if used {
                return Err(ConfigError::Conflict(
                    "another file holds the same secret; every secret has one use",
                ));
            }
            self.seen.push((purpose, secret.clone()));
            Ok(secret)
        });
        match result {
            Ok(secret) => Some(secret),
            Err(error) => {
                self.sink.push(ValidationStage::KeyParsing, key, error);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The length is checked again on what was read, in case the file changes after it was opened.
    #[test]
    fn a_secret_of_another_length_than_expected_is_refused() {
        let read = |length| read_once(vec![7; length].as_slice(), SecretLength::Exact(32));
        assert_eq!(read(32).map(|secret| secret.len()), Ok(32));
        for length in [0, 31, 33, 4096] {
            let fault = FileFault::WrongLength(32);
            assert_eq!(read(length).err(), Some(fault.into()));
        }
    }

    #[test]
    fn a_secret_belongs_to_the_relay_and_not_to_root() -> std::io::Result<()> {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let of_root = fs::metadata("/etc/passwd")?;
        let refused = check_metadata(&of_root, SecretLength::Exact(1));
        assert_eq!(refused, Err(FileFault::OwnedByRoot));
        Ok(())
    }
}
