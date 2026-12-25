//! The keys that sign backups and the audit log, and the manifests that say who may sign.
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use agenc_relay_admin::AdminAuditPhase;
use agenc_relay_config::{ConfigError, FileFault, SecretSet, encode_base64url};
use agenc_relay_crypto::{PublicKey, SigningKey};
use agenc_relay_storage::BackupTrustKey;
use agenc_relay_types::WallClock as _;

use super::relay::{Start, run};
use super::*;
use crate::clock::SystemWallClock;
use crate::daemon::ReconstructionSurface;
use crate::daemon::prepare::{require_trusted_signers, runtime_parts};

const ALWAYS: (u64, u64) = (0, i64::MAX.cast_unsigned());

/// The two uses of a signing key.
#[derive(Clone, Copy)]
enum Signer {
    Backup,
    Audit,
}

impl Signer {
    const ALL: [Self; 2] = [Self::Backup, Self::Audit];

    const fn setting(self) -> &'static str {
        match self {
            Self::Backup => "storage.backup_signing_private_key_file",
            Self::Audit => "moderation.audit_signing_private_key_file",
        }
    }

    fn manifest(self, config: &Config) -> PathBuf {
        match self {
            Self::Backup => config.storage.backup_trust_manifest_file.clone(),
            Self::Audit => config.moderation.audit_trust_manifest_file.clone(),
        }
    }

    fn own_key(self, config: &Config) -> TestResult<PublicKey> {
        let secrets = SecretSet::load(config)?;
        Ok(match self {
            Self::Backup => secrets.backup_signing().public_key(),
            Self::Audit => secrets.audit_signing().public_key(),
        })
    }

    /// Lets the manifest trust these keys from a first second until before a second one.
    fn trust(self, config: &Config, keys: &[(PublicKey, (u64, u64))]) -> TestResult {
        let version = match self {
            Self::Backup => "backup_trust_version",
            Self::Audit => "audit_trust_version",
        };
        let mut manifest = format!("{version} = 1\n");
        for (key, (not_before, not_after)) in keys {
            let key = encode_base64url(key.as_bytes());
            manifest += &format!(
                "[[key]]\npublic_key = \"{key}\"\n\
                 not_before = {not_before}\nnot_after = {not_after}\n"
            );
        }
        Ok(fs::write(self.manifest(config), manifest)?)
    }
}

fn another_key() -> PublicKey {
    SigningKey::from_seed(&[9; 64]).public_key()
}

fn check(config: &Config) -> TestResult<Result<(), DaemonError>> {
    let secrets = SecretSet::load(config)?;
    Ok(require_trusted_signers(config, &secrets))
}

#[test]
fn a_relay_signs_only_with_a_key_that_its_manifest_trusts_today() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let hour = 3_600;
    let now = SystemWallClock.utc_now()?.get();
    for signer in Signer::ALL {
        let own = signer.own_key(&config)?;
        for keys in [
            vec![(another_key(), ALWAYS)],
            vec![(own.clone(), (0, now - hour))],
            vec![(own.clone(), (now + hour, now + 2 * hour))],
        ] {
            signer.trust(&config, &keys)?;
            let manifest = signer.manifest(&config);
            assert!(matches!(
                check(&config)?,
                Err(DaemonError::UntrustedSigner(setting, path))
                    if setting == signer.setting() && path == manifest
            ));
        }
        signer.trust(
            &config,
            &[(another_key(), ALWAYS), (own, (now - hour, now + hour))],
        )?;
        check(&config)??;
    }
    Ok(())
}

#[test]
fn a_start_checks_the_signers_before_it_opens_the_storage() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let running = Start::new(&config)?.open_storage()?;
    Signer::Backup.trust(&config, &[(another_key(), ALWAYS)])?;
    assert!(matches!(
        Start::new(&config)?.open_storage(),
        Err(DaemonError::UntrustedSigner(..))
    ));
    running.owner.shutdown()?;
    Ok(())
}

#[test]
fn a_lost_manifest_is_named() -> TestResult {
    for signer in Signer::ALL {
        let relay = Relay::new()?;
        let config = relay.config()?;
        let lost = signer.manifest(&config);
        fs::remove_file(&lost)?;
        let secrets = SecretSet::load(&config)?;
        for refusal in [
            require_trusted_signers(&config, &secrets).err(),
            runtime_parts(&config, &secrets).err(),
        ] {
            assert!(matches!(
                refusal,
                Some(DaemonError::File(path, ConfigError::File(FileFault::Missing)))
                    if path == lost
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_new_key_for_the_audit_log_leaves_the_old_one_in_the_manifest() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    run(&config, async |relay| {
        relay
            .record("DIE :maintenance", AdminAuditPhase::Intent)
            .await
    })
    .await?;
    let old = Signer::Audit.own_key(&config)?;
    let new_file = relay.secret_file("audit-signing-2.key", &[9; 64])?;
    config.moderation.audit_signing_private_key_file = new_file;

    Signer::Audit.trust(&config, &[(another_key(), ALWAYS)])?;
    assert!(matches!(
        Start::new(&config)?.open_storage(),
        Err(DaemonError::Reconstruction(
            ReconstructionSurface::AuditLog,
            _
        ))
    ));
    Signer::Audit.trust(&config, &[(another_key(), ALWAYS), (old, ALWAYS)])?;
    Start::new(&config)?.open_storage()?.owner.shutdown()?;
    Ok(())
}

#[test]
fn a_backup_may_be_signed_by_every_key_of_the_manifest() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let own = Signer::Backup.own_key(&config)?;
    let keys = [(own, (5, ALWAYS.1)), (another_key(), (1, 2))];
    Signer::Backup.trust(&config, &keys)?;
    let storage = Start::new(&config)?.open_storage()?;
    let expected = keys.map(|(key, (not_before, not_after))| {
        BackupTrustKey::new(key.fingerprint(), not_before, not_after)
    });
    let expected: Vec<_> = expected.into_iter().collect::<Result<_, _>>()?;
    assert_eq!(storage.backup_trust, expected);
    Ok(())
}

/// What a reload compares with the last start.
fn digest(relay: &Relay) -> TestResult<[u8; 32]> {
    let config = relay.config()?;
    let secrets = SecretSet::load(&config)?;
    Ok(runtime_parts(&config, &secrets)?.0.restart_digest)
}

#[test]
fn every_change_of_a_secret_or_a_manifest_shows_in_the_digest() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let at_the_start = digest(&relay)?;
    let mut digests = vec![at_the_start];
    for signer in Signer::ALL {
        let own = signer.own_key(&config)?;
        for keys in [
            vec![(own.clone(), (1, ALWAYS.1))],
            vec![(own.clone(), (0, ALWAYS.1 - 1))],
            vec![(own.clone(), ALWAYS), (another_key(), ALWAYS)],
            vec![(another_key(), ALWAYS)],
        ] {
            signer.trust(&config, &keys)?;
            digests.push(digest(&relay)?);
        }
        signer.trust(&config, &[(own, ALWAYS)])?;
        assert_eq!(digest(&relay)?, at_the_start);
    }
    let key = config.accounts.invitation_key_file;
    fs::write(key.ok_or("no key for invitations")?, [7; 32])?;
    digests.push(digest(&relay)?);

    digests.sort_unstable();
    assert!(digests.windows(2).all(|pair| pair[0] != pair[1]));
    Ok(())
}

/// The two manifests hold the same keys in the same order before and after.
#[test]
fn a_key_that_moves_to_the_other_manifest_shows_in_the_digest() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    let backup = (Signer::Backup.own_key(&config)?, ALWAYS);
    let audit = (Signer::Audit.own_key(&config)?, ALWAYS);
    let moving = (another_key(), ALWAYS);
    Signer::Backup.trust(&config, &[backup.clone(), moving.clone()])?;
    let before = digest(&relay)?;
    Signer::Backup.trust(&config, &[backup])?;
    Signer::Audit.trust(&config, &[moving, audit])?;
    assert_ne!(digest(&relay)?, before);
    Ok(())
}
