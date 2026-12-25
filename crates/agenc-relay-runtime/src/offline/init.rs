//! `arcd init`: makes a new relay.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use agenc_relay_config::{
    DisplayLabel, DnsName, MAX_ONBOARDING_DESCRIPTOR_BYTES, OnboardingDescriptor,
    read_protected_bytes,
};
use agenc_relay_crypto::{OsEntropy, SealingPublicKey};
use agenc_relay_storage::{StateDirectory, StorageError, StorageInitializationOutcome};
use agenc_relay_types::{
    DatabaseId, NetworkId, OperatorId, RecoveryEpoch, ServerId, ServerIncarnation, ServerName,
};

use super::OfflineError;
use super::database::{create_database, describe_storage_error};
use super::document::render_document;
use super::files::{SECRET_MODE, write_new};
use super::keys::{AccountKeys, KeyChoice, NewKeys};
use super::staging::Staging;
use super::targets::Targets;
use super::trust::write_trust_manifests;

/// The account of the service reads the configuration as a member of the group.
const CONFIG_MODE: u32 = 0o640;

/// What kind of relay to make, and where.
#[derive(Clone, Debug)]
pub struct InitRequest {
    /// The configuration file. It is written last.
    pub config_file: PathBuf,
    /// Directory for keys, trust manifests, the database and backups.
    pub data_dir: PathBuf,
    /// Directory for sockets.
    pub runtime_dir: PathBuf,
    /// File for the signing key of the operator. The relay never reads it.
    pub operator_key_file: PathBuf,
    /// The place of the relay in its network.
    pub role: InitRole,
    /// Name of the relay.
    pub server_name: ServerName,
    /// Name of the network.
    pub display_name: DisplayLabel,
    /// Where clients connect directly, if they do.
    pub public: Option<PublicEndpoint>,
    /// Whether clients connect through Tor.
    pub onion: bool,
}

/// The place of a new relay in its network.
#[derive(Clone, Debug)]
pub enum InitRole {
    /// Starts a network and keeps its accounts.
    Coordinator,
    /// Joins the network of a coordinator.
    Edge {
        /// File with the descriptor of the coordinator, as `arcd print-onboarding` prints it.
        coordinator_descriptor: PathBuf,
        /// Server ID of the coordinator, as `arcd identity` prints it.
        coordinator_server_id: ServerId,
    },
}

/// Where clients connect directly.
#[derive(Clone, Debug)]
pub struct PublicEndpoint {
    /// The name or address that clients use.
    pub dns_name: DnsName,
    /// The address of this machine at which the relay listens. Clients use the same port.
    pub listen: SocketAddr,
}

/// The names of a new relay and what it knows of its network.
pub(super) struct NewIdentity {
    pub(super) network_id: NetworkId,
    pub(super) server_id: ServerId,
    pub(super) coordinator_server_id: ServerId,
    pub(super) account_service: SealingPublicKey,
    pub(super) server_incarnation: ServerIncarnation,
    pub(super) database_id: DatabaseId,
    pub(super) recovery_epoch: RecoveryEpoch,
    pub(super) operator_id: OperatorId,
}

/// Makes a new relay: its keys, its database, its configuration, and the key of its operator.
///
/// The files appear at their places only when all of them are complete, and nothing that is there
/// already is replaced.
pub fn initialize_node(request: &InitRequest) -> Result<(), OfflineError> {
    install(request, &Targets::check(request)?, StateDirectory::open)
}

/// `open_state` opens the directory in which the database is made.
fn install(
    request: &InitRequest,
    targets: &Targets<'_>,
    open_state: impl FnOnce(&Path) -> Result<StateDirectory, StorageError>,
) -> Result<(), OfflineError> {
    let keys = NewKeys::generate(KeyChoice {
        client_tls: request.public.is_some(),
        onion_tls: request.onion,
        accounts: matches!(request.role, InitRole::Coordinator),
    })?;
    let identity = NewIdentity::generate(&request.role, keys.accounts.as_ref())?;
    let (document, config) = render_document(request, &identity, &keys)?;

    let staging = Staging::create(targets)?;
    keys.write(&staging.directory("keys"))?;
    write_trust_manifests(&staging.directory("trust"), &keys)?;
    let created = open_state(&staging.directory("state"))
        .and_then(|state| create_database(state, &config, &identity, &keys));
    let failed = |reason: &str| {
        Err(OfflineError::refused(format!(
            "cannot create a database in {}: {reason}",
            request.data_dir.display()
        )))
    };
    match created {
        Ok(StorageInitializationOutcome::Complete { .. }) => {}
        // Nobody can tell what was written, but no relay uses it yet.
        Ok(StorageInitializationOutcome::Indeterminate) => return failed("the disk failed"),
        Err(error) => return failed(&describe_storage_error(error)),
    }
    write_new(
        staging.operator_key_file(),
        keys.operator_signing.expose_seed().as_slice(),
        SECRET_MODE,
    )?;
    write_new(staging.config_file(), document.as_bytes(), CONFIG_MODE)?;
    staging.install()
}

impl NewIdentity {
    /// Draws new names. An edge takes the network from the descriptor of its coordinator, which
    /// keeps the accounts, so exactly one of the two has `accounts`.
    fn generate(role: &InitRole, accounts: Option<&AccountKeys>) -> Result<Self, OfflineError> {
        let mut entropy = OsEntropy;
        let no_entropy = |_| OfflineError::no_entropy();
        let server_id = ServerId::generate(&mut entropy).map_err(no_entropy)?;
        let (network_id, coordinator_server_id, account_service) = match (role, accounts) {
            (InitRole::Coordinator, Some(accounts)) => (
                NetworkId::generate(&mut entropy).map_err(no_entropy)?,
                server_id,
                accounts
                    .service
                    .public_key()
                    .map_err(|_| OfflineError::no_entropy())?,
            ),
            (
                InitRole::Edge {
                    coordinator_descriptor,
                    coordinator_server_id,
                },
                None,
            ) => {
                let descriptor = read_descriptor(coordinator_descriptor)?;
                (
                    descriptor.network_id,
                    *coordinator_server_id,
                    descriptor.account_service_public_key,
                )
            }
            _ => return Err(OfflineError::refused("only a coordinator keeps accounts")),
        };
        Ok(Self {
            network_id,
            server_id,
            coordinator_server_id,
            account_service,
            server_incarnation: ServerIncarnation::generate(&mut entropy).map_err(no_entropy)?,
            database_id: DatabaseId::generate(&mut entropy).map_err(no_entropy)?,
            recovery_epoch: RecoveryEpoch::generate(&mut entropy).map_err(no_entropy)?,
            operator_id: OperatorId::generate(&mut entropy).map_err(no_entropy)?,
        })
    }
}

fn read_descriptor(path: &Path) -> Result<OnboardingDescriptor, OfflineError> {
    let refused = |reason: &str| {
        OfflineError::refused(format!(
            "--coordinator-descriptor {}: {reason}",
            path.display()
        ))
    };
    let maximum = u64::try_from(MAX_ONBOARDING_DESCRIPTOR_BYTES).unwrap_or(u64::MAX);
    let bytes = read_protected_bytes(path, maximum).map_err(|error| refused(&error.to_string()))?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| OnboardingDescriptor::parse(text).ok())
        .ok_or_else(|| {
            refused(
                "this is not the descriptor of a relay; let arcd print-onboarding write it on the \
                 coordinator",
            )
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use agenc_relay_storage::{
        StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    };

    use super::*;
    use crate::offline::Outcome;
    use crate::offline::test_places::{Places, TestResult};

    /// Installs a relay on a disk that fails at one point of the work on the database.
    fn failure(
        places: &Places,
        site: StorageFaultSite,
        boundary: StorageFaultBoundary,
    ) -> TestResult<OfflineError> {
        let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?;
        let installed = install(&places.request()?, &places.targets(), |state| {
            StateDirectory::open_with_faults(state, faults.clone())
        });
        faults.verify_fired()?;
        installed.err().ok_or_else(|| "it was installed".into())
    }

    /// It may even have failed when everything was written. No relay uses the files yet, so they are
    /// not needed.
    #[test]
    fn a_disk_that_fails_leaves_nothing() -> TestResult {
        use StorageFaultBoundary::{After, Before};
        for (site, boundary) in [
            (StorageFaultSite::CapacityAdmission, Before),
            (StorageFaultSite::TransactionBegin, Before),
            (StorageFaultSite::RecordWrite, Before),
            (StorageFaultSite::TransactionPhaseTwo, After),
            (StorageFaultSite::GuardFileSync, Before),
            (StorageFaultSite::GuardDirectorySync, After),
        ] {
            let places = Places::create()?;
            let error = failure(&places, site, boundary)?;
            assert_eq!(error.outcome(), Outcome::NothingWritten, "{site:?}");
            let expected = format!(
                "cannot create a database in {}: ",
                places.data_dir.display()
            );
            assert!(error.to_string().starts_with(&expected), "{error}");
            assert_eq!(fs::read_dir(&places.root)?.count(), 0, "{site:?}");
            install(&places.request()?, &places.targets(), StateDirectory::open)?;
            assert!(places.config_file.exists());
        }
        Ok(())
    }
}
