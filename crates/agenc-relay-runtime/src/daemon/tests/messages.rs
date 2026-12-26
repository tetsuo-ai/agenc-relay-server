//! The one line that an operator reads when the relay does not start, or stops.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use agenc_relay_config::ConfigError;
use agenc_relay_crypto::CryptoError;
use agenc_relay_storage::{StorageError, TableId};
use agenc_relay_transport::TlsConfigError;
use rustix::io::Errno;

use super::*;
use crate::RuntimeError;
use crate::daemon::ReconstructionSurface;
use crate::federation::coordinator::CoordinatorRestoreRefusal;
use crate::federation::edge::{EdgeRestoreCause, EdgeRestoreRefusal, EdgeRestoreStep};
use crate::listener::ListenerError;
use crate::offline::describe_daemon_error;
use crate::state_core::{CorruptionCause, StateCoreExit};
use crate::supervisor::{ShutdownFailure, ShutdownPhase};

const STALE: StorageError = StorageError::StaleState;

#[test]
fn each_failure_says_in_one_line_what_failed() -> TestResult {
    let lines = [
        (
            DaemonError::CoreDumps,
            "the operating system does not let the relay switch off core dumps, which would hold \
             its keys",
        ),
        (
            DaemonError::UnlockedMemory,
            "server.require_locked_secrets: the operating system limits the memory that this \
             process may lock; allow it without a limit (LimitMEMLOCK=infinity of the service)",
        ),
        (
            DaemonError::OpenFiles {
                allowed: 1_024,
                needed: 50_000,
            },
            "the relay may need 50000 open files, one for every connection, and this process may \
             open 1024; lower max_connections of the listeners, or allow more files \
             (LimitNOFILE of the service)",
        ),
        (
            DaemonError::HistoryMemory,
            "server.memory_budget_bytes: the messages that the channels keep need more memory; \
             raise it",
        ),
        (
            DaemonError::File(PathBuf::from("/etc/arc/motd"), ConfigError::InvalidValue),
            "cannot use /etc/arc/motd: the value is malformed or out of range",
        ),
        (
            DaemonError::MissingKey("accounts.invitation_key_file"),
            "the configuration does not set accounts.invitation_key_file",
        ),
        (
            DaemonError::NoCoordinator,
            "this edge has no coordinator: name it in [[federation.peer]] and set \
             federation.enabled = true",
        ),
        (
            DaemonError::from(CryptoError::AuthenticationFailed),
            "cryptographic startup failed: cryptographic authentication failed",
        ),
        (
            DaemonError::Tls("public-tls".into(), TlsConfigError::InvalidPrivateKey),
            "the TLS files of \"public-tls\" cannot be used: TLS private key is malformed or does not \
             belong to its certificate",
        ),
        (
            DaemonError::from(STALE),
            "storage owner failed: storage state is stale or inconsistent",
        ),
        (
            DaemonError::from(RuntimeError::Storage(STALE)),
            "runtime startup failed: storage owner failed: storage state is stale or inconsistent",
        ),
        (
            DaemonError::from(ListenerError::TcpBind(
                "192.0.2.7:6697".parse()?,
                Errno::ADDRINUSE,
            )),
            "listener startup failed: cannot listen at 192.0.2.7:6697: Address already in use (os \
             error 98)",
        ),
        (
            DaemonError::from(ListenerError::UnixBind(
                PathBuf::from("/run/arcd/admin.sock"),
                Errno::ADDRINUSE,
            )),
            "listener startup failed: cannot listen at /run/arcd/admin.sock: Address already in \
             use (os error 98)",
        ),
        (
            DaemonError::RuntimeStart,
            "the operating system did not start the threads of the relay",
        ),
        (
            DaemonError::TaskFailed,
            "a part of the relay has ended by itself",
        ),
        (
            DaemonError::UntrustedSigner(
                "moderation.audit_signing_private_key_file",
                PathBuf::from("/etc/arc/audit-trust.toml"),
            ),
            "moderation.audit_signing_private_key_file: /etc/arc/audit-trust.toml does not allow \
             this key to sign today; add a [[key]] with the public key that arcd identity \
             --key-file prints",
        ),
        (
            DaemonError::Administration(RuntimeError::Storage(STALE)),
            "the administration stopped: storage owner failed: storage state is stale or \
             inconsistent",
        ),
        (
            DaemonError::StateCore(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed)),
            "the state owner stopped: state core committed state unusable: a plan projection \
             failed",
        ),
    ];
    for (error, line) in lines {
        assert_eq!(error.to_string(), line);
        assert_eq!(format!("{error:?}"), line);
    }
    Ok(())
}

#[test]
fn a_stop_that_failed_names_the_setting_or_what_failed() {
    let parts = [
        (ShutdownFailure::StateCore, "the state owner"),
        (ShutdownFailure::Writer, "the log or a listener"),
        (ShutdownFailure::Administration, "the administration"),
        (ShutdownFailure::Storage, "the storage"),
        (ShutdownFailure::Join, "a task"),
    ];
    for phase in ShutdownPhase::ALL {
        let label = phase.label();
        for (failure, part) in parts {
            assert_eq!(
                DaemonError::ShutdownFailed(phase, failure).to_string(),
                format!("the relay did not stop in order: {part} failed in the phase {label}")
            );
        }
        assert_eq!(
            DaemonError::ShutdownPhaseTimeout(phase).to_string(),
            format!("the relay did not stop in time: {label}_seconds in [server] were not enough")
        );
    }
}

#[test]
fn a_refused_state_is_reported_with_the_part_of_the_start_that_refused_it() {
    let parts = [
        (
            ReconstructionSurface::DurableState,
            "durable state reconstruction",
        ),
        (ReconstructionSurface::History, "history reconstruction"),
        (
            ReconstructionSurface::AuditLog,
            "the check of the audit log",
        ),
    ];
    for (part, name) in parts {
        assert_eq!(
            DaemonError::Reconstruction(part, RuntimeError::Storage(STALE)).to_string(),
            format!(
                "runtime startup failed: {name} refused the recovered state: storage owner \
                 failed: storage state is stale or inconsistent"
            )
        );
    }
}

/// An optimized build finds a lost page of some tables only when it reads them.
#[test]
fn damage_that_the_start_finds_when_it_reads_the_rows_is_called_damage() {
    let error = DaemonError::Reconstruction(
        ReconstructionSurface::DurableState,
        RuntimeError::Storage(StorageError::InvalidEncoding),
    );
    assert_eq!(
        describe_daemon_error(Path::new("/etc/arcd/config.toml"), &error),
        "cannot use the database of the relay with /etc/arcd/config.toml: it is damaged"
    );
}

#[test]
fn a_coordinator_that_refuses_a_row_names_its_table() {
    let error = DaemonError::from(CoordinatorRestoreRefusal {
        table: TableId::FederationOrigin,
        error: RuntimeError::Storage(STALE),
    });
    assert_eq!(
        error.to_string(),
        "runtime startup failed: coordinator federation restore at federation_origin refused the \
         recovered state: storage owner failed: storage state is stale or inconsistent"
    );
}

#[test]
fn an_edge_that_cannot_be_restored_names_the_step_and_a_known_cause() {
    let line = |step, cause, error| {
        DaemonError::from(EdgeRestoreRefusal { step, cause, error }).to_string()
    };
    assert_eq!(
        line(
            EdgeRestoreStep::PeerRecord,
            EdgeRestoreCause::Unclassified,
            RuntimeError::Storage(STALE)
        ),
        "runtime startup failed: edge federation restore at federation-peer-record refused the \
         recovered state: storage owner failed: storage state is stale or inconsistent"
    );
    assert_eq!(
        line(
            EdgeRestoreStep::ProjectionEntries,
            EdgeRestoreCause::ActiveProjectionCeiling,
            RuntimeError::LimitExceeded
        ),
        "runtime startup failed: edge federation restore at edge-projection-rows (active \
         projection over the standing-projection ceiling) refused the recovered state: runtime \
         ceiling exceeded"
    );
}

#[test]
fn every_step_of_an_edge_restore_has_its_own_name() {
    let mut names = [
        EdgeRestoreStep::PeerRecord,
        EdgeRestoreStep::ProjectionEntries,
        EdgeRestoreStep::ProjectionInstall,
    ]
    .map(EdgeRestoreStep::label);
    names.sort_unstable();
    assert!(names.windows(2).all(|pair| pair[0] != pair[1]), "{names:?}");
}
