//! The one task that serves all operators.

use std::collections::BTreeMap;
use std::time::Duration;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminCloseReason, AdminEvent, AdminPeer, AdminReply, AdminSession,
    AdminSessionId, LOGIN_VERB, OperatorRegistry, RelayIdentity, render_closing,
};
use agenc_relay_storage::{StorageError, StoragePort};
use agenc_relay_types::{EntropySource, MonotonicClock, WallClock};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::audit::{AuditAuthority, is_full};
use super::backup::AdminBackups;
use super::connection::{AdminInbox, AdminMessage, AdminOutput};
use super::lifecycle::{AdminLifecycleInbox, AdminProcessAction};
use super::{blocking, is_busy};
use crate::RuntimeError;
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::connection::ConnectionGeneration;
use crate::federation::owner::FederationControl;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::{Liveness, ReadinessGate};
use crate::purpose::ListenerPurpose;
use crate::runtime_config::{ReloadControl, RuntimeConfigHandle};
use crate::state_core::inbox::CloseReason;
use crate::state_core::{AdminCoreFailure, AdminCorePort};
use crate::sync::Arc;

/// How often the owner looks whether something is missing in the audit log or too old.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// When it looks again after it could not delete all of them.
const SWEEP_PAUSE: Duration = Duration::from_secs(60);
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// What the administration works with.
pub(crate) struct AdminServices {
    pub(crate) relay: RelayIdentity,
    pub(crate) core: AdminCorePort,
    pub(crate) config: RuntimeConfigHandle,
    pub(crate) reload: ReloadControl,
    pub(crate) storage: StoragePort,
    pub(crate) backups: AdminBackups,
    /// When the backup was made from which the database of this relay was restored.
    pub(crate) restored_backup_time: Option<u64>,
    /// Not there on a relay without federation.
    pub(crate) federation: Option<FederationControl>,
    pub(crate) process: mpsc::Sender<AdminProcessAction>,
    pub(crate) readiness: Arc<ReadinessGate>,
    pub(crate) liveness: Arc<Liveness>,
    pub(crate) observer: Arc<RuntimeObserver>,
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) entropy: Box<dyn EntropySource + Send>,
    pub(crate) monotonic: Box<dyn MonotonicClock + Send>,
    pub(crate) wall: Box<dyn WallClock + Send>,
}

/// Serves all operators.
pub(crate) struct AdminOwner {
    pub(super) audit: AuditAuthority,
    pub(super) services: AdminServices,
    operators: OperatorRegistry,
    pub(super) sessions: BTreeMap<ConnectionGeneration, Connected>,
    /// How the last action went, as long as the log does not say it.
    pub(super) outcome: Option<bool>,
}

/// One connected operator.
pub(super) struct Connected {
    pub(super) session: AdminSession,
    purpose: ListenerPurpose,
    output: mpsc::Sender<AdminOutput>,
}

impl AdminOwner {
    pub(crate) fn new(audit: AuditAuthority, services: AdminServices) -> Self {
        Self {
            audit,
            operators: services.config.load().operators().clone(),
            services,
            sessions: BTreeMap::new(),
            outcome: None,
        }
    }

    /// Serves until the daemon stops the relay. An error means that the relay cannot go on.
    pub(crate) async fn run(
        mut self,
        mut inbox: AdminInbox,
        mut lifecycle: AdminLifecycleInbox,
        token: CancellationToken,
    ) -> Result<(), RuntimeError> {
        let quiesced = tokio::select! {
            biased;
            () = token.cancelled() => None,
            quiesced = lifecycle.recv() => quiesced,
            result = self.serve(&mut inbox) => return result,
        };
        let Some(quiesced) = quiesced else {
            return Ok(());
        };
        let _told = quiesced.send(());
        let drained = tokio::select! {
            biased;
            () = token.cancelled() => None,
            drained = lifecycle.recv() => drained,
        };
        if let Some(drained) = drained {
            for connected in self.sessions.values() {
                connected.say_goodbye(render_closing("The relay stops"), CloseReason::Shutdown);
            }
            let _told = drained.send(());
        }
        Ok(())
    }

    async fn serve(&mut self, inbox: &mut AdminInbox) -> Result<(), RuntimeError> {
        self.settle().await?;
        let mut configuration = self.services.config.subscribe();
        // Another one can have come since the operators were read.
        self.apply_configuration();
        let mut next_sweep = Instant::now() + self.sweep().await?;
        let mut has_listeners = true;
        loop {
            tokio::select! {
                biased;
                // Before the next line, so that no command runs with permissions of yesterday.
                Ok(()) = configuration.changed() => self.apply_configuration(),
                () = tokio::time::sleep_until(next_sweep) => {
                    next_sweep = Instant::now() + self.sweep().await?;
                }
                message = inbox.recv(), if has_listeners => match message {
                    Some((generation, message)) => self.receive(generation, message).await?,
                    // The listeners stop before the daemon tells the owner to.
                    None => has_listeners = false,
                },
            }
        }
    }

    async fn receive(
        &mut self,
        generation: ConnectionGeneration,
        message: AdminMessage,
    ) -> Result<(), RuntimeError> {
        match message {
            AdminMessage::Opened {
                peer,
                purpose,
                output,
            } => self.open_session(generation, peer, purpose, output),
            AdminMessage::Line(line) => self.accept_line(generation, &line).await,
            AdminMessage::Closed => {
                self.sessions.remove(&generation);
                Ok(())
            }
        }
    }

    fn open_session(
        &mut self,
        generation: ConnectionGeneration,
        peer: AdminPeer,
        purpose: ListenerPurpose,
        output: mpsc::Sender<AdminOutput>,
    ) -> Result<(), RuntimeError> {
        let session_id = AdminSessionId::from_bytes(self.random()?);
        let session = AdminSession::new(self.services.relay, session_id, peer);
        let challenge = session.challenge_line();
        let connected = Connected {
            session,
            purpose,
            output,
        };
        self.sessions.insert(generation, connected);
        self.send(generation, vec![challenge]);
        Ok(())
    }

    async fn accept_line(
        &mut self,
        generation: ConnectionGeneration,
        line: &[u8],
    ) -> Result<(), RuntimeError> {
        let now = self.services.monotonic.now();
        // A line can still be on its way when the owner has ended the session.
        let Some(connected) = self.sessions.get_mut(&generation) else {
            return Ok(());
        };
        let purpose = connected.purpose;
        let was_logged_in = connected.session.operator().is_some();
        let event = connected.session.accept_line(line, now, &self.operators);
        let observer = Arc::clone(&self.services.observer);
        match event {
            Ok(AdminEvent::Command(event)) => return self.command(generation, &event).await,
            Ok(AdminEvent::LoggedIn { .. }) => {
                observer.admin_authentication(purpose, true);
                let answer = AdminReply::Done("You are logged in".to_owned());
                self.send(generation, vec![answer.render(LOGIN_VERB)]);
            }
            Ok(AdminEvent::Refused { verb, refusal }) => {
                observer.admin_action(false);
                self.send(generation, vec![AdminReply::Refused(refusal).render(verb)]);
            }
            Err(reason) => {
                if was_logged_in {
                    observer.admin_action(false);
                } else {
                    observer.admin_authentication(purpose, false);
                }
                if let Some(connected) = self.sessions.remove(&generation) {
                    connected.say_goodbye(reason.last_line(), close_reason(reason));
                }
            }
        }
        Ok(())
    }

    /// Answers a line if the operator is still there.
    pub(super) fn answer(&mut self, generation: ConnectionGeneration, output: AdminOutput) {
        let connected = self.sessions.get(&generation);
        if !connected.is_some_and(|connected| connected.output.try_send(output).is_ok()) {
            self.sessions.remove(&generation);
        }
    }

    pub(super) fn send(&mut self, generation: ConnectionGeneration, lines: Vec<String>) {
        let output = AdminOutput {
            lines,
            memory: None,
            close: None,
        };
        self.answer(generation, output);
    }

    /// Takes over the operators of a new configuration, and sends away who may not be here any
    /// more.
    fn apply_configuration(&mut self) {
        let operators = self.services.config.load().operators().clone();
        if operators == self.operators {
            return;
        }
        self.operators = operators;
        self.sessions.retain(|_, connected| {
            let may_stay = connected.session.reconcile_authority(&self.operators);
            if !may_stay {
                let reason = AdminCloseReason::Revoked;
                connected.say_goodbye(reason.last_line(), close_reason(reason));
            }
            may_stay
        });
    }

    /// Adds the outcome of the last action if it is missing in the log, and puts a checkpoint in
    /// the place of the events that are too old. Returns when to look again.
    async fn sweep(&mut self) -> Result<Duration, RuntimeError> {
        self.try_to_complete_log().await?;
        let Ok(now) = self.services.wall.utc_now() else {
            return Ok(SWEEP_INTERVAL);
        };
        let days = self
            .services
            .config
            .load()
            .config()
            .moderation
            .audit_retention_days;
        let keep_seconds = days.saturating_mul(SECONDS_PER_DAY);
        let Some(job) = self.audit.retention(now.get(), keep_seconds) else {
            return Ok(SWEEP_INTERVAL);
        };
        let end = match blocking(move || job.run()).await {
            Ok(Some(end)) => end,
            Ok(None) => return Ok(SWEEP_INTERVAL),
            Err(error) => {
                self.report_failed_read(error);
                return Ok(after_failure(error));
            }
        };
        let checkpoint = self.audit.sign_checkpoint(end, now.get())?;
        let stored = self
            .services
            .core
            .commit_retention(checkpoint.clone())
            .await;
        if let Err(failure) = stored {
            // Anything else means that the relay had other work, does not trust its clock, or
            // stops.
            if failure == AdminCoreFailure::StorageUnavailable {
                self.services.observer.audit_checkpoint_refused();
            }
            return Ok(SWEEP_INTERVAL);
        }
        self.audit.checkpoint_stored(&checkpoint)?;
        Ok(after_checkpoint(&checkpoint))
    }

    /// Tells the operators that the stored log cannot be read. Nothing else needs it while the relay
    /// runs.
    pub(super) fn report_failed_read(&self, error: RuntimeError) {
        if let Some(error) = read_fault(error) {
            self.services.observer.storage_read_failed(error, 1);
        }
    }

    /// Fresh random bytes. A relay whose system has none left cannot go on.
    pub(super) fn random<const N: usize>(&mut self) -> Result<[u8; N], RuntimeError> {
        let mut bytes = [0; N];
        self.services
            .entropy
            .fill_exact(&mut bytes)
            .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
        Ok(bytes)
    }
}

/// What is wrong if the stored log could not be read. Nothing is if the storage only had too much to
/// do, or if somebody has asked for too much of the log.
pub(super) const fn read_fault(error: RuntimeError) -> Option<StorageError> {
    match error {
        _ if is_busy(error) => None,
        RuntimeError::LimitExceeded => None,
        RuntimeError::Storage(error) => Some(error),
        _ => Some(StorageError::StaleState),
    }
}

/// When the owner looks for old events again after it could not read them.
pub(super) const fn after_failure(error: RuntimeError) -> Duration {
    if is_busy(error) {
        SWEEP_PAUSE
    } else {
        SWEEP_INTERVAL
    }
}

/// When it looks again after this checkpoint. A full one leaves old events behind.
pub(super) fn after_checkpoint(checkpoint: &AdminAuditCheckpoint) -> Duration {
    if is_full(checkpoint) {
        SWEEP_PAUSE
    } else {
        SWEEP_INTERVAL
    }
}

/// What the log says about the end of an operator's session.
const fn close_reason(reason: AdminCloseReason) -> CloseReason {
    match reason {
        AdminCloseReason::UnknownOperator
        | AdminCloseReason::WrongLogin
        | AdminCloseReason::Revoked => CloseReason::Refused,
        AdminCloseReason::MalformedLine
        | AdminCloseReason::WrongCounter
        | AdminCloseReason::WrongSignature => CloseReason::ProtocolError,
    }
}

impl Connected {
    /// Ends the connection with a last line. Nothing more can be sent after it.
    fn say_goodbye(&self, line: String, reason: CloseReason) {
        let output = AdminOutput {
            lines: vec![line],
            memory: None,
            close: Some(reason),
        };
        let _sent = self.output.try_send(output);
    }
}
