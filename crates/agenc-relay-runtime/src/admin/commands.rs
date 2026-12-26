//! Carries the commands of the operators out and records them.

use std::time::Duration;

use agenc_relay_admin::{
    AdminAuditEvent, AdminAuditPhase, AdminCommand, AdminCommandEvent, AdminRefusal, AdminReply,
    AuditRange, ConfirmationToken, SignedCommand, StatsSelector, render_statistics,
};
use agenc_relay_config::PeerConfig;
use agenc_relay_storage::{FilesystemCause, StorageError};
use agenc_relay_types::UtcSecond;

use super::audit::Recording;
use super::connection::AdminOutput;
use super::lifecycle::AdminProcessAction;
use super::owner::AdminOwner;
use super::{blocking, is_busy, show};
use crate::RuntimeError;
use crate::budget::{BoundedMemoryCharges, MemoryBudgetPort as _, MemoryCharge, MemoryPermitBatch};
use crate::connection::ConnectionGeneration;
use crate::offline::describe_storage_error;
use crate::runtime_config::{ReloadRefusal, Reloaded, public_text_chunks};
use crate::state_core::{AdminCoreFailure, AdminCoreResult, PeerLink};

/// How long `STATS` waits for its figures.
const STATISTICS_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a command was not carried out.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    /// The operator is told, and the relay goes on. The lines say what the refusal does not.
    Refused(AdminRefusal, Vec<String>),
    /// The log cannot be read any more, or is not what the relay takes it for. The relay stops.
    Fatal(RuntimeError),
}

impl From<AdminRefusal> for Failure {
    fn from(refusal: AdminRefusal) -> Self {
        Self::Refused(refusal, Vec::new())
    }
}

impl From<AdminCoreFailure> for Failure {
    fn from(failure: AdminCoreFailure) -> Self {
        refusal(failure).into()
    }
}

impl From<ReloadRefusal> for Failure {
    fn from(refusal: ReloadRefusal) -> Self {
        let word = match refusal {
            ReloadRefusal::RestartRequired(_) | ReloadRefusal::RestartMaterialChanged => {
                AdminRefusal::RestartRequired
            }
            ReloadRefusal::InvalidConfig { .. } | ReloadRefusal::BelowUse(_) => {
                AdminRefusal::InvalidConfig
            }
        };
        Self::Refused(word, refusal.details())
    }
}

/// The answer to a command.
struct Answer {
    lines: Vec<String>,
    memory: Option<MemoryPermitBatch>,
}

impl Answer {
    const fn of(lines: Vec<String>) -> Self {
        Self {
            lines,
            memory: None,
        }
    }

    fn done(command: &AdminCommand, text: impl Into<String>) -> Self {
        Self::of(vec![AdminReply::Done(text.into()).render(command.verb())])
    }
}

impl AdminOwner {
    /// Carries a command out and answers it.
    pub(super) async fn command(
        &mut self,
        generation: ConnectionGeneration,
        event: &AdminCommandEvent,
    ) -> Result<(), RuntimeError> {
        if event.needs_confirmation {
            return self.ask_to_confirm(generation, event);
        }
        let (answer, is_done) = match self.carry_out(event).await {
            Ok(answer) => (answer, true),
            Err(Failure::Refused(refusal, details)) => {
                let details = details.into_iter().map(AdminReply::Text);
                let lines = details
                    .chain([AdminReply::Refused(refusal)])
                    .map(|reply| reply.render(event.command.verb()));
                (Answer::of(lines.collect()), false)
            }
            Err(Failure::Fatal(error)) => {
                self.services.observer.admin_action(false);
                return Err(error);
            }
        };
        let output = AdminOutput {
            lines: answer.lines,
            memory: answer.memory,
            close: None,
        };
        self.services.observer.admin_action(is_done);
        self.answer(generation, output);
        Ok(())
    }

    async fn carry_out(&mut self, event: &AdminCommandEvent) -> Result<Answer, Failure> {
        let (command, signed) = (&event.command, &event.signed);
        let recording = Recording::of(command);
        if recording != Recording::Nothing {
            self.complete_log().await?;
        }
        match recording {
            Recording::Nothing => Ok(Answer::done(command, "The relay is here")),
            Recording::Observation => match command {
                AdminCommand::AuditExport(range) => self.export(*range, signed).await,
                _ => self.look_up(command, signed).await,
            },
            Recording::Mutation => {
                let event = self.sign(signed, AdminAuditPhase::CommittedMutation)?;
                self.services.core.commit_mutation(event.clone()).await?;
                self.audit.event_stored(&event).map_err(Failure::Fatal)?;
                Ok(Answer::done(command, "The change is stored"))
            }
            Recording::Action => Ok(Answer::done(command, self.act(command, signed).await?)),
            Recording::Ending => {
                self.record(signed, AdminAuditPhase::Intent).await?;
                let (action, text) = match command {
                    AdminCommand::Restart(_) => {
                        (AdminProcessAction::Restart, "The relay starts again")
                    }
                    _ => (AdminProcessAction::Die, "The relay stops"),
                };
                // Without room in the channel, the relay is about to stop already.
                let _sent = self.services.process.try_send(action);
                Ok(Answer::done(command, text))
            }
        }
    }

    /// Changes nothing and asks the operator to repeat the command.
    fn ask_to_confirm(
        &mut self,
        generation: ConnectionGeneration,
        event: &AdminCommandEvent,
    ) -> Result<(), RuntimeError> {
        let token = ConfirmationToken::from_bytes(self.random()?);
        let now = self.services.monotonic.now();
        let question = self.sessions.get_mut(&generation).and_then(|connected| {
            let session = &mut connected.session;
            session.issue_confirmation(token, now, event).ok()
        });
        let line = question.unwrap_or_else(|| {
            AdminReply::Refused(AdminRefusal::Confirmation).render(event.command.verb())
        });
        self.send(generation, vec![line]);
        Ok(())
    }

    fn now(&self) -> Result<u64, AdminRefusal> {
        let now = self.services.wall.utc_now();
        now.map(UtcSecond::get).map_err(|_| AdminRefusal::NoClock)
    }

    /// Signs the next event of the log.
    fn sign(
        &self,
        command: &SignedCommand,
        phase: AdminAuditPhase,
    ) -> Result<AdminAuditEvent, AdminRefusal> {
        let now = self.now()?;
        if !self.audit.may_sign_at(now) {
            return Err(AdminRefusal::AuditKeyExpired);
        }
        self.audit
            .sign(command, phase, now)
            .map_err(|_| AdminRefusal::StorageUnavailable)
    }

    /// Stores the next event of the log.
    async fn record(
        &mut self,
        command: &SignedCommand,
        phase: AdminAuditPhase,
    ) -> Result<AdminAuditEvent, Failure> {
        let event = self.sign(command, phase)?;
        self.services.core.commit_audit(event.clone()).await?;
        self.audit.event_stored(&event).map_err(Failure::Fatal)?;
        Ok(event)
    }

    /// Stores how the last action went, if the log does not say it yet. Nothing else can follow
    /// in the log before that.
    async fn complete_log(&mut self) -> Result<(), Failure> {
        let (Some(success), Some(intent)) = (self.outcome, self.audit.unfinished().cloned()) else {
            return Ok(());
        };
        let phase = if success {
            AdminAuditPhase::OutcomeSuccess
        } else {
            AdminAuditPhase::OutcomeFailure
        };
        self.record(&intent.tbs().command, phase).await?;
        self.outcome = None;
        Ok(())
    }

    /// Does the same if the database takes it. Otherwise it is done before the next command.
    pub(super) async fn try_to_complete_log(&mut self) -> Result<(), RuntimeError> {
        match self.complete_log().await {
            Ok(()) | Err(Failure::Refused(..)) => Ok(()),
            Err(Failure::Fatal(error)) => Err(error),
        }
    }

    /// Does something outside the database, between two events of the log.
    async fn act(
        &mut self,
        command: &AdminCommand,
        signed: &SignedCommand,
    ) -> Result<String, Failure> {
        let intent = self.record(signed, AdminAuditPhase::Intent).await?;
        let result = self.perform(command, &intent).await;
        self.outcome = Some(result.is_ok());
        self.try_to_complete_log().await.map_err(Failure::Fatal)?;
        result
    }

    async fn perform(
        &mut self,
        command: &AdminCommand,
        intent: &AdminAuditEvent,
    ) -> Result<String, Failure> {
        let core = &self.services.core;
        let links = self.services.federation.as_ref();
        let links = links.ok_or(AdminRefusal::Unavailable);
        let text = match command {
            AdminCommand::Kill { user, .. } => {
                core.kill(*user).await.map_err(refusal)?;
                "The connection is closed"
            }
            AdminCommand::Rehash(_) => match self.services.reload.reload().await? {
                Reloaded::Changed => "The new configuration is in effect",
                Reloaded::Unchanged => "The configuration has not changed",
            },
            AdminCommand::Connect { server, .. } => {
                let peer = links?.connect(*server);
                peer.map_err(|_| AdminRefusal::InvalidTarget)?;
                "The relay connects to the peer"
            }
            AdminCommand::Squit { server, .. } => {
                let peer = links?.squit(*server);
                peer.map_err(|_| AdminRefusal::InvalidTarget)?;
                "The relay closes the link"
            }
            AdminCommand::PeerQuarantine { server, .. } => {
                links?;
                core.lock_out(*server).await.map_err(refusal)?;
                "The peer is in quarantine"
            }
            AdminCommand::PeerRestore { server, .. } => {
                links?;
                core.let_in(*server).await.map_err(refusal)?;
                "The peer may connect again"
            }
            AdminCommand::BackupCreate(_) => {
                if !self
                    .services
                    .backups
                    .may_be_signed_at(intent.tbs().created_at)
                {
                    return Err(AdminRefusal::BackupKeyExpired.into());
                }
                let backup_id = self.random().map_err(storage_refusal)?;
                let backup = self.services.backups.create(intent, backup_id).await;
                return backup.map_err(|error| {
                    Failure::Refused(storage_refusal(error), describe_backup_failure(error))
                });
            }
            _ => return Err(AdminRefusal::Unavailable.into()),
        };
        Ok(text.to_owned())
    }

    /// Finds out at the start how the last action went, if the log does not say it.
    pub(super) async fn settle(&mut self) -> Result<(), RuntimeError> {
        let Some(intent) = self.audit.unfinished().cloned() else {
            return Ok(());
        };
        let command = AdminCommand::parse_exact(&intent.tbs().command.tbs.command)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let core = &self.services.core;
        let success = match command {
            // Once more, in case it did not happen. The user may be gone in the meantime.
            AdminCommand::Kill { user, .. } => matches!(
                core.kill(user).await,
                Ok(()) | Err(AdminCoreFailure::InvalidTarget)
            ),
            AdminCommand::PeerQuarantine { server, .. } => is_done(core.lock_out(server).await),
            AdminCommand::PeerRestore { server, .. } => is_done(core.let_in(server).await),
            // The start has read the configuration.
            AdminCommand::Rehash(_) => true,
            // A database that was restored from this very backup proves that it was made.
            AdminCommand::BackupCreate(_) => {
                self.services.restored_backup_time == Some(intent.tbs().created_at)
                    || self.services.backups.is_there(&intent).await?
            }
            // The start has undone what there was of it.
            _ => false,
        };
        self.outcome = Some(success);
        Ok(())
    }

    /// Answers a question about the relay and records that the operator asked.
    async fn look_up(
        &mut self,
        command: &AdminCommand,
        signed: &SignedCommand,
    ) -> Result<Answer, Failure> {
        let done = |text: &str| AdminReply::Done(text.to_owned());
        let figure = |name: &str, value: u64| AdminReply::Value {
            name: name.to_owned(),
            value,
        };
        let services = &self.services;
        let configuration = services.config.load();
        let replies = match command {
            AdminCommand::Motd => {
                let text = configuration.motd_arc();
                let lines = public_text_chunks(text.as_deref().unwrap_or_default())
                    .map(|line| AdminReply::Text(line.to_owned()));
                lines.chain([done("End of the message")]).collect()
            }
            AdminCommand::Version => vec![done(concat!("arcd-", env!("CARGO_PKG_VERSION")))],
            AdminCommand::Time => {
                vec![figure("unix_seconds", self.now()?), done("TIME")]
            }
            AdminCommand::Info => {
                let is_live = services.liveness.is_live(services.monotonic.now());
                vec![
                    figure("ready", services.readiness.ready().into()),
                    figure("live", is_live.into()),
                    done("INFO"),
                ]
            }
            AdminCommand::Links => {
                let links = services.core.links().await?;
                let peers = configuration.config().federation.peers.iter();
                let line = |peer| describe_peer(peer, links.get(&peer.server_id).copied());
                let lines = peers.map(|peer| AdminReply::Text(line(peer)));
                lines.chain([done("End of the links")]).collect()
            }
            AdminCommand::Show(target) => {
                let shown = services.core.show(target.clone()).await?;
                show::describe(&shown, configuration.config())
            }
            AdminCommand::Stats(selector) => {
                let lines = self.statistics(*selector).await?;
                self.record(signed, AdminAuditPhase::Observed).await?;
                return Ok(Answer::of(lines));
            }
            _ => return Err(AdminRefusal::Unavailable.into()),
        };
        self.record(signed, AdminAuditPhase::Observed).await?;
        let lines = replies.iter().map(|reply| reply.render(command.verb()));
        Ok(Answer::of(lines.collect()))
    }

    async fn statistics(&mut self, selector: StatsSelector) -> Result<Vec<String>, AdminRefusal> {
        let (core, storage) = (&self.services.core, &self.services.storage);
        let stored = async {
            if selector != StatsSelector::Storage {
                return Ok(None);
            }
            let statistics = storage.try_statistics()?;
            blocking(move || Ok(statistics.wait()?)).await.map(Some)
        };
        let figures = async { tokio::join!(core.snapshot(), stored) };
        let (snapshot, stored) = tokio::time::timeout(STATISTICS_TIMEOUT, figures)
            .await
            .map_err(|_| AdminRefusal::Busy)?;
        let (runtime, rates) = self.services.observer.figures();
        let mut snapshot = snapshot
            .map_err(refusal)?
            .with_observed_runtime(runtime, rates);
        if let Some(stored) = stored.map_err(storage_refusal)? {
            snapshot = snapshot.with_storage(stored.values());
        }
        render_statistics(selector, snapshot.values(selector))
            .map_err(|_| AdminRefusal::Unavailable)
    }

    /// Reads a range of the log. The event of the export itself belongs to it if the range goes
    /// that far.
    async fn export(
        &mut self,
        range: AuditRange,
        signed: &SignedCommand,
    ) -> Result<Answer, Failure> {
        let job = self.audit.export(range).map_err(export_failure)?;
        let charges = MemoryCharge::allocation(job.memory_bytes())
            .and_then(|charge| BoundedMemoryCharges::new(&[charge]))
            .map_err(|_| AdminRefusal::TooLarge)?;
        let budget = &self.services.budget;
        let memory = budget.try_acquire_batch(charges).map_err(|exhausted| {
            // More than the relay has altogether will never be free.
            if exhausted.requested() > budget.capacity() {
                AdminRefusal::TooLarge
            } else {
                AdminRefusal::Busy
            }
        })?;
        let export = blocking(move || job.run()).await.map_err(export_failure)?;
        let event = self.record(signed, AdminAuditPhase::Observed).await?;
        Ok(Answer {
            lines: export.render(event).map_err(export_failure)?,
            memory: Some(memory),
        })
    }
}

/// One line of `LINKS`: name, ID and role of the peer, and what the link to it does.
fn describe_peer(peer: &PeerConfig, link: Option<PeerLink>) -> String {
    let state = match link {
        _ if !peer.enabled => "disabled",
        Some(PeerLink::Up) => "up",
        Some(PeerLink::Quarantined) => "quarantined",
        Some(PeerLink::Down) | None => "down",
    };
    let (name, id) = (peer.server_name.as_str(), peer.server_id.to_base64url());
    format!("{name} {id} {} {state}", peer.role.as_str())
}

/// Whether an action that is repeated at the start has worked, now or before the relay stopped.
const fn is_done(result: AdminCoreResult) -> bool {
    matches!(result, Ok(()) | Err(AdminCoreFailure::NothingToDo))
}

const fn refusal(failure: AdminCoreFailure) -> AdminRefusal {
    match failure {
        AdminCoreFailure::Busy | AdminCoreFailure::Quiescing => AdminRefusal::Busy,
        AdminCoreFailure::InvalidTarget | AdminCoreFailure::NothingToDo => {
            AdminRefusal::InvalidTarget
        }
        AdminCoreFailure::Unavailable => AdminRefusal::Unavailable,
        AdminCoreFailure::StorageUnavailable => AdminRefusal::StorageUnavailable,
    }
}

pub(super) const fn storage_refusal(error: RuntimeError) -> AdminRefusal {
    if is_busy(error) {
        AdminRefusal::Busy
    } else {
        AdminRefusal::StorageUnavailable
    }
}

/// Says why there is no backup. After `BUSY` the next attempt tells.
pub(super) fn describe_backup_failure(error: RuntimeError) -> Vec<String> {
    let RuntimeError::Storage(error) = error else {
        return Vec::new();
    };
    let reason = match error {
        StorageError::QueueFull | StorageError::AllocationFailed => return Vec::new(),
        StorageError::LimitExceeded => {
            "storage.backup_max_bytes: the backup would be larger".to_owned()
        }
        StorageError::WriterLocked => {
            "storage.backup_dir: another relay is making a backup there".to_owned()
        }
        StorageError::FilesystemRejected(FilesystemCause::MissingState) => {
            "storage.backup_dir: the directory does not exist".to_owned()
        }
        StorageError::FilesystemRejected(_) => {
            format!("storage.backup_dir: {}", describe_storage_error(error))
        }
        other => format!("the database cannot be copied: {other}"),
    };
    vec![reason]
}

/// A log that cannot be read any more is as bad as one that cannot be written.
pub(super) fn export_failure(error: RuntimeError) -> Failure {
    match error {
        RuntimeError::LimitExceeded => AdminRefusal::TooLarge.into(),
        error if is_busy(error) => AdminRefusal::Busy.into(),
        error => Failure::Fatal(error),
    }
}
