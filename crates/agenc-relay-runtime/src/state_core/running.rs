//! The loop of the state owner. It does one step after the other, each to its end, so no step sees
//! what another has only half done.

use std::time::Duration;

use agenc_relay_types::MonotonicTick;
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::client_input::ClientInputs;
use super::inbox::{ConnectionCloseInbox, LifecycleRequest, MaintenanceEvent, StateCoreMessage};
use super::requests::Turns;
use super::stopping::Stopping;
use super::storing::{Rejection, storage_rejection_result};
use super::{IndeterminateCause, StateCore, StateCoreExit};
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{
    CryptoCompletionMessage, StorageCheckpointCompletionMessage, StorageCompletionMessage,
    StorageReadCompletionMessage,
};
use crate::cancel::CancellationToken;
use crate::federation::FederationInbound;
use crate::federation::link::{INBOUND_QUEUE_ITEMS, room_on_any};

/// How often the state owner shows that it is alive.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

const CHANNEL_CLOSED: StateCoreExit =
    StateCoreExit::Indeterminate(IndeterminateCause::CompletionChannelClosed);

impl StateCore {
    /// Runs until the relay stops, or until something has happened after which it may not go on.
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &mut self,
        mut inbox: mpsc::Receiver<StateCoreMessage>,
        mut physical_closes: ConnectionCloseInbox,
        mut lifecycle: mpsc::Receiver<LifecycleRequest>,
        mut storage: mpsc::Receiver<StorageCompletionMessage>,
        mut storage_reads: mpsc::Receiver<StorageReadCompletionMessage>,
        mut checkpoints: mpsc::Receiver<StorageCheckpointCompletionMessage>,
        mut crypto: mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
        token: CancellationToken,
    ) -> StateCoreExit {
        let mut is_cancelled = false;
        let mut stopping = Stopping::default();
        let mut prefer_client_input = false;
        let mut turns = Turns::new();
        let mut federation_served_last = false;
        let mut progress = every(PROGRESS_INTERVAL).await;
        loop {
            if let Some(exit) = self.install_ready_checkpoint() {
                return exit;
            }
            // A staged batch holds the inbox until storage answers, so every
            // connection observes its own commands in order and no other plan
            // advances the revision underneath the staged one.
            // Reads and crypto jobs that the router waits for are held as
            // well, because it may stage a plan to go on, and come before new
            // input. Few reads are held: without input only a timer asks for
            // another.
            let hold_inbox = self.storage_is_busy();
            let is_settled = !hold_inbox && self.router.is_settled();
            if is_settled {
                self.continue_stop(&mut stopping);
                if is_cancelled {
                    return StateCoreExit::Cancelled;
                }
            }
            let wake = self.context.next_wake();
            let wake = wake.map(|deadline| self.instant_of(deadline));
            let whowas = self.context.whowas.next_deadline();
            let whowas = whowas.map(|deadline| self.instant_of(deadline));
            // A sleep that was made in this pass is never ready at once. While
            // input keeps coming, only this check lets a timer fire.
            let is_wake_due = !hold_inbox && wake.is_some_and(|wake| wake <= Instant::now());
            // Alternate the two input lanes when both are ready. Checking the
            // receiver here cannot lose a wake: a late control message waits
            // behind at most the one client line selected in this iteration.
            let prefer_control = !prefer_client_input && (!inbox.is_empty() || inbox.is_closed());
            let lines_wait = self.lines_wait(&inbox);
            let is_requests_turn = !hold_inbox && turns.is_requests_turn(lines_wait);
            let works = is_requests_turn && self.router.has_work(&self.context);
            // Links with much to say take turns with all other input.
            let prefer_others = federation_served_last && self.others_wait(&inbox, wake);
            let is_links_turn = !hold_inbox && !prefer_others;
            let links_without_room = self.router.links_without_room();
            let exit = tokio::select! {
                biased;
                () = token.cancelled(), if !is_cancelled => {
                    is_cancelled = true;
                    self.context.quiescing = true;
                    None
                },
                Some(request) = lifecycle.recv() => {
                    self.context.quiescing = true;
                    stopping.ask(request)
                },
                request = next(self.reload.as_mut().map(|inbox| &mut inbox.requests)) => {
                    self.step_reload(request);
                    None
                },
                _ = progress.tick() => {
                    self.maintain_history();
                    self.liveness.record_state_core(self.context.now());
                    None
                },
                () = std::future::ready(()), if self.has_batch_to_submit() => self.step_batch(),
                Some(notice) = physical_closes.recv() => self.step_physical_close(notice),
                () = until(whowas) => {
                    self.context.whowas.expire(self.context.now());
                    None
                },
                Some(message) = storage_reads.recv(), if !hold_inbox => {
                    self.context.storage_result_taken(&message);
                    self.router.storage_read_completed(&mut self.context, message);
                    None
                },
                Some(message) = crypto.recv(), if !hold_inbox => {
                    self.context.crypto.result_taken(message.job_id);
                    self.router.crypto_completed(&mut self.context, message);
                    None
                },
                request = next(self.admin.as_mut()), if !hold_inbox => {
                    let waiting = self.waiting_input(&inbox, &physical_closes);
                    self.step_admin_request(request, waiting)
                },
                () = std::future::ready(()), if is_wake_due => {
                    self.step_wake();
                    None
                },
                message = next(self.federation.as_mut()), if is_links_turn && self.router.takes_link_messages() => {
                    federation_served_last = true;
                    self.step_federation(message);
                    None
                },
                () = std::future::ready(()), if is_links_turn && self.router.has_federation_work() => {
                    federation_served_last = true;
                    self.router.continue_federation(&mut self.context);
                    None
                },
                () = room_on_any(&links_without_room), if is_links_turn && !links_without_room.is_empty() => {
                    federation_served_last = true;
                    self.router.continue_federation(&mut self.context);
                    None
                },
                completion = checkpoints.recv() => match completion {
                    Some(message) => self.step_checkpoint_completion(message),
                    None => Some(CHANNEL_CLOSED),
                },
                completion = storage.recv() => match completion {
                    Some(message) => {
                        self.context.others_wait = has_message(self.admin.as_ref())
                            || has_message(self.federation.as_ref())
                            || !storage_reads.is_empty()
                            || !crypto.is_empty()
                            || self.others_wait(&inbox, wake);
                        self.step_completion(message)
                    }
                    None => Some(CHANNEL_CLOSED),
                },
                event = next(self.maintenance.as_mut()), if !hold_inbox => {
                    federation_served_last = false;
                    self.step_maintenance(event);
                    None
                },
                request = next(self.requests.as_mut()), if is_requests_turn => {
                    turns.requests_handled();
                    federation_served_last = false;
                    self.step_requests(request);
                    None
                },
                () = std::future::ready(()), if works => {
                    turns.requests_handled();
                    federation_served_last = false;
                    self.step_work();
                    None
                },
                message = next_line(self.client_inputs.as_ref()), if !prefer_control && !hold_inbox => {
                    prefer_client_input = false;
                    federation_served_last = false;
                    let exit = self.step_message(message);
                    turns.line_handled(self.storage_is_busy());
                    exit
                },
                message = inbox.recv(), if !hold_inbox => {
                    prefer_client_input = true;
                    federation_served_last = false;
                    let exit = match message {
                        Some(StateCoreMessage::Opened { .. }) if self.context.quiescing => None,
                        Some(message) => self.step_message(message),
                        None => Some(StateCoreExit::InboxClosed),
                    };
                    turns.line_handled(self.storage_is_busy());
                    exit
                },
                () = until(wake) => {
                    self.step_wake();
                    None
                },
                () = std::future::ready(()), if !hold_inbox && self.router.has_idle_work() => {
                    self.router.continue_idle_work(&mut self.context);
                    None
                },
            };
            if let Some(exit) = exit.or_else(|| self.finish_departures()) {
                return exit;
            }
        }
    }

    /// Whether lines of clients wait.
    fn lines_wait(&self, inbox: &mpsc::Receiver<StateCoreMessage>) -> bool {
        let inputs = self.client_inputs.as_ref();
        !inbox.is_empty() || inputs.is_some_and(|inputs| inputs.len() != 0)
    }

    /// How many lines and requests of clients, ends of connections and messages of links wait.
    pub(super) fn waiting_input(
        &self,
        inbox: &mpsc::Receiver<StateCoreMessage>,
        physical_closes: &ConnectionCloseInbox,
    ) -> usize {
        [
            inbox.len(),
            self.client_inputs.as_ref().map_or(0, ClientInputs::len),
            physical_closes.len(),
            self.requests.as_ref().map_or(0, mpsc::Receiver::len),
            self.federation.as_ref().map_or(0, mpsc::Receiver::len),
        ]
        .iter()
        .sum()
    }

    /// Whether the state owner has anything to do but for a link.
    fn others_wait(&self, inbox: &mpsc::Receiver<StateCoreMessage>, wake: Option<Instant>) -> bool {
        has_message(self.maintenance.as_ref())
            || self.lines_wait(inbox)
            || inbox.is_closed()
            || has_message(self.requests.as_ref())
            || self.router.has_work(&self.context)
            || wake.is_some_and(|wake| wake <= Instant::now())
    }

    /// When the clock of the relay shows this tick.
    fn instant_of(&self, deadline: MonotonicTick) -> Instant {
        let delay = deadline.get().saturating_sub(self.context.now().get());
        Instant::now() + Duration::from_millis(delay)
    }

    pub(super) fn step_maintenance(&mut self, event: MaintenanceEvent) {
        if event == MaintenanceEvent::Minute {
            self.context.check_drift();
            let now = self.context.now();
            self.context.buckets.forget_full(now);
            if let Some(observer) = &self.context.observer {
                observer.minute_is_over();
            }
        }
        self.router.maintenance(&mut self.context, event);
    }

    /// Hands over the link messages that have arrived together. One that
    /// opens a batch ends the run; the others wait for its receipt.
    fn step_federation(&mut self, first: FederationInbound) {
        self.router.federation_inbound(&mut self.context, first);
        for _ in 1..INBOUND_QUEUE_ITEMS {
            if self.context.is_storing() {
                break;
            }
            let next = self.federation.as_mut().map(mpsc::Receiver::try_recv);
            let Some(Ok(message)) = next else { break };
            self.router.federation_inbound(&mut self.context, message);
        }
        self.router.continue_federation(&mut self.context);
    }

    /// Whether a batch is staged that storage can have now.
    pub(super) fn has_batch_to_submit(&self) -> bool {
        self.context.has_staged_batch() && self.checkpoint_pending.is_none()
    }

    /// Hands the staged batch to storage; `Some` ends the loop.
    pub(super) fn step_batch(&mut self) -> Option<StateCoreExit> {
        match self.context.submit_batch() {
            Ok(None) => None,
            Ok(Some(rejection)) => {
                self.report_rejection(rejection);
                self.router.batch_settled(&mut self.context);
                None
            }
            Err(exit) => Some(exit),
        }
    }

    pub(super) fn report_rejection(&mut self, rejection: Rejection) {
        let Rejection { mut origin, error } = rejection;
        let result = storage_rejection_result(error);
        self.context.complete_staged_origin(&mut origin, result);
        self.router.batch_rejected(&mut self.context, origin, error);
    }

    /// Takes an answer of the storage; `Some` ends the loop.
    pub(super) fn step_completion(
        &mut self,
        message: StorageCompletionMessage,
    ) -> Option<StateCoreExit> {
        let exit = match self.context.admin_commit.take() {
            Some(pending) => self.finish_admin_commit(pending, message),
            None => match self.context.consume_completion(message) {
                Ok(None) => {
                    self.router.batch_applied(&mut self.context);
                    None
                }
                Ok(Some(rejection)) => {
                    self.report_rejection(rejection);
                    None
                }
                Err(exit) => Some(exit),
            },
        };
        if exit.is_none() {
            self.router.batch_settled(&mut self.context);
            self.maintain_history();
        }
        exit
    }

    /// Fires every due timer.
    pub fn step_wake(&mut self) {
        let now = self.context.now();
        self.context.whowas.expire(now);
        while let Some(entry) = self.context.timers.pop_due(now) {
            self.router.timer_fired(&mut self.context, entry);
        }
        if self.context.ends_tidying_pause(now) && !self.context.is_storing() {
            self.router.batch_settled(&mut self.context);
        }
        // A due timer can page a query or retry a fanout, so the same
        // 95-percent class applies to time-driven output as to input.
        let _evicted = self.context.shed_overloaded_connections();
    }
}

/// Waits for the next message. There is none without a channel, and none when it is closed.
async fn next<T>(channel: Option<&mut mpsc::Receiver<T>>) -> T {
    if let Some(channel) = channel
        && let Some(message) = channel.recv().await
    {
        return message;
    }
    std::future::pending().await
}

/// Waits for the next line of a client.
async fn next_line(inputs: Option<&ClientInputs>) -> StateCoreMessage {
    match inputs {
        Some(inputs) => inputs.recv().await,
        None => std::future::pending().await,
    }
}

fn has_message<T>(channel: Option<&mpsc::Receiver<T>>) -> bool {
    channel.is_some_and(|channel| !channel.is_empty())
}

/// Waits until this time, or for ever if there is none.
async fn until(time: Option<Instant>) {
    match time {
        Some(time) => tokio::time::sleep_until(time).await,
        None => std::future::pending().await,
    }
}

/// Ticks for the first time when a period is over.
async fn every(period: Duration) -> Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval.tick().await;
    interval
}
