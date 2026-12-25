//! What stands between the owner and the state owner.
#![forbid(unsafe_code)]

use std::mem;
use std::sync::{Mutex, PoisonError};

use agenc_relay_admin::AdminAuditPhase;
use tokio::sync::oneshot;

use super::support::soon;
use crate::state_core::admin::{
    AdminCoreFailure, AdminCoreInbox, AdminCorePort, AdminCoreRequest, AdminCoreResult, PeerLinks,
};
use crate::sync::Arc;
use crate::test_support::TestResult;

/// Something that the owner asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    /// To store an event that stands for no change.
    Event(AdminAuditPhase),
    /// To make a change and to store its event.
    Mutation,
    Checkpoint,
    Snapshot,
    Show,
    Links,
    Kill,
    /// To lock a peer out.
    LockOut,
    /// To let it in again.
    LetIn,
}

impl Step {
    fn of(request: &AdminCoreRequest) -> Self {
        match request {
            AdminCoreRequest::CommitAudit { event, .. } => Self::Event(event.tbs().phase),
            AdminCoreRequest::CommitMutation { .. } => Self::Mutation,
            AdminCoreRequest::CommitRetention { .. } => Self::Checkpoint,
            AdminCoreRequest::Snapshot { .. } => Self::Snapshot,
            AdminCoreRequest::Show { .. } => Self::Show,
            AdminCoreRequest::Links { .. } => Self::Links,
            AdminCoreRequest::Kill { .. } => Self::Kill,
            AdminCoreRequest::PeerQuarantine { is_locked_out, .. } => {
                if *is_locked_out {
                    Self::LockOut
                } else {
                    Self::LetIn
                }
            }
        }
    }
}

/// What the tap does with a request instead of handing it on.
enum Act {
    /// It answers in the place of the state owner, who hears nothing of it.
    Answer(AdminCoreResult),
    /// It says in the place of the state owner what the links do.
    ShowLinks(PeerLinks),
    /// It waits before it hands the request on.
    Hold {
        reached: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    /// It hands the request on, but the owner never gets the answer.
    Swallow(oneshot::Sender<AdminCoreResult>),
}

#[derive(Default)]
struct Plan {
    steps: Vec<Step>,
    acts: Vec<(Step, Act)>,
}

/// The test's side of the tap.
#[derive(Clone, Default)]
pub(super) struct Tap(Arc<Mutex<Plan>>);

/// A request that waits.
pub(super) struct Held {
    reached: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

impl Held {
    /// Waits until the request is there.
    pub(super) async fn reached(&mut self) -> TestResult {
        Ok(soon(&mut self.reached).await??)
    }

    /// Lets the request go on.
    pub(super) fn release(self) {
        let _gone = self.release.send(());
    }
}

impl Tap {
    /// What the owner has asked for since the last call.
    pub(super) fn steps(&self) -> Vec<Step> {
        mem::take(&mut self.plan().steps)
    }

    /// Refuses the next request of this kind.
    pub(super) fn refuse(&self, step: Step, failure: AdminCoreFailure) {
        self.answer(step, Err(failure));
    }

    /// Answers the next request of this kind in the place of the state owner.
    pub(super) fn answer(&self, step: Step, result: AdminCoreResult) {
        self.plan().acts.push((step, Act::Answer(result)));
    }

    /// Says in the place of the state owner what the links do.
    pub(super) fn show_links(&self, links: PeerLinks) {
        self.plan().acts.push((Step::Links, Act::ShowLinks(links)));
    }

    /// Lets the next request of this kind wait.
    pub(super) fn hold(&self, step: Step) -> Held {
        let (reached, is_reached) = oneshot::channel();
        let (release, is_released) = oneshot::channel();
        let hold = Act::Hold {
            reached,
            release: is_released,
        };
        self.plan().acts.push((step, hold));
        Held {
            reached: is_reached,
            release,
        }
    }

    /// Lets the state owner carry out the next request of this kind, but the owner waits for the
    /// answer in vain. So a relay stands still that is about to lose its power. The result is the
    /// answer.
    pub(super) fn swallow(&self, step: Step) -> oneshot::Receiver<AdminCoreResult> {
        let (sender, answer) = oneshot::channel();
        self.plan().acts.push((step, Act::Swallow(sender)));
        answer
    }

    /// Carries the requests of the owner to the state owner.
    pub(super) async fn run(self, mut inbox: AdminCoreInbox, core: AdminCorePort) {
        let mut unanswered = Vec::new();
        while let Some(mut request) = inbox.recv().await {
            match self.next_act(Step::of(&request)) {
                None => {}
                Some(Act::Answer(result)) => {
                    answer(request, result);
                    continue;
                }
                Some(Act::ShowLinks(links)) => {
                    if let AdminCoreRequest::Links { reply } = request {
                        let _owner_is_gone = reply.send(Ok(links));
                    }
                    continue;
                }
                Some(Act::Hold { reached, release }) => {
                    let _test_is_over = reached.send(());
                    let _test_is_over = release.await;
                }
                Some(Act::Swallow(sender)) => {
                    let (own, answer) = oneshot::channel();
                    unanswered.extend(reply_of(&mut request).map(|reply| mem::replace(reply, own)));
                    let _passed_on = core.pass_on(request).await;
                    let answer = answer.await.unwrap_or(Err(AdminCoreFailure::Unavailable));
                    let _test_is_over = sender.send(answer);
                    continue;
                }
            }
            let _passed_on = core.pass_on(request).await;
        }
    }

    fn next_act(&self, step: Step) -> Option<Act> {
        let mut plan = self.plan();
        plan.steps.push(step);
        let planned = plan.acts.iter().position(|(planned, _)| *planned == step)?;
        Some(plan.acts.remove(planned).1)
    }

    fn plan(&self) -> std::sync::MutexGuard<'_, Plan> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Where the answer goes, if it says only whether something is done.
fn reply_of(request: &mut AdminCoreRequest) -> Option<&mut oneshot::Sender<AdminCoreResult>> {
    match request {
        AdminCoreRequest::CommitAudit { reply, .. }
        | AdminCoreRequest::CommitMutation { reply, .. }
        | AdminCoreRequest::CommitRetention { reply, .. }
        | AdminCoreRequest::Kill { reply, .. }
        | AdminCoreRequest::PeerQuarantine { reply, .. } => Some(reply),
        AdminCoreRequest::Snapshot { .. }
        | AdminCoreRequest::Show { .. }
        | AdminCoreRequest::Links { .. } => None,
    }
}

/// Answers a request. A question can only be refused.
fn answer(mut request: AdminCoreRequest, result: AdminCoreResult) {
    if let Some(reply) = reply_of(&mut request) {
        let (nobody, _) = oneshot::channel();
        let _owner_is_gone = mem::replace(reply, nobody).send(result);
        return;
    }
    let Err(failure) = result else { return };
    match request {
        AdminCoreRequest::Snapshot { reply } => drop(reply.send(Err(failure))),
        AdminCoreRequest::Show { reply, .. } => drop(reply.send(Err(failure))),
        AdminCoreRequest::Links { reply } => drop(reply.send(Err(failure))),
        _ => {}
    }
}
