//! How the daemon and the administration tell each other that the relay stops.

use tokio::sync::{mpsc, oneshot};

/// What an operator wants of the whole process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdminProcessAction {
    /// Stop.
    Die,
    /// Stop, and tell the service manager to start again.
    Restart,
}

pub(crate) type AdminProcessInbox = mpsc::Receiver<AdminProcessAction>;

/// The channel on which the owner asks the daemon to stop. There is no second request: after the
/// first one the daemon stops anyway.
pub(crate) fn admin_process_channel() -> (mpsc::Sender<AdminProcessAction>, AdminProcessInbox) {
    mpsc::channel(1)
}

/// The owner has ended before it was asked to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdminOwnerGone;

/// How the daemon ends the administration, in two steps.
pub(crate) struct AdminLifecycleControl {
    steps: mpsc::Sender<oneshot::Sender<()>>,
}

impl AdminLifecycleControl {
    /// The first step: the owner gives up the command that is running and takes no more.
    pub(crate) async fn quiesce(&self) -> Result<(), AdminOwnerGone> {
        self.next_step().await
    }

    /// The second step: the owner says goodbye to every operator. The connections end when they
    /// have written that.
    pub(crate) async fn drain(&self) -> Result<(), AdminOwnerGone> {
        self.next_step().await
    }

    async fn next_step(&self) -> Result<(), AdminOwnerGone> {
        let (done, wait) = oneshot::channel();
        self.steps.send(done).await.map_err(|_| AdminOwnerGone)?;
        wait.await.map_err(|_| AdminOwnerGone)
    }
}

/// The owner's side: each step brings the sender with which the owner says that it is done.
pub(crate) type AdminLifecycleInbox = mpsc::Receiver<oneshot::Sender<()>>;

pub(crate) fn admin_lifecycle_channel() -> (AdminLifecycleControl, AdminLifecycleInbox) {
    let (steps, inbox) = mpsc::channel(1);
    (AdminLifecycleControl { steps }, inbox)
}
