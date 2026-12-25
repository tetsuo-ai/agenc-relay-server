//! Shared observer, plan and fanout helpers for the state-core branch tests.
#![forbid(unsafe_code)]

use agenc_relay_crypto::StorageDigest;
use agenc_relay_domain::{
    CanonicalCommand, ChannelNameValue, ChannelTarget, DomainError, MutationPlan, PlanDecision,
};
use agenc_relay_storage::CommitReceipt;
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{ChannelInstanceId, TransactionId};

use super::*;
use crate::state_core::inbox::ConnectionClosePort;
use crate::state_core::{StateCore, StateCoreContext};
use crate::test_support::{Observed, RunParts, apply_live_plan, observer, plan_live};

/// Installs an observer on `state` and returns what it sees.
pub(super) fn observe(state: &mut StateCore) -> Observed {
    let (observer, observed) = observer();
    state.install_observer(observer);
    observed
}

/// A durable account-creation plan against the live revision.
pub(super) fn account_plan(context: &StateCoreContext, seed: u8) -> TestResult<MutationPlan> {
    let account = agenc_relay_domain::AccountState::new(
        agenc_relay_testkit::account_id(seed),
        [seed; 32],
        agenc_relay_testkit::generation(1)?,
        context.domain().revision(),
    );
    Ok(context.domain().plan_account_created(account)?)
}

/// Submits an administrative change that stores one audit event, and returns its reply.
pub(super) fn submit_audit(
    state: &mut StateCore,
) -> TestResult<(
    TransactionId,
    oneshot::Receiver<crate::state_core::admin::AdminCoreResult>,
)> {
    use agenc_relay_admin::AdminAuditPhase;

    use crate::state_core::admin::AdminCoreRequest;
    use crate::test_support::audit::audit_event;

    let (reply, response) = oneshot::channel();
    let request = AdminCoreRequest::CommitAudit {
        event: Box::new(audit_event(AdminAuditPhase::Observed, "MOTD")?),
        reply,
    };
    if let Some(exit) = state.step_admin_request(request, 0) {
        return Err(format!("audit commit ended the core: {exit:?}").into());
    }
    let pending = state
        .context
        .admin_commit
        .as_ref()
        .ok_or("no admin commit")?;
    Ok((pending.transaction_id, response))
}

/// What storage reports for the first batch of a fresh database.
pub(super) fn first_receipt(transaction_id: TransactionId) -> CommitReceipt {
    CommitReceipt {
        transaction_id,
        storage_commit_sequence: 2,
        state_generation: 1,
        logical_database_bytes: 1_024,
        bulk_database_bytes: 0,
        backup_stream_bytes: 1_024,
        rollback_guard_hash: StorageDigest::from_bytes([6; 32]),
        records: Vec::new(),
        range_deletions: Vec::new(),
    }
}

/// The ends that a test drives a running actor with.
pub(super) struct Controls {
    pub(super) inbox: mpsc::Sender<StateCoreMessage>,
    pub(super) closes: ConnectionClosePort,
    pub(super) lifecycle: LifecycleControl,
    pub(super) token: CancellationToken,
}

/// Runs `fixture` under a root token the driver may cancel and hands the
/// stopped core back for inspection.
pub(super) async fn run_fixture<Driver, Output>(
    fixture: &mut StateCoreFixture,
    driver: impl FnOnce(Controls) -> Driver,
) -> TestResult<(StateCoreExit, Output, StateCore)>
where
    Driver: Future<Output = TestResult<Output>>,
{
    run_parts(fixture.take_run_parts()?, driver).await
}

/// Runs a core that the test has taken out of its fixture.
pub(super) async fn run_parts<Driver, Output>(
    mut parts: RunParts,
    driver: impl FnOnce(Controls) -> Driver,
) -> TestResult<(StateCoreExit, Output, StateCore)>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (closes, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = CancellationToken::root();
    let driven = driver(Controls {
        inbox,
        closes,
        lifecycle,
        token: token.clone(),
    });
    let run = parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        token,
    );
    let (exit, output) = tokio::join!(run, driven);
    Ok((exit, output?, parts.state))
}

/// Applies a command of a user that changes something.
pub(super) fn change(
    context: &mut StateCoreContext,
    user: DomainTestIdentity,
    command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
) -> TestResult {
    let PlanDecision::Mutation(plan) = plan_live(context, user, command)? else {
        return Err("the command changes nothing".into());
    };
    apply_live_plan(context, plan)
}

/// Puts a user into a channel, which is made if it is not there.
pub(super) fn join(
    context: &mut StateCoreContext,
    user: DomainTestIdentity,
    name: &str,
) -> TestResult<ChannelInstanceId> {
    let name = ChannelNameValue::parse(name)?;
    let target = || ChannelTarget::new(name.clone(), false);
    change(context, user, &|| CanonicalCommand::join(vec![target()]))?;
    let channel = context.domain().resolve_channel(&name);
    channel.ok_or_else(|| "there is no such channel".into())
}
