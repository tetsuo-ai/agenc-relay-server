//! Integrity checkpoints beside the batches: the core goes on while storage reads the rows for one,
//! and only the installation holds the batches back.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use agenc_relay_admin::AdminAuditPhase;
use agenc_relay_storage::{
    CheckpointOutcome, ReadPlan, StorageError, StorageFaultBoundary, StorageFaultCase,
    StorageFaultInjector, StorageFaultSite, StoragePort, StoredKey, TableId,
};
use agenc_relay_testkit::account_id;
use agenc_relay_types::Generation;

use super::reload_barrier_fences::begin_audited_reload;
use super::run_loop_barriers::motd_reload;
use super::support::{account_plan, observe, run_parts, submit_audit};
use super::*;
use crate::runtime_config::{ReloadCoreRequest, ReloadOutcome, RuntimeConfigHandle};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCore, StateCoreContext,
};
use crate::test_support::audit::audit_event;
use crate::test_support::{RunParts, golden_snapshot, login_rows, varied_entropy};

/// Longer than storage needs on a busy machine, so that a wait without an end fails its test.
const PATIENCE: Duration = Duration::from_secs(20);

/// Storage that reads the rows for a checkpoint when this many batches are stored, but only once
/// the test releases it.
fn held_after(batches: u64) -> StorageFaultInjector {
    StorageFaultInjector::disabled()
        .with_checkpoint_after(batches)
        .with_held_checkpoint_scan()
}

fn fixture_over(
    storage: &StorageFaultInjector,
    has_real_clock: bool,
) -> TestResult<StateCoreFixture> {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.restart_with_faults(varied_entropy(), has_real_clock, storage.clone())?;
    Ok(fixture)
}

/// Stages a new account with its login, without which a start refuses it.
fn stage(context: &mut StateCoreContext, seed: u8) -> TestResult {
    let plan = account_plan(context, seed)?;
    let (account, generation) = (account_id(seed), Generation::new(1)?);
    let rows = login_rows(account, plan.resulting_revision(), generation, seed)?;
    let staged = context.stage_durable_with_records(plan, FanoutRequest::empty(), None, rows);
    staged.map_err(|refused| format!("{refused:?}"))?;
    Ok(())
}

/// Stores an account before the core runs.
async fn store_early(fixture: &mut StateCoreFixture, seed: u8) -> TestResult {
    stage(fixture.context_mut()?, seed)?;
    fixture.commit_staged_batch().await
}

/// What the core does first in each pass: it installs a checkpoint, or else hands the staged batch
/// to storage.
fn begin_pass(state: &mut StateCore) -> Option<StateCoreExit> {
    let exit = state.install_ready_checkpoint();
    if exit.is_none() && state.has_batch_to_submit() {
        return state.step_batch();
    }
    exit
}

/// Hands the answer of storage to the core.
async fn step_answer(parts: &mut RunParts) -> TestResult {
    let answer = parts.storage.recv().await.ok_or("no answer")?;
    assert_eq!(parts.state.step_completion(answer), None);
    Ok(())
}

/// Stores a new account.
async fn store(parts: &mut RunParts, seed: u8) -> TestResult {
    stage(&mut parts.state.context, seed)?;
    assert_eq!(begin_pass(&mut parts.state), None);
    assert!(parts.state.context.has_submitted_batch());
    step_answer(parts).await
}

/// Waits until this is so.
async fn until(mut is_so: impl FnMut() -> TestResult<bool>) -> TestResult {
    let end = Instant::now() + PATIENCE;
    while !is_so()? {
        if Instant::now() > end {
            return Err("it takes too long".into());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

/// Has storage read all rows for a checkpoint. It reads none for the one after that, which may be
/// due at once.
async fn finish_scan(storage: &StorageFaultInjector, state: &StateCore) -> TestResult {
    storage.release_checkpoint_scan();
    until(|| Ok(state.storage_limit_writer.checkpoint_ready()?)).await?;
    storage.hold_checkpoint_scan();
    Ok(())
}

/// The number of commits, as storage knows it.
fn stored_commits(port: &StoragePort) -> TestResult<u64> {
    let plan = ReadPlan::exact(TableId::Account, StoredKey::new(vec![1; 16])?);
    Ok(port.try_read(plan)?.wait()?.storage_commit_sequence)
}

/// Opens the storage again and requires these accounts.
fn assert_stored(mut fixture: StateCoreFixture, seeds: impl Iterator<Item = u8>) -> TestResult {
    fixture.restart_storage(varied_entropy(), false)?;
    let domain = fixture.context_mut()?.domain();
    for seed in seeds {
        assert!(domain.account(account_id(seed)).is_some(), "{seed}");
    }
    Ok(())
}

#[tokio::test]
async fn batches_go_on_during_a_scan_and_wait_only_for_the_installation() -> TestResult {
    let storage = held_after(4);
    let mut fixture = fixture_over(&storage, false)?;
    let mut parts = fixture.take_run_parts()?;
    for seed in 1..=6 {
        store(&mut parts, seed).await?;
        assert_eq!(parts.state.checkpoint_pending, None, "{seed}");
    }
    finish_scan(&storage, &parts.state).await?;

    // The checkpoint goes before the next batch.
    let head = parts.state.context.head;
    stage(&mut parts.state.context, 7)?;
    assert_eq!(begin_pass(&mut parts.state), None);
    assert!(parts.state.checkpoint_pending.is_some());
    assert_eq!(begin_pass(&mut parts.state), None);
    assert!(parts.state.context.has_staged_batch());

    let answer = parts.checkpoints.recv().await.ok_or("no answer")?;
    let CheckpointOutcome::Installed(receipt) = answer.outcome else {
        return Err("the checkpoint was not installed".into());
    };
    let batches = receipt.installation_manifest_sequence - receipt.cut_manifest_sequence;
    assert_eq!(batches, 2, "they were stored after the cut");
    assert_eq!(parts.state.step_checkpoint_completion(answer), None);
    assert_eq!(
        parts.state.context.head.storage_commit_sequence,
        head.storage_commit_sequence + 1
    );
    assert_eq!(begin_pass(&mut parts.state), None);
    assert!(parts.state.context.has_submitted_batch());
    step_answer(&mut parts).await?;
    assert_eq!(
        parts.state.context.head.storage_commit_sequence,
        head.storage_commit_sequence + 2
    );

    drop(parts);
    assert_stored(fixture, 1..=7)
}

#[tokio::test]
async fn nothing_is_installed_before_the_answer_to_a_batch() -> TestResult {
    for by_an_operator in [false, true] {
        let storage = held_after(1);
        let mut fixture = fixture_over(&storage, false)?;
        let mut parts = fixture.take_run_parts()?;
        store(&mut parts, 1).await?;
        if by_an_operator {
            let _reply = submit_audit(&mut parts.state)?;
        } else {
            stage(&mut parts.state.context, 2)?;
            assert_eq!(begin_pass(&mut parts.state), None);
        }
        finish_scan(&storage, &parts.state).await?;
        until(|| Ok(!parts.storage.is_empty())).await?;

        assert_eq!(begin_pass(&mut parts.state), None);
        assert_eq!(parts.state.checkpoint_pending, None);
        step_answer(&mut parts).await?;
        assert_eq!(begin_pass(&mut parts.state), None);
        assert!(parts.state.checkpoint_pending.is_some());
    }
    Ok(())
}

/// Stages one account after the other, each as soon as the last one is stored.
struct Accounts {
    stored: u8,
    enough: u8,
    done: Option<oneshot::Sender<()>>,
}

impl CommandRouter for Accounts {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn batch_settled(&mut self, context: &mut StateCoreContext) {
        self.stored += 1;
        if self.stored < self.enough && stage(context, self.stored + 1).is_ok() {
            return;
        }
        if let Some(done) = self.done.take() {
            let _sent = done.send(());
        }
    }
}

#[tokio::test]
async fn a_running_core_installs_checkpoints_between_its_batches() -> TestResult {
    const BATCHES: u8 = 60;
    let storage = StorageFaultInjector::disabled().with_checkpoint_after(5);
    let mut fixture = fixture_over(&storage, true)?;
    let (done, is_done) = oneshot::channel();
    let state = fixture.state_mut()?;
    state.router = Box::new(Accounts {
        stored: 0,
        enough: BATCHES,
        done: Some(done),
    });
    let before = state.context.head.storage_commit_sequence;
    stage(&mut state.context, 1)?;
    let (exit, _inbox, state) = run_parts(fixture.take_run_parts()?, |controls| async move {
        tokio::time::timeout(PATIENCE, is_done).await??;
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(controls.inbox)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    let stored = state.context.head.storage_commit_sequence - before;
    let checkpoints = stored - u64::from(BATCHES);
    assert!(checkpoints >= 2, "{checkpoints}");
    drop(state);
    assert_stored(fixture, 1..=BATCHES)
}

#[tokio::test]
async fn a_core_without_work_installs_a_checkpoint_before_it_serves_an_operator() -> TestResult {
    // The batch of the operator is not enough for the next one.
    let storage = held_after(2);
    let mut fixture = fixture_over(&storage, true)?;
    let operator = fixture.install_admin_port()?;
    store_early(&mut fixture, 1).await?;
    store_early(&mut fixture, 2).await?;
    let parts = fixture.take_run_parts()?;
    finish_scan(&storage, &parts.state).await?;
    let port = parts.state.context.bridge.port().clone();
    let before = stored_commits(&port)?;

    // The request is there before the core begins, and gets its answer after the installation.
    let event = audit_event(AdminAuditPhase::Observed, "MOTD")?;
    let request = tokio::spawn(async move { operator.commit_audit(event).await });
    tokio::task::yield_now().await;
    let (exit, _inbox, state) = run_parts(parts, |controls| async move {
        assert_eq!(tokio::time::timeout(PATIENCE, request).await??, Ok(()));
        until(|| Ok(stored_commits(&port)? == before + 2)).await?;
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(controls.inbox)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    assert_eq!(state.context.head.storage_commit_sequence, before + 2);
    assert_eq!(state.checkpoint_pending, None);
    Ok(())
}

#[tokio::test]
async fn a_refused_checkpoint_is_logged_and_the_batches_go_on() -> TestResult {
    for site in [
        StorageFaultSite::CheckpointScan,
        StorageFaultSite::CheckpointInstall,
    ] {
        let boundary = StorageFaultBoundary::Before;
        let storage = StorageFaultInjector::new(StorageFaultCase { site, boundary }, 1)?
            .with_checkpoint_after(2)
            .with_held_checkpoint_scan();
        let mut fixture = fixture_over(&storage, false)?;
        let observed = observe(fixture.state_mut()?);
        let mut parts = fixture.take_run_parts()?;
        let before = parts.state.context.head.storage_commit_sequence;
        store(&mut parts, 1).await?;
        store(&mut parts, 2).await?;
        finish_scan(&storage, &parts.state).await?;
        assert_eq!(parts.state.install_ready_checkpoint(), None);
        let answer = parts.checkpoints.recv().await.ok_or("no answer")?;
        assert!(matches!(
            answer.outcome,
            CheckpointOutcome::Rejected(StorageError::DatabaseRejected)
        ));
        assert_eq!(parts.state.step_checkpoint_completion(answer), None);

        // Storage waits for some more batches before it tries again.
        store(&mut parts, 3).await?;
        let stored = parts.state.context.head.storage_commit_sequence - before;
        assert_eq!(stored, 3);
        assert!(!parts.state.storage_limit_writer.checkpoint_ready()?);
        store(&mut parts, 4).await?;
        finish_scan(&storage, &parts.state).await?;
        assert_eq!(parts.state.install_ready_checkpoint(), None);
        let answer = parts.checkpoints.recv().await.ok_or("no answer")?;
        assert!(matches!(answer.outcome, CheckpointOutcome::Installed(_)));
        assert_eq!(parts.state.step_checkpoint_completion(answer), None);

        drop(parts);
        assert_stored(fixture, 1..=4)?;
        let refused = |line: &&String| line.contains("event=integrity_checkpoint_refused");
        let lines = observed.log().await;
        let lines: Vec<_> = lines.iter().filter(refused).collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("error=storage_unavailable"), "{lines:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_stop_waits_for_no_scan_and_installs_nothing() -> TestResult {
    let storage = held_after(1);
    let mut fixture = fixture_over(&storage, true)?;
    store_early(&mut fixture, 1).await?;
    let parts = fixture.take_run_parts()?;
    let (exit, _inbox, state) = run_parts(parts, |controls| async move {
        for phase in [
            LifecyclePhase::Quiesce,
            LifecyclePhase::Drain,
            LifecyclePhase::Flush,
            LifecyclePhase::Stop,
        ] {
            let ended = tokio::time::timeout(PATIENCE, controls.lifecycle.request(phase)).await?;
            assert_eq!(ended, Ok(()), "{phase:?}");
        }
        Ok(controls.inbox)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    drop(state);
    assert_stored(fixture, 1..=1)?;

    // The same if storage has read the rows already.
    let storage = held_after(1);
    let mut fixture = fixture_over(&storage, false)?;
    store_early(&mut fixture, 1).await?;
    let state = fixture.state_mut()?;
    finish_scan(&storage, state).await?;
    state.context.quiescing = true;
    assert_eq!(state.install_ready_checkpoint(), None);
    assert_eq!(state.checkpoint_pending, None);
    Ok(())
}

#[tokio::test]
async fn nothing_is_installed_while_the_outcome_of_a_reload_is_open() -> TestResult {
    let storage = held_after(1);
    let mut fixture = fixture_over(&storage, false)?;
    store_early(&mut fixture, 1).await?;
    let _activation = begin_audited_reload(&mut fixture)?;
    let state = fixture.state_mut()?;
    finish_scan(&storage, state).await?;
    assert_eq!(state.install_ready_checkpoint(), None);
    assert_eq!(state.checkpoint_pending, None);

    state.reload_provisional = None;
    assert_eq!(state.install_ready_checkpoint(), None);
    assert!(state.checkpoint_pending.is_some());
    Ok(())
}

#[tokio::test]
async fn a_reload_does_not_wait_for_a_scan() -> TestResult {
    let storage = held_after(1);
    let mut fixture = fixture_over(&storage, true)?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let (port, _admission) = fixture.install_reload_port(handle.clone())?;
    store_early(&mut fixture, 1).await?;
    let stored = fixture.context_mut()?.head;
    let (exit, _inbox, state) = run_parts(fixture.take_run_parts()?, |controls| async move {
        let reload = port.activate_signal(motd_reload(&handle, "Scan")?);
        let outcome = tokio::time::timeout(PATIENCE, reload).await?;
        assert!(matches!(outcome, ReloadOutcome::Applied(_)), "{outcome:?}");
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(controls.inbox)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    assert_eq!(state.context.head, stored);
    Ok(())
}

#[tokio::test]
async fn a_reload_waits_for_an_installation() -> TestResult {
    let storage = held_after(1);
    let mut fixture = fixture_over(&storage, true)?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let _port = fixture.install_reload_port(handle.clone())?;
    store_early(&mut fixture, 1).await?;
    let mut parts = fixture.take_run_parts()?;
    let before = parts.state.context.head.storage_commit_sequence;

    // The rows are read and the reload is there before the core begins.
    finish_scan(&storage, &parts.state).await?;
    let (reply, mut reload) = oneshot::channel();
    let request = ReloadCoreRequest::ActivateSignal {
        prepared: Box::new(motd_reload(&handle, "Installation")?),
        reply,
    };
    assert_eq!(parts.state.step_reload_request(request), None);

    let (forward, checkpoints) = mpsc::channel(1);
    let mut answers = std::mem::replace(&mut parts.checkpoints, checkpoints);
    let (exit, _ends, state) = run_parts(parts, |controls| async move {
        let answer = tokio::time::timeout(PATIENCE, answers.recv()).await?;
        let early = tokio::time::timeout(Duration::from_millis(100), &mut reload).await;
        assert!(early.is_err(), "{early:?}");
        forward.send(answer.ok_or("no answer")?).await?;
        let outcome = tokio::time::timeout(PATIENCE, reload).await??;
        assert!(matches!(outcome, ReloadOutcome::Applied(_)), "{outcome:?}");
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok((controls.inbox, forward))
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    let stored = state.context.head.storage_commit_sequence - before;
    assert_eq!(stored, 1, "the checkpoint");
    Ok(())
}
