//! What the clients of a node are told about the nicknames they monitor.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::{MAX_COMMAND_BYTES, WireMessage};
use agenc_relay_crypto::StorageDigest;
use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelNameValue, ChannelTarget, DomainError,
    MAX_MONITORED_NICKNAMES, MutationPlan, NicknameValue, PlanDecision, PresenceChange,
    PresenceCommand, PresencePolicy,
};
use agenc_relay_storage::{CommitOutcome, CommitReceipt};
use agenc_relay_testkit::DomainTestIdentity;

use super::support::empty_fanout;
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::state_core::presence::presence_lines;
use crate::state_core::{BatchStep, StateCoreContext};
use crate::test_support::{
    apply_live_plan, bind_live_session, negotiated_capabilities, plan_live, seed_account,
    seed_session,
};

fn planned(
    context: &StateCoreContext,
    user: DomainTestIdentity,
    command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
) -> TestResult<MutationPlan> {
    match plan_live(context, user, command)? {
        PlanDecision::Mutation(plan) => Ok(plan),
        _ => Err("the command changes nothing".into()),
    }
}

fn monitor(context: &mut StateCoreContext, watcher: DomainTestIdentity, name: &str) -> TestResult {
    let nickname = NicknameValue::parse(name)?;
    let add = || CanonicalCommand::presence(PresenceCommand::MonitorAdd(vec![nickname.clone()]));
    let plan = planned(context, watcher, &add)?;
    apply_live_plan(context, plan)
}

fn join(context: &mut StateCoreContext, member: DomainTestIdentity) -> TestResult {
    let name = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    let plan = planned(context, member, &join)?;
    apply_live_plan(context, plan)
}

#[test]
fn watchers_are_told_only_with_the_capability() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let bob = seed_session(context, 3, "bob", None)?;
    let mut sinks = Vec::new();
    for (seed, nickname, capabilities) in
        [(1, "alice", &["monitor"][..]), (2, "carol", &["setname"])]
    {
        let watcher = seed_session(context, seed, nickname, None)?;
        let capabilities = negotiated_capabilities(capabilities)?;
        sinks.push(bind_live_session(
            context,
            u64::from(seed),
            watcher,
            capabilities,
            true,
        )?);
        monitor(context, watcher, "Bob")?;
        join(context, watcher)?;
    }
    join(context, bob)?;
    let plan = context.domain().plan_session_disconnected(bob.user_id)?;
    apply_live_plan(context, plan)?;
    let told: Vec<_> = sinks.iter().map(|sink| sink.lines()).collect();
    assert_eq!(
        told,
        [
            vec![":server.example 730 * :bob", ":server.example 731 * :bob"],
            Vec::new()
        ]
    );
    Ok(())
}

#[test]
fn a_durable_change_is_told_once_it_is_stored() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let state = fixture.state_mut()?;
    let context = &mut state.context;
    let account = seed_account(context, 41, 1)?;
    let bob = seed_session(context, 2, "bob", Some(account))?;
    let alice = seed_session(context, 1, "alice", None)?;
    let sink = bind_live_session(
        context,
        1,
        alice,
        negotiated_capabilities(&["monitor"])?,
        true,
    )?;
    monitor(context, alice, "bob")?;
    let show = || {
        Ok(CanonicalCommand::account(AccountCommand::Presence(
            PresencePolicy::Public,
        )))
    };
    let plan = planned(context, bob, &show)?;
    context
        .stage_durable(plan, empty_fanout()?, None, 0)
        .map_err(|refused| format!("{refused:?}"))?;
    assert!(matches!(context.submit_batch(), Ok(BatchStep::Submitted)));
    assert!(sink.lines().is_empty());
    let transaction_id = context
        .pending
        .as_ref()
        .and_then(|batch| batch.transaction_id())
        .ok_or("no transaction in flight")?;
    let _step = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Committed(CommitReceipt {
            transaction_id,
            storage_commit_sequence: 2,
            state_generation: 1,
            rollback_guard_hash: StorageDigest::from_bytes([6; 32]),
        }),
    });
    assert_eq!(sink.lines(), [":server.example 730 * :bob"]);
    Ok(())
}

#[tokio::test]
async fn a_watcher_hears_of_a_change_after_the_change_itself() -> TestResult {
    const SCRIPT: &[(u64, &str)] = &[
        (1, "CAP REQ :monitor"),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "CAP END"),
        (1, "WAIT  001 "),
        (2, "NICK bob"),
        (2, "USER bob 0 * :Bob"),
        (2, "WAIT  001 "),
        (1, "JOIN #room"),
        (1, "WAIT  366 "),
        (1, "MONITOR + bob,bobby"),
        (1, "WAIT  731 alice :bobby"),
        (2, "JOIN #room"),
        (2, "NICK bobby"),
        (1, "WAIT  730 * :bobby"),
        (1, "MONITOR - bobby"),
        (2, "NICK bob"),
        (1, "WAIT  730 * :bob"),
        (1, "MONITOR C"),
        (2, "PART #room"),
        (1, "WAIT PART #room"),
        (1, "PING :end"),
        (1, "WAIT PONG"),
    ];
    let sinks: Vec<_> = (1..=2)
        .map(|index| FrameSink::new(ConnectionGeneration::new(index), true))
        .collect();
    let (exit, (_open, sinks)) = run_core(true, |inbox, lifecycle, _token| async move {
        let outcomes = open_connections(&inbox, &sinks).await?;
        drive_script(&inbox, &sinks, SCRIPT).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        assert!(stopped.is_ok());
        Ok((outcomes, sinks))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let lines = sinks.first().ok_or("no sink")?.lines();
    let told: Vec<&str> = lines
        .iter()
        .skip_while(|line| !line.ends_with(" 731 alice :bobby"))
        .skip(1)
        .map(|line| line.split_once(' ').map_or(line.as_str(), |(_, line)| line))
        .collect();
    assert_eq!(
        told,
        [
            "JOIN #room",
            "730 * :bob",
            "NICK :bobby",
            "731 * :bob",
            "730 * :bobby",
            "NICK :bob",
            "730 * :bob",
            "PART #room",
            "PONG :end",
        ]
    );
    Ok(())
}

#[test]
fn one_line_holds_every_nickname_of_a_full_list() -> TestResult {
    let nicknames = (0..MAX_MONITORED_NICKNAMES)
        .map(|n| NicknameValue::parse(&format!("n{n:0>31}")))
        .collect::<Result<Vec<_>, _>>()?;
    let server = format!("{0}.{0}.{0}.{1}", "s".repeat(63), "s".repeat(61));
    let change = PresenceChange {
        watchers: Vec::new(),
        offline: nicknames.clone(),
        online: nicknames,
    };
    let lines = presence_lines(&server, &change)?;
    let numerics: Vec<&str> = lines.iter().map(WireMessage::command).collect();
    assert_eq!(numerics, ["731", "730"]);
    for line in lines {
        assert_eq!(line.middle(), ["*"]);
        let names = line.trailing().ok_or("no nicknames")?;
        assert_eq!(names.split(',').count(), MAX_MONITORED_NICKNAMES);
        assert!(line.measure()?.bytes() <= MAX_COMMAND_BYTES);
    }
    Ok(())
}
