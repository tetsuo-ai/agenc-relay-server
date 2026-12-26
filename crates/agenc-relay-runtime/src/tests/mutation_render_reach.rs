//! Renderer refusals reached only by stale plans, plans missing their
//! events and commands that disagree with their plan.
#![forbid(unsafe_code)]

use super::*;
use crate::connection::ConnectionGeneration;
use crate::test_support::{
    StateCoreFixture, apply_live_plan, bound, negotiated_capabilities, plan_live, seed_account,
    seed_session,
};
use agenc_relay_domain::{
    ChannelCommand, ChannelTarget, DomainError, MessageCommand, MessageKind, MessageTarget,
    MessageText, NicknameValue, PlanDecision, TopicText,
};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{AccountId, ControlPolicy};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn parsed(line: &str) -> TestResult<agenc_relay_client_wire::ParsedMessage> {
    use agenc_relay_client_wire::{FramedLine, parse_message};
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty message".into())
}

fn mutation(decision: PlanDecision) -> TestResult<MutationPlan> {
    match decision {
        PlanDecision::Mutation(plan) => Ok(plan),
        _ => Err("command was not planned as a mutation".into()),
    }
}

fn join_of(name: &ChannelNameValue) -> impl Fn() -> Result<CanonicalCommand, DomainError> {
    let name = name.clone();
    move || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)])
}

fn joined(
    context: &mut StateCoreContext,
    identity: DomainTestIdentity,
    name: &ChannelNameValue,
) -> TestResult {
    let plan = mutation(plan_live(context, identity, &join_of(name))?)?;
    apply_live_plan(context, plan)?;
    Ok(())
}

/// An owner with an account and a guest member, both in `#live`.
fn live(
    fixture: &mut StateCoreFixture,
) -> TestResult<(
    DomainTestIdentity,
    DomainTestIdentity,
    (AccountId, agenc_relay_types::Generation),
    ChannelNameValue,
)> {
    let context = fixture.context_mut()?;
    let account = seed_account(context, 1, 1)?;
    let owner = seed_session(context, 1, "LiveOwner", Some(account))?;
    let member = seed_session(context, 2, "LiveMember", None)?;
    let name = ChannelNameValue::parse("#live")?;
    joined(context, owner, &name)?;
    joined(context, member, &name)?;
    Ok((owner, member, account, name))
}

/// Whether a command cannot be shown because it does not fit the plan.
fn misfits(
    context: &StateCoreContext,
    actor: DomainTestIdentity,
    command: &CanonicalCommand,
    plan: &MutationPlan,
) -> TestResult<bool> {
    let reply = ReplyInput {
        requester: actor.user_id,
        generation: ConnectionGeneration::new(1),
        capabilities: &CapabilityState::default(),
        request: &parsed("TIME")?,
    };
    let shown = render_mutation(context, bound(actor), reply, command, plan);
    Ok(matches!(shown, Err(RuntimeError::InvalidValue)))
}

#[test]
fn stale_plans_are_refused_by_every_renderer() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (owner, member, _, _) = live(&mut fixture)?;
    let context = fixture.context_mut()?;
    let other = ChannelNameValue::parse("#other")?;
    let stale = mutation(plan_live(context, owner, &join_of(&other))?)?;
    joined(context, member, &ChannelNameValue::parse("#third")?)?;
    let command = join_of(&other)();
    assert!(misfits(context, owner, &command?, &stale)?);
    let shown = render_ended_sessions(context, &stale, &MutationContext::default());
    assert!(matches!(shown, Err(RuntimeError::InvalidValue)));
    Ok(())
}

#[test]
fn join_renderings_bind_each_target_to_one_planned_channel() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (owner, member, _, name) = live(&mut fixture)?;
    let context = fixture.context_mut()?;
    let first = ChannelNameValue::parse("#first")?;
    let second = ChannelNameValue::parse("#second")?;
    let both = mutation(plan_live(context, member, &|| {
        CanonicalCommand::join(vec![
            ChannelTarget::new(first.clone(), false),
            ChannelTarget::new(second.clone(), false),
        ])
    })?)?;
    assert!(misfits(context, member, &join_of(&first)()?, &both)?);

    let third = seed_session(context, 3, "LiveThird", None)?;
    let existing = mutation(plan_live(context, third, &join_of(&name))?)?;
    assert!(misfits(context, third, &join_of(&first)()?, &existing)?);
    let _ = owner;
    Ok(())
}

#[test]
fn parts_kicks_topics_invites_and_messages_must_match_their_plan() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (owner, member, _, name) = live(&mut fixture)?;
    let context = fixture.context_mut()?;
    let other = ChannelNameValue::parse("#other")?;
    joined(context, owner, &other)?;

    let part = mutation(plan_live(context, member, &|| {
        CanonicalCommand::part(vec![name.clone()], None)
    })?)?;
    let part_command = CanonicalCommand::part(vec![name.clone()], None)?;
    assert!(misfits(context, owner, &part_command, &part)?);

    let join = mutation(plan_live(
        context,
        owner,
        &join_of(&ChannelNameValue::parse("#fresh")?),
    )?)?;
    let topic = CanonicalCommand::topic_set(
        name.clone(),
        TopicText::try_from_str("hello", ControlPolicy::RejectAll)?,
    );
    assert!(misfits(context, owner, &topic, &join)?);
    let invite = CanonicalCommand::invite(NicknameValue::parse("LiveMember")?, other.clone());
    assert!(misfits(context, owner, &invite, &join)?);

    let kick = mutation(plan_live(context, owner, &|| {
        CanonicalCommand::kick(
            name.clone(),
            vec![NicknameValue::parse("LiveMember")?],
            None,
        )
    })?)?;
    let elsewhere = CanonicalCommand::kick(
        other.clone(),
        vec![NicknameValue::parse("LiveMember")?],
        None,
    )?;
    assert!(misfits(context, owner, &elsewhere, &kick)?);

    let message = || {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(name.clone())],
            Some(MessageText::parse("hello")?),
        )?))
    };
    let said = mutation(plan_live(context, owner, &message)?)?;
    assert!(misfits(context, member, &message()?, &said)?);
    Ok(())
}

#[test]
fn channel_registration_notes_need_standard_replies() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (owner, _, _, name) = live(&mut fixture)?;
    let context = fixture.context_mut()?;
    let channel_id = context.domain().resolve_channel(&name).ok_or("channel")?;
    let register = || {
        Ok(CanonicalCommand::channel(ChannelCommand::Register(
            channel_id,
        )))
    };
    let plan = mutation(plan_live(context, owner, &register)?)?;
    let capabilities = negotiated_capabilities(&["batch"])?;
    let request = parsed("CHANNEL REGISTER #live")?;
    let reply = ReplyInput {
        requester: owner.user_id,
        generation: ConnectionGeneration::new(1),
        capabilities: &capabilities,
        request: &request,
    };
    render_mutation(context, bound(owner), reply, &register()?, &plan)?;
    Ok(())
}
