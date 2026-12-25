use std::error::Error;

use agenc_relay_client_wire::{OutputBudget, RenderError};
use agenc_relay_domain::{
    CanonicalCommand, ChannelKeyVerifier, ChannelNameValue, ChannelTarget, ExternalInputs,
    InformationQuery, ModeChange, ModeOperation, PresenceCommand, TopicText, VisibilityMode,
    WhoTarget,
};
use agenc_relay_testkit::{
    DomainTestIdentity, account_id, apply_command, bytes, channel_id, create_account, open_session,
};
use agenc_relay_types::{
    ControlPolicy, EntryId, MessageId, MonotonicTick, TypedMask, UtcMillisecond, UtcSecond,
};

use super::*;

#[path = "query_render/modes.rs"]
mod modes;
#[path = "query_render/names.rs"]
mod names;
#[path = "query_render/people.rs"]
mod people;
#[path = "query_render/presence.rs"]
mod presence;

struct ExactBudget(usize);

impl OutputBudget for ExactBudget {
    type Permit = usize;

    fn try_reserve_exact(&mut self, bytes: usize) -> Result<Self::Permit, RenderError> {
        if bytes != self.0 {
            return Err(RenderError::ReservationFailed);
        }
        Ok(bytes)
    }
}

fn viewer(nickname: &str, user: UserId) -> Viewer<'_> {
    Viewer {
        relay: "server.test",
        nickname,
        user,
    }
}

fn encoded(message: WireMessage) -> Result<String, Box<dyn Error>> {
    let measured = message.measure()?;
    let mut budget = ExactBudget(measured.bytes());
    Ok(String::from_utf8(
        measured.encode(&mut budget)?.as_bytes().to_vec(),
    )?)
}

struct QueryFixture {
    state: DomainState,
    owner: DomainTestIdentity,
    member: DomainTestIdentity,
    outsider: DomainTestIdentity,
    listed: ChannelNameValue,
    unlisted: ChannelNameValue,
    secret: ChannelNameValue,
}

fn join_new(
    state: &mut DomainState,
    identity: DomainTestIdentity,
    name: &ChannelNameValue,
    seed: u8,
) -> Result<(), Box<dyn Error>> {
    apply_command(
        state,
        identity,
        CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)])?,
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_000_000)),
            monotonic_now: Some(MonotonicTick::from_ticks(1)),
            channel_ids: vec![channel_id(seed)],
            ..ExternalInputs::default()
        }),
    )?;
    Ok(())
}

fn join_existing(
    state: &mut DomainState,
    identity: DomainTestIdentity,
    name: &ChannelNameValue,
) -> Result<(), Box<dyn Error>> {
    apply_command(
        state,
        identity,
        CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)])?,
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_001_000)),
            monotonic_now: Some(MonotonicTick::from_ticks(1)),
            ..ExternalInputs::default()
        }),
    )?;
    Ok(())
}

fn fixture() -> Result<QueryFixture, Box<dyn Error>> {
    let mut state = DomainState::new()?;
    let (owner_account, owner_generation) = create_account(&mut state, 1, 1)?;
    let owner = open_session(
        &mut state,
        1,
        "RenderOwner",
        Some((owner_account, owner_generation)),
    )?;
    let member = open_session(&mut state, 2, "RenderMember", None)?;
    let outsider = open_session(&mut state, 3, "RenderOutsider", None)?;
    let listed = ChannelNameValue::parse("#render-listed")?;
    let unlisted = ChannelNameValue::parse("#render-unlisted")?;
    let secret = ChannelNameValue::parse("#render-secret")?;

    join_new(&mut state, owner, &listed, 20)?;
    join_existing(&mut state, member, &listed)?;
    join_new(&mut state, owner, &unlisted, 21)?;
    join_new(&mut state, owner, &secret, 22)?;

    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            listed.clone(),
            vec![
                ModeChange::InviteOnly(true),
                ModeChange::Moderated(true),
                ModeChange::TopicProtected(false),
                ModeChange::MemberLimit(Some(25)),
                ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: agenc_relay_domain::NicknameValue::parse("RenderMember")?,
                    role: Role::Administrator,
                },
            ],
        )?,
        None,
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(listed.clone(), vec![ModeChange::JoinKey(true)])?,
        Some(ExternalInputs {
            key_verifiers: vec![ChannelKeyVerifier::new([40; 16], [41; 32])],
            ..ExternalInputs::default()
        }),
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            unlisted.clone(),
            vec![ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Unlisted,
            }],
        )?,
        None,
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            secret.clone(),
            vec![ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            }],
        )?,
        None,
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::topic_set(
            listed.clone(),
            TopicText::try_from_str("visible topic", ControlPolicy::RejectAll)?,
        ),
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_010_000)),
            message_ids: vec![MessageId::from_bytes(bytes(30))],
            ..ExternalInputs::default()
        }),
    )?;
    apply_command(
        &mut state,
        member,
        CanonicalCommand::presence(PresenceCommand::Away(Some(
            agenc_relay_domain::AwayText::try_from_str("testing away", ControlPolicy::RejectAll)?,
        )))?,
        None,
    )?;

    let masks = [
        TypedMask::parse(&format!("$a:{}", account_id(30).random().to_text()))?,
        TypedMask::parse(&format!("$u:{}", member.user_id.to_base64url()))?,
        TypedMask::parse("$n:render*")?,
        TypedMask::parse("$q:$c:h-*.invalid")?,
    ];
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            listed.clone(),
            vec![
                ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: masks.into_iter().next().ok_or("missing mask")?,
                },
                ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse(&format!("$u:{}", member.user_id.to_base64url()))?,
                },
                ModeChange::AddMask {
                    list: MaskList::InviteException,
                    mask: TypedMask::parse("$n:render*")?,
                },
                ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$q:$c:h-*.invalid")?,
                },
            ],
        )?,
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_020_000)),
            entry_ids: vec![
                EntryId::from_bytes(bytes(31)),
                EntryId::from_bytes(bytes(32)),
                EntryId::from_bytes(bytes(33)),
                EntryId::from_bytes(bytes(34)),
            ],
            ..ExternalInputs::default()
        }),
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::presence(PresenceCommand::MonitorAdd(vec![
            agenc_relay_domain::NicknameValue::parse("RenderOwner")?,
            agenc_relay_domain::NicknameValue::parse("RenderMember")?,
            agenc_relay_domain::NicknameValue::parse("MissingRenderUser")?,
        ]))?,
        None,
    )?;

    Ok(QueryFixture {
        state,
        owner,
        member,
        outsider,
        listed,
        unlisted,
        secret,
    })
}

#[test]
fn role_prefixes_follow_the_frozen_prefix_order() {
    assert_eq!(role_prefix(Role::Owner), Some('~'));
    assert_eq!(role_prefix(Role::Administrator), Some('&'));
    assert_eq!(role_prefix(Role::Operator), Some('@'));
    assert_eq!(role_prefix(Role::HalfOperator), Some('%'));
    assert_eq!(role_prefix(Role::Voice), Some('+'));
    assert_eq!(role_prefix(Role::Member), None);
}

#[test]
fn empty_list_uses_the_registered_start_and_end_shapes() -> Result<(), Box<dyn Error>> {
    let domain = DomainState::new()?;
    let frames = render_list(&domain, "server.test", "reader", &[])?;

    assert_eq!(frames.len(), 2);
    assert_eq!(
        encoded(frames.into_iter().next().ok_or("missing LIST start")?)?,
        ":server.test 321 reader Channel :Users Name\r\n"
    );
    Ok(())
}

#[test]
fn hidden_projections_fail_closed() {
    assert_eq!(
        visible_projection::<()>(ProjectionDecision::Hidden).err(),
        Some(RuntimeError::InvalidValue)
    );
}

#[test]
fn live_queries_render_lists_names_who_whois_topics_modes_and_information()
-> Result<(), Box<dyn Error>> {
    use agenc_relay_client_wire::{FramedLine, parse_message};
    use agenc_relay_domain::{
        AwayText, DomainError, InformationQuery, MaskList, NicknameValue, PlanDecision, UserQuery,
        WhoTarget,
    };

    use crate::client_render::ReplyInput;
    use crate::connection::ConnectionGeneration;
    use crate::test_support::{
        StateCoreFixture, apply_live_plan, bind_live_session, negotiated_capabilities, plan_live,
        seed_account, seed_session,
    };

    const CAPABILITIES: &[&str] = &[
        "batch",
        "labeled-response",
        "userhost-in-names",
        "multi-prefix",
        "server-time",
        "message-tags",
        "away-notify",
        "account-notify",
        "extended-join",
        "standard-replies",
    ];
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 1, 1)?;
    let owner = seed_session(context, 1, "QueryOwner", Some(account))?;
    let member = seed_session(context, 2, "QueryMember", None)?;
    let _owner_sink = bind_live_session(
        context,
        1,
        owner,
        negotiated_capabilities(CAPABILITIES)?,
        true,
    )?;
    let member_sink = bind_live_session(
        context,
        2,
        member,
        negotiated_capabilities(CAPABILITIES)?,
        true,
    )?;
    let capabilities = negotiated_capabilities(CAPABILITIES)?;
    let listed = ChannelNameValue::parse("#query-listed")?;
    let secret = ChannelNameValue::parse("#query-secret")?;
    let mutate = |context: &mut StateCoreContext,
                  identity: DomainTestIdentity,
                  label: &str,
                  command: &dyn Fn() -> Result<CanonicalCommand, DomainError>|
     -> Result<(), Box<dyn Error>> {
        let decision =
            plan_live(context, identity, command).map_err(|error| format!("{label}: {error}"))?;
        let PlanDecision::Mutation(plan) = decision else {
            return Err(format!("{label}: expected a mutation").into());
        };
        apply_live_plan(context, plan)
    };
    mutate(context, owner, "join listed owner", &|| {
        CanonicalCommand::join(vec![ChannelTarget::new(listed.clone(), false)])
    })?;
    mutate(context, member, "join listed member", &|| {
        CanonicalCommand::join(vec![ChannelTarget::new(listed.clone(), false)])
    })?;
    mutate(context, owner, "join secret owner", &|| {
        CanonicalCommand::join(vec![ChannelTarget::new(secret.clone(), false)])
    })?;
    mutate(context, owner, "mode secret", &|| {
        CanonicalCommand::mode(
            secret.clone(),
            vec![ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            }],
        )
    })?;
    mutate(context, owner, "topic listed", &|| {
        let topic = TopicText::try_from_str("topic", ControlPolicy::RejectAll)
            .map_err(|_| DomainError::InvalidArgument)?;
        Ok(CanonicalCommand::topic_set(listed.clone(), topic))
    })?;
    mutate(context, owner, "ban listed", &|| {
        CanonicalCommand::mode(
            listed.clone(),
            vec![ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:banned").map_err(|_| DomainError::InvalidArgument)?,
            }],
        )
    })?;
    mutate(context, owner, "away owner", &|| {
        let away = AwayText::try_from_str("away", ControlPolicy::RejectAll)
            .map_err(|_| DomainError::InvalidArgument)?;
        CanonicalCommand::presence(PresenceCommand::Away(Some(away)))
    })?;

    let query = |context: &mut StateCoreContext,
                 identity: DomainTestIdentity,
                 generation: u64,
                 line: &str,
                 command: &dyn Fn() -> Result<CanonicalCommand, DomainError>|
     -> Result<(), Box<dyn Error>> {
        let request = parse_message(FramedLine::new(line)?)?.ok_or("empty request")?;
        let decision =
            plan_live(context, identity, command).map_err(|error| format!("{line}: {error}"))?;
        let PlanDecision::Query(plan) = decision else {
            return Err(format!("{line} was not planned as a query").into());
        };
        let reply = ReplyInput {
            requester: identity.user_id,
            generation: ConnectionGeneration::new(generation),
            capabilities: &capabilities,
            request: &request,
        };
        render_query(context, reply, &plan).map_err(|_| format!("{line} failed to render"))?;
        Ok(())
    };
    let nick = |name: &str| NicknameValue::parse(name);
    query(context, owner, 1, "LIST", &|| {
        CanonicalCommand::list(Vec::new())
    })?;
    query(context, member, 2, "LIST #query-listed", &|| {
        CanonicalCommand::list(vec![listed.clone()])
    })?;
    query(context, member, 2, "NAMES #query-listed", &|| {
        CanonicalCommand::names(vec![listed.clone()])
    })?;
    query(context, owner, 1, "NAMES #query-secret", &|| {
        CanonicalCommand::names(vec![secret.clone()])
    })?;
    query(context, member, 2, "TOPIC #query-listed", &|| {
        Ok(CanonicalCommand::topic_query(listed.clone()))
    })?;
    query(context, member, 2, "MODE #query-listed", &|| {
        Ok(CanonicalCommand::channel_mode_query(listed.clone()))
    })?;
    query(context, member, 2, "MODE #query-listed +b", &|| {
        Ok(CanonicalCommand::channel_mode_list(
            listed.clone(),
            MaskList::Ban,
        ))
    })?;
    query(context, member, 2, "MODE QueryMember", &|| {
        Ok(CanonicalCommand::user_mode_query(nick("QueryMember")?))
    })?;
    query(context, member, 2, "WHO", &|| {
        CanonicalCommand::user_query(UserQuery::Who(None))
    })?;
    query(context, member, 2, "WHO #query-listed", &|| {
        CanonicalCommand::user_query(UserQuery::Who(Some(WhoTarget::Channel(listed.clone()))))
    })?;
    query(context, member, 2, "WHO QueryOwner", &|| {
        CanonicalCommand::user_query(UserQuery::Who(Some(WhoTarget::Nickname(nick(
            "QueryOwner",
        )?))))
    })?;
    query(context, member, 2, "WHOIS QueryOwner", &|| {
        CanonicalCommand::user_query(UserQuery::Whois(nick("QueryOwner")?))
    })?;
    query(context, owner, 1, "WHOIS QueryOwner", &|| {
        CanonicalCommand::user_query(UserQuery::Whois(nick("QueryOwner")?))
    })?;
    query(context, member, 2, "WHOWAS QueryOwner 1", &|| {
        CanonicalCommand::user_query(UserQuery::Whowas(nick("QueryOwner")?, 1))
    })?;
    query(context, member, 2, "ISON QueryOwner Nobody", &|| {
        CanonicalCommand::user_query(UserQuery::Ison(vec![nick("QueryOwner")?, nick("Nobody")?]))
    })?;
    query(context, member, 2, "USERHOST QueryOwner", &|| {
        CanonicalCommand::user_query(UserQuery::Userhost(vec![nick("QueryOwner")?]))
    })?;
    let information = [
        ("MOTD", InformationQuery::Motd),
        ("LUSERS", InformationQuery::Lusers),
        ("VERSION", InformationQuery::Version),
        ("TIME", InformationQuery::Time),
        ("ADMIN", InformationQuery::Admin),
        ("INFO", InformationQuery::Info),
        ("LINKS", InformationQuery::Links),
    ];
    for (line, information) in information {
        query(context, member, 2, line, &|| {
            Ok(CanonicalCommand::information(information))
        })?;
    }
    assert!(member_sink.commits() > 0);
    // The secret channel is not counted.
    let form = LusersForm::Counted;
    let counts = information_frames(context, "nick", InformationQuery::Lusers, form)?;
    let counts: Vec<_> = counts.iter().map(crate::test_support::text_of).collect();
    assert_eq!(
        counts,
        [
            ":server.example 251 nick :There are 2 users on this network",
            ":server.example 254 nick 1 :channels formed",
            ":server.example 255 nick :Local counts are not published by this server",
            ":server.example 266 nick :Current global users: 2",
        ]
    );
    Ok(())
}

#[test]
fn a_relay_without_texts_of_its_own_says_so() -> Result<(), Box<dyn Error>> {
    let mut fixture = crate::test_support::StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let answer = |query| {
        let lines = information_frames(context, "nick", query, LusersForm::Counted)?;
        let line = |line: &WireMessage| {
            (
                line.command().to_owned(),
                line.trailing().map(str::to_owned),
            )
        };
        Ok::<Vec<_>, RuntimeError>(lines.iter().map(line).collect())
    };
    let said = |command: &str, text: &str| (command.to_owned(), Some(text.to_owned()));
    assert_eq!(
        answer(InformationQuery::Motd)?,
        [said("422", "MOTD File is missing")]
    );
    assert_eq!(
        answer(InformationQuery::Info)?,
        [
            said("371", "AgenC IRC daemon"),
            said("371", "Privacy-preserving federated chat"),
            said("374", "End of INFO")
        ]
    );
    Ok(())
}
