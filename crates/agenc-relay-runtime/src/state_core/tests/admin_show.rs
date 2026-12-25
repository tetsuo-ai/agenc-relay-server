//! What an operator learns from `SHOW`.
#![forbid(unsafe_code)]

use agenc_relay_admin::ShowTarget;
use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_domain::federation::{
    EdgeReplica, ProjectedEvent, SessionEventView, SessionRecord,
};
use agenc_relay_domain::{
    AccountCommand, AccountLabelValue, CanonicalCommand, ChannelCommand, DisplayNameValue,
    HistoryPolicy, NicknameValue,
};
use agenc_relay_testkit::{DomainTestIdentity, account_id, deterministic_cloak};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, Generation, Nickname, Revision, ServerId, SessionId,
    UserId, UtcSecond,
};

use super::support::{change, join};
use super::*;
use crate::state_core::{
    AdminCoreFailure, AdminCoreResult, CommandObservation, CommandRouter, DefaultRouter,
    RouteOutcome, Shown, ShownAccount, ShownChannel, ShownUser, StateCore, StateCoreContext,
};
use crate::test_support::{change_account, seed_account, seed_session};

/// The relay to which the fixtures connect their users.
const HOME: ServerId = ServerId::from_bytes([240; 16]);

fn show_user(state: &StateCore, nickname: &str) -> TestResult<AdminCoreResult<Shown>> {
    Ok(state.admin_show(&ShowTarget::User(Nickname::parse(nickname)?)))
}

fn show_account(state: &StateCore, account: AccountId) -> AdminCoreResult<Shown> {
    state.admin_show(&ShowTarget::Account(account))
}

fn show_channel(state: &StateCore, name: &str) -> TestResult<AdminCoreResult<Shown>> {
    Ok(state.admin_show(&ShowTarget::NamedChannel(ChannelName::parse(name)?)))
}

#[test]
fn a_user_is_found_by_the_nickname_in_any_case() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let guest = seed_session(context, 1, "Quill", None)?;
    let member = seed_session(context, 2, "Warden", Some(account))?;
    let state = fixture.state_mut()?;
    for (typed, user, nickname, account) in [
        ("Quill", guest, "Quill", None),
        ("qUILL", guest, "Quill", None),
        ("warden", member, "Warden", Some(account.0)),
    ] {
        let shown = Shown::User(ShownUser {
            user: user.user_id,
            nickname: nickname.to_owned(),
            account,
            relay: HOME,
        });
        assert_eq!(show_user(state, typed)?, Ok(shown), "{typed}");
    }
    assert_eq!(
        show_user(state, "nobody")?,
        Err(AdminCoreFailure::InvalidTarget)
    );
    Ok(())
}

#[test]
fn a_reserved_nickname_leads_to_its_account_while_nobody_uses_it() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    change_account(context, owner, &|| {
        NicknameValue::parse("Keeper").map(AccountCommand::NickReserve)
    })?;
    let state = fixture.state_mut()?;
    let reserved = Shown::Reservation {
        nickname: "Keeper".to_owned(),
        account: account.0,
    };
    assert_eq!(show_user(state, "KEEPER")?, Ok(reserved));

    let user = seed_session(fixture.context_mut()?, 2, "keeper", Some(account))?;
    let used = Shown::User(ShownUser {
        user: user.user_id,
        nickname: "keeper".to_owned(),
        account: Some(account.0),
        relay: HOME,
    });
    assert_eq!(show_user(fixture.state_mut()?, "Keeper")?, Ok(used));
    Ok(())
}

#[test]
fn an_account_is_shown_with_its_sessions_and_its_label() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let empty = ShownAccount {
        account: account.0,
        label: None,
        suspended_until: None,
        devices: 0,
        conversations: 0,
        sessions: Vec::new(),
    };
    let shown = show_account(fixture.state_mut()?, account.0);
    assert_eq!(shown, Ok(Shown::Account(empty)));

    let context = fixture.context_mut()?;
    let _guest = seed_session(context, 3, "Quill", None)?;
    let laptop = seed_session(context, 1, "Warden", Some(account))?;
    let phone = seed_session(context, 2, "Pocket", Some(account))?;
    change_account(context, laptop, &|| {
        AccountLabelValue::parse("Night_Watch").map(|label| AccountCommand::Label(Some(label)))
    })?;
    let session = |user: DomainTestIdentity, nickname: &str| ShownUser {
        user: user.user_id,
        nickname: nickname.to_owned(),
        account: Some(account.0),
        relay: HOME,
    };
    let used = ShownAccount {
        account: account.0,
        label: Some("Night_Watch".to_owned()),
        suspended_until: None,
        devices: 0,
        conversations: 0,
        sessions: vec![session(laptop, "Warden"), session(phone, "Pocket")],
    };
    let state = fixture.state_mut()?;
    assert_eq!(show_account(state, account.0), Ok(Shown::Account(used)));
    let unknown = show_account(state, account_id(77));
    assert_eq!(unknown, Err(AdminCoreFailure::InvalidTarget));
    Ok(())
}

#[test]
fn a_suspension_is_shown_until_it_ends() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (account, _) = seed_account(fixture.context_mut()?, 9, 1)?;
    let state = fixture.state_mut()?;
    let now = state.context.utc_now()?;
    let later = UtcSecond::from_unix_seconds(now.get() + 3_600);
    for (end, expected) in [(later, Some(later)), (now, None)] {
        state.context.domain.admin_suspend_account(account, end)?;
        let Ok(Shown::Account(shown)) = show_account(state, account) else {
            return Err("the account is not found".into());
        };
        assert_eq!(shown.suspended_until, expected);
    }
    Ok(())
}

#[test]
fn a_channel_is_found_by_its_name_and_by_its_id() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    let guest = seed_session(context, 2, "Quill", None)?;
    let channel = join(context, owner, "#Lobby")?;
    assert_eq!(join(context, guest, "#lobby")?, channel);
    let mut expected = ShownChannel {
        channel,
        name: "#Lobby".to_owned(),
        is_registered: false,
        members: 2,
        is_closed: false,
        history: HistoryPolicy::Off,
    };
    let state = fixture.state_mut()?;
    let shown = || Ok(Shown::Channel(expected.clone()));
    assert_eq!(show_channel(state, "#LOBBY")?, shown());
    assert_eq!(state.admin_show(&ShowTarget::Channel(channel)), shown());

    let context = &mut state.context;
    change(context, owner, &|| {
        Ok(CanonicalCommand::channel(ChannelCommand::Register(channel)))
    })?;
    context.domain.admin_quarantine_channel(channel)?;
    expected.is_registered = true;
    expected.is_closed = true;
    let closed = state.admin_show(&ShowTarget::Channel(channel));
    assert_eq!(closed, Ok(Shown::Channel(expected)));

    let refused = Err(AdminCoreFailure::InvalidTarget);
    assert_eq!(show_channel(state, "#lobby2")?, refused);
    let unknown = ChannelInstanceId::from_bytes([200; 16]);
    let shown = state.admin_show(&ShowTarget::Channel(unknown));
    assert_eq!(shown, Err(AdminCoreFailure::InvalidTarget));
    Ok(())
}

/// The setting of a channel says nothing on a relay that keeps no messages.
#[test]
fn a_channel_has_a_history_if_the_relay_keeps_one() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    let channel = join(context, owner, "#Lobby")?;
    context.enable_history_for_test(true);
    for command in [
        ChannelCommand::Register(channel),
        ChannelCommand::History(channel, HistoryPolicy::SevenDays),
    ] {
        change(context, owner, &|| Ok(CanonicalCommand::channel(command)))?;
    }
    let history = |state: &StateCore| match state.admin_show(&ShowTarget::Channel(channel)) {
        Ok(Shown::Channel(shown)) => Some(shown.history),
        _ => None,
    };
    let state = fixture.state_mut()?;
    assert_eq!(history(state), Some(HistoryPolicy::SevenDays));
    state.context.history = None;
    assert_eq!(history(state), Some(HistoryPolicy::Off));
    Ok(())
}

/// The router of an edge, as far as `SHOW` needs it.
struct Edge(EdgeReplica);

impl CommandRouter for Edge {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn edge_replica(&self) -> Option<&EdgeReplica> {
        Some(&self.0)
    }
}

#[test]
fn an_edge_shows_its_own_users_and_nothing_else() -> TestResult {
    let mut replica = EdgeReplica::new(HOME);
    let account = account_id(9);
    let record = SessionRecord {
        session_id: SessionId::from_bytes([1; 16]),
        user_id: UserId::from_bytes([2; 16]),
        home_server_id: HOME,
        session_revision: Revision::INITIAL,
        account: Some((account, Generation::new(1)?)),
        nickname: NicknameValue::parse("Warden")?,
        display_name: DisplayNameValue::prepare("The Warden")?,
        public_cloak: deterministic_cloak(1)?,
        account_label: None,
        away: None,
    };
    let expected = Shown::User(ShownUser {
        user: record.user_id,
        nickname: "Warden".to_owned(),
        account: Some(account),
        relay: HOME,
    });
    let visible = ProjectedEvent::SessionVisible(SessionEventView {
        source: record.source_view(),
        home_projection: Some(record),
        channels: Vec::new(),
    });
    replica.apply(&visible, 1)?;

    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.router = Box::new(Edge(replica));
    assert_eq!(show_user(state, "warden")?, Ok(expected));
    assert_eq!(
        show_user(state, "quill")?,
        Err(AdminCoreFailure::InvalidTarget)
    );
    let elsewhere = Err(AdminCoreFailure::Unavailable);
    assert_eq!(show_account(state, account), elsewhere);
    assert_eq!(show_channel(state, "#Lobby")?, elsewhere);
    Ok(())
}
