//! Logins with a password, and what somebody can do with it.
#![forbid(unsafe_code)]

use agenc_relay_auth::LoginAction;
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_domain::{CanonicalCommand, ChannelCommand, ChannelTarget, PlanDecision};
use agenc_relay_storage::{PersistentRecordValue, TableId};
use agenc_relay_types::ChannelName;

use super::support::{Desk, PASSWORD, TestResult};
use super::*;
use crate::test_support::{AccountOwner, TestDevice, apply_live_plan, plan_live, seed_session};

const NEW_PASSWORD: &str = "staple battery horse correct";

/// What the answer to a login says: the account, its root key and its highest list of devices.
fn told(answer: &AccountAnswer) -> Option<(AccountId, [u8; 32], u64)> {
    match answer {
        AccountAnswer::LoggedIn {
            account,
            root,
            roster_number,
        } => Some((*account, *root, *roster_number)),
        _ => None,
    }
}

fn session_of(account_id: AccountId, generation: u64) -> AcceptedLogin {
    AcceptedLogin {
        account_id,
        device: None,
        generation: Generation::new(generation),
    }
}

#[tokio::test]
async fn a_login_says_nothing_about_who_has_an_account() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    desk.new_account("quinn", [5; 32]).await?;
    for login in ["quinn", "nobody"] {
        let mut names = Vec::new();
        for _ in 0..2 {
            desk.take_steps();
            let (asked, _) = desk.client.start_login(login, PASSWORD)?;
            let challenge = desk.challenge(LoginMechanism::Password, asked).await?;
            let steps = [Step::Crypto, Step::Read, Step::Crypto];
            assert_eq!(desk.take_steps(), steps, "{login}");
            let AccountAnswer::LoginChallenge { credential_id, .. } = &challenge else {
                return Err("not the challenge of a login".into());
            };
            names.push(*credential_id.expose_for_account_service());

            let asked = desk.client.guess(challenge, LoginAction::OpenSession)?;
            let (answer, session) = desk.finish(LoginMechanism::Password, asked).await?;
            assert!(matches!(answer, AccountAnswer::LoginRefused), "{login}");
            assert_eq!(session, None);
            assert_eq!(desk.take_steps(), [Step::Crypto], "{login}");
        }
        assert_eq!(names[0], names[1], "{login} always looks the same");
    }
    Ok(())
}

#[tokio::test]
async fn a_proof_counts_once_and_for_a_minute() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let account = desk.new_account("quinn", [5; 32]).await?;

    let (asked, proof) = desk.client.start_login("quinn", PASSWORD)?;
    let challenge = desk.challenge(LoginMechanism::Password, asked).await?;
    let action = LoginAction::OpenSession;
    let proven = desk.client.finish_login(proof, challenge, action)?;
    let message = proven.message.clone();
    let reply = desk.ask(LoginMechanism::Password, false, message, None);
    let LoginReply::Accepted(session, _) = reply.await? else {
        return Err("the proof does not count".into());
    };
    assert_eq!(session, session_of(account, 1));
    let (answer, session) = desk.finish(LoginMechanism::Password, proven).await?;
    assert!(matches!(answer, AccountAnswer::LoginRefused));
    assert_eq!(session, None);

    let (asked, proof) = desk.client.start_login("quinn", PASSWORD)?;
    let challenge = desk.challenge(LoginMechanism::Password, asked).await?;
    let action = LoginAction::OpenSession;
    let late = desk.client.finish_login(proof, challenge, action)?;
    desk.advance(60)?;
    let (answer, session) = desk.finish(LoginMechanism::Password, late).await?;
    assert!(matches!(answer, AccountAnswer::LoginRefused));
    assert_eq!(session, None);
    Ok(())
}

#[tokio::test]
async fn a_message_of_the_wrong_length_or_step_is_refused() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let (login, _) = desk.client.start_login("quinn", PASSWORD)?;
    let (password, create) = (LoginMechanism::Password, LoginMechanism::Create);
    let nothing = LoginReply::Refused(Vec::new());
    let short = login.message[1..].to_vec();
    assert_eq!(desk.ask(password, true, short, None).await?, nothing);
    assert_eq!(desk.take_steps(), [], "nobody works on that");
    for (mechanism, first) in [(password, false), (create, true), (create, false)] {
        let message = login.message.clone();
        assert_eq!(desk.ask(mechanism, first, message, None).await?, nothing);
    }
    desk.challenge(password, login).await?;
    Ok(())
}

#[tokio::test]
async fn a_new_password_replaces_the_old_one() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let account = desk.new_account("quinn", [5; 32]).await?;
    let password = LoginMechanism::Password;
    let (asked, proof) = desk.client.start_login("quinn", PASSWORD)?;
    let challenge = desk.challenge(password, asked).await?;
    let action = LoginAction::OpenSession;
    let overtaken = desk.client.finish_login(proof, challenge, action)?;

    let client = &desk.client;
    let (asked, proof, new) = client.start_password_change("quinn", PASSWORD, NEW_PASSWORD)?;
    let challenge = desk.challenge(password, asked).await?;
    let asked = desk.client.finish_password_change(proof, new, challenge)?;
    let (answer, session) = desk.finish(password, asked).await?;
    assert_eq!(told(&answer), Some((account, [5; 32], 0)));
    assert_eq!(session, Some(session_of(account, 2)));

    let (answer, session) = desk.finish(password, overtaken).await?;
    assert!(matches!(answer, AccountAnswer::LoginRefused));
    assert_eq!(session, None);
    assert!(!desk.is_password("quinn", PASSWORD).await?);
    assert!(desk.is_password("quinn", NEW_PASSWORD).await?);

    let row = desk.row_of(TableId::OpaqueRecord, account)?;
    let row = PersistentRecordValue::decode(TableId::OpaqueRecord, &row.ok_or("no password")?)?;
    assert_eq!(row.generation(), 2);
    Ok(())
}

#[tokio::test]
async fn a_new_root_key_makes_the_list_of_devices_void() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let phone = TestDevice::new(1);
    let [old, new] = [5, 6].map(|seed| AccountOwner::new(desk.network(), seed));
    let account = desk.new_account("quinn", old.root()).await?;
    let roster = old.roster(account, 7, &[&phone])?;
    assert!(desk.log_in_device(&phone, &roster).await?.is_some());

    // The client may ask for the same key again when it did not hear the answer.
    for (root, is_change) in [(old.root(), false), (new.root(), true), (new.root(), false)] {
        desk.take_steps();
        let action = LoginAction::ReplaceRoot(root);
        let (answer, session) = desk.log_in("quinn", PASSWORD, action).await?;
        assert_eq!(told(&answer), Some((account, root, 7)));
        assert_eq!(session, Some(session_of(account, 1)));
        assert_eq!(desk.take_steps().contains(&Step::Commit), is_change);
        let has_list = desk.row_of(TableId::Roster, account)?.is_some();
        assert_eq!(has_list, root == old.root());
    }

    assert_eq!(desk.log_in_device(&phone, &roster).await?, None);
    // The numbers go on, so that nobody can bring back a list of the account.
    let same_number = new.roster(account, 7, &[&phone])?;
    assert_eq!(desk.log_in_device(&phone, &same_number).await?, None);
    let next = new.roster(account, 8, &[&phone])?;
    assert!(desk.log_in_device(&phone, &next).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn nobody_logs_in_to_a_suspended_account() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let phone = TestDevice::new(1);
    let owner = AccountOwner::new(desk.network(), 5);
    let account = desk.new_account("quinn", owner.root()).await?;
    let roster = owner.roster(account, 1, &[&phone])?;
    desk.context()?.suspend_account_for_test(account, 600)?;

    assert_eq!(desk.log_in_device(&phone, &roster).await?, None);
    assert_eq!(desk.row_of(TableId::Roster, account)?, None);
    for action in [LoginAction::OpenSession, LoginAction::DeleteAccount] {
        let (answer, session) = desk.log_in("quinn", PASSWORD, action).await?;
        assert!(matches!(answer, AccountAnswer::LoginRefused));
        assert_eq!(session, None);
    }
    desk.advance(600)?;
    assert!(desk.log_in_device(&phone, &roster).await?.is_some());
    assert!(desk.is_password("quinn", PASSWORD).await?);
    Ok(())
}

#[tokio::test]
async fn the_login_of_a_deleted_account_stays_taken_for_a_month() -> TestResult {
    const MONTH: u64 = 30 * 24 * 60 * 60;
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let phone = TestDevice::new(1);
    let owner = AccountOwner::new(desk.network(), 5);
    let account = desk.new_account("quinn", owner.root()).await?;
    let roster = owner.roster(account, 1, &[&phone])?;
    assert!(desk.log_in_device(&phone, &roster).await?.is_some());
    let tables = [TableId::Account, TableId::OpaqueRecord, TableId::Roster];
    for table in tables {
        assert!(desk.row_of(table, account)?.is_some(), "{table:?}");
    }

    let action = LoginAction::DeleteAccount;
    let (answer, session) = desk.log_in("quinn", PASSWORD, action).await?;
    assert!(matches!(answer, AccountAnswer::Deleted));
    assert_eq!(session, None);
    for table in tables {
        assert_eq!(desk.row_of(table, account)?, None, "{table:?}");
    }
    assert!(!desk.is_password("quinn", PASSWORD).await?);
    assert_eq!(desk.log_in_device(&phone, &roster).await?, None);

    for (seconds, is_free) in [(MONTH - 1, false), (1, true)] {
        desk.advance(seconds)?;
        desk.sweep().await?;
        let created = desk.create("quinn", None, [6; 32]).await?;
        assert_eq!(created.is_ok(), is_free, "{created:?}");
    }
    Ok(())
}

/// Its other members would lose the channel.
#[tokio::test]
async fn the_only_owner_of_a_channel_cannot_delete_the_account() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let account = desk.new_account("quinn", [5; 32]).await?;
    let context = desk.context()?;
    let owner = Some((account, Generation::new(1)));
    let owner = seed_session(context, 21, "quinn", owner)?;
    let name = || ChannelName::parse("#garden");
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name()?, false)]);
    let PlanDecision::Mutation(plan) = plan_live(context, owner, &join)? else {
        return Err("the channel is not created".into());
    };
    apply_live_plan(context, plan)?;
    let channel = context.domain().resolve_channel(&name()?);
    let channel = channel.ok_or("channel")?;
    let register = || Ok(CanonicalCommand::channel(ChannelCommand::Register(channel)));
    let PlanDecision::Mutation(plan) = plan_live(context, owner, &register)? else {
        return Err("the channel is not registered".into());
    };
    apply_live_plan(context, plan)?;

    let action = LoginAction::DeleteAccount;
    let (answer, session) = desk.log_in("quinn", PASSWORD, action).await?;
    assert!(matches!(answer, AccountAnswer::OwnsChannel));
    assert_eq!(session, None);
    assert!(desk.is_password("quinn", PASSWORD).await?);
    Ok(())
}

#[tokio::test]
async fn too_many_attempts_for_one_login_have_to_wait() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let attempts = RateKey::OpaqueAttempt;
    let burst = RateTable::defaults().get(attempts).burst;
    let password = LoginMechanism::Password;
    for _ in 0..burst {
        let (asked, _) = desk.client.start_login("quinn", PASSWORD)?;
        desk.challenge(password, asked).await?;
    }
    for (login, is_paced) in [("quinn", true), ("ada", false)] {
        let (asked, _) = desk.client.start_login(login, PASSWORD)?;
        let reply = desk.ask(password, true, asked.message, None).await?;
        assert_eq!(reply == LoginReply::Unavailable, is_paced, "{login}");
    }
    desk.advance(10)?;
    let (asked, _) = desk.client.start_login("quinn", PASSWORD)?;
    desk.challenge(password, asked).await?;
    Ok(())
}

#[tokio::test]
async fn without_a_clock_nobody_logs_in() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    desk.new_account("quinn", [5; 32]).await?;
    let (asked, proof) = desk.client.start_login("quinn", PASSWORD)?;
    let challenge = desk.challenge(LoginMechanism::Password, asked).await?;
    let action = LoginAction::OpenSession;
    let asked = desk.client.finish_login(proof, challenge, action)?;
    desk.context()?.set_untrusted_wall_for_test(None);
    let reply = desk.ask(LoginMechanism::Password, false, asked.message, None);
    assert_eq!(reply.await?, LoginReply::Unavailable);
    Ok(())
}
