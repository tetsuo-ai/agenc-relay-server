//! The lines of `ACCT SETTINGS` say what the account commands set, in order.
#![forbid(unsafe_code)]

use agenc_relay_domain::{AccountCommand, AccountLabelValue};
use agenc_relay_testkit::DomainTestIdentity;

use super::*;
use crate::test_support::{
    StateCoreFixture, TestResult, change_account, seed_account, seed_session,
};

fn account_session(context: &mut StateCoreContext) -> TestResult<DomainTestIdentity> {
    let account = seed_account(context, 9, 1)?;
    seed_session(context, 9, "Keeper", Some(account))
}

/// The operands and the description of each line.
fn notes(context: &StateCoreContext, requester: DomainTestIdentity) -> TestResult<Vec<String>> {
    account_settings(context, requester.user_id, StandardReplies::for_edge())?
        .iter()
        .map(|frame| {
            assert_eq!(frame.command(), "NOTE");
            let text = frame.trailing().ok_or("a line without a description")?;
            Ok(format!("{} :{text}", frame.middle().join(" ")))
        })
        .collect()
}

#[test]
fn a_fresh_account_has_default_policies_and_no_lists() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let keeper = account_session(context)?;
    assert_eq!(
        notes(context, keeper)?,
        ["ACCT SETTINGS * PRIVATE ALLOW ALLOW :Account settings"]
    );
    Ok(())
}

#[test]
fn every_change_shows_and_each_list_is_sorted() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let keeper = account_session(context)?;
    let policies: [&dyn Fn() -> AccountCommand; 3] = [
        &|| AccountCommand::Presence(PresencePolicy::Public),
        &|| AccountCommand::GuestDirectMessages(GuestDirectMessagePolicy::Deny),
        &|| AccountCommand::DirectMessages(DirectMessagePolicy::Contacts),
    ];
    for policy in policies {
        change_account(context, keeper, &|| Ok(policy()))?;
    }
    change_account(context, keeper, &|| {
        AccountLabelValue::parse("Kestrel").map(|label| AccountCommand::Label(Some(label)))
    })?;
    for nickname in ["Zeta", "alpha", "Mid"] {
        change_account(context, keeper, &|| {
            NicknameValue::parse(nickname).map(AccountCommand::NickReserve)
        })?;
    }
    for seed in [0x00, 0x68, 0xd0, 0xf8, 0xfc] {
        change_account(context, keeper, &|| {
            Ok(AccountCommand::ContactAdd(agenc_relay_testkit::account_id(
                seed,
            )))
        })?;
    }
    assert_eq!(
        notes(context, keeper)?,
        [
            "ACCT SETTINGS Kestrel PUBLIC DENY CONTACTS :Account settings",
            "ACCT NICKNAME alpha :Reserved nickname",
            "ACCT NICKNAME Mid :Reserved nickname",
            "ACCT NICKNAME Zeta :Reserved nickname",
            "ACCT CONTACT a_-Pj4-Pj4-Pj4-Pj4-Pj4-A :Contact",
            "ACCT CONTACT a_0NDQ0NDQ0NDQ0NDQ0NDQ0A :Contact",
            "ACCT CONTACT a_AAAAAAAAAAAAAAAAAAAAAA :Contact",
            "ACCT CONTACT a__Pz8_Pz8_Pz8_Pz8_Pz8_A :Contact",
            "ACCT CONTACT a_aGhoaGhoaGhoaGhoaGhoaA :Contact",
        ]
    );
    let account = requester_account(context.domain(), keeper.user_id).ok_or("no account")?;
    assert_eq!(line_count(account), 9);

    change_account(context, keeper, &|| Ok(AccountCommand::Label(None)))?;
    change_account(context, keeper, &|| {
        Ok(AccountCommand::DirectMessages(DirectMessagePolicy::Deny))
    })?;
    assert_eq!(
        notes(context, keeper)?.first().map(String::as_str),
        Some("ACCT SETTINGS * PUBLIC DENY DENY :Account settings")
    );
    Ok(())
}

#[test]
fn a_guest_has_no_settings() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let guest = seed_session(context, 9, "Guest", None)?;
    assert!(requester_account(context.domain(), guest.user_id).is_none());
    assert_eq!(
        account_settings(context, guest.user_id, StandardReplies::for_edge()).err(),
        Some(RuntimeError::InvalidValue)
    );
    Ok(())
}

#[test]
fn the_longest_line_is_within_the_bound_of_a_coordinator() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let keeper = account_session(context)?;
    let label = "l".repeat(32);
    change_account(context, keeper, &|| {
        AccountLabelValue::parse(&label).map(|label| AccountCommand::Label(Some(label)))
    })?;
    change_account(context, keeper, &|| {
        Ok(AccountCommand::DirectMessages(
            DirectMessagePolicy::Contacts,
        ))
    })?;
    let server_name = "s".repeat(agenc_relay_config::MAX_FEDERATED_SERVER_NAME_BYTES);
    let notes = Notes {
        prefix: &server_name,
        replies: StandardReplies::for_edge(),
    };
    let account = requester_account(context.domain(), keeper.user_id).ok_or("no account")?;
    let nickname = NicknameValue::parse(&"n".repeat(32))?;
    let lines = [
        notes.settings(account)?,
        notes.nickname(&nickname)?,
        notes.contact(agenc_relay_testkit::account_id(1))?,
    ];
    for line in lines {
        let bytes = line.measure()?.bytes();
        assert!(
            bytes <= MAX_FEDERATED_LINE_BYTES,
            "{bytes} bytes: {:?}",
            line.middle()
        );
    }
    Ok(())
}
