//! Who gets an account.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountCreationInvite, CreationRefusal, LoginAction};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_crypto::InvitationKey;
use agenc_relay_storage::{StorageError, StoredKey, TableId};
use agenc_relay_types::{InviteId, UtcSecond};

use super::support::{Desk, NOW, PASSWORD, TestResult};
use super::*;
use crate::test_support::{FIXTURE_NETWORK, invitation_key};

const ROOT: [u8; 32] = [5; 32];

/// An invitation that is good for ten minutes around the time of a new desk.
fn invitation(number: u8) -> TestResult<AccountCreationInvite> {
    invite(
        number,
        NOW - 300,
        NOW + 300,
        FIXTURE_NETWORK,
        &invitation_key(),
    )
}

fn invite(
    number: u8,
    from: u64,
    until: u64,
    network: NetworkId,
    key: &InvitationKey,
) -> TestResult<AccountCreationInvite> {
    let [from, until] = [from, until].map(UtcSecond::from_unix_seconds);
    let id = InviteId::from_bytes([number; 16]);
    Ok(AccountCreationInvite::issue(network, id, from, until, key)?)
}

#[tokio::test]
async fn the_configuration_says_who_may_have_an_account() -> TestResult {
    let refused = |refusal| Some(refusal);
    let (closed, no_invitation) = (CreationRefusal::Closed, CreationRefusal::Invitation);
    for (policy, has_invitation, expected) in [
        (RegistrationPolicy::Closed, false, refused(closed)),
        (RegistrationPolicy::Closed, true, refused(closed)),
        (RegistrationPolicy::Invite, false, refused(no_invitation)),
        (RegistrationPolicy::Invite, true, None),
        (RegistrationPolicy::Open, false, None),
        (RegistrationPolicy::Open, true, None),
    ] {
        let mut desk = Desk::new(policy)?;
        let invitation = has_invitation.then(|| invitation(1)).transpose()?;
        let created = desk.create("quinn", invitation, ROOT).await?;
        assert_eq!(created.err(), expected, "{policy:?} {has_invitation}");
        // Everybody does all of the work before that is told.
        let steps = desk.take_steps();
        assert_eq!(steps[..3], [Step::Crypto; 3]);
        assert_eq!(steps.len() == 4, expected.is_none(), "{steps:?}");
        assert_eq!(
            desk.is_password("quinn", PASSWORD).await?,
            expected.is_none()
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_invitation_is_good_for_one_account() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    let quinn = desk.create("quinn", Some(invitation(1)?), ROOT).await?;
    assert!(quinn.is_ok(), "{quinn:?}");
    let spent = StoredKey::new(vec![1; 16])?;
    assert!(desk.row(TableId::SpentInvite, spent)?.is_some());

    let ada = desk.create("ada", Some(invitation(1)?), ROOT).await?;
    assert_eq!(ada, Err(CreationRefusal::Invitation));
    let ada = desk.create("ada", Some(invitation(2)?), ROOT).await?;
    assert!(ada.is_ok(), "{ada:?}");
    Ok(())
}

#[tokio::test]
async fn a_used_invitation_is_remembered_until_a_week_after_its_end() -> TestResult {
    const WEEK: u64 = 7 * 24 * 60 * 60;
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    let quinn = desk.create("quinn", Some(invitation(1)?), ROOT).await?;
    assert!(quinn.is_ok(), "{quinn:?}");
    for (seconds, batches) in [(300 + WEEK - 1, 0), (1, 1)] {
        desk.advance(seconds)?;
        assert_eq!(desk.sweep().await?, batches);
    }
    assert!(desk.keys(TableId::SpentInvite)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn only_a_genuine_invitation_of_this_time_and_network_counts() -> TestResult {
    let (key, other_key) = (invitation_key(), InvitationKey::from_bytes([7; 32]));
    let other_network = NetworkId::from_bytes([7; 32]);
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    for bad in [
        invite(1, NOW - 300, NOW + 300, FIXTURE_NETWORK, &other_key)?,
        invite(2, NOW - 300, NOW + 300, other_network, &key)?,
        invite(3, NOW + 1, NOW + 300, FIXTURE_NETWORK, &key)?,
        invite(4, NOW - 300, NOW, FIXTURE_NETWORK, &key)?,
    ] {
        let created = desk.create("quinn", Some(bad), ROOT).await?;
        assert_eq!(created, Err(CreationRefusal::Invitation));
    }
    let good = invite(5, NOW, NOW + 1, FIXTURE_NETWORK, &key)?;
    let created = desk.create("quinn", Some(good), ROOT).await?;
    assert!(created.is_ok(), "{created:?}");
    Ok(())
}

/// The relay cannot know whether an invitation is still good.
#[tokio::test]
async fn an_invitation_waits_until_the_clock_is_right() -> TestResult {
    for (policy, is_answered) in [
        (RegistrationPolicy::Invite, false),
        (RegistrationPolicy::Open, true),
    ] {
        let mut desk = Desk::new(policy)?;
        let context = desk.context()?;
        context.set_untrusted_wall_for_test(Some(NOW + 100_000));
        let invitation = Some(invitation(1)?);
        let creation = desk.client.start_creation("quinn", PASSWORD, invitation)?;
        let (asked, registration) = creation;
        let create = LoginMechanism::Create;
        let challenge = desk.challenge(create, asked).await?;
        let client = &desk.client;
        let asked = client.finish_creation(registration, challenge, ROOT)?;
        let reply = desk.ask(create, false, asked.message, None).await?;
        assert_eq!(reply != LoginReply::Unavailable, is_answered, "{policy:?}");
    }
    Ok(())
}

#[tokio::test]
async fn two_people_who_want_the_same_login_do_not_both_get_it() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let create = LoginMechanism::Create;
    let (asked, registration) = desk.client.start_creation("quinn", PASSWORD, None)?;
    let challenge = desk.challenge(create, asked).await?;
    let slower = desk
        .client
        .finish_creation(registration, challenge, [6; 32])?;

    let quicker = desk.new_account("quinn", ROOT).await?;
    let (answer, login) = desk.finish(create, slower).await?;
    assert!(matches!(
        answer,
        AccountAnswer::CreationRefused(CreationRefusal::LoginTaken)
    ));
    assert_eq!(login, None);
    // Another spelling is the same login.
    let again = desk.create("Quinn", None, ROOT).await?;
    assert_eq!(again, Err(CreationRefusal::LoginTaken));

    let action = LoginAction::OpenSession;
    let (_, login) = desk.log_in("quinn", PASSWORD, action).await?;
    assert_eq!(login.map(|login| login.account_id), Some(quicker));
    Ok(())
}

#[tokio::test]
async fn a_creation_that_takes_too_long_has_to_start_again() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let create = LoginMechanism::Create;
    let (asked, registration) = desk.client.start_creation("quinn", PASSWORD, None)?;
    let challenge = desk.challenge(create, asked).await?;
    let late = desk.client.finish_creation(registration, challenge, ROOT)?;
    desk.advance(60)?;
    let (answer, login) = desk.finish(create, late).await?;
    assert!(matches!(
        answer,
        AccountAnswer::CreationRefused(CreationRefusal::Expired)
    ));
    assert_eq!(login, None);
    desk.new_account("quinn", ROOT).await?;
    Ok(())
}

/// Each attempt with a good invitation tells whether a login is taken.
#[tokio::test]
async fn an_invitation_does_not_help_to_try_many_logins() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    let quinn = desk.create("quinn", Some(invitation(1)?), ROOT).await?;
    assert!(quinn.is_ok(), "{quinn:?}");
    let creations = RateKey::AccountCreation;
    for _ in 0..RateTable::defaults().get(creations).burst {
        let created = desk.create("quinn", Some(invitation(2)?), ROOT).await?;
        assert_eq!(created, Err(CreationRefusal::LoginTaken));
    }
    let create = LoginMechanism::Create;
    let guess = desk
        .client
        .start_creation("ada", PASSWORD, Some(invitation(2)?))?;
    let (asked, registration) = guess;
    let challenge = desk.challenge(create, asked).await?;
    let asked = desk.client.finish_creation(registration, challenge, ROOT)?;
    let reply = desk.ask(create, false, asked.message, None).await?;
    assert_eq!(reply, LoginReply::Unavailable);
    // Somebody else's invitation still works.
    let ada = desk.create("ada", Some(invitation(3)?), ROOT).await?;
    assert!(ada.is_ok(), "{ada:?}");
    Ok(())
}

#[tokio::test]
async fn a_batch_that_storage_refuses_has_not_happened() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Invite)?;
    let create = LoginMechanism::Create;
    let invited = desk
        .client
        .start_creation("quinn", PASSWORD, Some(invitation(1)?))?;
    let (asked, registration) = invited;
    let challenge = desk.challenge(create, asked).await?;
    let asked = desk.client.finish_creation(registration, challenge, ROOT)?;
    desk.say(create, false, asked.message, None)?;
    assert_eq!(desk.work().await?, None, "the answer waits for storage");
    desk.reject(StorageError::QueueFull)?;
    assert_eq!(desk.work().await?, Some(LoginReply::Unavailable));

    assert!(!desk.is_password("quinn", PASSWORD).await?);
    let created = desk.create("quinn", Some(invitation(1)?), ROOT).await?;
    assert!(created.is_ok(), "{created:?}");
    Ok(())
}
