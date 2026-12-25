//! What a password can do for the account besides opening a session, and what a wrong one cannot.

use agenc_relay_auth::AccountAnswer;

use super::{expect_ended, is_refused, prove};
use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, LOGIN_REFUSED, PasswordAction, REPLACEMENT_PASSWORD,
    TestDevice, TestResult, account_session, authenticate, change_password, failure, login_session,
    negotiated, on_a_node_and_on_an_edge, provision_account,
};

#[test]
fn a_new_password_ends_the_other_sessions_and_the_old_password() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let (first, account) = account_session(place.here, "first", ACCOUNT_LOGIN)?;
        let second = login_session(place.elsewhere, "second", ACCOUNT_LOGIN, account)?;
        let mut client = negotiated(place.here, "sasl")?;
        change_password(&mut client, place.here, ACCOUNT_LOGIN, account)?;
        expect_ended(&mut [first, second], "connection closed")?;
        client.complete_registration("first")?;

        assert!(is_refused(place.elsewhere, ACCOUNT_PASSWORD)?);
        let mut other = negotiated(place.elsewhere, "sasl")?;
        let password = REPLACEMENT_PASSWORD;
        authenticate(
            &mut other,
            place.elsewhere,
            ACCOUNT_LOGIN,
            password,
            account,
        )?;
        other.complete_registration("second")?;
        assert_eq!(client.drain()?, Vec::<String>::new());
        Ok(())
    })
}

/// Whoever knows the password takes the account back from its devices.
#[test]
fn a_new_root_key_ends_the_sessions_and_the_devices() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let device = TestDevice::with_account(place.here, ACCOUNT_LOGIN)?;
        let held = device.session(place.here, "device")?;
        let account = device.account();
        let other = login_session(place.elsewhere, "other", ACCOUNT_LOGIN, account)?;

        let new_root = PasswordAction::ReplaceRoot([6; 32]);
        let (mut client, answer) = prove(place.here, ACCOUNT_PASSWORD, new_root)?;
        assert!(matches!(
            answer,
            AccountAnswer::LoggedIn { root, .. } if root == [6; 32]
        ));
        expect_ended(&mut [held, other], "connection closed")?;
        client.complete_registration("device")?;

        let refused = device.session(place.elsewhere, "again").err();
        let refused = refused.ok_or_else(|| failure("a removed device logged in"))?;
        assert!(refused.to_string().contains(LOGIN_REFUSED), "{refused}");
        login_session(place.elsewhere, "other", ACCOUNT_LOGIN, account)?.quit("seen")
    })
}

#[test]
fn an_account_is_deleted_only_when_no_channel_needs_it() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let (mut owner, account) = account_session(place.here, "owner", ACCOUNT_LOGIN)?;
        owner.join("#kept")?;
        owner.send_until("CHANCTL REGISTER #kept", " NOTE CHANCTL UPDATED ")?;
        let delete = || {
            let action = PasswordAction::DeleteAccount;
            prove(place.elsewhere, ACCOUNT_PASSWORD, action)
        };
        let (_client, answer) = delete()?;
        assert!(matches!(answer, AccountAnswer::OwnsChannel));
        login_session(place.elsewhere, "other", ACCOUNT_LOGIN, account)?.quit("seen")?;

        owner.send_until("CHANCTL UNREGISTER #kept", " NOTE CHANCTL UPDATED ")?;
        let (mut client, answer) = delete()?;
        assert!(matches!(answer, AccountAnswer::Deleted));
        expect_ended(&mut [owner], "account deleted")?;
        client.complete_registration("guest")?;
        assert!(is_refused(place.here, ACCOUNT_PASSWORD)?);
        Ok(())
    })
}

#[test]
fn a_connection_that_failed_three_times_stays_a_guest() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let account = provision_account(place.here, ACCOUNT_LOGIN)?;
        let mut client = negotiated(place.here, "sasl")?;
        for _ in 0..3 {
            let guess = (ACCOUNT_LOGIN, REPLACEMENT_PASSWORD);
            let answer = client.prove(place.here, guess, PasswordAction::OpenSession)?;
            assert!(matches!(answer, AccountAnswer::LoginRefused));
        }
        let refused = client.send_until("AUTHENTICATE AGENC-PASSWORD", " 904 ")?;
        assert_eq!(refused.len(), 1);
        client.complete_registration("guest")?;
        login_session(place.here, "owner", ACCOUNT_LOGIN, account)?.quit("seen")
    })
}
