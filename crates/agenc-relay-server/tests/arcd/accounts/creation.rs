//! Who gets a new account, and what it is good for at once.

use agenc_relay_auth::{AccountAnswer, AccountCreationInvite, CreationRefusal};

use crate::support::{
    ArcClient, NewAccount, NodeFixture, TestResult, arcd, assert_contains, create_account, failure,
    login_session, negotiated, on_a_node_and_on_an_edge, on_configured_nodes, printed,
};

const LOGIN: &str = "new-account";

/// Asks for an account on a connection of its own.
fn ask(
    node: &NodeFixture,
    login: &str,
    invitation: Option<AccountCreationInvite>,
) -> TestResult<AccountAnswer> {
    let account = NewAccount {
        login,
        root: [0; 32],
        invitation,
    };
    negotiated(node, "sasl")?.request_account(node, account)
}

#[test]
fn a_new_account_can_be_used_at_once_and_everywhere() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut client = negotiated(place.here, "sasl")?;
        let account = create_account(&mut client, place.here, LOGIN)?;
        client.complete_registration("creator")?;
        client.join("#room")?;
        let mut other = login_session(place.elsewhere, "other", LOGIN, account)?;
        other.join("#room")?;
        client.read_until(|line| line.starts_with(":other!") && line.ends_with(" JOIN #room"))?;
        assert!(matches!(
            ask(place.elsewhere, LOGIN, None)?,
            AccountAnswer::CreationRefused(CreationRefusal::LoginTaken)
        ));
        Ok(())
    })
}

fn is_uninvited(answer: &AccountAnswer) -> bool {
    matches!(
        answer,
        AccountAnswer::CreationRefused(CreationRefusal::Invitation)
    )
}

#[test]
fn an_invitation_makes_one_account() -> TestResult {
    on_configured_nodes(
        |node| node.replace_in_config("registration = \"open\"", "registration = \"invite\""),
        |place| {
            let mut invite = arcd();
            invite.args(["account-invite", "create", "--config"]);
            let text = printed(invite.arg(&place.owner.config_path).output()?)?;
            let invitation = || AccountCreationInvite::from_text(&text).map(|(invite, _)| invite);
            assert!(is_uninvited(&ask(place.here, LOGIN, None)?));
            let answer = ask(place.here, LOGIN, Some(invitation()?))?;
            let AccountAnswer::Created(account) = answer else {
                return Err(failure("the invitation made no account"));
            };
            let answer = ask(place.elsewhere, "second", Some(invitation()?))?;
            assert!(is_uninvited(&answer));
            login_session(place.elsewhere, "invited", LOGIN, account)?.quit("seen")
        },
    )
}

/// Whoever asks for something else than what is offered hears what there is.
#[test]
fn nobody_creates_an_account_where_that_is_closed() -> TestResult {
    on_configured_nodes(
        |node| node.replace_in_config("registration = \"open\"", "registration = \"closed\""),
        |place| {
            let mut client = ArcClient::connect(place.here)?;
            let offered = "AGENC-PASSWORD,AGENC-DEVICE";
            let capabilities = client.capabilities()?.join(" ");
            let mut capabilities = capabilities.split([' ', ':']);
            assert!(capabilities.any(|name| name == format!("sasl={offered}")));
            client.request_capabilities("sasl")?;
            for mechanism in ["AGENC-CREATE", "PLAIN"] {
                let answer = client.send_until(&format!("AUTHENTICATE {mechanism}"), " 904 ")?;
                let mechanisms = format!(" 908 * {offered} :are available SASL mechanisms");
                assert_contains(&answer, &mechanisms)?;
            }
            client.complete_registration("guest")?;
            Ok(())
        },
    )
}
