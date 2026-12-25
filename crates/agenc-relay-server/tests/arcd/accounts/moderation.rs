//! What the operator of a network does about an account.

use super::is_refused;
use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, AdminClient, TestResult, account_session, login_session,
    on_a_node_and_on_an_edge,
};

#[test]
fn a_suspended_account_is_out_everywhere_until_it_is_restored() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let (first, account) = account_session(place.here, "first", ACCOUNT_LOGIN)?;
        let second = login_session(place.elsewhere, "second", ACCOUNT_LOGIN, account)?;
        let name = account.to_text();
        let mut operator = AdminClient::connect(place.owner)?;
        operator.run(&format!("ACCOUNT SUSPEND {name} 3600 :spam"))?;
        for mut session in [first, second] {
            session.expect_removal()?;
        }
        assert!(is_refused(place.here, ACCOUNT_PASSWORD)?);
        operator.run(&format!("ACCOUNT RESTORE {name} :a mistake"))?;
        login_session(place.elsewhere, "first", ACCOUNT_LOGIN, account)?.quit("seen")
    })
}
