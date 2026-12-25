//! The accounts of a network while their coordinator is away, and after it is back.

use agenc_relay_types::LoginMechanism;

use crate::support::{
    ACCOUNT_LOGIN, Member, TestResult, account_session, login_session, negotiated, run_network,
};

#[test]
fn an_edge_logs_nobody_in_until_its_coordinator_is_back() -> TestResult {
    run_network(|network, nodes| {
        let (mut held, account) = account_session(&network.edge_a, "held", ACCOUNT_LOGIN)?;
        held.join("#room")?;
        nodes.stop_member(network, Member::Coordinator, "planned")?;

        let mut client = negotiated(&network.edge_a, "sasl standard-replies")?;
        client.choose_mechanism(LoginMechanism::Password)?;
        let answer = client.send_until("AUTHENTICATE AAAA", " 904 ")?;
        assert_eq!(
            answer,
            [
                ":edge-a.test FAIL AUTHENTICATE UNAVAILABLE :The account service cannot answer now",
                ":edge-a.test 904 * :SASL authentication failed",
            ]
        );

        nodes.start_member(network, Member::Coordinator)?;
        let mut other = login_session(&network.edge_b, "other", ACCOUNT_LOGIN, account)?;
        other.join("#room")?;
        held.read_until(|line| line.starts_with(":other!") && line.ends_with(" JOIN #room"))?;
        held.send("PRIVMSG #room :still here")?;
        other.read_until(|line| line.ends_with(" PRIVMSG #room :still here"))?;
        Ok(())
    })
}
