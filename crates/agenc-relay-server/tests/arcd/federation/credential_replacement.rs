//! A password replaced by a registered session of an edge.

use crate::support::{
    ACCOUNT_PASSWORD, ArcClient, Member, REPLACEMENT_PASSWORD, TestResult, authenticate,
    login_session, provision_account, replace_credential, run_network,
};

const LOGIN: &str = "edge-credential";

#[test]
fn a_replacement_through_an_edge_survives_a_coordinator_restart() -> TestResult {
    run_network(|network, nodes| {
        let account = provision_account(&network.edge_a, LOGIN)?;
        let mut client = ArcClient::connect(&network.edge_a)?;
        client.negotiate_sasl()?;
        authenticate(
            &mut client,
            &network.edge_a,
            LOGIN,
            ACCOUNT_PASSWORD,
            account,
        )?;
        client.complete_registration("CredentialOwner")?;
        let mut other = login_session(&network.edge_b, "OldCredentialOwner", LOGIN, account)?;
        replace_credential(&mut client, &network.edge_a, account)?;
        // The replacement closes this session after its receipt, and the
        // account's session on the other edge.
        client.expect_closed_without_output()?;
        other.expect_closed_without_output()?;

        nodes.stop_member(network, Member::Coordinator, "planned restart")?;
        nodes.start_member(network, Member::Coordinator)?;
        let mut replacement = ArcClient::connect(&network.edge_b)?;
        replacement.negotiate_sasl()?;
        authenticate(
            &mut replacement,
            &network.edge_b,
            LOGIN,
            REPLACEMENT_PASSWORD,
            account,
        )?;
        replacement.complete_registration("ReplacementOwner")?;
        Ok(())
    })
}
