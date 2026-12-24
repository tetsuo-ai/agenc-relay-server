//! `ACCT SETTINGS` on an edge, which asks its coordinator.

use crate::support::{
    TestResult, exercise_account_settings, exercise_guest_settings, exercise_many_contacts,
    run_network,
};

#[test]
fn an_edge_account_reads_every_change_of_its_settings() -> TestResult {
    run_network(|network, _nodes| exercise_account_settings(&network.edge_a))
}

#[test]
fn many_contacts_of_an_edge_account_arrive_in_one_labeled_batch() -> TestResult {
    run_network(|network, _nodes| exercise_many_contacts(&network.coordinator, &network.edge_a))
}

#[test]
fn an_edge_guest_cannot_read_account_settings() -> TestResult {
    run_network(|network, _nodes| exercise_guest_settings(&network.edge_a))
}
