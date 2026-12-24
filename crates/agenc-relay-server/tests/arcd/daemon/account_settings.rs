//! `ACCT SETTINGS` on a node that owns the accounts.

use crate::support::{
    DaemonProcess, NodeFixture, TestResult, exercise_account_settings, exercise_guest_settings,
    exercise_many_contacts,
};

fn run_node(scenario: impl FnOnce(&NodeFixture) -> TestResult) -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    scenario(&fixture)?;
    daemon.shut_down(&fixture, "account settings read")
}

#[test]
fn an_account_reads_every_change_of_its_settings() -> TestResult {
    run_node(exercise_account_settings)
}

#[test]
fn many_contacts_arrive_in_one_labeled_batch() -> TestResult {
    run_node(|node| exercise_many_contacts(node, node))
}

#[test]
fn a_guest_cannot_read_account_settings() -> TestResult {
    run_node(exercise_guest_settings)
}
