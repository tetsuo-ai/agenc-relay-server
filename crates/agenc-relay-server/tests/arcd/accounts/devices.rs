//! Devices, which log in with a key of their own.

use crate::support::{
    ACCOUNT_LOGIN, NodeFixture, RAISED_RATES, TestDevice, TestResult, on_a_node_and_on_an_edge,
    start_node,
};

/// A device has one session. It may have lost its older connection before the relay noticed.
#[test]
fn a_device_that_connects_again_takes_over_from_its_older_connection() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let phone = TestDevice::with_account(place.here, ACCOUNT_LOGIN)?;
        let mut older = phone.session(place.here, "phone")?;
        let mut newer = phone.session(place.elsewhere, "phone")?;
        let farewell = format!(
            ":{} NOTE * SESSION_REPLACED :connection replaced",
            place.here.name
        );
        assert_eq!(older.shutdown_lines()?, [farewell]);
        newer.join("#room")?;
        Ok(())
    })
}

/// A login takes many lines, and a relay lets nobody send too many before it knows them.
#[test]
fn a_login_fits_into_the_rates_of_a_new_relay() -> TestResult {
    let node = NodeFixture::standalone()?;
    node.replace_in_config(RAISED_RATES, "")?;
    let mut daemon = start_node(&node)?;
    let phone = TestDevice::with_account(&node, ACCOUNT_LOGIN)?;
    phone.session(&node, "phone")?.quit("seen")?;
    daemon.shut_down(&node, "tested")
}
