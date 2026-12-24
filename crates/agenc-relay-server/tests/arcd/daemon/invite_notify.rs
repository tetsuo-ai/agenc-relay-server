//! Who reads an invitation: the invited person, and the operators of the
//! channel that negotiated `invite-notify`.

use crate::support::{DaemonProcess, NodeFixture, TestResult, joined, negotiated};

#[test]
fn operators_who_asked_read_an_invitation() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let outcome = invite(&fixture);
    daemon.shut_down(&fixture, "invitations complete")?;
    outcome
}

fn invite(fixture: &NodeFixture) -> TestResult {
    let (mut owner, prefix) = joined(fixture, "owner", "invite-notify", "#room")?;
    let (mut operator, _) = joined(fixture, "operator", "invite-notify", "#room")?;
    let (mut quiet, _) = joined(fixture, "quiet", "setname", "#room")?;
    let (mut member, _) = joined(fixture, "member", "invite-notify", "#room")?;
    let mut guest = negotiated(fixture, "invite-notify")?;
    guest.complete_registration("guest")?;
    owner.send_until("MODE #room +oo operator quiet", " MODE #room ")?;
    for client in [&mut operator, &mut quiet, &mut member] {
        client.drain()?;
    }

    owner.send("INVITE guest #room")?;
    assert_eq!(owner.drain()?, [":node.test 341 owner guest #room"]);
    let invitation = [format!(":{prefix} INVITE guest #room")];
    for client in [&mut operator, &mut guest] {
        assert_eq!(client.drain()?, invitation);
    }
    for client in [&mut quiet, &mut member] {
        assert_eq!(client.drain()?, Vec::<String>::new());
    }
    Ok(())
}
