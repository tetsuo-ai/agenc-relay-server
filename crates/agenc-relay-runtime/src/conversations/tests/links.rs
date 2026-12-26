//! How a new device gets the account of its owner (section 5 of the protocol).
#![forbid(unsafe_code)]

use agenc_relay_conversations::limits::{LINK_SECONDS, MAX_OPEN_LINKS};
use agenc_relay_conversations::link::{LinkId, LinkRequest, LinkSecret};
use agenc_relay_conversations::service::{
    Answer, Link, LinkGet, LinkOpen, Notice, PutRoster, Sync,
};
use agenc_relay_testkit::chats::Phone;

use super::desk::{Desk, TestResult};
use super::people::Member;
use super::*;
use crate::test_support::FIXTURE_NETWORK;

/// Has the first device of somebody approve a link. The result is the request for that.
fn approve(ann: &mut Member, secret: &LinkSecret, request: &LinkRequest, now: u64) -> PutRoster {
    let roster = ann.person.sign_roster(&ann.phones, now);
    PutRoster {
        roster: roster.as_bytes().to_vec(),
        replaces: 0,
        approved: Some(ann.person.approve(secret, request, &roster)),
    }
}

/// What the relay knows of a link.
async fn look(desk: &mut Desk, user: UserId, link: LinkId) -> TestResult<Answer<Link>> {
    desk.ask(user, &LinkGet { link }).await
}

#[tokio::test]
async fn a_new_device_gets_the_account_from_an_old_one() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let guest = desk.log_in_without(None, "guest").await?;
    let phone = Phone::new(&ann.person, desk.now());
    let secret = LinkSecret::generate()?;
    let (seal_key, open) = phone.open_link(&secret);
    desk.ask(guest, &open).await??;

    // The old device finds the request with the code.
    let old = desk.user_of(&ann.phones[0])?;
    let link = look(&mut desk, old, secret.id()).await??;
    secret.check_request(FIXTURE_NETWORK, &link.request, &link.request_mac)?;
    assert_eq!((&link.request, &link.approved), (&open.request, &None));
    ann.phones.push(phone);
    let approval = approve(&mut ann, &secret, &link.request, desk.now());
    desk.take_notices();
    desk.ask(old, &approval).await??;

    // The new one hears of it and opens the root key.
    let notices = desk.take_notices();
    assert_eq!(notices[&guest], [Notice::Changed]);
    let link = look(&mut desk, guest, secret.id()).await??;
    let approved = link.approved.ok_or("not approved")?;
    let (root, roster) = secret.accept(&open.request, &seal_key, &approved)?;
    assert_eq!(root.public_key().fingerprint(), ann.principal().root);
    let phone = &ann.phones[1];
    assert!(roster.certifies(&phone.device()));
    desk.log_in(&phone.device(), "new-phone").await?;
    let state = desk.ask_as(phone, &Sync {}).await??;
    assert_eq!(state.roster_number, roster.number());
    Ok(())
}

#[tokio::test]
async fn both_sides_may_ask_again() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let old = desk.user_of(&ann.phones[0])?;
    let first = desk.log_in_without(None, "first").await?;
    let second = desk.log_in_without(None, "second").await?;
    let phone = Phone::new(&ann.person, desk.now());
    let secret = LinkSecret::generate()?;
    let (_, open) = phone.open_link(&secret);
    ann.phones.push(phone);
    desk.ask(first, &open).await??;
    desk.ask(first, &open).await??;
    // The device has lost its connection and asks in another session.
    desk.ask(second, &open).await??;
    let approval = approve(&mut ann, &secret, &open.request, desk.now());
    desk.take_notices();
    desk.ask(old, &approval).await??;
    let told: Vec<_> = desk.take_notices().into_keys().collect();
    assert!(told.contains(&second) && !told.contains(&first));

    // The same requests change nothing any more.
    let link = look(&mut desk, second, secret.id()).await??;
    assert!(link.approved.is_some());
    let known = desk.snapshot()?;
    desk.ask(old, &approval).await??;
    desk.ask(first, &open).await??;
    assert_eq!(look(&mut desk, first, secret.id()).await?, Ok(link));
    assert!(desk.snapshot()? == known);

    // Nobody else gets in between with this link.
    let (_, other) = Phone::new(&ann.person, desk.now()).open_link(&secret);
    assert_eq!(desk.ask(first, &other).await?, Err(Failure::Conflict));
    let other = LinkOpen {
        request_mac: [0; 32],
        ..open
    };
    assert_eq!(desk.ask(second, &other).await?, Err(Failure::Conflict));
    Ok(())
}

#[tokio::test]
async fn a_link_ends() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let old = desk.user_of(&ann.phones[0])?;
    let guest = desk.log_in_without(None, "guest").await?;
    let not_found = Err(Failure::NotFound);
    let phone = Phone::new(&ann.person, desk.now());
    let secrets = [LinkSecret::generate()?, LinkSecret::generate()?];
    let [(_, first), (_, second)] = [&secrets[0], &secrets[1]].map(|one| phone.open_link(one));

    // With the next link of the session.
    desk.ask(guest, &first).await??;
    desk.ask(guest, &second).await??;
    assert_eq!(look(&mut desk, guest, first.link).await?, not_found);
    assert!(look(&mut desk, guest, second.link).await?.is_ok());

    // After a quarter of an hour.
    desk.wait(LINK_SECONDS - 1)?;
    assert!(look(&mut desk, old, second.link).await?.is_ok());
    desk.wait(1)?;
    assert_eq!(look(&mut desk, old, second.link).await?, not_found);
    // Then it cannot be approved any more, and the new device is not on the roster either.
    ann.phones.push(phone);
    let approval = approve(&mut ann, &secrets[1], &second.request, desk.now());
    let known = desk.ask(old, &Sync {}).await??.roster_number;
    assert_eq!(desk.ask(old, &approval).await?, Err(Failure::NotFound));
    assert_eq!(desk.ask(old, &Sync {}).await??.roster_number, known);

    // When the relay starts again.
    desk.ask(guest, &second).await??;
    desk.restart().await?;
    let guest = desk.log_in_without(None, "guest").await?;
    assert_eq!(look(&mut desk, guest, second.link).await?, not_found);
    Ok(())
}

#[tokio::test]
async fn without_its_link_a_new_device_does_not_get_on_the_roster() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let old = desk.user_of(&ann.phones[0])?;
    let guest = desk.log_in_without(None, "guest").await?;
    let phone = Phone::new(&ann.person, desk.now());
    let secrets = [LinkSecret::generate()?, LinkSecret::generate()?];
    let [(_, first), (_, second)] = [&secrets[0], &secrets[1]].map(|one| phone.open_link(one));
    desk.ask(guest, &first).await??;
    ann.phones.push(phone);
    let approval = approve(&mut ann, &secrets[0], &first.request, desk.now());
    let known = desk.ask(old, &Sync {}).await??.roster_number;

    // While the relay checks the roster, the new device shows another code.
    let number = desk.post(old, &Request::from(approval).encode()?)?;
    while !desk.is_waiting() {
        assert!(desk.step().await?);
    }
    desk.hold().await?;
    desk.ask(guest, &second).await??;
    desk.release()?;
    desk.settle().await?;
    let not_found = Failure::NotFound.encode()?;
    assert_eq!(desk.take_answers(), [(number, not_found)]);
    assert_eq!(desk.ask(old, &Sync {}).await??.roster_number, known);
    Ok(())
}

/// What the operator reads.
fn waiting(desk: &mut Desk) -> TestResult<usize> {
    let now = desk.context()?.now();
    Ok(desk.service.links.waiting(now))
}

#[tokio::test]
async fn there_are_only_so_many_links() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let guest = desk.log_in_without(None, "guest").await?;
    let phone = Phone::new(&ann.person, desk.now());
    let (_, open) = phone.open_link(&LinkSecret::generate()?);
    let now = desk.context()?.now();
    for number in 0..MAX_OPEN_LINKS {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&number.to_be_bytes());
        let other = LinkOpen {
            link: LinkId::from_bytes(id),
            ..open.clone()
        };
        id[0] = 0xEE;
        let answer = desk.service.links.open(UserId::from_bytes(id), &other, now);
        assert_eq!(answer, Ok(()));
    }
    assert_eq!(desk.ask(guest, &open).await?, Err(Failure::Limit));
    assert_eq!(waiting(&mut desk)?, MAX_OPEN_LINKS);
    desk.wait(LINK_SECONDS)?;
    assert_eq!(waiting(&mut desk)?, 0);
    assert_eq!(desk.ask(guest, &open).await?, Ok(()));
    assert_eq!(waiting(&mut desk)?, 1);
    Ok(())
}

#[tokio::test]
async fn a_link_is_approved_only_together_with_the_roster() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let old = desk.user_of(&ann.phones[0])?;
    let guest = desk.log_in_without(None, "guest").await?;
    let phone = Phone::new(&ann.person, desk.now());
    let secret = LinkSecret::generate()?;
    let (_, open) = phone.open_link(&secret);
    desk.ask(guest, &open).await??;
    ann.phones.push(phone);
    let approval = approve(&mut ann, &secret, &open.request, desk.now());

    // Storage does not take the roster.
    desk.post_as(&ann.phones[0], approval.clone())?;
    while !desk.is_storing()? {
        assert!(desk.step().await?);
    }
    desk.reject(StorageError::QueueFull)?;
    desk.settle().await?;
    let busy = Failure::Busy { retry_after: 1_000 };
    assert_eq!(desk.take_answers()[0].1, busy.encode()?);
    let link = look(&mut desk, guest, secret.id()).await??;
    assert_eq!(link.approved, None);
    assert_eq!(waiting(&mut desk)?, 1);
    assert!(desk.ask(old, &approval).await?.is_ok());
    let link = look(&mut desk, guest, secret.id()).await??;
    assert!(link.approved.is_some());
    assert_eq!(waiting(&mut desk)?, 0);
    Ok(())
}
