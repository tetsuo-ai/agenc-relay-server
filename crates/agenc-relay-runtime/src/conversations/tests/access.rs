//! Who may ask for what, and what accounts let others do.
#![forbid(unsafe_code)]

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::link::{LinkId, LinkSecret};
use agenc_relay_conversations::policy::{JoinRule, PostingRule};
use agenc_relay_conversations::service::{
    Acknowledge, ClaimPackages, Close, DescribeAccounts, Download, Fetch, FindAccount, FindChannel,
    GetRosters, Item, Known, Leave, LinkGet, ListChannels, PutRoster, RosterEntry, Sync,
};
use agenc_relay_domain::{AccountCommand, DirectMessagePolicy, NicknameValue};
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::{Heard, Phone};
use agenc_relay_types::AccountId;

use super::desk::{Desk, TestResult};
use super::people::{Member, direct, open_channel, policy};
use super::*;

const NOBODY: ConversationId = ConversationId::from_bytes([9; 32]);

/// One request of each kind, apart from those for links.
fn requests(ann: &mut Member, id: ConversationId, now: u64) -> TestResult<Vec<Request>> {
    let account = ann.account();
    let policy = policy(open_channel("#other", &[ann.principal()]));
    let mut roster = |phones: &[Phone]| ann.person.sign_roster(phones, now).as_bytes().to_vec();
    let roster = roster(&[]);
    let phone = &mut ann.phones[0];
    let known = |known| Known { account, known };
    Ok(vec![
        GetRosters {
            accounts: vec![known(0)],
        }
        .into(),
        PutRoster {
            roster,
            replaces: 0,
            approved: None,
        }
        .into(),
        DescribeAccounts {
            accounts: vec![account],
        }
        .into(),
        FindAccount {
            nickname: "phone-1-0".to_owned(),
        }
        .into(),
        FindChannel {
            name: "#talk".to_owned(),
        }
        .into(),
        ListChannels {
            after: String::new(),
        }
        .into(),
        phone.packages(1, true, now).into(),
        ClaimPackages {
            conversation: id,
            account,
        }
        .into(),
        Sync {}.into(),
        phone.create(&policy, now).1.into(),
        phone.commit(id, Edit::default(), now)?.into(),
        Leave { conversation: id }.into(),
        phone.say(id, "hello", now).into(),
        Fetch {
            conversation: id,
            after: 0,
        }
        .into(),
        Download {
            conversation: id,
            item: Item::Group,
            offset: 0,
        }
        .into(),
        Acknowledge {
            positions: Vec::new(),
        }
        .into(),
        Close { conversation: id }.into(),
    ])
}

#[tokio::test]
async fn a_session_without_a_device_can_only_link_one() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    let guest = desk.log_in_without(None, "guest").await?;
    let with_password = Some(ann.account());
    let with_password = desk.log_in_without(with_password, "new-phone").await?;

    let forbidden = Failure::Forbidden.encode()?;
    let requests = requests(&mut ann, id, desk.now())?;
    for user in [guest, with_password] {
        for request in &requests {
            desk.wait(10)?;
            let answer = desk.ask_bytes(user, &request.encode()?).await?;
            let may_ask = user == with_password && matches!(request, Request::GetRosters(_));
            assert_eq!(answer != forbidden, may_ask, "{request:?}");
        }
        let new_phone = Phone::new(&ann.person, desk.now());
        let (_, open) = new_phone.open_link(&LinkSecret::generate()?);
        assert_eq!(desk.ask(user, &open).await?, Ok(()));
        let get = LinkGet { link: open.link };
        assert_eq!(desk.ask(user, &get).await??.request, open.request);
    }

    // Somebody who has logged in with the password sees the rosters of nobody else.
    let accounts = [ann.account(), account_id(2)];
    let accounts = accounts.map(|account| Known { account, known: 0 });
    let both = GetRosters {
        accounts: accounts.to_vec(),
    };
    assert_eq!(
        desk.ask(with_password, &both).await?,
        Err(Failure::Forbidden)
    );
    let own = GetRosters {
        accounts: accounts[..1].to_vec(),
    };
    let roster = desk.ask(with_password, &own).await??;
    assert!(matches!(roster.entries[..], [RosterEntry::Roster(_)]));
    Ok(())
}

#[tokio::test]
async fn requests_of_a_session_that_is_over_are_not_carried_out() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let user = desk.user_of(phone)?;
    let packages = phone.packages(3, false, desk.now());
    desk.post_as(phone, packages)?;
    let known = desk.snapshot()?;
    desk.log_out(user).await?;
    desk.settle().await?;
    assert!(desk.take_answers().is_empty());
    assert!(desk.snapshot()? == known);

    // The service does not take one either.
    let sync: Request = Sync {}.into();
    desk.post(user, &sync.encode()?)?;
    assert!(!desk.has_work()?);
    Ok(())
}

#[tokio::test]
async fn an_account_says_who_may_start_a_conversation_with_it() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let user = desk.user_of(&bob.phones[0])?;
    let ann_id = ann.account();
    let bob_id = bob.account();
    let talk = direct(&ann, &bob);
    for (setting, is_accepted) in [
        (DirectMessagePolicy::Deny, false),
        (DirectMessagePolicy::Contacts, false),
        (DirectMessagePolicy::Allow, true),
    ] {
        desk.set(user, || AccountCommand::DirectMessages(setting))
            .await?;
        assert_eq!(sees(&mut desk, &ann, bob_id).await?, is_accepted);
        let (_, create) = ann.phones[0].create(&talk, desk.now());
        let answer = desk.ask_as(&ann.phones[0], &create).await?;
        if !is_accepted {
            assert_eq!(answer, Err(Failure::Forbidden));
        }
        assert_eq!(answer.is_ok(), is_accepted);
        if let Ok(created) = answer {
            let close = Close {
                conversation: created.conversation,
            };
            desk.ask_as(&ann.phones[0], &close).await??;
        }
    }

    // A contact may do it, and the other way round it is up to the other one.
    desk.set(user, || {
        AccountCommand::DirectMessages(DirectMessagePolicy::Contacts)
    })
    .await?;
    desk.set(user, || AccountCommand::ContactAdd(ann_id))
        .await?;
    assert!(sees(&mut desk, &ann, bob_id).await?);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    assert!(sees(&mut desk, &bob, ann_id).await?);

    // Nobody gets a first device into a group without that.
    desk.set(user, || AccountCommand::ContactRemove(ann_id))
        .await?;
    let phone = &mut ann.phones[0];
    let packages = desk.claim(phone, id, &mut bob).await?;
    let edit = Edit {
        add: packages.clone(),
        ..Edit::default()
    };
    let commit = phone.commit(id, edit, desk.now())?;
    let answer = desk.ask_as(phone, &commit).await?;
    assert_eq!(answer, Err(Failure::Forbidden));
    phone.discard(id);

    // The others follow, whatever the setting says by then.
    desk.set(user, || AccountCommand::ContactAdd(ann_id))
        .await?;
    desk.add_to(phone, id, &mut bob).await?;
    desk.set(user, || AccountCommand::ContactRemove(ann_id))
        .await?;
    desk.add_phone(&mut bob).await?;
    desk.add_to(phone, id, &mut bob).await?;
    assert_eq!(phone.devices(id).len(), 3);
    assert!(sees(&mut desk, &ann, bob_id).await?);
    Ok(())
}

#[tokio::test]
async fn members_see_each_other_until_one_of_them_leaves() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let user = desk.user_of(&bob.phones[0])?;
    let deny = || AccountCommand::DirectMessages(DirectMessagePolicy::Deny);
    desk.set(user, deny).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    assert!(!sees(&mut desk, &ann, bob.account()).await?);
    desk.join(&mut bob.phones[0], id).await?;
    assert!(sees(&mut desk, &ann, bob.account()).await?);
    // His device is still in the group, but he does not take part any more.
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[0], &leave).await??;
    assert!(!sees(&mut desk, &ann, bob.account()).await?);
    Ok(())
}

#[tokio::test]
async fn in_some_channels_only_admins_write() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut channel = open_channel("#news", &[ann.principal()]);
    channel.posting = PostingRule::Admins;
    let (phone, other) = (&mut ann.phones[0], &mut bob.phones[0]);
    let id = desk.create(phone, &policy(channel)).await?;
    desk.join(other, id).await?;
    let message = other.say(id, "me too", desk.now());
    let answer = desk.ask_as(other, &message).await?;
    assert_eq!(answer, Err(Failure::Forbidden));
    desk.catch_up(phone, id).await?;
    let message = phone.say(id, "hello", desk.now());
    assert!(desk.ask_as(phone, &message).await?.is_ok());
    let heard = desk.catch_up(other, id).await?;
    assert!(matches!(&heard[..], [Heard::Text(_, text, _)] if text == "hello"));
    desk.check(false)
}

/// Whether the relay tells somebody something of an account: its roster, its name, and who uses the
/// nickname.
async fn sees(desk: &mut Desk, who: &Member, account: AccountId) -> TestResult<bool> {
    let phone = &who.phones[0];
    let rosters = GetRosters {
        accounts: vec![Known { account, known: 0 }],
    };
    let rosters = desk.ask_as(phone, &rosters).await??;
    let has_roster = matches!(rosters.entries[..], [RosterEntry::Roster(_)]);
    let describe = DescribeAccounts {
        accounts: vec![account],
    };
    let described = desk.ask_as(phone, &describe).await??;
    let has_name = !described.descriptions[0].nickname.is_empty();
    assert_eq!(has_name, has_roster);
    Ok(has_roster)
}

#[tokio::test]
async fn a_suspended_account_is_left_alone() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let bob_id = bob.account();
    desk.context()?.suspend_account_for_test(bob_id, 100)?;
    let talk = direct(&ann, &bob);
    let (_, create) = ann.phones[0].create(&talk, desk.now());
    let answer = desk.ask_as(&ann.phones[0], &create).await?;
    assert_eq!(answer, Err(Failure::Forbidden));
    assert!(!sees(&mut desk, &ann, bob_id).await?);
    desk.wait(100)?;
    assert!(desk.ask_as(&ann.phones[0], &create).await?.is_ok());
    assert!(sees(&mut desk, &ann, bob_id).await?);
    Ok(())
}

#[tokio::test]
async fn people_are_found_by_the_nicknames_that_they_use_or_reserved() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let user = desk.user_of(&bob.phones[0])?;
    desk.log_in_without(None, "guest").await?;
    let reserve = || AccountCommand::NickReserve(NicknameValue::parse("Bobby").unwrap());
    desk.set(user, reserve).await?;

    let find = async |desk: &mut Desk, nickname: &str| {
        let find = FindAccount {
            nickname: nickname.to_owned(),
        };
        let found = desk.ask_as(&ann.phones[0], &find).await?;
        TestResult::Ok(found.map(|found| found.account))
    };
    let found = Ok(bob.account());
    let nobody = Err(Failure::NotFound);
    assert_eq!(find(&mut desk, "phone-2-0").await?, found);
    assert_eq!(find(&mut desk, "PHONE-2-0").await?, found);
    assert_eq!(find(&mut desk, "bobby").await?, found);
    for nickname in ["guest", "phone-3-0", "no name"] {
        assert_eq!(find(&mut desk, nickname).await?, nobody, "{nickname}");
    }

    // Without a session only the reserved one is left.
    desk.log_out(user).await?;
    assert_eq!(find(&mut desk, "phone-2-0").await?, nobody);
    assert_eq!(find(&mut desk, "BOBBY").await?, found);
    Ok(())
}

/// Whichever devices are connected, the others should know this person again.
#[tokio::test]
async fn a_person_appears_under_one_nickname() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let account = bob.account();
    let shown = async |desk: &mut Desk| {
        let accounts = vec![account];
        let ask = DescribeAccounts { accounts };
        let mut answer = desk.ask_as(&ann.phones[0], &ask).await??;
        TestResult::Ok(answer.descriptions.remove(0).nickname)
    };
    let mut users = vec![desk.user_of(&bob.phones[0])?];
    for nickname in ["zoe", "yan", "xia", "bob"] {
        desk.wait(1)?;
        users.push(desk.log_in_without(Some(account), nickname).await?);
        assert_eq!(shown(&mut desk).await?, "phone-2-0", "{nickname}");
    }
    desk.log_out(users[0]).await?;
    assert_eq!(shown(&mut desk).await?, "zoe");

    // A reserved nickname is better, and best one that is in use.
    for (reserved, expected) in [
        ("Max", "Max"),
        ("kim", "kim"),
        ("yan", "yan"),
        ("ZOE", "yan"),
    ] {
        let reserve = || AccountCommand::NickReserve(NicknameValue::parse(reserved).unwrap());
        desk.set(users[1], reserve).await?;
        assert_eq!(shown(&mut desk).await?, expected, "{reserved}");
    }
    desk.log_out(users[2]).await?;
    assert_eq!(shown(&mut desk).await?, "ZOE");
    desk.log_out(users[1]).await?;
    assert_eq!(shown(&mut desk).await?, "kim");
    Ok(())
}

#[tokio::test]
async fn nobody_learns_whether_a_conversation_exists() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let eve = desk.add_member(3, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    let mut answers = Vec::new();
    for conversation in [id, NOBODY] {
        let account = ann.account();
        let mut of_this = Vec::new();
        for request in [
            Fetch {
                conversation,
                after: 0,
            }
            .into(),
            Download {
                conversation,
                item: Item::Group,
                offset: 0,
            }
            .into(),
            Download {
                conversation,
                item: Item::Welcome,
                offset: 0,
            }
            .into(),
            ClaimPackages {
                conversation,
                account,
            }
            .into(),
            Request::from(Leave { conversation }),
            Close { conversation }.into(),
        ] {
            let user = desk.user_of(&eve.phones[0])?;
            of_this.push(desk.ask_bytes(user, &request.encode()?).await?);
        }
        answers.push(of_this);
    }
    let not_found = Failure::NotFound.encode()?;
    assert!(answers.iter().flatten().all(|answer| *answer == not_found));
    let get = LinkGet {
        link: LinkId::from_bytes([1; 16]),
    };
    let answer = desk.ask_as(&eve.phones[0], &get).await?;
    assert_eq!(answer, Err(Failure::NotFound));
    Ok(())
}

#[tokio::test]
async fn who_was_removed_hears_nothing_of_the_channel_any_more() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    channel.join = JoinRule::Invited;
    let without_bob = policy(channel.clone());
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &policy(channel)).await?;
    desk.add_to(phone, id, &mut bob).await?;

    // He still knows the ID, and has the keys and the group of the epoch in which he was there.
    let other = &mut bob.phones[0];
    let message = other.say(id, "hello?", desk.now());
    let commit = other.commit(id, Edit::default(), desk.now())?;
    other.forget(id);
    let join = desk.prepare_join(other, id).await?;
    let edit = Edit {
        policy: Some(without_bob),
        remove: vec![other.device()],
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    let answer = desk.ask_as(other, &message).await?;
    assert_eq!(answer, Err(Failure::NotFound));
    for commit in [commit, join] {
        let answer = desk.ask_as(other, &commit).await?;
        assert_eq!(answer, Err(Failure::NotFound));
    }
    desk.check(true)
}
