//! Two sessions of one account: they have the same role in a registered channel, and the relay can
//! end them together.
#![forbid(unsafe_code)]

use agenc_relay_auth::LoginAction;

use super::support::{Node, TestResult, command};
use super::*;
use crate::test_support::{AccountOwner, FrameSink, TestDevice};

const REGISTERED: &str = ":server.example NOTE CHANCTL UPDATED #room :Channel setting updated";

/// Two sessions of the account `quinn` and one of a guest, all in `#room`.
struct Room {
    node: Node,
    sinks: [Arc<FrameSink>; 3],
    /// How many lines each of the three has read.
    read: [usize; 3],
}

impl Room {
    async fn open() -> TestResult<Self> {
        let mut node = Node::new()?;
        let laptop = node.negotiate(1, "sasl standard-replies agenc.ag/channel-controls")?;
        node.create_account(1, "quinn", [5; 32]).await?;
        node.enter(1, "laptop").await?;
        let phone = node.negotiate(2, "sasl")?;
        let (_, codes) = node.log_in(2, "quinn", LoginAction::OpenSession).await?;
        assert_eq!(codes, ["903"]);
        node.enter(2, "phone").await?;
        let guest = node.register(3, "guest").await?;
        for number in 1..=3 {
            node.line(number, "JOIN #room")?;
            node.settle().await?;
        }
        Ok(Self {
            node,
            sinks: [laptop, phone, guest],
            read: [0; 3],
        })
    }

    /// Does something for `laptop`, who owns the channel.
    async fn change(&mut self, line: &str) -> TestResult {
        self.node.line(1, line)?;
        self.node.settle().await
    }

    /// What each of the three got since the last question, without the names of users.
    fn news(&mut self) -> [Vec<String>; 3] {
        let mut news = self.sinks.each_ref().map(|sink| sink.lines());
        for (lines, read) in news.iter_mut().zip(&mut self.read) {
            let all = lines.len();
            lines.drain(..std::mem::replace(read, all));
            for line in lines {
                let anonymous = line.split_once('!').and_then(|(nickname, rest)| {
                    let (_, message) = rest.split_once(' ')?;
                    Some(format!("{nickname} {message}"))
                });
                *line = anonymous.unwrap_or_else(|| line.clone());
            }
        }
        news
    }

    /// The members of the channel with their roles.
    fn members(&mut self) -> TestResult<String> {
        self.news();
        self.node.line(3, "NAMES #room")?;
        let [_, _, answer] = self.news();
        let names = answer.first().filter(|line| command(line) == "353");
        let names = names.and_then(|line| line.rsplit(':').next());
        Ok(names.ok_or("no names")?.to_owned())
    }
}

/// In a registered channel a role belongs to an account. A guest keeps his own.
#[tokio::test]
async fn a_registration_gives_all_sessions_of_an_account_its_highest_role() -> TestResult {
    let mut room = Box::pin(Room::open()).await?;
    room.change("MODE #room +v phone").await?;
    room.change("MODE #room +o guest").await?;
    room.news();
    room.change("CHANCTL REGISTER #room").await?;
    let change = ":laptop MODE #room +q phone";
    let [laptop, phone, guest] = room.news();
    assert_eq!(laptop, [change, REGISTERED]);
    assert_eq!(phone, [change]);
    assert_eq!(guest, [change]);
    assert_eq!(room.members()?, "@guest ~laptop ~phone");
    Ok(())
}

#[tokio::test]
async fn a_registration_that_changes_no_role_shows_no_change() -> TestResult {
    let mut room = Box::pin(Room::open()).await?;
    room.change("MODE #room +q phone").await?;
    room.news();
    room.change("CHANCTL REGISTER #room").await?;
    let [laptop, phone, guest] = room.news();
    assert_eq!(laptop, [REGISTERED]);
    assert_eq!(phone, [""; 0]);
    assert_eq!(guest, [""; 0]);
    assert_eq!(room.members()?, "guest ~laptop ~phone");
    Ok(())
}

/// What a login does that ends all other sessions of its account, and the reason they are given.
fn ends() -> [(LoginAction, &'static str); 2] {
    [
        (LoginAction::ReplaceRoot([6; 32]), "connection closed"),
        (LoginAction::DeleteAccount, "account deleted"),
    ]
}

/// The lines come before the end of the connection: a client reads nothing after it.
#[tokio::test]
async fn a_session_that_ends_hears_why_and_then_its_connection_closes() -> TestResult {
    for (action, reason) in ends() {
        let mut room = Box::pin(Room::open()).await?;
        room.news();
        room.node.negotiate(4, "sasl")?;
        room.node.log_in(4, "quinn", action).await?;
        let farewell = format!(":server.example ERROR :{reason}");
        let [laptop, phone, _] = room.news();
        assert_eq!(laptop, [farewell.as_str()], "it hears nothing of the other");
        assert_eq!(phone, [farewell.as_str()]);
        let closed = room.sinks.each_ref().map(|sink| sink.closed());
        let ended = Some(CloseReason::SessionEnded);
        assert_eq!(closed, [ended, ended, None]);
    }
    Ok(())
}

#[tokio::test]
async fn whoever_stays_sees_each_session_of_an_account_leave() -> TestResult {
    for (action, reason) in ends() {
        let mut room = Box::pin(Room::open()).await?;
        room.news();
        room.node.negotiate(4, "sasl")?;
        room.node.log_in(4, "quinn", action).await?;
        let [_, _, mut guest] = room.news();
        guest.sort_unstable();
        let quit = |nickname| format!(":{nickname} QUIT :{reason}");
        assert_eq!(guest, [quit("laptop"), quit("phone")]);
        assert_eq!(room.members()?, "guest");
    }
    Ok(())
}

/// A device that connects again takes the place of its last connection.
#[tokio::test]
async fn others_see_the_replaced_session_of_a_device_leave() -> TestResult {
    let mut node = Node::new()?;
    let owner = AccountOwner::new(node.network(), 5);
    let phone = TestDevice::new(1);
    node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", owner.root()).await?;
    let roster = owner.roster(account, 1, &[&phone])?;
    node.negotiate(2, "sasl")?;
    node.log_in_device(2, &phone, &roster, [2; 32]).await?;
    node.enter(2, "quinn").await?;
    let guest = node.register(3, "guest").await?;
    for number in [2, 3] {
        node.line(number, "JOIN #room")?;
        node.settle().await?;
    }
    let read = guest.lines().len();
    node.negotiate(4, "sasl")?;
    node.log_in_device(4, &phone, &roster, [4; 32]).await?;
    assert_eq!(guest.lines().len(), read, "it has not entered yet");
    node.enter(4, "quinn").await?;
    let news = guest.lines().split_off(read);
    let [quit] = news.as_slice() else {
        return Err(format!("{news:?}").into());
    };
    assert!(quit.starts_with(":quinn!") && quit.ends_with(" QUIT :connection closed"));
    Ok(())
}
