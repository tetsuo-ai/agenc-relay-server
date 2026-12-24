//! Every command a client can send, with the refusals it can meet, and lines
//! that are no commands. Each line is followed by a `PING`, and between the
//! two nothing may arrive but one answer to each.

use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_types::CLIENT_COMMANDS;

use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, Answer, Answers, ArcClient, DaemonProcess, IO_TIMEOUT,
    LABEL_CAPS, Member, Network, NodeFixture, TestResult, authenticate, command, failure,
    negotiated, provision_account, run_network_on,
};
use Expected::{Anything, Empty, Nothing, Refused, Says};

/// What the answer to a line has to be.
#[derive(Clone, Copy, Debug)]
enum Expected {
    /// It has this text.
    Says(&'static str),
    /// One line that names an error.
    Refused,
    /// An acknowledgement: the server has nothing to say.
    Nothing,
    /// A batch without lines.
    Empty,
    /// Whatever it says, it is one answer.
    Anything,
}

impl Expected {
    fn matches(self, answer: &Answer) -> bool {
        match self {
            Says(text) => answer.contains(text),
            Refused => matches!(answer.lines.as_slice(), [line] if is_error(line)),
            Nothing => answer.is_acknowledgement(),
            Empty => answer.batch.is_some() && answer.lines.is_empty(),
            Anything => true,
        }
    }
}

fn is_error(line: &str) -> bool {
    let code = command(line);
    code == "FAIL" || code.len() == 3 && code.starts_with(['4', '5', '9'])
}

type Row = (&'static str, Expected);

const CONNECTION: &[Row] = &[
    ("CAP LS", Says(" CAP alice LS :")),
    ("CAP LS 302", Says(" sasl=")),
    ("CAP LIST", Says(" CAP alice LIST :")),
    ("CAP REQ :away-notify", Says(" CAP alice ACK :away-notify")),
    (
        "CAP REQ :no-such-name",
        Says(" CAP alice NAK :no-such-name"),
    ),
    ("CAP END", Nothing),
    ("CAP REQ", Refused),
    ("CAP NOPE", Refused),
    ("CAP", Refused),
    ("PING :token", Says(" PONG :token")),
    ("PING", Refused),
    ("PONG :token", Nothing),
    ("PONG", Refused),
    ("PASS secret", Refused),
    ("USER again 0 * :Again", Refused),
    ("ACCTCREATE START 4726", Refused),
    ("ACCTCRED END", Refused),
    ("ACCTCRED", Refused),
    ("AUTHENTICATE PLAIN", Refused),
    ("AUTHENTICATE", Refused),
    ("NICK alice2", Says(" NICK :alice2")),
    ("NICK alice2", Anything),
    ("NICK alice", Says(" NICK :alice")),
    ("NICK bob", Refused),
    ("NICK 1st", Refused),
    ("NICK", Refused),
    ("SETNAME :Alice Again", Says(" SETNAME :Alice Again")),
    ("SETNAME :", Anything),
    ("SETNAME", Refused),
    ("AWAY :Lunch", Says(" 306 alice ")),
    ("AWAY", Says(" 305 alice ")),
    ("AWAY now", Refused),
];

const CHANNELS: &[Row] = &[
    ("JOIN #own", Says(" 366 alice #own ")),
    ("JOIN #own", Anything),
    ("JOIN #one,#two", Says(" 366 alice #two ")),
    ("JOIN #locked wrong-key", Refused),
    ("JOIN #locked open-sesame", Says(" 366 alice #locked ")),
    ("JOIN #private", Refused),
    ("JOIN #banned", Refused),
    ("JOIN #full", Refused),
    ("JOIN #room", Says(" 366 alice #room ")),
    ("JOIN nowhere", Refused),
    ("JOIN", Refused),
    ("PART #one :Done", Says(" PART #one :Done")),
    ("PART #one", Refused),
    ("PART #absent", Refused),
    ("PART", Refused),
    ("MODE #own", Says(" 324 alice #own ")),
    ("MODE #own +m", Says(" MODE #own +m")),
    ("MODE #own +m", Anything),
    ("MODE #own +b $n:mallory", Says(" MODE #own +b $n:mallory")),
    ("MODE #own +b", Says(" 367 alice #own ")),
    ("MODE #own +Q", Refused),
    ("MODE #own +o nobody", Refused),
    ("MODE #room +m", Refused),
    ("MODE #absent", Refused),
    ("MODE alice", Says(" 221 alice ")),
    ("MODE alice +Q", Refused),
    ("MODE bob", Refused),
    ("MODE", Refused),
    ("TOPIC #own", Says(" 331 alice #own ")),
    ("TOPIC #own :Subject", Says(" TOPIC #own :Subject")),
    ("TOPIC #own", Says(" 332 alice #own :Subject")),
    ("TOPIC #room :Subject", Refused),
    ("TOPIC #absent", Refused),
    ("TOPIC", Refused),
    ("INVITE bob #own", Says(" 341 alice bob #own")),
    ("INVITE bob #room", Refused),
    ("INVITE bob #absent", Refused),
    ("INVITE nobody #own", Refused),
    ("INVITE bob", Refused),
    ("KICK #own nobody", Refused),
    ("KICK #own bob", Refused),
    ("KICK #room bob", Refused),
    ("KICK #absent bob", Refused),
    ("KICK #own", Refused),
];

const MESSAGES: &[Row] = &[
    ("PRIVMSG #own :Hello", Says(" PRIVMSG #own :Hello")),
    ("PRIVMSG bob :Hello", Says(" PRIVMSG bob :Hello")),
    ("PRIVMSG #own,bob :Hello", Says(" PRIVMSG bob :Hello")),
    ("PRIVMSG #own,nobody :Hello", Says(" 401 alice nobody ")),
    ("PRIVMSG nobody :Hello", Refused),
    ("PRIVMSG #absent :Hello", Refused),
    ("PRIVMSG #private :Hello", Refused),
    (
        "PRIVMSG bob :\u{1}ACTION waves\u{1}",
        Says(" PRIVMSG bob :\u{1}ACTION waves\u{1}"),
    ),
    ("PRIVMSG bob :\u{1}DCC SEND\u{1}", Refused),
    ("PRIVMSG bob", Refused),
    ("PRIVMSG", Refused),
    ("NOTICE #own :Hello", Says(" NOTICE #own :Hello")),
    ("NOTICE bob :Hello", Says(" NOTICE bob :Hello")),
    ("NOTICE #own,nobody :Hello", Says(" NOTICE #own :Hello")),
    ("NOTICE nobody :Hello", Nothing),
    ("NOTICE #absent :Hello", Nothing),
    ("NOTICE bob", Nothing),
    ("NOTICE bob,bob :Hello", Nothing),
    ("NOTICE 1st :Hello", Nothing),
    ("@+example/tag=1 TAGMSG #own", Says(" TAGMSG #own")),
    ("@+example/tag=1 TAGMSG bob", Says(" TAGMSG bob")),
    ("@+example/tag=1 TAGMSG nobody", Refused),
    ("TAGMSG bob", Refused),
];

const QUERIES: &[Row] = &[
    ("NAMES #own", Says(" 366 alice #own ")),
    ("NAMES", Says(" 366 alice ")),
    ("NAMES #absent", Anything),
    ("NAMES #own extra", Refused),
    ("LIST", Says(" 322 alice #own ")),
    ("LIST #own", Says(" 322 alice #own ")),
    ("LIST #own extra", Refused),
    ("MOTD", Refused),
    ("MOTD elsewhere.test", Anything),
    ("LUSERS", Says(" 251 alice ")),
    ("LUSERS extra", Refused),
    ("VERSION", Says(" alice ")),
    ("VERSION extra :extra", Refused),
    ("TIME", Says(" 391 alice ")),
    ("TIME extra :extra", Refused),
    ("ADMIN", Says(" alice ")),
    ("ADMIN extra :extra", Refused),
    ("INFO", Says(" 374 alice ")),
    ("INFO extra :extra", Refused),
    ("LINKS", Says(" alice ")),
    ("LINKS extra", Refused),
    ("WHO", Says(" 315 alice alice ")),
    ("WHO bob", Says(" 352 alice * ")),
    ("WHO #own", Says(" 352 alice #own ")),
    ("WHO nobody", Says(" 315 alice nobody ")),
    ("WHO bob extra", Refused),
    ("WHOIS bob", Says(" 311 alice bob ")),
    ("WHOIS nobody", Says(" 318 alice nobody ")),
    ("WHOIS", Refused),
    ("WHOWAS alice2", Says(" 314 alice alice2 ")),
    ("WHOWAS nobody", Says(" 369 alice nobody ")),
    ("WHOWAS", Refused),
    ("ISON bob nobody", Says(" 303 alice :bob")),
    ("ISON", Refused),
    ("USERHOST bob nobody", Says(" 302 alice :bob")),
    ("USERHOST", Refused),
    ("MONITOR + bob,nobody", Says(" 731 alice :nobody")),
    ("MONITOR L", Says(" 733 alice ")),
    ("MONITOR S", Says(" 731 alice :nobody")),
    ("MONITOR - bob", Nothing),
    ("MONITOR C", Nothing),
    ("MONITOR +", Refused),
    ("MONITOR X", Refused),
];

const ACCOUNT: &[Row] = &[
    ("ACCT LABEL Alice", Says(" NOTE ACCT ")),
    ("ACCT PRESENCE PUBLIC", Says(" NOTE ACCT ")),
    ("ACCT GUEST-DM ALLOW", Says(" NOTE ACCT ")),
    ("ACCT DIRECT-MESSAGES CONTACTS", Says(" NOTE ACCT ")),
    ("ACCT CONTACT ADD {friend}", Says(" NOTE ACCT ")),
    ("ACCT CONTACT REMOVE {friend}", Says(" NOTE ACCT ")),
    ("ACCT CONTACT ADD nobody", Refused),
    ("ACCT NICK RESERVE alice", Says(" NOTE ACCT ")),
    ("ACCT NICK RELEASE alice", Says(" NOTE ACCT ")),
    ("ACCT DELETE START", Says(" NOTE ACCT DELETE_CHALLENGE ")),
    ("ACCT DELETE CONFIRM AAAAAAAAAAAAAAAAAAAAAA", Refused),
    ("ACCT PRESENCE HIDDEN", Refused),
    ("ACCT", Refused),
    ("CHANCTL REGISTER #own", Says(" NOTE CHANCTL ")),
    ("CHANCTL HISTORY #own ON", Says(" NOTE CHANCTL ")),
    ("PRIVMSG #own :Remember", Says(" PRIVMSG #own :Remember")),
    ("CHATHISTORY LATEST #own * 10", Says(":Remember")),
    ("CHATHISTORY BEFORE #own {then} 10", Empty),
    ("CHATHISTORY AFTER #own {then} 10", Says(":Remember")),
    ("CHATHISTORY AROUND #own {then} 10", Says(":Remember")),
    ("CHATHISTORY BETWEEN #own {then} {then} 10", Empty),
    ("CHATHISTORY LATEST #absent * 10", Refused),
    ("CHATHISTORY LATEST #own * 0", Refused),
    ("CHATHISTORY", Refused),
    ("CHANCTL UNREGISTER #own", Says(" NOTE CHANCTL ")),
    ("CHANCTL REGISTER #room", Refused),
    ("CHANCTL HISTORY #own SOMETIMES", Refused),
    ("CHANCTL", Refused),
];

const NO_COMMANDS: &[Row] = &[
    ("OPER name password", Refused),
    ("KILL bob :No", Refused),
    ("STATS u", Refused),
    ("USERS", Refused),
    ("BATCH +name type", Refused),
    ("NONSENSE", Refused),
];

/// What a client says that has no account and wants nothing but labelled
/// answers.
const GUEST: &[Row] = &[
    ("PRIVMSG alice :Hello", Nothing),
    ("PRIVMSG alice,nobody :Hello", Says(" 401 gary nobody ")),
    ("PRIVMSG gary :\u{1}DCC SEND\u{1}", Refused),
    ("SETNAME :Gary", Anything),
    ("AUTHENTICATE AGENC-OPAQUE", Refused),
    ("ACCTCRED START 4726", Refused),
    ("ACCT LABEL Gary", Refused),
    ("CHANCTL REGISTER #room", Refused),
    ("CHATHISTORY LATEST #room * 10", Refused),
    ("JOIN #locked", Refused),
    ("JOIN #here,#there", Says(" 366 gary #there ")),
    ("JOIN 0", Says(" PART ")),
    ("JOIN 0", Nothing),
];

/// The other capabilities of the client with an account; more lines tell it
/// of what it does.
const CAPABILITIES: [&str; 3] = [
    "standard-replies message-ids server-time echo-message account-tag account-notify away-notify",
    "setname extended-join invite-notify monitor multi-prefix userhost-in-names draft/chathistory",
    "agenc.ag/account-controls agenc.ag/channel-controls agenc.ag/account-credentials",
];

#[test]
fn the_tables_have_every_command() {
    let tables = [CONNECTION, CHANNELS, MESSAGES, QUERIES, ACCOUNT];
    // The end of a connection has its own test.
    for name in CLIENT_COMMANDS.iter().filter(|name| **name != "QUIT") {
        let is_command = |word: &str| word == *name;
        assert!(
            tables
                .iter()
                .copied()
                .flatten()
                .any(|(line, _)| line.split(' ').any(is_command)),
            "{name}"
        );
    }
}

/// The answer to `line`, asked for again while the server is busy.
fn answer_in_time(client: &mut ArcClient, label: &str, line: &str) -> TestResult<Answers> {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let answers = client.exchange(label, line)?;
        if !answers.to(label)?.contains(" 263 ") || Instant::now() > deadline {
            return Ok(answers);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The lines whose answers are not as expected.
fn faults_of(client: &mut ArcClient, rows: &[Row], friend: &str) -> TestResult<Vec<String>> {
    let mut faults = Vec::new();
    for (line, expected) in rows {
        let line = line
            .replace("{friend}", friend)
            .replace("{then}", "timestamp=2020-01-01T00:00:00.000Z");
        let answers = answer_in_time(client, "row", &line)?;
        if !answers.others.is_empty() || !expected.matches(answers.to("row")?) {
            faults.push(format!("{line}: not {expected:?}: {answers:?}"));
        }
    }
    Ok(faults)
}

/// Opens the channels that refuse the client of the tables.
fn open_channels(fixture: &NodeFixture) -> TestResult<ArcClient> {
    let mut bob = negotiated(fixture, LABEL_CAPS)?;
    bob.complete_registration("bob")?;
    for line in [
        "JOIN #room,#locked,#private,#banned,#full",
        "MODE #locked +k open-sesame",
        "MODE #private +i",
        "MODE #banned +b $n:alice",
        "MODE #full +l 1",
    ] {
        bob.exchange("setup", line)?;
    }
    Ok(bob)
}

/// Asks `fixture` everything while the other client is on `elsewhere`.
fn check_every_command(fixture: &NodeFixture, elsewhere: &NodeFixture) -> TestResult {
    let account_id = provision_account(fixture, ACCOUNT_LOGIN)?;
    let friend = provision_account(fixture, "friend")?.to_text();
    let _bob = open_channels(elsewhere)?;
    let mut alice = negotiated(fixture, LABEL_CAPS)?;
    alice.request_capabilities("sasl")?;
    authenticate(
        &mut alice,
        fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    alice.complete_registration("alice")?;
    for capabilities in CAPABILITIES {
        alice.request_capabilities(capabilities)?;
    }
    let mut gary = negotiated(fixture, LABEL_CAPS)?;
    gary.complete_registration("gary")?;

    let mut faults = Vec::new();
    for rows in [
        CONNECTION,
        CHANNELS,
        MESSAGES,
        QUERIES,
        ACCOUNT,
        NO_COMMANDS,
    ] {
        faults.extend(faults_of(&mut alice, rows, &friend)?);
    }
    faults.extend(faults_of(&mut gary, GUEST, &friend)?);
    if faults.is_empty() {
        Ok(())
    } else {
        Err(failure(faults.join("\n")))
    }
}

/// Lets one account say more than ten messages at once, and keeps history.
fn prepare(fixture: &NodeFixture) -> TestResult {
    fixture.replace_in_config("history_enabled = false", "history_enabled = true")?;
    fixture.replace_in_config(
        "\n[privacy]",
        "\n[limits.rate.account_message]\nrefill_tokens = 20\nrefill_seconds = 1\nburst = 100\n\n[privacy]",
    )
}

#[test]
fn a_node_answers_every_labelled_line_once() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    prepare(&fixture)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    check_every_command(&fixture, &fixture)?;
    daemon.shut_down(&fixture, "labelled lines complete")
}

fn check_every_command_in_a_network(here: Member, elsewhere: Member) -> TestResult {
    let network = Network::create()?;
    for member in Member::ALL {
        prepare(network.node(member))?;
    }
    run_network_on(&network, |network, _nodes| {
        check_every_command(network.node(here), network.node(elsewhere))
    })
}

#[test]
fn an_edge_answers_every_labelled_line_once() -> TestResult {
    check_every_command_in_a_network(Member::EdgeA, Member::EdgeB)
}

#[test]
fn a_coordinator_answers_every_labelled_line_once() -> TestResult {
    check_every_command_in_a_network(Member::Coordinator, Member::EdgeA)
}

/// The answer to `QUIT` is the farewell before the connection closes.
#[test]
fn a_labelled_quit_is_answered_with_the_farewell() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut client = negotiated(&fixture, LABEL_CAPS)?;
    client.complete_registration("gary")?;
    client.send_labelled("last", "QUIT :Done")?;
    let answers = client.read_answers(&["last"])?;
    assert!(answers.to("last")?.contains(" ERROR :"), "{answers:?}");
    client.expect_closed_without_output()?;
    daemon.shut_down(&fixture, "labelled quit complete")
}
