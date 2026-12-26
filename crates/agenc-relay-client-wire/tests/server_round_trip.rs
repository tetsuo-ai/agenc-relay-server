#![forbid(unsafe_code)]

//! A client can read whatever the relay writes: every line comes out of the
//! parser for clients with the sender, command, parameters and tags that the
//! relay has put in, and written again it is the same line.

use std::error::Error;

use agenc_relay_client_wire::{
    Answer, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
    MAX_NICKNAME_BYTES, MAX_USER_MASK_BYTES, OutputBudget, RenderError, ReplyKind,
    SafeReplyContext, SafeReplyDescription, ServerCommand, ServerMessage, ServerPrefix,
    ServerStreamFramer, WireMessage, isupport_messages, numeric_reply, parse_server_message,
    standard_reply, user_mask,
};
use agenc_relay_types::{
    AccountId, AccountLabel, AccountRandomId, ChannelName, NetworkId, Nickname, PublicCloak,
    PublicErrorCode, SERVER_NUMERICS,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

type TestResult = Result<(), Box<dyn Error>>;

const SERVER: &str = "server.example";
const TARGET: &str = "alice";

struct AnyBudget;

impl OutputBudget for AnyBudget {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

/// The line that the relay sends, with its end.
fn rendered(message: &WireMessage) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(message
        .measure()?
        .encode(&mut AnyBudget)?
        .as_bytes()
        .to_vec())
}

/// The one line that a client finds in these bytes.
fn framed(bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut framer = ServerStreamFramer::new()?;
    let mut lines = Vec::new();
    framer.feed(bytes, |line| lines.push(line.as_str().to_owned()))?;
    match lines.as_slice() {
        [line] => Ok(line.clone()),
        _ => Err(format!("{} lines framed", lines.len()).into()),
    }
}

/// Writes a line again from the parts that the client has read.
fn rebuilt(message: &ServerMessage<'_>) -> String {
    let mut line = String::new();
    for (index, tag) in message.tags().iter().enumerate() {
        line.push(if index == 0 { '@' } else { ';' });
        line.push_str(tag.key());
        // The relay writes no `=` before an empty value.
        for part in tag
            .raw_value()
            .map(|value| ["=", value])
            .into_iter()
            .flatten()
        {
            line.push_str(part);
        }
    }
    if !line.is_empty() {
        line.push(' ');
    }
    if let Some(prefix) = message.prefix() {
        line.push(':');
        line.push_str(prefix.as_str());
        line.push(' ');
    }
    match message.command() {
        ServerCommand::Named(name) => line.push_str(name),
        ServerCommand::Numeric(code) => line.push_str(&format!("{code:03}")),
    }
    for middle in message.params().middle() {
        line.push(' ');
        line.push_str(middle);
    }
    if let Some(trailing) = message.params().trailing() {
        line.push_str(" :");
        line.push_str(trailing);
    }
    line
}

/// Lets a client read the message and compares what it gets.
fn round_trip(message: &WireMessage, prefix: &str) -> Result<String, Box<dyn Error>> {
    let line = framed(&rendered(message)?)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    let command = match decoded.command() {
        ServerCommand::Named(name) => name.to_owned(),
        ServerCommand::Numeric(code) => format!("{code:03}"),
    };
    assert_eq!(command, message.command());
    assert_eq!(decoded.prefix().map(|prefix| prefix.as_str()), Some(prefix));
    let middle: Vec<&str> = message.middle().iter().map(String::as_str).collect();
    assert_eq!(decoded.params().middle(), middle.as_slice());
    assert_eq!(decoded.params().trailing(), message.trailing());
    assert_eq!(rebuilt(&decoded), line);
    Ok(line)
}

fn capabilities() -> Result<CapabilityState, Box<dyn Error>> {
    let names = [
        "message-tags",
        "batch",
        "server-time",
        "message-ids",
        "draft/chathistory",
        "labeled-response",
        "standard-replies",
    ];
    let profile = CapabilityProfile::new(
        names
            .iter()
            .map(|name| CapabilitySpec::new(name, None))
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let mut state = CapabilityState::default();
    let CapRequestReply::Ack(_) = state.request(&names.join(" "), &profile) else {
        return Err("capabilities refused".into());
    };
    Ok(state)
}

fn cloak() -> Result<PublicCloak, Box<dyn Error>> {
    Ok(PublicCloak::parse("abcdefgh23", "ijklmnopqrstuv67")?)
}

/// A standard reply: its kind, command, code and parameters, and how these
/// have to be written.
type ReplyCase<'a> = (
    ReplyKind,
    &'static str,
    PublicErrorCode,
    Vec<SafeReplyContext<'a>>,
    Vec<String>,
);

/// One example for every numeric of the protocol.
fn numeric_shapes() -> Vec<(u16, Vec<&'static str>, Option<&'static str>)> {
    let user = "u-abcdefgh23";
    let host = "h-ijklmnopqrstuv67.invalid";
    let mut shapes = vec![
        (1, vec![], Some("Welcome to the ARC network alice")),
        (2, vec![], Some("Your host is server.example")),
        (3, vec![], Some("This server was created 2026-10-04")),
        (4, vec![SERVER, "1.0.0-rc.3", "i", "beIiklmnpst"], None),
        (
            5,
            vec!["AWAYLEN=256", "UTF8ONLY"],
            Some("are supported by this server"),
        ),
        (221, vec!["+i"], None),
        (251, vec![], Some("There are 2 users")),
        (254, vec!["3"], Some("channels formed")),
        (255, vec![], Some("I have 2 clients")),
        (
            263,
            vec!["LIST"],
            Some("Server load is temporarily too heavy"),
        ),
        (266, vec![], Some("Current global users: 2")),
        (301, vec!["bob"], Some("gone fishing")),
        (302, vec![], Some("")),
        (303, vec![], Some("bob carol")),
        (305, vec![], Some("You are no longer marked as being away")),
        (306, vec![], Some("You have been marked as being away")),
        (311, vec!["bob", user, host, "*"], Some("Bob")),
        (312, vec!["bob", SERVER], Some("ARC")),
        (314, vec!["bob", user, host, "*"], Some("*")),
        (315, vec!["#c"], Some("End of /WHO list")),
        (318, vec!["bob"], Some("End of /WHOIS list")),
        (319, vec!["bob"], Some("")),
        (321, vec!["Channel"], Some("Users  Name")),
        (322, vec!["#c", "2"], Some("")),
        (323, vec![], Some("End of /LIST")),
        (324, vec!["#c", "+nt"], None),
        (329, vec!["#c", "1700000000"], None),
        (331, vec!["#c"], Some("No topic is set")),
        (332, vec!["#c"], Some("a topic: with a colon")),
        (333, vec!["#c", "bob", "1700000000"], None),
        (341, vec!["bob", "#c"], None),
        (346, vec!["#c", "*!*@h-ijklmnopqrstuv67.invalid"], None),
        (347, vec!["#c"], Some("End of channel invite list")),
        (348, vec!["#c", "*!*@*"], None),
        (349, vec!["#c"], Some("End of channel exception list")),
        (
            352,
            vec!["#c", user, host, SERVER, "bob", "H"],
            Some("0 Bob"),
        ),
        (353, vec!["=", "#c"], Some("@bob alice")),
        (366, vec!["#c"], Some("End of /NAMES list")),
        (367, vec!["#c", "*!*@*", "alice", "1700000000"], None),
        (368, vec!["#c"], Some("End of channel ban list")),
        (369, vec!["bob"], Some("End of WHOWAS")),
        (371, vec![], Some("ARC relay")),
        (372, vec![], Some("- the message of the day")),
        (374, vec![], Some("End of INFO list")),
        (375, vec![], Some("- server.example Message of the day -")),
        (376, vec![], Some("End of /MOTD command")),
        (391, vec![SERVER], Some("Sunday October 4 2026")),
        (417, vec![], Some("Input line was too long")),
        (421, vec!["FOO"], Some("Unknown command")),
        (422, vec![], Some("MOTD File is missing")),
        (431, vec![], Some("No nickname given")),
        (432, vec!["1bad"], Some("Erroneous nickname")),
        (433, vec!["bob"], Some("Nickname is already in use")),
        (441, vec!["bob", "#c"], Some("They aren't on that channel")),
        (442, vec!["#c"], Some("You're not on that channel")),
        (443, vec!["bob", "#c"], Some("is already on channel")),
        (451, vec![], Some("You have not registered")),
        (461, vec!["JOIN"], Some("Not enough parameters")),
        (462, vec![], Some("You may not reregister")),
        (464, vec![], Some("Password incorrect")),
        (472, vec!["x"], Some("is unknown mode char to me")),
        (481, vec![], Some("Permission Denied")),
        (501, vec![], Some("Unknown MODE flag")),
        (502, vec![], Some("Cant change mode for other users")),
        (
            730,
            vec![],
            Some("bob!u-abcdefgh23@h-ijklmnopqrstuv67.invalid"),
        ),
        (731, vec![], Some("bob")),
        (732, vec![], Some("bob")),
        (733, vec![], Some("End of MONITOR list")),
        (734, vec!["100", "bob,carol"], Some("Monitor list is full")),
        (
            900,
            vec!["alice!u-abcdefgh23@h-ijklmnopqrstuv67.invalid", "heron"],
            Some("You are now logged in"),
        ),
        (
            908,
            vec!["AGENC-PASSWORD,AGENC-DEVICE"],
            Some("are available SASL mechanisms"),
        ),
    ];
    for code in [401, 403, 404, 405, 406] {
        shapes.push((code, vec!["bob"], Some("No such target")));
    }
    for code in [437, 471, 473, 474, 475, 477, 482] {
        shapes.push((code, vec!["#c"], Some("Cannot join channel")));
    }
    for code in 903..=907 {
        shapes.push((code, vec![], Some("SASL")));
    }
    shapes
}

#[test]
fn a_client_can_read_every_numeric() -> TestResult {
    let shapes = numeric_shapes();
    let mut covered: Vec<u16> = shapes.iter().map(|(code, _, _)| *code).collect();
    covered.sort_unstable();
    covered.dedup();
    assert_eq!(covered.len(), shapes.len(), "one shape per numeric");
    let mut registered = SERVER_NUMERICS.to_vec();
    registered.sort_unstable();
    assert_eq!(covered, registered);
    for (code, middle, trailing) in shapes {
        let message = numeric_reply(SERVER, code, TARGET, &middle, trailing)?;
        round_trip(&message, SERVER)?;
    }
    Ok(())
}

#[test]
fn a_client_can_read_a_report_to_all_who_watch_a_nickname() -> TestResult {
    for code in [730, 731] {
        let report = numeric_reply(SERVER, code, "*", &[], Some("bob,carol"))?;
        let line = round_trip(&report, SERVER)?;
        assert_eq!(line, format!(":{SERVER} {code} * :bob,carol"));
    }
    Ok(())
}

#[test]
fn a_client_can_read_what_the_relay_supports() -> TestResult {
    let messages = isupport_messages(SERVER, TARGET, "ARC", &NetworkId::from_bytes([7; 32]))?;
    assert_eq!(messages.len(), 3);
    let mut tokens = Vec::new();
    for message in &messages {
        let line = round_trip(message, SERVER)?;
        let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
        assert_eq!(decoded.command(), ServerCommand::Numeric(5));
        assert_eq!(
            decoded.params().trailing(),
            Some("are supported by this server")
        );
        tokens.extend(
            decoded
                .params()
                .middle()
                .iter()
                .skip(1)
                .map(|token| (*token).to_owned()),
        );
    }
    for required in [
        "CHANTYPES=#",
        "PREFIX=(qaohv)~&@%+",
        "UTF8ONLY",
        "NETWORK=ARC",
    ] {
        assert!(tokens.iter().any(|token| token == required), "{required}");
    }
    assert!(!tokens.iter().any(|token| token.starts_with("STATUSMSG")));
    let network = format!("AGENCNET={}", URL_SAFE_NO_PAD.encode([7_u8; 32]));
    assert!(tokens.contains(&network));
    Ok(())
}

#[test]
fn a_client_can_read_every_standard_reply() -> TestResult {
    let caps = capabilities()?;
    let channel = ChannelName::parse("#garden")?;
    let account = AccountId::from_random(AccountRandomId::from_bytes([3; 16]));
    let label = AccountLabel::parse("heron")?;
    let nickname = Nickname::parse("Heron-1")?;
    let description = SafeReplyDescription::new("A fixed public description")?;
    let channel_text = "#garden".to_owned();
    let cases: Vec<ReplyCase<'_>> = vec![
        (
            ReplyKind::Fail,
            "*",
            PublicErrorCode::REGISTRATIONREQUIRED,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "KICK",
            PublicErrorCode::INVALIDARGUMENT,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "ACCT",
            PublicErrorCode::BADSTATE,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "WHO",
            PublicErrorCode::NETWORKUNAVAILABLE,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "LIST",
            PublicErrorCode::QUERYEXPIRED,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "ACCT",
            PublicErrorCode::QUERYEXPIRED,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "JOIN",
            PublicErrorCode::E2EEREQUIRED,
            vec![SafeReplyContext::Channel(&channel)],
            vec![channel_text.clone()],
        ),
        (
            ReplyKind::Fail,
            "JOIN",
            PublicErrorCode::SERVERBUSY,
            vec![SafeReplyContext::Channel(&channel)],
            vec![channel_text.clone()],
        ),
        (
            ReplyKind::Fail,
            "TOPIC",
            PublicErrorCode::SECRETUNAVAILABLE,
            vec![SafeReplyContext::Channel(&channel)],
            vec![channel_text.clone()],
        ),
        (
            ReplyKind::Fail,
            "PRIVMSG",
            PublicErrorCode::SERVERBUSY,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "AUTHENTICATE",
            PublicErrorCode::UNAVAILABLE,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "MODE",
            PublicErrorCode::UNAVAILABLE,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Fail,
            "PRIVMSG",
            PublicErrorCode::UNSAFECTCP,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Note,
            "*",
            PublicErrorCode::SESSIONREPLACED,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Note,
            "ACCT",
            PublicErrorCode::UPDATED,
            vec![],
            vec![],
        ),
        (
            ReplyKind::Note,
            "ACCT",
            PublicErrorCode::SETTINGS,
            vec![
                SafeReplyContext::AccountLabel(Some(&label)),
                SafeReplyContext::Word("PRIVATE"),
                SafeReplyContext::Word("DENY"),
                SafeReplyContext::Word("CONTACTS"),
            ],
            ["heron", "PRIVATE", "DENY", "CONTACTS"]
                .map(str::to_owned)
                .to_vec(),
        ),
        (
            ReplyKind::Note,
            "ACCT",
            PublicErrorCode::NICKNAME,
            vec![SafeReplyContext::Nickname(&nickname)],
            vec!["Heron-1".to_owned()],
        ),
        (
            ReplyKind::Note,
            "ACCT",
            PublicErrorCode::CONTACT,
            vec![SafeReplyContext::AccountId(account)],
            vec![account.to_text()],
        ),
        (
            ReplyKind::Note,
            "CHANCTL",
            PublicErrorCode::UPDATED,
            vec![SafeReplyContext::Channel(&channel)],
            vec![channel_text],
        ),
    ];
    for (kind, operation, code, context, context_text) in cases {
        let message = standard_reply(&caps, SERVER, kind, operation, code, &context, description)?;
        let line = round_trip(&message, SERVER)?;
        let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
        let mut expected = vec![operation.to_owned(), code.as_str().to_owned()];
        expected.extend(context_text);
        assert_eq!(decoded.params().middle(), expected.as_slice());
    }
    Ok(())
}

#[test]
fn a_client_can_read_the_label_and_the_batch_of_an_answer() -> TestResult {
    let label = "req-1_a";
    let answer = Answer::new(3, Some(label.to_owned()));

    let messages = answer.finish(SERVER, Vec::new())?;
    let [acknowledgement] = messages.as_slice() else {
        return Err("not one ACK".into());
    };
    let line = round_trip(acknowledgement, SERVER)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    assert_eq!(decoded.command(), ServerCommand::Named("ACK"));
    assert_eq!(decoded.tags().label(), Some(label));

    let time = numeric_reply(SERVER, 391, TARGET, &[SERVER], Some("now"))?;
    let messages = answer.finish(SERVER, vec![time])?;
    let [reply] = messages.as_slice() else {
        return Err("not one reply".into());
    };
    let line = round_trip(reply, SERVER)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    assert_eq!(decoded.tags().label(), Some(label));
    assert_eq!(decoded.tags().batch(), None);

    let messages = answer.finish(
        SERVER,
        vec![
            numeric_reply(SERVER, 375, TARGET, &[], Some("- MOTD -"))?,
            numeric_reply(SERVER, 372, TARGET, &[], Some("- line"))?,
            numeric_reply(SERVER, 376, TARGET, &[], Some("End of /MOTD command"))?,
        ],
    )?;
    let lines: Vec<String> = messages
        .iter()
        .map(|message| round_trip(message, SERVER))
        .collect::<Result<_, _>>()?;
    let decoded: Vec<ServerMessage<'_>> = lines
        .iter()
        .map(|line| {
            parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(line)?)
                .map_err(Into::into)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    let [opener, children @ .., close] = decoded.as_slice() else {
        return Err("no batch".into());
    };
    assert_eq!(opener.command(), ServerCommand::Named("BATCH"));
    assert_eq!(opener.params().all(), ["+r3", "labeled-response"]);
    assert_eq!(opener.tags().label(), Some(label));
    assert_eq!(children.len(), 3);
    for child in children {
        assert_eq!(child.tags().batch(), Some("r3"));
        assert_eq!(child.tags().label(), None);
    }
    assert_eq!(close.params().all(), ["-r3"]);
    assert_eq!(close.tags().iter().count(), 0);
    Ok(())
}

#[test]
fn a_client_can_read_old_messages_with_their_senders() -> TestResult {
    let mut answer = Answer::new(4, None);
    answer.show_history("#garden");
    let mask = user_mask("bob", &cloak()?)?;
    let old = WireMessage::new(&mask, "PRIVMSG", &["#garden"], Some("old news"))?;
    let messages = answer.finish(SERVER, vec![old])?;
    let [opening, message, close] = messages.as_slice() else {
        return Err("not one message in a batch".into());
    };
    assert_eq!(
        round_trip(opening, SERVER)?,
        ":server.example BATCH +r4 chathistory #garden"
    );
    let line = round_trip(message, &mask)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    assert_eq!(decoded.tags().batch(), Some("r4"));
    let Some(ServerPrefix::User(user)) = decoded.prefix() else {
        return Err("no user prefix".into());
    };
    assert_eq!(user.nickname(), "bob");
    assert_eq!(round_trip(close, SERVER)?, ":server.example BATCH -r4");
    Ok(())
}

#[test]
fn a_client_can_read_the_tags_of_the_relay_and_of_other_clients() -> TestResult {
    let caps = capabilities()?;
    let mask = user_mask("alice", &cloak()?)?;
    let mut message = WireMessage::new(&mask, "PRIVMSG", &["#garden"], Some("hello: world"))?;
    message.add_server_tag("time", Some("2026-10-04T00:00:00.000Z"))?;
    message.add_server_tag("msgid", Some("AAAAAAAAAAAAAAAAAAAAAA"))?;
    message.add_server_tag("account", Some("heron"))?;
    message.add_client_only_tag(&caps, "+typing", Some("active"))?;
    message.add_client_only_tag(&caps, "+example.com/note", Some("a b;c\\d\r\n"))?;
    message.add_client_only_tag(&caps, "+flag", None)?;
    let line = round_trip(&message, &mask)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    let tags = decoded.tags();
    let keys: Vec<&str> = tags.iter().map(|tag| tag.key()).collect();
    assert_eq!(
        keys,
        [
            "account",
            "msgid",
            "time",
            "+example.com/note",
            "+flag",
            "+typing"
        ]
    );
    let note = tags.get("+example.com/note").ok_or("note")?;
    assert_eq!(note.raw_value(), Some("a\\sb\\:c\\\\d\\r\\n"));
    assert_eq!(note.unescaped_value().as_deref(), Some("a b;c\\d\r\n"));
    assert_eq!(tags.get("+flag").ok_or("flag")?.raw_value(), None);
    let time = tags.get("time").ok_or("time")?;
    assert_eq!(time.raw_value(), Some("2026-10-04T00:00:00.000Z"));
    Ok(())
}

#[test]
fn a_client_can_read_the_longest_mask() -> TestResult {
    let nickname = "n".repeat(MAX_NICKNAME_BYTES);
    let mask = user_mask(&nickname, &cloak()?)?;
    assert_eq!(mask.len(), MAX_USER_MASK_BYTES);
    let message = WireMessage::new(&mask, "QUIT", &[], Some("connection closed"))?;
    let line = round_trip(&message, &mask)?;
    let decoded = parse_server_message(agenc_relay_client_wire::ServerFramedLine::new(&line)?)?;
    let Some(ServerPrefix::User(user)) = decoded.prefix() else {
        return Err("no user prefix".into());
    };
    assert_eq!(user.nickname(), nickname);
    assert_eq!(user.user(), "u-abcdefgh23");
    assert_eq!(user.host(), "h-ijklmnopqrstuv67.invalid");
    Ok(())
}
