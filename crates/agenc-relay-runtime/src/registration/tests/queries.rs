//! What a client reads when it asks about channels, people and the relay, line by line.
#![forbid(unsafe_code)]

use super::support::{NODE, Node, TestResult, lines_through};
use super::*;
use crate::test_support::{FrameSink, seed_channels};

const ANN: u64 = 1;
const BEN: u64 = 2;
const EVE: u64 = 3;
const NAMES: [(u64, &str); 3] = [(ANN, "ann"), (BEN, "ben"), (EVE, "eve")];

/// Ann has an account and has made the channels `#open`, `#hidden` with the mode `p` and `#secret`
/// with `s`. Ben is with her in `#open`, and has gone to lunch. Eve is in no channel.
struct Room {
    node: Node,
    sinks: Vec<Arc<FrameSink>>,
    questions: u32,
}

impl Room {
    async fn new() -> TestResult<Self> {
        let mut node = Node::new()?;
        let mut sinks = vec![node.negotiate(ANN, "sasl")?];
        node.create_account(ANN, "ann", [5; 32]).await?;
        node.enter(ANN, "ann").await?;
        for (number, nickname) in NAMES.into_iter().skip(1) {
            sinks.push(node.register(number, nickname).await?);
        }
        let mut room = Self {
            node,
            sinks,
            questions: 0,
        };
        for (number, line) in [
            (ANN, "JOIN #open,#hidden,#secret"),
            (ANN, "MODE #hidden +p"),
            (ANN, "MODE #secret +s"),
            (ANN, "TOPIC #open :Good morning"),
            (BEN, "JOIN #open"),
            (ANN, "MODE #open +v ben"),
            (BEN, "AWAY :lunch"),
        ] {
            room.change(number, line).await?;
        }
        Ok(room)
    }

    /// Has somebody change something.
    async fn change(&mut self, number: u64, line: &str) -> TestResult {
        self.node.line(number, line)?;
        while self.node.context()?.crypto_mut().in_flight() > 0 {
            self.node.finish_work().await?;
        }
        while self.node.context()?.is_storing() {
            self.node.settle().await?;
        }
        Ok(())
    }

    /// Everything that a client reads after `line`, without the name of the relay. In place of the
    /// random parts of a mask stands the nickname, and `TIME` in place of every time.
    fn ask(&mut self, number: u64, line: &str) -> TestResult<Vec<String>> {
        // Whoever waits a little can always pay for the next question.
        self.node.advance(5_000)?;
        let sink = Arc::clone(&self.sinks[usize::try_from(number)? - 1]);
        let before = sink.lines().len();
        self.questions += 1;
        self.node.line(number, line)?;
        self.node
            .line(number, &format!("PING {}", self.questions))?;
        let end = format!(" PONG :{}", self.questions);
        self.node.deliver_until(&sink, &end)?;
        let mut answer = lines_through(&sink.lines(), before, &end)?;
        answer.pop();
        for line in &mut answer {
            *line = line.replace(&format!(":{NODE} "), "");
            for (number, nickname) in NAMES {
                let user = self.node.session(number)?.user_id;
                let session = self.node.context()?.domain().session(user);
                let cloak = session.ok_or("no session")?.public_cloak();
                let [user, host] = [&cloak.user_component()[..], cloak.host_component()];
                *line = line.replace(std::str::from_utf8(user)?, nickname);
                *line = line.replace(std::str::from_utf8(host)?, nickname);
            }
            *line = without_times(line);
        }
        Ok(answer)
    }

    /// Requires that each question has exactly this answer.
    fn check(&mut self, answers: &[(u64, &str, &[&str])]) -> TestResult {
        for (number, line, expected) in answers {
            assert_eq!(self.ask(*number, line)?, *expected, "{number}: {line}");
        }
        Ok(())
    }
}

/// A time has ten digits, and no other word here has so many.
fn without_times(line: &str) -> String {
    let is_time = |word: &str| word.len() == 10 && word.bytes().all(|byte| byte.is_ascii_digit());
    let words = line.split(' ').map(|word| match word.strip_prefix(':') {
        Some(word) if is_time(word) => ":TIME",
        None if is_time(word) => "TIME",
        _ => word,
    });
    words.collect::<Vec<_>>().join(" ")
}

#[tokio::test]
async fn whoever_asks_about_a_hidden_channel_reads_the_same_as_about_an_absent_one() -> TestResult {
    let mut room = Room::new().await?;
    let members = "353 eve = #open :~ann +ben";
    room.check(&[
        (
            EVE,
            "LIST",
            &[
                "321 eve Channel :Users Name",
                "322 eve #open 2 :Good morning",
                "323 eve :End of LIST",
            ],
        ),
        (
            EVE,
            "NAMES #OPEN",
            &[members, "366 eve #open :End of NAMES list"],
        ),
        (
            EVE,
            "TOPIC #open",
            &["332 eve #open :Good morning", "333 eve #open ann TIME"],
        ),
        (
            EVE,
            "MODE #open",
            &["324 eve #open +nt", "329 eve #open TIME"],
        ),
        (
            EVE,
            "MODE #open b",
            &["368 eve #open :End of channel ban list"],
        ),
    ])?;
    for name in ["#hidden", "#secret", "#absent"] {
        let no_channel = format!("403 eve {name} :No such channel");
        let nobody = format!("315 eve {name} :End of WHO list");
        let nothing = ["321 eve Channel :Users Name", "323 eve :End of LIST"];
        for (command, answer) in [
            ("LIST", &nothing[..]),
            ("NAMES", &[&no_channel]),
            ("TOPIC", &[&no_channel]),
            ("MODE", &[&no_channel]),
            ("WHO", &[&nobody]),
        ] {
            room.check(&[(EVE, &format!("{command} {name}"), answer)])?;
        }
        let several = format!("NAMES #open,{name}");
        room.check(&[(EVE, &several, &[&no_channel])])?;
    }
    Ok(())
}

#[tokio::test]
async fn a_member_reads_everything_about_a_hidden_channel_but_no_list_has_it() -> TestResult {
    let mut room = Room::new().await?;
    let only_the_open_one = [
        "321 ann Channel :Users Name",
        "322 ann #open 2 :Good morning",
        "323 ann :End of LIST",
    ];
    room.check(&[
        (ANN, "LIST", &only_the_open_one),
        (ANN, "LIST #OPEN,#secret", &only_the_open_one),
        (
            ANN,
            "NAMES",
            &[
                "353 ann * #hidden :~ann",
                "353 ann = #open :~ann +ben",
                "353 ann @ #secret :~ann",
                "366 ann #hidden :End of NAMES list",
                "366 ann #open :End of NAMES list",
                "366 ann #secret :End of NAMES list",
            ],
        ),
        (EVE, "NAMES", &["366 eve * :End of NAMES list"]),
        (ANN, "TOPIC #secret", &["331 ann #secret :No topic is set"]),
        (
            ANN,
            "MODE #hidden",
            &["324 ann #hidden +ntp", "329 ann #hidden TIME"],
        ),
        (
            ANN,
            "MODE #secret",
            &["324 ann #secret +nts", "329 ann #secret TIME"],
        ),
    ])
}

/// Somebody else could follow a person from one nickname to the next with it, and see whether the
/// person is there.
#[tokio::test]
async fn a_topic_does_not_tell_who_set_it_once_they_have_left_the_channel() -> TestResult {
    let mut room = Room::new().await?;
    room.change(ANN, "PART #open").await?;
    room.change(ANN, "NICK anja").await?;
    let topic = "332 eve #open :Good morning";
    room.check(&[(
        EVE,
        "TOPIC #open",
        &[topic, "333 eve #open server.example TIME"],
    )])?;
    let before = room.sinks[2].lines().len();
    room.change(EVE, "JOIN #open").await?;
    let lines = room.sinks[2].lines();
    let setter = lines[before..].iter().find(|line| line.contains(" 333 "));
    let setter = without_times(setter.ok_or("nobody has set it")?);
    assert_eq!(setter, ":server.example 333 eve #open server.example TIME");
    Ok(())
}

#[tokio::test]
async fn names_are_whole_masks_for_a_client_that_wants_them() -> TestResult {
    let mut room = Room::new().await?;
    room.change(EVE, "CAP REQ :userhost-in-names").await?;
    room.check(&[(
        EVE,
        "NAMES #open",
        &[
            "353 eve = #open :~ann!u-ann@h-ann.invalid +ben!u-ben@h-ben.invalid",
            "366 eve #open :End of NAMES list",
        ],
    )])
}

#[tokio::test]
async fn who_and_whois_show_the_people_whom_the_client_can_see() -> TestResult {
    let mut room = Room::new().await?;
    let ann = "u-ann h-ann.invalid server.example ann";
    let ben = "u-ben h-ben.invalid server.example ben";
    room.check(&[
        (
            ANN,
            "WHO",
            &[
                &format!("352 ann * {ann} H :0 Real ann"),
                "315 ann ann :End of WHO list",
            ],
        ),
        (
            ANN,
            "WHO BEN",
            &[
                &format!("352 ann * {ben} G :0 Real ben"),
                "315 ann BEN :End of WHO list",
            ],
        ),
        (
            ANN,
            "WHO #open",
            &[
                &format!("352 ann #open {ann} H~ :0 Real ann"),
                &format!("352 ann #open {ben} G+ :0 Real ben"),
                "315 ann #open :End of WHO list",
            ],
        ),
        (EVE, "WHO ann", &["315 eve ann :End of WHO list"]),
        (EVE, "WHO nobody", &["315 eve nobody :End of WHO list"]),
        (EVE, "WHO #open", &["315 eve #open :End of WHO list"]),
        (
            ANN,
            "WHOIS BEN",
            &[
                "311 ann ben u-ben h-ben.invalid * :Real ben",
                "312 ann ben server.example :AgenC Relay server",
                "301 ann ben :lunch",
                "319 ann ben :+#open",
                "318 ann ben :End of WHOIS",
            ],
        ),
        (
            BEN,
            "WHOIS ann",
            &[
                "311 ben ann u-ann h-ann.invalid * :Real ann",
                "312 ben ann server.example :AgenC Relay server",
                "319 ben ann :~#open",
                "318 ben ann :End of WHOIS",
            ],
        ),
        (
            ANN,
            "WHOIS ann",
            &[
                "311 ann ann u-ann h-ann.invalid * :Real ann",
                "312 ann ann server.example :AgenC Relay server",
                "319 ann ann :~#hidden ~#open ~#secret",
                "318 ann ann :End of WHOIS",
            ],
        ),
        (
            EVE,
            "WHOIS ann",
            &["401 eve ann :No such nick", "318 eve ann :End of WHOIS"],
        ),
        (
            EVE,
            "WHOIS nobody",
            &[
                "401 eve nobody :No such nick",
                "318 eve nobody :End of WHOIS",
            ],
        ),
    ])
}

#[tokio::test]
async fn a_client_asks_which_of_several_people_are_there() -> TestResult {
    let mut room = Room::new().await?;
    let list = ["732 ann :Ben", "732 ann :eve", "732 ann :nobody"];
    let end = "733 ann :End of MONITOR list";
    let states = ["730 ann :Ben", "731 ann :eve", "731 ann :nobody"];
    room.check(&[
        (ANN, "ISON eve BEN nobody ann", &["303 ann :ann BEN"]),
        (ANN, "ISON :eve BEN nobody ann", &["303 ann :ann BEN"]),
        (EVE, "ISON ann nobody", &["303 eve :"]),
        (
            ANN,
            "USERHOST eve ben nobody ann",
            &["302 ann :ann=+u-ann@h-ann.invalid ben=-u-ben@h-ben.invalid"],
        ),
        (EVE, "USERHOST ann nobody", &["302 eve :"]),
        (ANN, "MONITOR + eve,Ben,nobody", &states),
        (ANN, "MONITOR S", &states),
        (ANN, "MONITOR L", &[list[0], list[1], list[2], end]),
        (ANN, "MONITOR - EVE", &[]),
        (ANN, "MONITOR L", &[list[0], list[2], end]),
        (ANN, "MONITOR C", &[]),
        (ANN, "MONITOR L", &[end]),
        (ANN, "MONITOR S", &[]),
    ])
}

#[tokio::test]
async fn a_relay_without_texts_of_its_own_answers_with_fixed_ones() -> TestResult {
    let mut room = Room::new().await?;
    let version = concat!("371 eve :arcd-", env!("CARGO_PKG_VERSION"));
    let end = "374 eve :End of INFO";
    room.check(&[
        (EVE, "MOTD", &["422 eve :MOTD File is missing"]),
        (
            EVE,
            "LUSERS",
            &[
                "251 eve :There are 3 users on this network",
                "254 eve 1 :channels formed",
                "255 eve :Local counts are not published by this server",
                "266 eve :Current global users: 3",
            ],
        ),
        (EVE, "VERSION", &[version, end]),
        (EVE, "TIME", &["391 eve server.example :TIME"]),
        (
            EVE,
            "ADMIN",
            &[
                "371 eve :AgenC network administration is available out of band",
                end,
            ],
        ),
        (
            EVE,
            "INFO",
            &[
                "371 eve :AgenC IRC daemon",
                "371 eve :Privacy-preserving federated chat",
                end,
            ],
        ),
        (
            EVE,
            "LINKS",
            &["371 eve :Server topology is not publicly exposed", end],
        ),
    ])
}

#[tokio::test]
async fn every_role_has_its_sign() -> TestResult {
    let mut room = Room::new().await?;
    room.change(EVE, "JOIN #open").await?;
    for (changes, ben, eve) in [
        ("-v+v ben eve", "ben", "+eve"),
        ("+ho ben eve", "%ben", "@eve"),
        ("+a eve", "%ben", "&eve"),
        ("+q eve", "%ben", "~eve"),
    ] {
        room.change(ANN, &format!("MODE #open {changes}")).await?;
        let names = format!("353 ann = #open :~ann {ben} {eve}");
        room.check(&[(
            ANN,
            "NAMES #open",
            &[&names, "366 ann #open :End of NAMES list"],
        )])?;
        let whois = room.ask(ANN, "WHOIS eve")?;
        let sign = eve.trim_end_matches("eve");
        assert_eq!(whois[2], format!("319 ann eve :{sign}#open"));
        let who = room.ask(ANN, "WHO #open")?;
        assert!(who[2].contains(&format!(" eve H{sign} :")), "{who:?}");
    }
    Ok(())
}

#[tokio::test]
async fn everybody_reads_the_modes_and_the_lists_of_an_open_channel() -> TestResult {
    let mut room = Room::new().await?;
    room.change(ANN, "MODE #open +imkl-t open-sesame 25")
        .await?;
    let user = room.node.session(BEN)?.user_id.to_base64url();
    let account = room.node.account(ANN)?.ok_or("no account")?;
    let account = account.random().to_text();
    let entries = format!("$n:spam* $q:$c:h-noisy* $a:{account} $u:{user}");
    room.change(ANN, &format!("MODE #open +bbeI {entries}"))
        .await?;
    let warning = "NOTICE eve :Nickname and cloak masks are weak, reconnectable rules";
    room.check(&[
        (
            EVE,
            "MODE #open",
            &["324 eve #open +imnkl * 25", "329 eve #open TIME"],
        ),
        (
            EVE,
            "MODE #open b",
            &[
                warning,
                "367 eve #open $n:spam* server.example TIME",
                "367 eve #open $q:$c:h-noisy* server.example TIME",
                "368 eve #open :End of channel ban list",
            ],
        ),
        (
            EVE,
            "MODE #open +e",
            &[
                &format!("348 eve #open $a:{account}"),
                "349 eve #open :End of channel exception list",
            ],
        ),
        (
            EVE,
            "MODE #open I",
            &[
                &format!("346 eve #open $u:{user}"),
                "347 eve #open :End of channel invite exception list",
            ],
        ),
    ])
}

#[tokio::test]
async fn a_line_of_names_has_at_most_512_members() -> TestResult {
    let mut room = Room::new().await?;
    seed_channels(room.node.context()?, &["#crowd"], 513)?;
    let names = room.ask(EVE, "NAMES #crowd")?;
    let members = names.iter().filter(|line| line.starts_with("353 "));
    let members = members.map(|line| line.split(' ').count() - 4);
    assert_eq!(members.collect::<Vec<_>>(), [512, 1]);
    assert_eq!(names[2..], ["366 eve #crowd :End of NAMES list"]);
    Ok(())
}

/// The text of a mask is what `WHO` shows, and not a part of it.
#[tokio::test]
async fn a_ban_on_the_host_that_a_client_shows_keeps_it_out() -> TestResult {
    let mut room = Room::new().await?;
    let user = room.node.session(EVE)?.user_id;
    let session = room.node.context()?.domain().session(user);
    let cloak = session.ok_or("no session")?.public_cloak();
    let host = std::str::from_utf8(cloak.host_component())?.to_owned();
    for (mask, answer) in [
        (format!("$c:h-{host}.invalid"), "474 eve #open "),
        (format!("$c:{host}"), ".invalid JOIN #open"),
    ] {
        room.change(ANN, &format!("MODE #open +b {mask}")).await?;
        let before = room.sinks[2].lines().len();
        room.change(EVE, "JOIN #open").await?;
        let lines = room.sinks[2].lines();
        assert!(lines[before].contains(answer), "{mask}: {lines:?}");
        room.change(ANN, &format!("MODE #open -b {mask}")).await?;
    }
    Ok(())
}
