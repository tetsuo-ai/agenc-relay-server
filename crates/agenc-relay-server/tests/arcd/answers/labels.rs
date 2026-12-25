//! A client does not wait for an answer before it sends the next line, and names its lines as it
//! likes.

use std::io::Write as _;

use crate::support::{
    ArcClient, LABEL_CAPS, TestResult, command, joined, on_a_node_and_on_an_edge, user,
};

/// Labels that could not name a batch, a line for each, and what its answer
/// says.
const LINES: [(&str, &str, &str); 9] = [
    ("a/b", "WHO #room", " 352 alice #room "),
    ("1+1=2", "PING :first", " PONG :first"),
    ("{\"id\":4}", "NAMES #room", " 366 alice #room "),
    ("two\\swords", "TOPIC #room", " 331 alice #room "),
    ("semi\\:colon", "WHOIS alice", " 311 alice alice "),
    ("-", "PRIVMSG nobody :Hello", " 401 alice nobody "),
    ("\u{e4}\u{1f600}", "TIME", " 391 alice "),
    ("line", "LIST #room", " 322 alice #room "),
    ("LINE", "PING :last", " PONG :last"),
];

#[test]
fn every_label_comes_back_with_its_own_answer() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let (mut alice, _) = joined(place.here, "alice", LABEL_CAPS, "#room")?;
        for (label, line, _) in LINES {
            alice.send_labelled(label, line)?;
        }
        let answers = alice.read_answers(&LINES.map(|(label, _, _)| label))?;
        for (label, _, text) in LINES {
            assert!(answers.to(label)?.contains(text), "{label}: {answers:?}");
        }
        assert!(answers.others.is_empty(), "{answers:?}");
        Ok(())
    })
}

/// Many programs send all this at once when they connect.
#[test]
fn lines_behind_a_registration_are_done_in_their_order() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut reader = user(place.elsewhere, "reader", "batch")?;
        for channel in ["#one", "#two", "#three"] {
            reader.join(channel)?;
        }
        let mut client = ArcClient::connect(place.here)?;
        let lines = [
            "NICK hasty",
            "USER hasty 0 * :Hasty",
            "JOIN #one",
            "JOIN #two,#three",
            "PRIVMSG #one :first",
            "PRIVMSG #three :second",
            "PRIVMSG #one :third",
            "TIME",
        ];
        let written = client.reader.get_mut();
        written.write_all(format!("{}\r\n", lines.join("\r\n")).as_bytes())?;
        written.flush()?;
        let read = client.read_until(|line| command(line) == "391")?;
        let numerics = ["001", "366", "403", "404", "442", "391"];
        let answers = read.iter().map(|line| command(line));
        let answers = answers.filter(|command| numerics.contains(command));
        assert!(answers.eq(["001", "366", "366", "366", "391"]), "{read:?}");
        let heard = reader.read_until(|line| line.ends_with(" :third"))?;
        let messages = heard.iter().filter(|line| command(line) == "PRIVMSG");
        let texts = messages.filter_map(|line| line.rsplit(':').next());
        assert!(texts.eq(["first", "second", "third"]), "{heard:?}");
        Ok(())
    })
}

/// These are more lines than the relay reads ahead. Some are too many for the rate, but none is
/// refused before those ahead of it are answered.
#[test]
fn many_lines_at_once_are_answered_one_after_the_other() -> TestResult {
    const LINES: usize = 200;
    on_a_node_and_on_an_edge(|place| {
        let mut client = user(place.here, "hasty", LABEL_CAPS)?;
        let pings = (1..LINES).map(|number| format!("@label={number} PING {number}"));
        let mut lines = vec!["@label=0 JOIN #crowded".to_owned()];
        lines.extend(pings);
        client.send(&lines.join("\r\n"))?;
        let last = format!("@label={} ", LINES - 1);
        let read = client.read_until(|line| line.starts_with(&last))?;
        let labels = read.iter().filter_map(|line| {
            let (label, _) = line.strip_prefix("@label=")?.split_once(' ')?;
            label.parse::<usize>().ok()
        });
        assert!(labels.eq(0..LINES), "{read:?}");
        let pongs = read.iter().filter(|line| line.contains(" PONG "));
        assert!(pongs.count() >= 10, "{read:?}");
        Ok(())
    })
}
