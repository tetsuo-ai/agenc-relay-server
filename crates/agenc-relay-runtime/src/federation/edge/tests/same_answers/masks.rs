//! Writes the same word for everything that is different every time: identifiers, times and the
//! name of the relay that a client talks to.
#![forbid(unsafe_code)]

const LONGEST_NAME: usize = 21;

pub(super) fn masked(line: &str, relay: &str) -> String {
    let line = line.replace(relay, "<relay>");
    match line.strip_prefix('@').and_then(|line| line.split_once(' ')) {
        Some((tags, rest)) => {
            let tags: Vec<String> = tags.split(';').map(masked_tag).collect();
            format!("@{} {}", tags.join(";"), masked(rest, relay))
        }
        None if line.contains(" 353 ") => sorted_names(&masked_text(&line)),
        None if line.split(' ').nth(1) == Some("AUTHENTICATE") => "<message of a login>".to_owned(),
        None => masked_text(&line),
    }
}

/// The members of a channel come in the order of their identifiers.
fn sorted_names(line: &str) -> String {
    let Some((start, names)) = line.rsplit_once(" :") else {
        return line.to_owned();
    };
    let mut names: Vec<&str> = names.split(' ').collect();
    names.sort_unstable();
    format!("{start} :{}", names.join(" "))
}

fn masked_tag(tag: &str) -> String {
    match tag.split_once('=') {
        Some((key @ ("time" | "msgid" | "label"), _)) => format!("{key}=*"),
        _ => masked_text(tag),
    }
}

/// Puts lines that come in the order of identifiers, one for a person or a channel, in the order of
/// their text. Of the numbers of clients it says only that they are there: an edge does not know
/// them.
pub(super) fn settled(lines: Vec<String>) -> Vec<String> {
    let is = |line: &str, numeric: &str| line.split(' ').any(|word| word == numeric);
    let mut settled: Vec<String> = Vec::with_capacity(lines.len());
    for line in lines {
        let counts = ["251", "254", "255", "266"];
        if counts.iter().any(|numeric| is(&line, numeric)) {
            if settled
                .last()
                .is_none_or(|last| last != "<numbers of clients>")
            {
                settled.push("<numbers of clients>".to_owned());
            }
            continue;
        }
        let mut place = settled.len();
        for row in ["322", "352"].into_iter().filter(|row| is(&line, row)) {
            while place > 0
                && settled
                    .get(place - 1)
                    .is_some_and(|before| is(before, row) && *before > line)
            {
                place -= 1;
            }
        }
        settled.insert(place, line);
    }
    settled
}

/// Looks at each word, which is a run of letters, digits, `-` and `_`.
fn masked_text(text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    let mut word = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') && !word.is_empty() {
            word.push(character);
            continue;
        }
        masked.push_str(masked_word(&word));
        word.clear();
        masked.push(character);
    }
    masked.push_str(masked_word(&word));
    masked
}

fn masked_word(word: &str) -> &str {
    let is_base32 = |text: &str, length| {
        text.len() == length
            && text
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    };
    let after = |prefix| word.strip_prefix(prefix);
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if after("u-").is_some_and(|rest| is_base32(rest, 10)) {
        "<user>"
    } else if after("h-").is_some_and(|rest| is_base32(rest, 16)) {
        "<host>"
    } else if after("r").is_some_and(|line| line.len() < 4 && is_number(line)) {
        "<batch>"
    } else if word.len() >= 10 && is_number(word) {
        "<time>"
    } else if word.len() > LONGEST_NAME {
        "<id>"
    } else {
        word
    }
}
