//! Domain commands made from the texts that a client sends.

use agenc_relay_client_wire::{FramedLine, parse_message};
use agenc_relay_domain::{
    AwayText, CanonicalCommand, ChannelNameValue, ChannelTarget, MaskList, MessageCommand,
    MessageKind, MessageTarget, MessageText, ModeChange, ModeOperation, NicknameValue,
    PresenceCommand, Role, TopicText, VisibilityMode,
};
use agenc_relay_types::{ControlPolicy, TypedMask};

/// Something that makes the same command each time.
pub(crate) trait Command {
    fn make(&self) -> CanonicalCommand;
}

impl Command for &str {
    fn make(&self) -> CanonicalCommand {
        command(self)
    }
}

impl<F: Fn() -> CanonicalCommand> Command for F {
    fn make(&self) -> CanonicalCommand {
        self()
    }
}

pub(crate) fn nick(name: &str) -> NicknameValue {
    NicknameValue::parse(name).unwrap()
}

pub(crate) fn channel(name: &str) -> ChannelNameValue {
    ChannelNameValue::parse(name).unwrap()
}

/// The names of channels, separated by commas.
pub(crate) fn channels(names: &str) -> Vec<ChannelNameValue> {
    names.split(',').map(channel).collect()
}

/// The targets of a message, separated by commas.
pub(crate) fn message_targets(names: &str) -> Vec<MessageTarget> {
    let target = |name: &str| {
        if name.starts_with('#') {
            MessageTarget::Channel(channel(name))
        } else {
            MessageTarget::User(nick(name))
        }
    };
    names.split(',').map(target).collect()
}

fn command(line: &str) -> CanonicalCommand {
    let message = parse_message(FramedLine::new(line).unwrap())
        .unwrap()
        .unwrap();
    let words: Vec<&str> = message.parameters().iter().map(String::as_str).collect();
    match (message.command(), words.as_slice()) {
        ("NICK", [name]) => CanonicalCommand::nick(nick(name)),
        ("QUIT", []) => CanonicalCommand::quit(None),
        ("JOIN", [names]) => join(names, 0),
        ("JOIN", [names, keys]) => join(names, keys.split(',').count()),
        ("PART", [names]) => CanonicalCommand::part(channels(names), None).unwrap(),
        ("KICK", [name, people]) => {
            let people = people.split(',').map(nick).collect();
            CanonicalCommand::kick(channel(name), people, None).unwrap()
        }
        ("INVITE", [person, name]) => CanonicalCommand::invite(nick(person), channel(name)),
        ("TOPIC", [name, text]) => {
            let text = TopicText::try_from_str(text, ControlPolicy::RejectAll).unwrap();
            CanonicalCommand::topic_set(channel(name), text)
        }
        ("MODE", [name, changes @ ..]) => {
            CanonicalCommand::mode(channel(name), mode_changes(changes)).unwrap()
        }
        ("PRIVMSG", [to, text]) => message_command(MessageKind::Privmsg, to, Some(text)),
        ("NOTICE", [to, text]) => message_command(MessageKind::Notice, to, Some(text)),
        ("TAGMSG", [to]) => message_command(MessageKind::Tagmsg, to, None),
        ("NAMES", [names]) => CanonicalCommand::names(channels(names)).unwrap(),
        ("AWAY", [text]) => {
            let text = AwayText::try_from_str(text, ControlPolicy::RejectAll).unwrap();
            CanonicalCommand::presence(PresenceCommand::Away(Some(text))).unwrap()
        }
        _ => panic!("not a command of these tests: {line}"),
    }
}

fn join(names: &str, keys: usize) -> CanonicalCommand {
    let targets = channels(names).into_iter().enumerate();
    let targets = targets.map(|(place, name)| ChannelTarget::new(name, place < keys));
    CanonicalCommand::join(targets.collect()).unwrap()
}

fn message_command(kind: MessageKind, to: &str, text: Option<&str>) -> CanonicalCommand {
    let text = text.map(|text| MessageText::parse(text).unwrap());
    CanonicalCommand::message(MessageCommand::new(kind, message_targets(to), text).unwrap())
}

/// The mode changes of words such as `+i +l 10 -o Bob +b $n:spam`.
fn mode_changes(words: &[&str]) -> Vec<ModeChange> {
    let mut words = words.iter().copied();
    let mut changes = Vec::new();
    while let Some(word) = words.next() {
        let (add, letter) = match word.as_bytes() {
            [b'+', letter] => (true, *letter),
            [b'-', letter] => (false, *letter),
            _ => panic!("not a mode: {word}"),
        };
        changes.push(match letter {
            b'i' => ModeChange::InviteOnly(add),
            b'm' => ModeChange::Moderated(add),
            b't' => ModeChange::TopicProtected(add),
            b'k' => ModeChange::JoinKey(add),
            b'l' if add => ModeChange::MemberLimit(Some(words.next().unwrap().parse().unwrap())),
            b'l' => ModeChange::MemberLimit(None),
            b'p' => visibility(add, VisibilityMode::Unlisted),
            b's' => visibility(add, VisibilityMode::Secret),
            b'v' => role(add, Role::Voice, words.next()),
            b'h' => role(add, Role::HalfOperator, words.next()),
            b'o' => role(add, Role::Operator, words.next()),
            b'a' => role(add, Role::Administrator, words.next()),
            b'q' => role(add, Role::Owner, words.next()),
            b'b' => mask(add, MaskList::Ban, words.next()),
            b'e' => mask(add, MaskList::Exception, words.next()),
            b'I' => mask(add, MaskList::InviteException, words.next()),
            _ => panic!("not a mode: {word}"),
        });
    }
    changes
}

fn visibility(add: bool, mode: VisibilityMode) -> ModeChange {
    let operation = operation(add);
    ModeChange::Visibility { operation, mode }
}

fn role(add: bool, role: Role, person: Option<&str>) -> ModeChange {
    ModeChange::Role {
        operation: operation(add),
        target: nick(person.unwrap()),
        role,
    }
}

const fn operation(add: bool) -> ModeOperation {
    if add {
        ModeOperation::Add
    } else {
        ModeOperation::Remove
    }
}

fn mask(add: bool, list: MaskList, mask: Option<&str>) -> ModeChange {
    let mask = TypedMask::parse(mask.unwrap()).unwrap();
    if add {
        ModeChange::AddMask { list, mask }
    } else {
        ModeChange::RemoveMask { list, mask }
    }
}
