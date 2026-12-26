//! The two halves of the protocol against each other, the way a relay and an operator use them.

use std::error::Error;

use agenc_relay_admin::{
    AdminClient, AdminCloseReason, AdminCommand, AdminCommandEvent, AdminCommandTbs, AdminError,
    AdminEvent, AdminLine, AdminPeer, AdminRefusal, AdminReply, AdminSession, AdminSessionId,
    AdminTransport, ConfirmationToken, LOGIN_VERB, OperatorRecord, OperatorRegistry, RelayIdentity,
    render_closing, render_export, render_statistics,
};
use agenc_relay_crypto::{SigningKey, admin_confirmation_token_hash};
use agenc_relay_types::{
    AdminPermission, AdminPermissionSet, MonotonicTick, NetworkId, OperatorId, ServerId,
};

type Test<T = ()> = Result<T, Box<dyn Error>>;

const RELAY: RelayIdentity = RelayIdentity {
    network_id: NetworkId::from_bytes([1; 32]),
    server_id: ServerId::from_bytes([2; 16]),
};
const SESSION: AdminSessionId = AdminSessionId::from_bytes([3; 32]);
const OPERATOR: OperatorId = OperatorId::from_bytes([6; 16]);
const LOCAL: AdminPeer = AdminPeer::Local {
    uid: 1000,
    gid: 1000,
};
const TLS: AdminPeer = AdminPeer::Tls {
    spki_sha256: [9; 32],
    exporter: [4; 32],
};
const TLS_AT_THE_OPERATOR: AdminTransport = AdminTransport::Tls { exporter: [4; 32] };
/// A user, a channel or a relay.
const TARGET: &str = "AQEBAQEBAQEBAQEBAQEBAQ";

fn key() -> SigningKey {
    SigningKey::from_seed(&[5; 64])
}

fn may(permissions: &[AdminPermission]) -> AdminPermissionSet {
    let mut set = AdminPermissionSet::EMPTY;
    for permission in permissions {
        set.insert(*permission);
    }
    set
}

/// The one operator, who may do everything over either connection.
fn operator() -> OperatorRecord {
    OperatorRecord {
        operator_id: OPERATOR,
        signing_key_fingerprint: key().public_key().fingerprint(),
        tls_spki_sha256: Some([9; 32]),
        local_uids: vec![1000],
        local_gids: vec![],
        permissions: may(&AdminPermission::ALL),
        enabled: true,
    }
}

/// A relay that carries nothing out and only remembers what it was told to do.
struct Relay {
    session: AdminSession,
    operators: OperatorRegistry,
    now: u64,
    tokens: u8,
    carried_out: Vec<String>,
}

impl Relay {
    fn new(peer: AdminPeer, operator: OperatorRecord) -> Test<Self> {
        Ok(Self {
            session: AdminSession::new(RELAY, SESSION, peer),
            operators: OperatorRegistry::from_records(vec![operator])?,
            now: 0,
            tokens: 0,
            carried_out: vec![],
        })
    }

    fn accept(&mut self, line: &str) -> Result<AdminEvent, AdminCloseReason> {
        let now = MonotonicTick::from_ticks(self.now);
        self.session
            .accept_line(line.as_bytes(), now, &self.operators)
    }

    /// Takes a line that has to end the session.
    fn close_reason(&mut self, line: &str) -> Option<AdminCloseReason> {
        let reason = self.accept(line).err();
        // The session stays closed, whatever comes next.
        assert_eq!(self.accept(line).err(), reason);
        assert!(reason.is_none() || self.session.operator().is_none());
        reason
    }

    /// Answers a line.
    fn answer(&mut self, line: &str) -> Test<Vec<String>> {
        let event = match self.accept(line) {
            Ok(AdminEvent::Command(event)) => event,
            Ok(AdminEvent::LoggedIn { .. }) => {
                return Ok(vec![AdminReply::Done(String::new()).render(LOGIN_VERB)]);
            }
            Ok(AdminEvent::Refused { verb, refusal }) => {
                return Ok(vec![AdminReply::Refused(refusal).render(verb)]);
            }
            Err(reason) => return Ok(vec![reason.last_line()]),
        };
        if event.needs_confirmation {
            return Ok(vec![self.ask_back(&event)?]);
        }
        // This is what goes into the audit log.
        assert_eq!(event.signed.operator_id, OPERATOR);
        event.signed.verify(&key().public_key())?;
        self.carried_out.push(event.signed.tbs.command.clone());

        let verb = event.command.verb();
        Ok(match &event.command {
            AdminCommand::Motd => vec![
                AdminReply::Text("Welcome".to_owned()).render(verb),
                AdminReply::Text(String::new()).render(verb),
                AdminReply::Done(String::new()).render(verb),
            ],
            AdminCommand::Stats(selector) => {
                render_statistics(*selector, &vec![7; selector.fields().len()])?
            }
            AdminCommand::AuditExport(range) => render_export(*range, 0, &[], &[])?,
            _ => vec![AdminReply::Done("Done".to_owned()).render(verb)],
        })
    }

    fn ask_back(&mut self, event: &AdminCommandEvent) -> Test<String> {
        self.tokens += 1;
        let token = ConfirmationToken::from_bytes([self.tokens; 16]);
        let now = MonotonicTick::from_ticks(self.now);
        Ok(self.session.issue_confirmation(token, now, event)?)
    }
}

/// Sends a line and reads the answer to its end.
fn exchange(client: &mut AdminClient<'_>, relay: &mut Relay, line: &str) -> Test<Vec<AdminReply>> {
    let mut replies = vec![];
    for line in relay.answer(line)? {
        assert!(!replies.last().is_some_and(AdminReply::ends_answer));
        replies.push(client.receive(line.as_bytes())?);
    }
    assert!(replies.last().is_some_and(AdminReply::ends_answer));
    Ok(replies)
}

/// Gives a command and returns the last line of the answer.
fn give(client: &mut AdminClient<'_>, relay: &mut Relay, command: &str) -> Test<AdminReply> {
    let line = client.command(command)?;
    let mut replies = exchange(client, relay, &line)?;
    Ok(replies.pop().ok_or("no answer")?)
}

/// Gives a command that the relay wants confirmed, and returns the token.
fn ask(client: &mut AdminClient<'_>, relay: &mut Relay, command: &str) -> Test<ConfirmationToken> {
    match give(client, relay, command)? {
        AdminReply::Confirm(token) => Ok(token),
        _ => Err("the relay did not ask back".into()),
    }
}

fn log_in<'a>(
    relay: &mut Relay,
    transport: AdminTransport,
    key: &'a SigningKey,
) -> Test<AdminClient<'a>> {
    let challenge = relay.session.challenge_line();
    let (mut client, line) = AdminClient::log_in(challenge.as_bytes(), RELAY, transport, key)?;
    let replies = exchange(&mut client, relay, &line)?;
    assert!(matches!(replies.as_slice(), [AdminReply::Done(_)]));
    Ok(client)
}

/// The login line of a client that means to do everything right.
fn login_line(relay: &Relay, transport: AdminTransport, key: &SigningKey) -> Test<String> {
    let challenge = relay.session.challenge_line();
    let (_, line) = AdminClient::log_in(challenge.as_bytes(), RELAY, transport, key)?;
    Ok(line)
}

#[test]
fn every_command_runs_over_both_connections() -> Test {
    let commands = [
        "PING".to_owned(),
        "MOTD".to_owned(),
        "VERSION".to_owned(),
        "TIME".to_owned(),
        "INFO".to_owned(),
        "LINKS".to_owned(),
        "STATS RUNTIME".to_owned(),
        "STATS STORAGE".to_owned(),
        "STATS FEDERATION".to_owned(),
        "STATS QUEUES".to_owned(),
        "STATS CONVERSATIONS".to_owned(),
        "STATS RATES".to_owned(),
        "SHOW USER Alice".to_owned(),
        format!("SHOW ACCOUNT a_{TARGET}"),
        "SHOW CHANNEL #Lobby".to_owned(),
        "REHASH :new keys".to_owned(),
        format!("KILL {TARGET} :spam"),
        format!("ACCOUNT SUSPEND a_{TARGET} 60 :spam"),
        format!("ACCOUNT SUSPEND a_{TARGET} 31536000 :spam"),
        format!("ACCOUNT RESTORE a_{TARGET} :paid"),
        format!("CHANNEL QUARANTINE {TARGET} :spam"),
        format!("CHANNEL HISTORY PURGE {TARGET} :request"),
        "CHANNEL CLOSE #Lobby :spam".to_owned(),
        format!("CONNECT {TARGET} :back again"),
        format!("SQUIT {TARGET} :repair"),
        format!("PEER QUARANTINE {TARGET} :stolen key"),
        format!("PEER RESTORE {TARGET} :found again"),
        "BACKUP CREATE :nightly".to_owned(),
        "AUDIT EXPORT 0 18446744073709551615".to_owned(),
        "RESTART :update".to_owned(),
        "DIE :Grüße an alle".to_owned(),
    ];
    let confirmed = ["31536000", "PURGE", "CLOSE", "PEER", "RESTART", "DIE"];
    let key = key();
    for (peer, transport) in [(LOCAL, AdminTransport::Local), (TLS, TLS_AT_THE_OPERATOR)] {
        let mut relay = Relay::new(peer, operator())?;
        let mut client = log_in(&mut relay, transport, &key)?;
        assert_eq!(
            relay.session.operator(),
            Some((OPERATOR, may(&AdminPermission::ALL)))
        );
        for command in &commands {
            let before = relay.carried_out.len();
            let mut last = give(&mut client, &mut relay, command)?;
            let asked = matches!(last, AdminReply::Confirm(_));
            assert_eq!(
                asked,
                confirmed.iter().any(|part| command.contains(part)),
                "{command}"
            );
            if let AdminReply::Confirm(token) = last {
                assert_eq!(relay.carried_out.len(), before, "{command} did not wait");
                let line = client.confirm(token)?;
                last = exchange(&mut client, &mut relay, &line)?
                    .pop()
                    .ok_or("no answer")?;
            }
            assert!(matches!(last, AdminReply::Done(_)), "{command}");
        }
        assert_eq!(relay.carried_out, commands);
    }
    Ok(())
}

#[test]
fn an_answer_arrives_line_by_line() -> Test {
    let key = key();
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    let line = client.command("motd")?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(matches!(
        replies.as_slice(),
        [AdminReply::Text(first), AdminReply::Text(second), AdminReply::Done(_)]
            if first == "Welcome" && second.is_empty()
    ));
    let line = client.command("stats federation")?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert_eq!(replies.len(), 7);
    assert!(matches!(
        replies.first(),
        Some(AdminReply::Value { name, value: 7 }) if name == "configured_peers"
    ));
    Ok(())
}

#[test]
fn a_login_needs_the_right_key_connection_relay_and_session() -> Test {
    let key = key();
    let stranger = SigningKey::from_seed(&[8; 64]);
    let other_exporter = AdminTransport::Tls { exporter: [5; 32] };
    let elsewhere = AdminPeer::Local { uid: 7, gid: 1000 };
    let other_client = AdminPeer::Tls {
        spki_sha256: [8; 32],
        exporter: [4; 32],
    };
    let disabled = OperatorRecord {
        enabled: false,
        ..operator()
    };
    let unknown = AdminCloseReason::UnknownOperator;
    let wrong = AdminCloseReason::WrongLogin;
    for (what, peer, record, transport, key, reason) in [
        (
            "an unknown key",
            LOCAL,
            operator(),
            AdminTransport::Local,
            &stranger,
            unknown,
        ),
        (
            "a disabled operator",
            LOCAL,
            disabled,
            AdminTransport::Local,
            &key,
            unknown,
        ),
        (
            "another user",
            elsewhere,
            operator(),
            AdminTransport::Local,
            &key,
            unknown,
        ),
        (
            "another TLS key",
            other_client,
            operator(),
            TLS_AT_THE_OPERATOR,
            &key,
            unknown,
        ),
        (
            "another TLS connection",
            TLS,
            operator(),
            other_exporter,
            &key,
            wrong,
        ),
        (
            "a local login over TLS",
            TLS,
            operator(),
            AdminTransport::Local,
            &key,
            wrong,
        ),
        (
            "a TLS login on the machine",
            LOCAL,
            operator(),
            TLS_AT_THE_OPERATOR,
            &key,
            wrong,
        ),
    ] {
        let mut relay = Relay::new(peer, record)?;
        let line = login_line(&relay, transport, key)?;
        assert_eq!(relay.close_reason(&line), Some(reason), "{what}");
    }

    let other_network = RelayIdentity {
        network_id: NetworkId::from_bytes([9; 32]),
        ..RELAY
    };
    let other_server = RelayIdentity {
        server_id: ServerId::from_bytes([9; 16]),
        ..RELAY
    };
    let other_session = AdminSession::new(RELAY, AdminSessionId::from_bytes([9; 32]), LOCAL);
    let challenge = Relay::new(LOCAL, operator())?.session.challenge_line();
    for (challenge, meant) in [
        (&challenge, other_network),
        (&challenge, other_server),
        (&other_session.challenge_line(), RELAY),
    ] {
        let (_, line) =
            AdminClient::log_in(challenge.as_bytes(), meant, AdminTransport::Local, &key)?;
        let mut relay = Relay::new(LOCAL, operator())?;
        assert_eq!(relay.close_reason(&line), Some(wrong));
    }
    Ok(())
}

#[test]
fn a_refused_login_ends_both_halves() -> Test {
    let stranger = SigningKey::from_seed(&[8; 64]);
    let mut relay = Relay::new(LOCAL, operator())?;
    let challenge = relay.session.challenge_line();
    let (mut client, line) = AdminClient::log_in(
        challenge.as_bytes(),
        RELAY,
        AdminTransport::Local,
        &stranger,
    )?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(matches!(
        replies.as_slice(),
        [AdminReply::Refused(AdminRefusal::Privileges)]
    ));
    assert_eq!(client.command("PING").err(), Some(AdminError::State));
    assert_eq!(
        client.receive(b"NOTE OPER OK :\r\n").err(),
        Some(AdminError::State)
    );
    Ok(())
}

#[test]
fn a_session_starts_with_exactly_one_login() -> Test {
    let key = key();
    for line in ["", "PING\r\n", "MOTD\r\n", "QUIT\r\n", "NICK operator\r\n"] {
        let mut relay = Relay::new(LOCAL, operator())?;
        assert_eq!(
            relay.close_reason(line),
            Some(AdminCloseReason::MalformedLine)
        );
    }
    let mut relay = Relay::new(LOCAL, operator())?;
    let login = login_line(&relay, AdminTransport::Local, &key)?;
    log_in(&mut relay, AdminTransport::Local, &key)?;
    assert_eq!(
        relay.close_reason(&login),
        Some(AdminCloseReason::MalformedLine)
    );
    Ok(())
}

#[test]
fn a_changed_line_closes_the_session() -> Test {
    let key = key();
    let malformed = AdminCloseReason::MalformedLine;
    let signature = AdminCloseReason::WrongSignature;
    let counter = AdminCloseReason::WrongCounter;
    let confirmed = ";+agenc.ag/confirm=AQEBAQEBAQEBAQEBAQEBAQ BACKUP";
    for (part, changed, reason) in [
        ("nightly", "weekly", signature),
        ("BACKUP CREATE :nightly", "DIE :now", signature),
        ("BACKUP", "backup", signature),
        (" BACKUP", confirmed, signature),
        ("=0.", "=1.", counter),
        ("=0.", "=0.A", malformed),
        ("=0.", "=00.", malformed),
        ("@", "PING\r\n@", malformed),
        ("\r\n", "\n", malformed),
    ] {
        let mut relay = Relay::new(LOCAL, operator())?;
        let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
        let line = client.command("BACKUP CREATE :nightly")?;
        let line = line.replace(part, changed);
        assert_eq!(relay.close_reason(&line), Some(reason), "{changed}");
        assert!(relay.carried_out.is_empty());
    }

    // One character of the signature, which starts after the first full stop behind the counter.
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    let line = client.command("BACKUP CREATE :nightly")?;
    let (head, tail) = line.split_once("=0.").ok_or("no counter")?;
    let (first, tail) = tail.split_at(1);
    let other = if first == "A" { "B" } else { "A" };
    let line = format!("{head}=0.{other}{tail}");
    assert_eq!(relay.close_reason(&line), Some(signature));
    Ok(())
}

#[test]
fn no_byte_of_a_signed_line_can_change() -> Test {
    let key = key();
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    let line = client.command("KILL AQEBAQEBAQEBAQEBAQEBAQ :spam")?;
    let signature = line.find("=0.").ok_or("no counter")? + 3..line.rfind(" KILL").unwrap_or(0);
    let login = login_line(&relay, AdminTransport::Local, &key)?;
    for position in 0..line.len() {
        // The signature is long. A sample of it is enough.
        if signature.contains(&position) && position % 100 != 0 {
            continue;
        }
        let mut changed = line.clone().into_bytes();
        changed[position] ^= 1;
        let mut relay = Relay::new(LOCAL, operator())?;
        relay.accept(&login)?;
        let now = MonotonicTick::from_ticks(0);
        let result = relay.session.accept_line(&changed, now, &relay.operators);
        assert!(result.is_err(), "position {position}");
    }
    relay.accept(&line)?;
    Ok(())
}

#[test]
fn a_line_is_good_once_and_in_order() -> Test {
    let key = key();
    // Twice.
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    let line = client.command("REHASH :again")?;
    exchange(&mut client, &mut relay, &line)?;
    assert_eq!(
        relay.close_reason(&line),
        Some(AdminCloseReason::WrongCounter)
    );
    assert_eq!(relay.carried_out, ["REHASH :again"]);

    // With one lost before it.
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    client.command("PING")?;
    client.receive(AdminReply::Done(String::new()).render("PING").as_bytes())?;
    let second = client.command("REHASH :again")?;
    assert_eq!(
        relay.close_reason(&second),
        Some(AdminCloseReason::WrongCounter)
    );

    // In another session of the same operator, at the same place.
    let mut other = Relay::new(LOCAL, operator())?;
    other.session = AdminSession::new(RELAY, AdminSessionId::from_bytes([9; 32]), LOCAL);
    log_in(&mut other, AdminTransport::Local, &key)?;
    assert_eq!(
        other.close_reason(&line),
        Some(AdminCloseReason::WrongSignature)
    );
    Ok(())
}

/// A logged-in pair whose relay has just asked back for `DIE :now`.
fn asked(key: &SigningKey) -> Test<(Relay, AdminClient<'_>, ConfirmationToken)> {
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, key)?;
    let token = ask(&mut client, &mut relay, "DIE :now")?;
    Ok((relay, client, token))
}

fn is_unconfirmed(replies: &[AdminReply]) -> bool {
    matches!(replies, [AdminReply::Refused(AdminRefusal::Confirmation)])
}

#[test]
fn a_confirmation_is_good_for_one_minute() -> Test {
    let key = key();
    for (later, good) in [(0, true), (59_999, true), (60_000, false), (90_000, false)] {
        let (mut relay, mut client, token) = asked(&key)?;
        relay.now += later;
        let line = client.confirm(token)?;
        if good {
            let Ok(AdminEvent::Command(event)) = relay.accept(&line) else {
                return Err("the confirmation was refused".into());
            };
            assert!(!event.needs_confirmation);
            assert!(event.signed.tbs.confirmation_token_hash.is_some());
        } else {
            let replies = exchange(&mut client, &mut relay, &line)?;
            assert!(is_unconfirmed(&replies), "after {later} ms");
            assert!(relay.carried_out.is_empty());
        }
    }
    Ok(())
}

#[test]
fn a_wrong_confirmation_is_refused_and_uses_the_right_one_up() -> Test {
    let key = key();
    let (mut relay, mut client, token) = asked(&key)?;
    let line = client.confirm(ConfirmationToken::from_bytes([99; 16]))?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(is_unconfirmed(&replies));
    // The client keeps no command after a refusal.
    assert_eq!(client.confirm(token).err(), Some(AdminError::State));
    // The session goes on, and the relay asks again.
    ask(&mut client, &mut relay, "DIE :now")?;
    assert!(relay.carried_out.is_empty());
    Ok(())
}

#[test]
fn a_confirmation_belongs_to_the_command_before_it() -> Test {
    let key = key();
    // A token that belongs to another command of the same kind.
    let (mut relay, mut client, for_now) = asked(&key)?;
    ask(&mut client, &mut relay, "DIE :later")?;
    let line = client.confirm(for_now)?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(is_unconfirmed(&replies));

    // An operator who does not agree gives another command, and the question is gone.
    let (mut relay, mut client, token) = asked(&key)?;
    give(&mut client, &mut relay, "PING")?;
    assert_eq!(client.confirm(token).err(), Some(AdminError::State));

    // A token is good once.
    let (mut relay, mut client, token) = asked(&key)?;
    let line = client.confirm(token)?;
    exchange(&mut client, &mut relay, &line)?;
    ask(&mut client, &mut relay, "DIE :now")?;
    let line = client.confirm(ConfirmationToken::from_bytes([1; 16]))?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(is_unconfirmed(&replies));
    assert_eq!(relay.carried_out, ["DIE :now"]);
    Ok(())
}

/// Signs a line that the client half would never send.
fn hand_made(counter: u64, token: Option<u8>, command: &str) -> Test<String> {
    let hash = token.map(|byte| admin_confirmation_token_hash(&[byte; 16]));
    let tbs = AdminCommandTbs {
        relay: RELAY,
        session_id: SESSION,
        counter,
        confirmation_token_hash: hash.transpose()?.map(|hash| *hash.as_bytes()),
        command: command.to_owned(),
    };
    let line = AdminLine {
        counter,
        signature: tbs.sign(&key())?,
        confirmation: token.map(|byte| ConfirmationToken::from_bytes([byte; 16])),
        command,
    };
    Ok(line.render())
}

#[test]
fn a_token_confirms_nothing_but_the_command_that_was_asked_for() -> Test {
    let key = key();
    let refused = AdminReply::Refused(AdminRefusal::Confirmation);
    // The token of the relay with another command, dangerous or not.
    for command in ["DIE :later", "RESTART :now", "MOTD"] {
        let (mut relay, ..) = asked(&key)?;
        let verb = command.split(' ').next().unwrap_or_default();
        let answer = relay.answer(&hand_made(1, Some(1), command)?)?;
        assert_eq!(answer, [refused.render(verb)]);
        // The right command comes too late now.
        let answer = relay.answer(&hand_made(2, Some(1), "DIE :now")?)?;
        assert_eq!(answer, [refused.render("DIE")]);
        assert!(relay.carried_out.is_empty());
    }
    // The right token and command, but after another command.
    for command in ["PING", "MOTD"] {
        let (mut relay, ..) = asked(&key)?;
        relay.answer(&hand_made(1, None, command)?)?;
        let answer = relay.answer(&hand_made(2, Some(1), "DIE :now")?)?;
        assert_eq!(answer, [refused.render("DIE")]);
        assert_eq!(relay.carried_out, [command]);
    }
    // The same after a command that the operator may not give.
    let operator_of_the_process = OperatorRecord {
        permissions: may(&[AdminPermission::Process]),
        ..operator()
    };
    let mut relay = Relay::new(LOCAL, operator_of_the_process)?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    ask(&mut client, &mut relay, "DIE :now")?;
    relay.answer(&hand_made(1, None, "REHASH :now")?)?;
    let answer = relay.answer(&hand_made(2, Some(1), "DIE :now")?)?;
    assert_eq!(answer, [refused.render("DIE")]);
    assert!(relay.carried_out.is_empty());
    // A token that nobody gave out.
    let mut relay = Relay::new(LOCAL, operator())?;
    log_in(&mut relay, AdminTransport::Local, &key)?;
    let answer = relay.answer(&hand_made(0, Some(1), "DIE :now")?)?;
    assert_eq!(answer, [refused.render("DIE")]);
    // A token on the way that is not the one that was signed.
    let (mut relay, mut client, token) = asked(&key)?;
    let line = client.confirm(token)?;
    let changed = line.replace("AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg");
    assert_eq!(
        relay.close_reason(&changed),
        Some(AdminCloseReason::WrongSignature)
    );
    Ok(())
}

#[test]
fn a_signed_command_has_to_be_written_in_the_one_accepted_way() -> Test {
    let key = key();
    for command in [
        "die :now",
        "DIE now",
        "DIE  :now",
        "DIE",
        "QUIT",
        "OPER x y",
    ] {
        let mut relay = Relay::new(LOCAL, operator())?;
        log_in(&mut relay, AdminTransport::Local, &key)?;
        assert_eq!(
            relay.close_reason(&hand_made(0, None, command)?),
            Some(AdminCloseReason::MalformedLine),
            "{command}"
        );
    }
    Ok(())
}

#[test]
fn an_operator_without_the_permission_is_told_so() -> Test {
    let key = key();
    let observer = OperatorRecord {
        permissions: may(&[AdminPermission::Observe]),
        ..operator()
    };
    let mut relay = Relay::new(LOCAL, observer)?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    for command in [
        "REHASH :r".to_owned(),
        format!("KILL {TARGET} :r"),
        format!("ACCOUNT SUSPEND a_{TARGET} 60 :r"),
        format!("ACCOUNT RESTORE a_{TARGET} :r"),
        format!("CHANNEL QUARANTINE {TARGET} :r"),
        format!("CHANNEL HISTORY PURGE {TARGET} :r"),
        "CHANNEL CLOSE #Lobby :r".to_owned(),
        format!("CONNECT {TARGET} :r"),
        format!("SQUIT {TARGET} :r"),
        format!("PEER QUARANTINE {TARGET} :r"),
        format!("PEER RESTORE {TARGET} :r"),
        "BACKUP CREATE :r".to_owned(),
        "AUDIT EXPORT 0 1".to_owned(),
        "RESTART :r".to_owned(),
        "DIE :r".to_owned(),
    ] {
        let last = give(&mut client, &mut relay, &command)?;
        assert!(
            matches!(last, AdminReply::Refused(AdminRefusal::Privileges)),
            "{command}"
        );
    }
    // The session goes on with what is allowed.
    for command in ["PING", "STATS QUEUES", "INFO"] {
        let last = give(&mut client, &mut relay, command)?;
        assert!(matches!(last, AdminReply::Done(_)), "{command}");
    }
    assert_eq!(relay.carried_out, ["PING", "STATS QUEUES", "INFO"]);
    Ok(())
}

#[test]
fn changed_records_apply_to_an_open_session() -> Test {
    let key = key();
    // Fewer permissions.
    let (mut relay, mut client, token) = asked(&key)?;
    relay.operators = OperatorRegistry::from_records(vec![OperatorRecord {
        permissions: may(&[AdminPermission::Process]),
        ..operator()
    }])?;
    assert!(relay.session.reconcile_authority(&relay.operators));
    assert_eq!(
        relay.session.operator(),
        Some((OPERATOR, may(&[AdminPermission::Process])))
    );
    // The relay forgot what it had asked before the change.
    let line = client.confirm(token)?;
    let replies = exchange(&mut client, &mut relay, &line)?;
    assert!(is_unconfirmed(&replies));
    let last = give(&mut client, &mut relay, "STATS QUEUES")?;
    assert!(matches!(
        last,
        AdminReply::Refused(AdminRefusal::Privileges)
    ));

    // An operator who may not log in like this any more.
    for record in [
        OperatorRecord {
            enabled: false,
            ..operator()
        },
        OperatorRecord {
            local_uids: vec![7],
            ..operator()
        },
        OperatorRecord {
            signing_key_fingerprint: [7; 32],
            ..operator()
        },
        OperatorRecord {
            operator_id: OperatorId::from_bytes([7; 16]),
            ..operator()
        },
    ] {
        let mut relay = Relay::new(LOCAL, operator())?;
        let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
        relay.operators = OperatorRegistry::from_records(vec![record])?;
        assert!(!relay.session.reconcile_authority(&relay.operators));
        assert!(!relay.session.reconcile_authority(&relay.operators));
        let line = client.command("PING")?;
        assert_eq!(relay.close_reason(&line), Some(AdminCloseReason::Revoked));
    }

    // Before the login there is nothing to change.
    let mut relay = Relay::new(LOCAL, operator())?;
    assert!(relay.session.reconcile_authority(&relay.operators));
    log_in(&mut relay, AdminTransport::Local, &key)?;
    Ok(())
}

#[test]
fn a_relay_asks_back_only_where_it_makes_sense() -> Test {
    let key = key();
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    let line = client.command("PING")?;
    let Ok(AdminEvent::Command(harmless)) = relay.accept(&line) else {
        return Err("the relay refused a PING".into());
    };
    assert!(relay.ask_back(&harmless).is_err());

    client.receive(AdminReply::Done(String::new()).render("PING").as_bytes())?;
    let line = client.command("DIE :now")?;
    let Ok(AdminEvent::Command(dangerous)) = relay.accept(&line) else {
        return Err("the relay refused a DIE".into());
    };
    assert!(relay.ask_back(&dangerous).is_ok());
    // Not once the session is over.
    relay.accept("nonsense").err().ok_or("still open")?;
    assert!(relay.ask_back(&dangerous).is_err());
    Ok(())
}

#[test]
fn every_refusal_reaches_the_operator_as_a_value() -> Test {
    let key = key();
    let mut relay = Relay::new(LOCAL, operator())?;
    let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
    for refusal in AdminRefusal::ALL {
        client.command("BACKUP CREATE :nightly")?;
        let line = AdminReply::Refused(refusal).render("BACKUP");
        let reply = client.receive(line.as_bytes())?;
        assert!(matches!(reply, AdminReply::Refused(read) if read == refusal));
    }
    client.command("PING")?;
    Ok(())
}

#[test]
fn a_client_has_one_command_open() -> Test {
    let key = key();
    let mut relay = Relay::new(LOCAL, operator())?;
    let challenge = relay.session.challenge_line();
    let (mut client, line) =
        AdminClient::log_in(challenge.as_bytes(), RELAY, AdminTransport::Local, &key)?;
    let token = || ConfirmationToken::from_bytes([1; 16]);
    // Not before the answer to the login.
    assert_eq!(client.command("PING").err(), Some(AdminError::State));
    exchange(&mut client, &mut relay, &line)?;

    // A slip of the operator changes nothing.
    assert_eq!(client.command("PIGN").err(), Some(AdminError::Command));
    assert_eq!(client.command("KILL me").err(), Some(AdminError::Argument));
    assert_eq!(client.confirm(token()).err(), Some(AdminError::State));

    let line = client.command("MOTD")?;
    assert_eq!(client.command("PING").err(), Some(AdminError::State));
    assert_eq!(client.confirm(token()).err(), Some(AdminError::State));
    let answer = relay.answer(&line)?;
    let (last, first) = answer.split_last().ok_or("no answer")?;
    for line in first {
        client.receive(line.as_bytes())?;
        assert_eq!(client.command("PING").err(), Some(AdminError::State));
    }
    client.receive(last.as_bytes())?;
    give(&mut client, &mut relay, "PING")?;
    assert_eq!(relay.carried_out, ["MOTD", "PING"]);
    Ok(())
}

#[test]
fn a_client_trusts_no_line_after_one_that_makes_no_sense() -> Test {
    let key = key();
    let ask_back = "NOTE PING CONFIRM AQEBAQEBAQEBAQEBAQEBAQ :\r\n";
    for (what, open, line) in [
        ("an answer to nothing", None, "NOTE PING OK :\r\n"),
        (
            "an answer to another command",
            Some("PING"),
            "NOTE MOTD OK :\r\n",
        ),
        (
            "a refusal of another command",
            Some("PING"),
            "FAIL MOTD BUSY :\r\n",
        ),
        ("an unknown refusal", Some("PING"), "FAIL PING TIRED :\r\n"),
        ("an unknown line", Some("PING"), "WHAT PING OK :\r\n"),
        ("a line without an end", Some("PING"), "NOTE PING OK :"),
        ("no text", Some("PING"), ""),
    ] {
        let mut relay = Relay::new(LOCAL, operator())?;
        let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
        if let Some(command) = open {
            client.command(command)?;
        }
        assert_eq!(
            client.receive(line.as_bytes()).err(),
            Some(AdminError::Line),
            "{what}"
        );
        assert_eq!(
            client.command("PING").err(),
            Some(AdminError::State),
            "{what}"
        );
    }

    // A login cannot be confirmed, and neither can a command that already was.
    let relay = Relay::new(LOCAL, operator())?;
    let challenge = relay.session.challenge_line();
    let (mut client, _) =
        AdminClient::log_in(challenge.as_bytes(), RELAY, AdminTransport::Local, &key)?;
    let line = ask_back.replace("PING", LOGIN_VERB);
    assert_eq!(
        client.receive(line.as_bytes()).err(),
        Some(AdminError::Line)
    );
    let (_, mut client, token) = asked(&key)?;
    client.confirm(token)?;
    let line = ask_back.replace("PING", "DIE");
    assert_eq!(
        client.receive(line.as_bytes()).err(),
        Some(AdminError::Line)
    );
    Ok(())
}

#[test]
fn a_relay_may_say_goodbye_at_any_time() -> Test {
    let key = key();
    for open in [None, Some("PING")] {
        let mut relay = Relay::new(LOCAL, operator())?;
        let mut client = log_in(&mut relay, AdminTransport::Local, &key)?;
        if let Some(command) = open {
            client.command(command)?;
        }
        let reply = client.receive(render_closing("Server shutting down").as_bytes())?;
        assert!(reply.ends_answer());
        assert!(matches!(reply, AdminReply::Closing(text) if text == "Server shutting down"));
        assert_eq!(client.command("PING").err(), Some(AdminError::State));
    }
    Ok(())
}

#[test]
fn a_client_answers_only_a_challenge() {
    let key = key();
    for line in [
        "",
        "NOTE OPER CHALLENGE\r\n",
        "NOTE OPER OK :\r\n",
        "ERROR :too many connections\r\n",
        "SSH-2.0-OpenSSH_10.0\r\n",
    ] {
        let result = AdminClient::log_in(line.as_bytes(), RELAY, AdminTransport::Local, &key);
        assert_eq!(result.err(), Some(AdminError::Line), "{line}");
    }
}
