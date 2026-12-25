//! A session with the relay's half of the protocol at the other end.

use agenc_relay_admin::{
    AdminCommand, AdminEvent, AdminPeer, AdminRefusal, AdminSession, AdminSessionId, LOGIN_VERB,
    OperatorRecord, OperatorRegistry,
};
use agenc_relay_types::{AdminPermissionSet, MonotonicTick, NetworkId, OperatorId, ServerId};
use tokio::io::{DuplexStream, duplex};

use super::*;

const USER: u32 = 1_000;

fn relay() -> RelayIdentity {
    RelayIdentity {
        network_id: NetworkId::from_bytes([1; 32]),
        server_id: ServerId::from_bytes([2; 16]),
    }
}

/// The operator with this key may look at the relay and stop it as [`USER`].
fn operators(key: &SigningKey) -> OperatorRegistry {
    let record = OperatorRecord {
        operator_id: OperatorId::from_bytes([3; 16]),
        signing_key_fingerprint: key.public_key().fingerprint(),
        tls_spki_sha256: None,
        local_uids: vec![USER],
        local_gids: Vec::new(),
        permissions: AdminPermissionSet::from_names(["observe", "process"]).unwrap(),
        enabled: true,
    };
    OperatorRegistry::from_records(vec![record]).unwrap()
}

/// Serves one connection. `answer` says how a command ends, and gets every one that is carried
/// out. The relay hangs up when it has nothing to say.
async fn serve(
    stream: DuplexStream,
    registry: OperatorRegistry,
    mut answer: impl FnMut(&AdminCommand) -> Vec<AdminReply>,
) {
    let mut stream = BufReader::new(stream);
    let peer = AdminPeer::Local { uid: USER, gid: 1 };
    let mut session = AdminSession::new(relay(), AdminSessionId::from_bytes([4; 32]), peer);
    let mut answers = session.challenge_line();
    let now = MonotonicTick::from_ticks(5);
    loop {
        stream.write_all(answers.as_bytes()).await.unwrap();
        let mut line = Vec::new();
        if stream.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
            return;
        }
        answers = match session.accept_line(&line, now, &registry) {
            Err(reason) => {
                let _ = stream.write_all(reason.last_line().as_bytes()).await;
                return;
            }
            Ok(AdminEvent::LoggedIn { .. }) => {
                AdminReply::Done("Welcome".to_owned()).render(LOGIN_VERB)
            }
            Ok(AdminEvent::Refused { verb, refusal }) => AdminReply::Refused(refusal).render(verb),
            Ok(AdminEvent::Command(event)) if event.needs_confirmation => {
                let token = ConfirmationToken::from_bytes([6; 16]);
                session.issue_confirmation(token, now, &event).unwrap()
            }
            Ok(AdminEvent::Command(event)) => {
                let replies = answer(&event.command);
                if replies.is_empty() {
                    return;
                }
                replies
                    .iter()
                    .map(|reply| reply.render(event.command.verb()))
                    .collect()
            }
        };
    }
}

#[derive(Default)]
struct Script {
    /// Agree to dangerous commands.
    agrees: bool,
    asked: Vec<String>,
    shown: Vec<String>,
}

impl Console for Script {
    fn show(&mut self, reply: &AdminReply) -> Result<(), Failure> {
        self.shown.push(match reply {
            AdminReply::Text(text) | AdminReply::Done(text) => text.clone(),
            AdminReply::Value { name, value } => format!("{name}={value}"),
            _ => "something else".to_owned(),
        });
        Ok(())
    }

    fn confirm(&mut self, command: &str) -> Result<(), Failure> {
        self.asked.push(command.to_owned());
        if self.agrees {
            Ok(())
        } else {
            Err(Failure::new("not agreed"))
        }
    }
}

/// Gives one command to a relay that ends every one with `answer`. Returns the result, and the
/// commands that the relay carried out.
async fn give(
    command: &str,
    console: &mut Script,
    answer: fn(&AdminCommand) -> Vec<AdminReply>,
) -> (Result<(), Failure>, Vec<String>) {
    let key = SigningKey::from_seed(&[7; 64]);
    let (near, far) = duplex(1 << 16);
    let mut carried_out = Vec::new();
    let served = serve(far, operators(&key), |command| {
        carried_out.push(command.to_text());
        answer(command)
    });
    let given = async {
        let mut session = Session::log_in(near, relay(), AdminTransport::Local, &key).await?;
        let result = session.run(command, console).await;
        session.close().await;
        result
    };
    let ((), result) = tokio::join!(served, given);
    (result, carried_out)
}

/// Why the command failed, and the exit code.
fn failure(result: Result<(), Failure>) -> (String, u8) {
    let failure = result.unwrap_err();
    (failure.message, failure.code)
}

fn done(_: &AdminCommand) -> Vec<AdminReply> {
    vec![AdminReply::Done("It is done".to_owned())]
}

#[tokio::test]
async fn an_answer_is_shown_without_its_end() {
    let figures = |_: &AdminCommand| {
        let figure = |name: &str, value| AdminReply::Value {
            name: name.to_owned(),
            value,
        };
        let end = AdminReply::Done("INFO".to_owned());
        vec![figure("ready", 1), figure("live", 0), end]
    };
    let mut console = Script::default();
    let (result, carried_out) = give("info", &mut console, figures).await;
    result.unwrap();
    assert_eq!(carried_out, ["INFO"]);
    assert_eq!(console.shown, ["ready=1", "live=0"]);
    assert_eq!(console.asked, Vec::<String>::new());

    let mut console = Script::default();
    let (result, _) = give("PING", &mut console, done).await;
    result.unwrap();
    assert_eq!(console.shown, ["It is done"]);
}

#[tokio::test]
async fn a_dangerous_command_runs_only_with_consent() {
    for agrees in [false, true] {
        let mut console = Script {
            agrees,
            ..Script::default()
        };
        let (result, carried_out) = give("DIE for good", &mut console, done).await;
        assert_eq!(console.asked, ["DIE for good"]);
        if agrees {
            result.unwrap();
            assert_eq!(carried_out, ["DIE :for good"]);
        } else {
            assert_eq!(failure(result), ("not agreed".to_owned(), 1));
            assert_eq!(carried_out, Vec::<String>::new());
        }
    }
}

#[tokio::test]
async fn a_refusal_is_a_failure() {
    let mut console = Script::default();
    let (result, _) = give("PING", &mut console, |_| {
        vec![AdminReply::Refused(AdminRefusal::Busy)]
    })
    .await;
    let (message, code) = failure(result);
    assert!(message.starts_with("the relay did not do it"), "{message}");
    assert!(message.ends_with("(BUSY)"), "{message}");
    assert_eq!(code, 1);
    assert_eq!(console.shown, Vec::<String>::new());
}

#[tokio::test]
async fn a_lost_connection_leaves_the_result_of_a_command_open() {
    let hangs_up = |_: &AdminCommand| Vec::new();
    let stops = |_: &AdminCommand| vec![AdminReply::Closing("The relay stops".to_owned())];
    for (answer, reason) in [
        (hangs_up as fn(&_) -> _, "the relay closed it"),
        (stops, "The relay stops"),
    ] {
        let (result, carried_out) = give("PING", &mut Script::default(), answer).await;
        let (message, code) = failure(result);
        assert_eq!(carried_out, ["PING"]);
        assert!(message.contains(reason), "{message}");
        assert!(message.contains("may have carried out"), "{message}");
        assert_eq!(code, 3);
    }
}

#[tokio::test]
async fn a_failed_login_names_what_the_relay_has_to_know() {
    let key = SigningKey::from_seed(&[7; 64]);
    let stranger = SigningKey::from_seed(&[8; 64]);
    let other_relay = RelayIdentity {
        server_id: ServerId::from_bytes([9; 16]),
        ..relay()
    };
    for (key_of_operator, relay_of_operator) in [(&stranger, relay()), (&key, other_relay)] {
        let (near, far) = duplex(1 << 16);
        let login = Session::log_in(
            near,
            relay_of_operator,
            AdminTransport::Local,
            key_of_operator,
        );
        let ((), result) = tokio::join!(serve(far, operators(&key), done), login);
        let message = result.err().map(|failure| failure.message);
        let message = message.unwrap_or_default();
        for expected in ["refused the login", "[[moderation.operator]]", "server ID"] {
            assert!(message.contains(expected), "{message}");
        }
    }
    // A listener that does not know the user hangs up without a word.
    let (near, far) = duplex(1 << 16);
    drop(far);
    let result = Session::log_in(near, relay(), AdminTransport::Local, &key).await;
    let (message, code) = failure(result.map(|_| ()));
    assert!(message.contains("allowed_uids"), "{message}");
    assert!(!message.contains("may have carried out"), "{message}");
    assert_eq!(code, 1);
}
