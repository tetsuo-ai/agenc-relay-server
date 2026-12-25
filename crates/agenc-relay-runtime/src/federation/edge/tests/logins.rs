//! Clients of an edge that log in and open their sessions. The coordinator judges what they send
//! and remembers who they are.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_client_wire::{MAX_LOGIN_MESSAGE_BYTES, PayloadJoiner, split_payload};
use agenc_relay_domain::federation::{SessionHideKind, generic_reason};
use agenc_relay_federation_wire::OriginRecord;
use agenc_relay_types::{LoginMechanism, LoginOutcome};

use super::*;
use crate::test_support::{AccountClient, observer};

/// As long as the messages of a password login and the answers to them.
const QUESTION: [u8; 1_648] = [1; 1_648];
const ANSWER: [u8; 560] = [2; 560];
const PASSWORD: &str = "correct horse";

/// A client of the edge, and how many of its lines the test has read.
pub(super) struct Visitor {
    pub(super) client: Client,
    read: usize,
}

impl Visitor {
    /// Connects and negotiates what a client needs that logs in.
    pub(super) async fn connect(
        inbox: mpsc::Sender<StateCoreMessage>,
        number: u64,
    ) -> TestResult<Self> {
        let client = Client::open(inbox, number).await?;
        let mut visitor = Self { client, read: 0 };
        visitor.say("CAP LS 302").await?;
        visitor.say("CAP REQ :sasl standard-replies").await?;
        visitor.hear(" ACK :sasl standard-replies").await?;
        Ok(visitor)
    }

    async fn say(&mut self, line: &str) -> TestResult {
        self.client.line(line).await
    }

    /// The next line with `text` in it. The lines before it count as read.
    pub(super) async fn hear(&mut self, text: &str) -> TestResult<String> {
        let next = || {
            let lines = self.client.sink.lines().into_iter().enumerate();
            let mut unread = lines.skip(self.read);
            unread.find(|(_, line)| line.contains(text))
        };
        let next = wait_until(next).await;
        let (index, line) = next.ok_or_else(|| self.client.never_heard(text))?;
        self.read = index + 1;
        Ok(line)
    }

    /// Starts a login and sends the first message.
    async fn log_in(&mut self, mechanism: LoginMechanism, message: &[u8]) -> TestResult {
        self.say(&format!("AUTHENTICATE {}", mechanism.name()))
            .await?;
        self.hear(" AUTHENTICATE +").await?;
        self.send(message).await
    }

    async fn send(&mut self, message: &[u8]) -> TestResult {
        for chunk in split_payload(message) {
            self.say(&format!("AUTHENTICATE {}", chunk.as_str()))
                .await?;
        }
        Ok(())
    }

    /// The next message of the account service.
    async fn receive(&mut self) -> TestResult<Vec<u8>> {
        let mut message = PayloadJoiner::new(MAX_LOGIN_MESSAGE_BYTES);
        loop {
            let line = self.hear(" AUTHENTICATE ").await?;
            let (_, chunk) = line.rsplit_once(' ').ok_or("no parameter")?;
            let joined = message.push(chunk).map_err(|_| "not a payload")?;
            if let Some(message) = joined {
                return Ok(message.to_vec());
            }
        }
    }

    /// Creates an account and logs in to it.
    pub(super) async fn create_account(
        &mut self,
        accounts: &AccountClient,
        login: &str,
    ) -> TestResult<AccountId> {
        let (asked, registration) = accounts.start_creation(login, PASSWORD, None)?;
        self.log_in(LoginMechanism::Create, &asked.message).await?;
        let challenge = asked.open(&self.receive().await?)?;
        let asked = accounts.finish_creation(registration, challenge, [7; 32])?;
        self.send(&asked.message).await?;
        let AccountAnswer::Created(account) = asked.open(&self.receive().await?)? else {
            return Err("the account was not created".into());
        };
        self.hear(" 903 ").await?;
        Ok(account)
    }

    /// Logs in with the password. The account service does what `action` says.
    pub(super) async fn log_in_to(
        &mut self,
        accounts: &AccountClient,
        login: &str,
        action: LoginAction,
    ) -> TestResult<AccountAnswer> {
        let (asked, proof) = accounts.start_login(login, PASSWORD)?;
        self.log_in(LoginMechanism::Password, &asked.message)
            .await?;
        let challenge = asked.open(&self.receive().await?)?;
        let asked = accounts.finish_login(proof, challenge, action)?;
        self.send(&asked.message).await?;
        let answer = asked.open(&self.receive().await?)?;
        self.hear(" 903 ").await?;
        Ok(answer)
    }

    /// Ends the negotiation with a nickname.
    pub(super) async fn enter(&mut self, nickname: &str) -> TestResult {
        self.say(&format!("NICK {nickname}")).await?;
        self.say("USER visitor 0 * :A Visitor").await?;
        self.say("CAP END").await
    }
}

/// What a client sent, as the coordinator gets it.
struct Question {
    header: RequestHeader,
    bytes: Vec<u8>,
    mechanism: LoginMechanism,
    first: bool,
    message: Vec<u8>,
    channel_binding: Option<[u8; 32]>,
}

impl Hub {
    /// An active link to the edge.
    pub(super) async fn ready(federation: mpsc::Sender<FederationInbound>) -> TestResult<Self> {
        let mut hub = Self::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        Ok(hub)
    }

    async fn question(&mut self) -> TestResult<Question> {
        let (header, operation, bytes) = self.next_request().await?;
        let FederatedOperation::Login {
            mechanism,
            first,
            message,
            channel_binding,
        } = operation
        else {
            return Err("expected a message of a login".into());
        };
        Ok(Question {
            header,
            bytes,
            mechanism,
            first,
            message: message.to_vec(),
            channel_binding,
        })
    }

    async fn reply(
        &mut self,
        question: &Question,
        outcome: LoginOutcome,
        answer: &[u8],
    ) -> TestResult {
        let arm = ResultArm::LoginAnswered {
            outcome,
            answer: answer.to_vec(),
        };
        self.result((&question.header, &question.bytes), &arm, Vec::new())
            .await
    }

    /// The nickname and the login of the next client that asks for a session.
    pub(super) async fn newcomer(&mut self) -> TestResult<(RequestHeader, Vec<u8>, String, bool)> {
        let (header, operation, bytes) = self.next_request().await?;
        let FederatedOperation::SessionOpen {
            nickname,
            logged_in,
            ..
        } = operation
        else {
            return Err("expected a request for a session".into());
        };
        Ok((header, bytes, nickname, logged_in))
    }

    /// Tells the edge that the session of its client has ended.
    pub(super) async fn end_session(
        &mut self,
        user: UserId,
        nickname: &str,
        kind: SessionHideKind,
    ) -> TestResult {
        let ended = ProjectedEvent::SessionHidden {
            source: source(user, nickname, 1)?,
            last_revision: Revision::new(self.state_generation)?,
            kind,
            channels: Vec::new(),
            reason: generic_reason(kind).to_owned(),
        };
        self.state_generation += 1;
        self.event(&ended).await?;
        Ok(())
    }

    async fn lose_link(&self) -> TestResult {
        self.send(LinkEvent::Closed).await
    }
}

#[tokio::test]
async fn a_login_crosses_the_link_and_the_session_belongs_to_its_account() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        // A value of the TLS session that only a device signs.
        visitor.client.sink.bind_channel([9; 32]);
        hub.ack_origin().await?;

        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        let question = hub.question().await?;
        assert_eq!(question.mechanism, LoginMechanism::Password);
        assert_eq!(
            (question.first, &question.message[..]),
            (true, &QUESTION[..])
        );
        assert!(question.channel_binding.is_none());
        hub.reply(&question, LoginOutcome::Continue, &ANSWER)
            .await?;
        assert_eq!(visitor.receive().await?, ANSWER);

        visitor.send(&[3; 1_648]).await?;
        let question = hub.question().await?;
        assert_eq!(
            (question.first, &question.message[..]),
            (false, &[3; 1_648][..])
        );
        hub.reply(&question, LoginOutcome::Accepted, &[4; 560])
            .await?;
        assert_eq!(visitor.receive().await?, [4; 560]);
        visitor.hear(" 903 ").await?;

        visitor.enter("quinn").await?;
        let (header, bytes, nickname, logged_in) = hub.newcomer().await?;
        assert_eq!((nickname.as_str(), logged_in), ("quinn", true));
        let account = agenc_relay_testkit::account_id(7);
        let (session, user) = hub
            .open_session((&header, &bytes), "quinn", Some(account))
            .await?;
        visitor.hear(" 001 quinn ").await?;
        visitor.hear(" 900 quinn ").await?;

        // From now on the connection counts as one of the account.
        let (_, object) = hub
            .expect_frame(|frame, object| {
                matches!(frame, FederationFrame::OriginUpdate { .. }) && object.is_some()
            })
            .await?;
        let object = object.ok_or("origin")?;
        let mut budget = DecodeBudget::new(8_192, 64);
        let origin =
            SchemaObject::decode_exact("FederationOrigin", object.as_slice(), &mut budget)?;
        let origin = OriginRecord::from_object(&origin)?;
        assert_eq!(
            origin
                .session
                .map(|entry| (entry.session_id, entry.user_id)),
            Some((session, user))
        );
        assert_eq!(
            origin
                .account
                .map(|entry| (entry.account_id, entry.account_session_generation)),
            Some((account, 1))
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_device_signs_for_its_connection_to_the_edge() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        // Without TLS there is nothing to sign.
        visitor.log_in(LoginMechanism::Device, &[5; 66]).await?;
        visitor.hear(" FAIL AUTHENTICATE UNAVAILABLE ").await?;
        visitor.hear(" 904 ").await?;

        visitor.client.sink.bind_channel([9; 32]);
        visitor.log_in(LoginMechanism::Device, &[5; 66]).await?;
        let question = hub.question().await?;
        assert_eq!(question.mechanism, LoginMechanism::Device);
        assert_eq!(question.channel_binding, Some([9; 32]));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_that_is_refused_can_try_again_and_enter_as_a_guest() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        for _ in 0..2 {
            visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
            let question = hub.question().await?;
            assert!(question.first);
            hub.reply(&question, LoginOutcome::Refused, &ANSWER).await?;
            assert_eq!(visitor.receive().await?, ANSWER);
            visitor.hear(" 904 ").await?;
        }
        visitor.enter("quinn").await?;
        let (header, bytes, nickname, logged_in) = hub.newcomer().await?;
        assert_eq!((nickname.as_str(), logged_in), ("quinn", false));
        hub.open_session((&header, &bytes), "quinn", None).await?;
        visitor.hear(" 001 quinn ").await?;
        visitor.hear(" 422 quinn ").await?;
        assert!(lines(&visitor, " 900 ").is_empty());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_that_logs_in_is_answered_when_the_link_ends() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        let lost = hub.question().await?;
        hub.lose_link().await?;
        visitor.hear(" FAIL AUTHENTICATE UNAVAILABLE ").await?;
        visitor.hear(" 904 ").await?;
        // Without the coordinator nobody can log in.
        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        visitor.hear(" FAIL AUTHENTICATE UNAVAILABLE ").await?;
        visitor.hear(" 904 ").await?;

        // The coordinator counts the requests of a connection, so the lost one is sent again.
        // Its answer is for a login that is over.
        hub.establish().await?;
        hub.synchronize().await?;
        hub.ack_origin().await?;
        let again = hub.question().await?;
        assert_eq!(again.bytes, lost.bytes);
        hub.reply(&again, LoginOutcome::Continue, &ANSWER).await?;

        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        let question = hub.question().await?;
        assert_eq!(
            question.header.replay_key.operation_sequence,
            lost.header.replay_key.operation_sequence + 1
        );
        hub.reply(&question, LoginOutcome::Continue, &[6; 560])
            .await?;
        assert_eq!(visitor.receive().await?, [6; 560]);
        Ok(())
    })
    .await
}

/// What the coordinator refuses is in its own log.
#[tokio::test]
async fn an_edge_logs_the_logins_that_fail_without_a_link() -> TestResult {
    let mut fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator_identity())?;
    let (observer, observed) = observer();
    fixture.state_mut()?.install_observer(observer);
    let (node, run) = start_node(&mut fixture)?;
    let logins = async move {
        let mut hub = Hub::ready(node.federation).await?;
        let mut visitor = Visitor::connect(node.relay.inbox, 1).await?;
        hub.ack_origin().await?;
        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        let Question { header, bytes, .. } = hub.question().await?;
        let busy = ResultArm::Failed(agenc_relay_types::PublicErrorCode::SERVERBUSY);
        hub.result((&header, &bytes), &busy, Vec::new()).await?;
        visitor.hear(" 904 ").await?;

        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        hub.question().await?;
        hub.lose_link().await?;
        visitor.hear(" 904 ").await?;
        visitor.log_in(LoginMechanism::Password, &QUESTION).await?;
        visitor.hear(" 904 ").await?;
        let stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
        assert!(stopped.is_ok());
        TestResult::Ok(())
    };
    let (_exit, outcome) = tokio::join!(run, logins);
    outcome?;
    drop(fixture);
    let reasons = observed.logged("account_request_refused", "reason").await;
    assert_eq!(reasons, ["unavailable"; 2]);
    Ok(())
}

#[tokio::test]
async fn a_client_whose_nickname_is_taken_can_choose_another_one() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        visitor.enter("taken").await?;
        let (header, bytes, nickname, _) = hub.newcomer().await?;
        assert_eq!(nickname, "taken");
        let refused = ResultArm::Failed(agenc_relay_types::PublicErrorCode::BADSTATE);
        hub.result((&header, &bytes), &refused, Vec::new()).await?;
        visitor.hear(" 433 * taken ").await?;
        visitor.say("NICK quinn").await?;
        let (header, bytes, nickname, _) = hub.newcomer().await?;
        assert_eq!(nickname, "quinn");
        hub.open_session((&header, &bytes), "quinn", None).await?;
        visitor.hear(" 001 quinn ").await?;
        assert_eq!(visitor.client.sink.closed(), None);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_that_the_coordinator_refuses_is_sent_away() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::ready(federation).await?;
        let mut visitor = Visitor::connect(inbox, 1).await?;
        hub.ack_origin().await?;
        visitor.enter("quinn").await?;
        let (header, bytes, _, _) = hub.newcomer().await?;
        let refused = ResultArm::Failed(agenc_relay_types::PublicErrorCode::NOTALLOWED);
        hub.result((&header, &bytes), &refused, Vec::new()).await?;
        visitor.hear("ERROR :Registration rejected").await?;
        assert!(visitor.client.sink.closed().is_some());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_hears_why_the_coordinator_ended_its_session() -> TestResult {
    let endings = [
        (
            SessionHideKind::SessionReplaced,
            " NOTE * SESSION_REPLACED :connection replaced",
            CloseReason::SessionEnded,
        ),
        (
            SessionHideKind::AccountDeleted,
            "ERROR :account deleted",
            CloseReason::SessionEnded,
        ),
        (
            SessionHideKind::OperatorRemoved,
            "ERROR :removed by operator",
            CloseReason::EndedByOperator,
        ),
        (
            SessionHideKind::SecurityFenced,
            "ERROR :connection closed",
            CloseReason::SessionEnded,
        ),
    ];
    for (kind, farewell, logged) in endings {
        run_edge(|federation, inbox| async move {
            let mut hub = Hub::ready(federation).await?;
            let mut visitor = Visitor::connect(inbox, 1).await?;
            hub.ack_origin().await?;
            visitor.enter("quinn").await?;
            let (header, bytes, _, _) = hub.newcomer().await?;
            let (_, user) = hub.open_session((&header, &bytes), "quinn", None).await?;
            visitor.hear(" 001 quinn ").await?;
            hub.end_session(user, "quinn", kind).await?;
            visitor.hear(farewell).await?;
            assert_eq!(visitor.client.sink.closed(), Some(logged), "{kind:?}");
            Ok(())
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_account_is_created_and_used_through_an_edge() -> TestResult {
    run_bridge(|_hub_inbox, inbox| async move {
        let accounts = AccountClient::new(NETWORK)?;
        // The link comes up together with the first client.
        let first = register_when_available(&inbox, 1, "first", None).await?;
        drop(first);

        let mut visitor = Visitor::connect(inbox.clone(), 2).await?;
        let account = visitor.create_account(&accounts, "rosa").await?;
        visitor.enter("rosa").await?;
        visitor.hear(" 001 rosa ").await?;
        visitor.hear(" 900 rosa ").await?;

        let mut again = Visitor::connect(inbox, 3).await?;
        let action = LoginAction::OpenSession;
        let answer = again.log_in_to(&accounts, "rosa", action).await?;
        assert!(matches!(
            answer,
            AccountAnswer::LoggedIn { account: logged_in, root: [7, ..], .. } if logged_in == account
        ));
        // The nickname belongs to the first session of the account.
        again.enter("rosa").await?;
        again.hear(" 433 * rosa ").await?;
        again.say("NICK rosa-too").await?;
        again.hear(" 001 rosa-too ").await?;
        again.hear(" 900 rosa-too ").await?;
        Ok(())
    })
    .await
}

fn lines(visitor: &Visitor, text: &str) -> Vec<String> {
    let mut lines = visitor.client.sink.lines();
    lines.retain(|line| line.contains(text));
    lines
}
