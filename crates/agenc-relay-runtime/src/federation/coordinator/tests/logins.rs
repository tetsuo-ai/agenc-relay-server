//! Logins of the clients of edges: each message is a request like any other, and the coordinator
//! remembers who logged in over which connection.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_types::{AccountId, LoginOutcome};

use super::declared_together::send_declaration;
use super::join_results::asked_again;
use super::*;
use crate::accounts::{AcceptedLogin, LoginReply};
use crate::federation::codec::results::SessionRegistered;

const PASSWORD: &str = "correct horse battery";
const ROOT: [u8; 32] = [77; 32];

/// A connection of an edge whose client has no session yet.
struct Visitor {
    edge: Edge,
    origin: Origin,
    client: AccountClient,
}

impl Visitor {
    async fn on(inbox: &mpsc::Sender<FederationInbound>, seed: u8) -> TestResult<Self> {
        let mut edge = Edge::new(inbox.clone(), seed);
        let mut origin = Origin::new(seed + 20);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        Ok(Self {
            edge,
            origin,
            client: AccountClient::new(NETWORK)?,
        })
    }

    /// Goes on with another connection of the same edge.
    async fn reconnect(&mut self, seed: u8) -> TestResult {
        self.origin = Origin::new(seed);
        declare(&mut self.edge, &mut self.origin, false).await?;
        Ok(())
    }

    async fn ask(&mut self, operation: &FederatedOperation) -> TestResult<ResultArm> {
        request(&mut self.edge, &mut self.origin, operation).await?;
        self.origin.sequence += 1;
        Ok(answer(&mut self.edge, &mut Vec::new()).await?.arm)
    }

    /// Sends one message of a login and returns the answer to it.
    async fn say(
        &mut self,
        mechanism: LoginMechanism,
        first: bool,
        message: Vec<u8>,
    ) -> TestResult<(LoginOutcome, Vec<u8>)> {
        answered(self.ask(&login(mechanism, first, message)).await?)
    }

    /// Sends a message again after its answer, as an edge does that has not got it.
    async fn say_twice(
        &mut self,
        mechanism: LoginMechanism,
        first: bool,
        message: Vec<u8>,
    ) -> TestResult<(LoginOutcome, Vec<u8>)> {
        let operation = login(mechanism, first, message);
        let bytes = request(&mut self.edge, &mut self.origin, &operation).await?;
        let once = answer(&mut self.edge, &mut Vec::new()).await?;
        let again = asked_again(&mut self.edge, &bytes).await?;
        assert_eq!(again.bytes, once.bytes);
        self.origin.sequence += 1;
        answered(again.arm)
    }

    async fn create_account(&mut self, name: &str) -> TestResult<AccountId> {
        let (asked, registration) = self.client.start_creation(name, PASSWORD, None)?;
        let message = asked.message.clone();
        let (outcome, challenge) = self.say(LoginMechanism::Create, true, message).await?;
        assert_eq!(outcome, LoginOutcome::Continue);
        let asked = self
            .client
            .finish_creation(registration, asked.open(&challenge)?, ROOT)?;
        let message = asked.message.clone();
        let (outcome, created) = self.say(LoginMechanism::Create, false, message).await?;
        assert_eq!(outcome, LoginOutcome::Accepted);
        match asked.open(&created)? {
            AccountAnswer::Created(account) => Ok(account),
            _ => Err("the account was not created".into()),
        }
    }

    /// Logs in with the right password or without it.
    async fn log_in(
        &mut self,
        name: &str,
        knows_password: bool,
    ) -> TestResult<(LoginOutcome, AccountAnswer)> {
        let (asked, proof) = self.client.start_login(name, PASSWORD)?;
        let message = asked.message.clone();
        let (outcome, challenge) = self.say(LoginMechanism::Password, true, message).await?;
        assert_eq!(outcome, LoginOutcome::Continue);
        let challenge = asked.open(&challenge)?;
        let action = LoginAction::OpenSession;
        let asked = if knows_password {
            self.client.finish_login(proof, challenge, action)?
        } else {
            self.client.guess(challenge, action)?
        };
        let message = asked.message.clone();
        let (outcome, answer) = self.say(LoginMechanism::Password, false, message).await?;
        Ok((outcome, asked.open(&answer)?))
    }

    async fn change_password(&mut self, name: &str) -> TestResult {
        let client = &self.client;
        let (asked, proof, registration) =
            client.start_password_change(name, PASSWORD, "purple monkey dishwasher")?;
        let message = asked.message.clone();
        let (_, challenge) = self.say(LoginMechanism::Password, true, message).await?;
        let challenge = asked.open(&challenge)?;
        let client = &self.client;
        let asked = client.finish_password_change(proof, registration, challenge)?;
        let message = asked.message.clone();
        let (outcome, _) = self.say(LoginMechanism::Password, false, message).await?;
        assert_eq!(outcome, LoginOutcome::Accepted);
        Ok(())
    }

    /// Asks for a session, as the user of the account or as a guest.
    async fn enter(&mut self, nickname: &str, logged_in: bool) -> TestResult<ResultArm> {
        self.ask(&FederatedOperation::SessionOpen {
            logged_in,
            nickname: nickname.to_owned(),
            realname: "Real Name".to_owned(),
        })
        .await
    }
}

/// The answer to one message of a login.
fn answered(arm: ResultArm) -> TestResult<(LoginOutcome, Vec<u8>)> {
    match arm {
        ResultArm::LoginAnswered { outcome, answer } => Ok((outcome, answer)),
        ResultArm::Failed(code) => Err(format!("not answered: {code:?}").into()),
        _ => Err("not the answer to a login".into()),
    }
}

/// The account of a session that was opened.
fn account_of(arm: ResultArm) -> TestResult<Option<AccountId>> {
    match arm {
        ResultArm::SessionRegistered(SessionRegistered { account, .. }) => {
            Ok(account.map(|(account, _)| account))
        }
        ResultArm::Failed(code) => Err(format!("no session: {code:?}").into()),
        _ => Err("not the answer to a session".into()),
    }
}

fn is_refused(arm: &ResultArm, reason: PublicErrorCode) -> bool {
    matches!(arm, ResultArm::Failed(code) if *code == reason)
}

fn edge_named(seed: u8) -> [PeerIdentity; 1] {
    [peer_identity(
        ServerId::from_bytes([seed; 16]),
        "edge.example",
    )]
}

#[tokio::test]
async fn a_client_of_an_edge_creates_an_account_and_logs_in_to_it() -> TestResult {
    run_coordinator(&edge_named(44), |inbox| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        let account = visitor.create_account("rosa").await?;
        assert_eq!(
            account_of(visitor.enter("rosa", true).await?)?,
            Some(account)
        );

        visitor.reconnect(91).await?;
        let (outcome, answer) = visitor.log_in("rosa", true).await?;
        assert_eq!(outcome, LoginOutcome::Accepted);
        let AccountAnswer::LoggedIn {
            account: logged_in,
            root,
            roster_number,
        } = answer
        else {
            return Err("not logged in".into());
        };
        assert_eq!((logged_in, root, roster_number), (account, ROOT, 0));
        let entered = visitor.enter("rosa-too", true).await?;
        assert_eq!(account_of(entered)?, Some(account));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_whose_password_is_wrong_can_still_enter_as_a_guest() -> TestResult {
    run_coordinator(&edge_named(44), |inbox| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        visitor.create_account("rosa").await?;
        visitor.reconnect(91).await?;
        // Nobody can find out this way which logins there are.
        for name in ["rosa", "nobody"] {
            let (outcome, answer) = visitor.log_in(name, false).await?;
            assert_eq!(outcome, LoginOutcome::Refused, "{name}");
            assert!(matches!(answer, AccountAnswer::LoginRefused), "{name}");
        }
        let refused = visitor.enter("rosa", true).await?;
        assert!(is_refused(&refused, PublicErrorCode::NOTALLOWED));
        assert_eq!(account_of(visitor.enter("rosa", false).await?)?, None);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_last_login_of_a_connection_counts() -> TestResult {
    run_coordinator(&edge_named(44), |inbox| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        visitor.create_account("rosa").await?;
        let second = visitor.create_account("uwe").await?;
        assert_eq!(account_of(visitor.enter("uwe", true).await?)?, Some(second));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_login_does_not_count_any_more_after_a_new_password() -> TestResult {
    run_coordinator(&edge_named(44), |inbox| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        visitor.create_account("rosa").await?;
        let logged_in_before = std::mem::replace(&mut visitor.origin, Origin::new(91));
        declare(&mut visitor.edge, &mut visitor.origin, false).await?;
        visitor.change_password("rosa").await?;
        visitor.origin = logged_in_before;
        let refused = visitor.enter("rosa", true).await?;
        assert!(is_refused(&refused, PublicErrorCode::NOTALLOWED));
        assert_eq!(account_of(visitor.enter("rosa", false).await?)?, None);
        Ok(())
    })
    .await
}

/// What the edge says of the account of a session, instead of the truth.
type Said = fn(Option<OriginAccount>) -> Option<OriginAccount>;

#[tokio::test]
async fn a_declaration_names_the_account_of_its_session() -> TestResult {
    let nobody: Said = |_| None;
    let somebody: Said = |_| {
        Some(OriginAccount {
            account_id: agenc_relay_testkit::account_id(9),
            account_session_generation: 1,
        })
    };
    let another_generation: Said = |account| {
        account.map(|account| OriginAccount {
            account_session_generation: account.account_session_generation + 1,
            ..account
        })
    };
    let cases = [
        ("right", true, None),
        ("nobody", true, Some(nobody)),
        ("somebody else", true, Some(somebody)),
        ("another generation", true, Some(another_generation)),
        ("a guest", false, None),
        ("a guest with an account", false, Some(somebody)),
    ];
    for (case, logged_in, said) in cases {
        run_coordinator(&edge_named(44), |inbox| async move {
            let mut visitor = Visitor::on(&inbox, 44).await?;
            visitor.create_account("rosa").await?;
            let entered = visitor.enter("rosa", logged_in).await?;
            let ResultArm::SessionRegistered(session) = entered else {
                return Err("no session".into());
            };
            assert_eq!(session.account.is_some(), logged_in);
            let account = session
                .account
                .map(|(account_id, generation)| OriginAccount {
                    account_id,
                    account_session_generation: generation,
                });
            let Visitor { edge, origin, .. } = &mut visitor;
            origin.session = Some((session.session_id, session.user_id));
            origin.account = said.map_or(account, |said| said(account));
            origin.advance_generation();
            if said.is_none() {
                declare(edge, origin, true).await?;
                return Ok(());
            }
            send_declaration(edge, origin).await?;
            edge.expect_closed().await?;
            let reason = LinkCloseReason::Violation(Violation::Origin);
            assert_eq!(edge.queue.ended().await, reason);
            Ok(())
        })
        .await
        .map_err(|error| format!("{case}: {error}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn a_connection_has_one_session_and_logs_in_before_it() -> TestResult {
    // The edge names the session of the connection in its next declaration.
    for declared in [false, true] {
        for logs_in in [false, true] {
            run_coordinator(&edge_named(44), |inbox| async move {
                let mut visitor = Visitor::on(&inbox, 44).await?;
                let first = visitor.enter("rosa", false).await?;
                let ResultArm::SessionRegistered(session) = first else {
                    return Err("no session".into());
                };
                if declared {
                    visitor.origin.session = Some((session.session_id, session.user_id));
                    visitor.origin.advance_generation();
                    declare(&mut visitor.edge, &mut visitor.origin, true).await?;
                }
                let again = if logs_in {
                    login_of_nobody()?
                } else {
                    FederatedOperation::SessionOpen {
                        logged_in: false,
                        nickname: "rosa-too".to_owned(),
                        realname: "Real Name".to_owned(),
                    }
                };
                request(&mut visitor.edge, &mut visitor.origin, &again).await?;
                visitor.edge.expect_closed().await
            })
            .await
            .map_err(|error| format!("{declared} {logs_in}: {error}"))?;
        }
    }
    Ok(())
}

/// The edge has the connection, and tells the client why it closes it. Others only read that the
/// client is gone, as on every relay.
#[tokio::test]
async fn an_operator_ends_a_session_on_an_edge() -> TestResult {
    run_coordinator_with_admin(&edge_named(44), |inbox, operator| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        let ResultArm::SessionRegistered(session) = visitor.enter("rosa", false).await? else {
            return Err("no session".into());
        };
        assert_eq!(operator.kill(session.user_id).await, Ok(()));
        let (user, kind, told) = loop {
            let (_, event) = next_event(&mut visitor.edge).await?;
            if let ProjectedEvent::SessionHidden {
                source,
                kind,
                reason,
                ..
            } = event
            {
                break (source.user_id, kind, reason);
            }
        };
        assert_eq!(user, session.user_id);
        assert_eq!(kind, SessionHideKind::OperatorRemoved);
        assert_eq!(told, "connection closed");
        let again = operator.kill(session.user_id).await;
        assert_eq!(again, Err(AdminCoreFailure::InvalidTarget));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_answer_that_got_lost_is_sent_again_and_the_login_goes_on() -> TestResult {
    run_coordinator(&edge_named(44), |inbox| async move {
        let mut visitor = Visitor::on(&inbox, 44).await?;
        let (asked, registration) = visitor.client.start_creation("rosa", PASSWORD, None)?;
        let message = asked.message.clone();
        let (_, challenge) = visitor
            .say_twice(LoginMechanism::Create, true, message)
            .await?;
        let asked = visitor
            .client
            .finish_creation(registration, asked.open(&challenge)?, ROOT)?;
        let message = asked.message.clone();
        let (outcome, created) = visitor
            .say_twice(LoginMechanism::Create, false, message)
            .await?;
        assert_eq!(outcome, LoginOutcome::Accepted);
        let AccountAnswer::Created(account) = asked.open(&created)? else {
            return Err("the account was not created".into());
        };
        assert_eq!(
            account_of(visitor.enter("rosa", true).await?)?,
            Some(account)
        );
        Ok(())
    })
    .await
}

/// A coordinator with one connection of an edge, whose client sends the first message of a login.
struct Asked {
    fixture: StateCoreFixture,
    coordinator: FederationCoordinator,
    edge: Edge,
    origin: Origin,
    key: OriginKey,
    question: OperationKey,
}

impl Asked {
    fn new() -> TestResult<Self> {
        let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
        let mut coordinator = standalone_coordinator_pair(
            ServerId::from_bytes([50; 16]),
            ServerId::from_bytes([60; 16]),
        );
        let (inbox, _receiver) = mpsc::channel(1);
        let edge = Edge::new(inbox, 50);
        let origin = Origin::new(72);
        let context = fixture.context_mut()?;
        let key = declared(&mut coordinator, context, &edge, &origin)?;
        let question = OperationKey {
            origin: key,
            generation: 0,
            sequence: 0,
        };
        let mut asked = Self {
            fixture,
            coordinator,
            edge,
            origin,
            key,
            question,
        };
        asked.ask(73, &login_of_nobody()?)?;
        assert_eq!(asked.questions(), [question]);
        Ok(asked)
    }

    /// Sends a request of the client.
    fn ask(&mut self, seed: u8, operation: &FederatedOperation) -> TestResult {
        let (descriptor, bytes) = encoded_operation(&self.edge, &self.origin, seed, operation)?;
        let context = self.fixture.context_mut()?;
        inbound_object(
            &mut self.coordinator,
            context,
            &mut self.edge,
            &bytes,
            |fragment| FederationFrame::Request {
                descriptor,
                fragment,
            },
        )
    }

    /// The messages that wait for the account service.
    fn questions(&mut self) -> Vec<OperationKey> {
        let questions = self.coordinator.take_questions();
        questions.into_iter().map(|(key, _)| key).collect()
    }

    fn reply(&mut self, reply: LoginReply) -> TestResult {
        let context = self.fixture.context_mut()?;
        self.coordinator
            .login_answered(context, self.question, reply);
        Ok(())
    }

    async fn commit(&mut self) -> TestResult {
        self.fixture.commit_staged_batch().await?;
        self.coordinator.batch_applied(self.fixture.context_mut()?);
        Ok(())
    }

    /// Deletes the connection behind the message of the login.
    fn delete(&mut self) -> TestResult {
        let deletion = FederationInbound {
            link: self.edge.link,
            peer: self.edge.server_id,
            event: LinkEvent::Frame(FederationFrame::OriginDel {
                coordinator_server_id: COORDINATOR,
                server_incarnation: self.edge.incarnation,
                origin_id: self.origin.id,
                generation: 0,
                next_operation_sequence: 1,
            }),
            charge: None,
        };
        let context = self.fixture.context_mut()?;
        self.coordinator.inbound(context, deletion);
        Ok(())
    }

    fn next_sequence(&self) -> TestResult<u64> {
        let origin = self.coordinator.origins.origin(&self.key).ok_or("origin")?;
        Ok(origin.next_sequence)
    }

    fn accept(&mut self, account: u8) -> TestResult<AcceptedLogin> {
        let login = AcceptedLogin {
            account_id: agenc_relay_testkit::account_id(account),
            device: None,
            generation: agenc_relay_types::Generation::new(1),
        };
        self.reply(LoginReply::Accepted(login, vec![1, 2, 3]))?;
        Ok(login)
    }
}

#[tokio::test]
async fn an_answer_is_stored_before_the_edge_gets_it() -> TestResult {
    let mut asked = Asked::new()?;
    asked.reply(LoginReply::Continue(vec![1, 2, 3]))?;
    assert!(asked.fixture.context_mut()?.is_storing());
    assert_eq!(asked.next_sequence()?, 0);
    let silent = std::time::Duration::from_millis(50);
    assert!(
        tokio::time::timeout(silent, asked.edge.next_wire_frame())
            .await
            .is_err()
    );
    asked.commit().await?;
    assert_eq!(asked.next_sequence()?, 1);
    assert!(asked.coordinator.retained.contains_key(&asked.question));
    let result = answer(&mut asked.edge, &mut Vec::new()).await?;
    let (outcome, message) = answered(result.arm)?;
    assert_eq!((outcome, message), (LoginOutcome::Continue, vec![1, 2, 3]));
    Ok(())
}

#[tokio::test]
async fn an_account_service_that_cannot_answer_fails_the_request() -> TestResult {
    let mut asked = Asked::new()?;
    asked.reply(LoginReply::Unavailable)?;
    asked.commit().await?;
    let answered = answer(&mut asked.edge, &mut Vec::new()).await?;
    assert!(is_refused(&answered.arm, PublicErrorCode::SERVERBUSY));
    // The client may try again on the same connection.
    asked.origin.sequence = 1;
    asked.ask(74, &login_of_nobody()?)?;
    assert_eq!(asked.questions().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_waiting_login_holds_up_neither_another_edge_nor_a_stop() -> TestResult {
    let mut asked = Asked::new()?;
    // What the same edge asks meanwhile has to wait.
    enqueue(
        &mut asked.coordinator,
        &mut asked.edge,
        &Origin::new(75),
        74,
    )?;
    assert!(asked.coordinator.is_settled());
    let (inbox, _receiver) = mpsc::channel(1);
    let mut other = Edge::new(inbox, 60);
    let origin = Origin::new(76);
    let context = asked.fixture.context_mut()?;
    declared(&mut asked.coordinator, context, &other, &origin)?;
    let (descriptor, bytes) = encoded_request(&other, &origin, 77)?;
    inbound_object(
        &mut asked.coordinator,
        context,
        &mut other,
        &bytes,
        |fragment| FederationFrame::Request {
            descriptor,
            fragment,
        },
    )?;
    assert!(matches!(
        asked.coordinator.pending,
        Some(PendingCommit::Request { peer, .. }) if peer == other.server_id
    ));
    // The answer comes while the other edge's batch is under way, and waits for its turn.
    asked.reply(LoginReply::Continue(Vec::new()))?;
    assert_eq!(asked.next_sequence()?, 0);
    asked.commit().await?;
    asked.commit().await?;
    assert_eq!(asked.next_sequence()?, 1);
    Ok(())
}

#[tokio::test]
async fn an_answer_for_a_lost_link_is_void_and_the_edge_asks_again() -> TestResult {
    let mut asked = Asked::new()?;
    let context = asked.fixture.context_mut()?;
    let lost = closed(asked.edge.link.get(), asked.edge.server_id);
    asked.coordinator.inbound(context, lost);
    asked.accept(9)?;
    assert!(asked.coordinator.pending.is_none());
    assert!(!asked.fixture.context_mut()?.is_storing());
    assert!(asked.coordinator.logins.of(&asked.key).is_none());
    // The edge comes back and sends the message that nobody answered.
    let context = asked.fixture.context_mut()?;
    asked.coordinator.inbound(
        context,
        established(
            asked.edge.link.get(),
            asked.edge.server_id,
            asked.edge.incarnation,
            asked.edge.handle.clone(),
        ),
    );
    asked.ask(73, &login_of_nobody()?)?;
    assert_eq!(asked.questions(), [asked.question]);
    Ok(())
}

#[tokio::test]
async fn a_login_ends_with_its_connection() -> TestResult {
    let mut asked = Asked::new()?;
    let login = asked.accept(9)?;
    asked.commit().await?;
    assert_eq!(asked.coordinator.logins.of(&asked.key), Some(login));
    asked.delete()?;
    assert_eq!(
        asked.coordinator.logins.of(&asked.key),
        Some(login),
        "the deletion is not stored yet"
    );
    asked.commit().await?;
    assert!(asked.coordinator.logins.of(&asked.key).is_none());
    Ok(())
}

#[tokio::test]
async fn a_login_is_not_kept_when_its_connection_has_ended_in_the_meantime() -> TestResult {
    let mut asked = Asked::new()?;
    asked.delete()?;
    asked.commit().await?;
    asked.accept(9)?;
    asked.commit().await?;
    assert_eq!(asked.next_sequence()?, 1, "the request is answered");
    assert!(asked.coordinator.logins.of(&asked.key).is_none());
    Ok(())
}

#[tokio::test]
async fn a_login_ends_with_the_edge_of_its_connection() -> TestResult {
    let mut asked = Asked::new()?;
    let login = asked.accept(9)?;
    asked.commit().await?;
    assert_eq!(asked.coordinator.logins.of(&asked.key), Some(login));
    let state = asked.coordinator.peers.get_mut(&asked.edge.server_id);
    state.ok_or("peer")?.fence_pending = true;
    let context = asked.fixture.context_mut()?;
    asked.coordinator.continue_work(context);
    while asked.fixture.context_mut()?.is_storing() {
        asked.commit().await?;
    }
    assert!(asked.coordinator.logins.of(&asked.key).is_none());
    Ok(())
}
