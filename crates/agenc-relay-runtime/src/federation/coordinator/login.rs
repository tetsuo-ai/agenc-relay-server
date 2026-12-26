//! Logins of the clients of edges.
//!
//! The account service answers them. To the coordinator, each message of a login is a request like
//! any other: the requests behind it on the link wait, and its answer is stored before the edge
//! gets it. The coordinator remembers who has logged in over a connection until the connection
//! ends, so an edge cannot open a session for an account that nobody has logged in to.

use std::collections::BTreeMap;

use agenc_relay_domain::federation::{OperationKey, OriginKey, OriginStatus};
use agenc_relay_types::{LoginOutcome, PublicErrorCode, ServerId};

use super::intake::{self, Waiting, Work};
use super::request::{self, FreshRequest};
use super::{FederationCoordinator, Violation};
use crate::accounts::{AcceptedLogin, LoginReply, Question};
use crate::federation::LinkId;
use crate::federation::codec::results::ResultArm;
use crate::state_core::StateCoreContext;

/// The messages that nobody has taken to the account service yet, and the logins that it accepted.
#[derive(Default)]
pub(super) struct Logins {
    questions: Vec<(OperationKey, Question)>,
    accepted: BTreeMap<OriginKey, AcceptedLogin>,
}

impl Logins {
    /// Who has logged in over this connection.
    pub(super) fn of(&self, connection: &OriginKey) -> Option<AcceptedLogin> {
        self.accepted.get(connection).copied()
    }

    /// Forgets a connection that has ended.
    pub(super) fn forget(&mut self, connection: &OriginKey) {
        self.accepted.remove(connection);
    }
}

impl FederationCoordinator {
    /// The messages of clients that log in, since the last call. The account service has to answer
    /// them.
    pub(crate) fn take_questions(&mut self) -> Vec<(OperationKey, Question)> {
        std::mem::take(&mut self.logins.questions)
    }

    /// Takes the answer of the account service. The edge gets it when its turn comes. The answer
    /// is void if the link has ended in the meantime; the edge has told its client then.
    pub(crate) fn login_answered(
        &mut self,
        context: &mut StateCoreContext,
        key: OperationKey,
        reply: LoginReply,
    ) {
        let waiting = self
            .peers
            .get_mut(&key.origin.home_server_id)
            .and_then(|state| state.waiting.as_mut())
            .filter(|waiting| waiting.request.key == key);
        if let Some(Waiting {
            work: Work::Login(answer),
            ..
        }) = waiting
        {
            *answer = Some(reply);
            intake::drain_queued(self, context);
        }
    }
}

/// Lets a message of a client wait for the account service.
pub(super) fn ask(
    coordinator: &mut FederationCoordinator,
    link: LinkId,
    peer: ServerId,
    request: FreshRequest,
    question: Question,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    coordinator.logins.questions.push((request.key, question));
    state.waiting = Some(Waiting {
        link,
        request,
        work: Work::Login(None),
    });
    Ok(())
}

/// Stores the answer to a message. The edge gets it afterwards.
pub(super) fn finish(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    request: FreshRequest,
    reply: LoginReply,
) -> Result<(), Violation> {
    let answered = |outcome, answer| ResultArm::LoginAnswered { outcome, answer };
    let arm = match reply {
        LoginReply::Continue(answer) => answered(LoginOutcome::Continue, answer),
        LoginReply::Accepted(login, answer) => {
            let connection = request.key.origin;
            let entry = coordinator.origins.origin(&connection);
            // Nobody would forget the login of a connection that has ended by now.
            if entry.is_some_and(|entry| entry.status == OriginStatus::Live) {
                coordinator.logins.accepted.insert(connection, login);
            }
            answered(LoginOutcome::Accepted, answer)
        }
        LoginReply::Refused(answer) => answered(LoginOutcome::Refused, answer),
        LoginReply::Unavailable => ResultArm::Failed(PublicErrorCode::SERVERBUSY),
    };
    request::finish_without_plan(coordinator, context, link, peer, request, arm, Vec::new())
}
