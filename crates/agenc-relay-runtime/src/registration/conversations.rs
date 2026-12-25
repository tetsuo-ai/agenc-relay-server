//! What clients ask the service for encrypted conversations, and what they hear from it.
//!
//! A connection joins the lines of a request and cuts an answer or a notice into lines. The service
//! knows only sessions. This module stands between the two. Only the relay that has the accounts
//! has the service. An edge passes everything on to its coordinator.

use agenc_relay_conversations::limits::{MAX_GUEST_REQUEST_BYTES, MAX_OBJECT_BYTES};
use agenc_relay_types::UserId;

use super::{ConnectionState, RegistrationRouter};
use crate::connection::{ClientRequest, ConnectionGeneration, ServiceObject, ServiceRequest};
use crate::conversations::{Asker, BUSY, ConversationService, refusal};
use crate::federation::coordinator::ClientCall;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// The capability of clients that use encrypted conversations.
const CAPABILITY: &str = "agenc.ag/e2ee";

impl ConnectionState {
    /// Tells the connection of a registered client how many bytes a request may have. With 0 there
    /// are no requests.
    pub(super) fn allow_requests(
        &self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        let limit = if !self.has(CAPABILITY) {
            0
        } else if self.is_device() {
            MAX_OBJECT_BYTES
        } else {
            MAX_GUEST_REQUEST_BYTES
        };
        if let Some(sink) = context.sessions().sink_for_generation(generation) {
            sink.allow_requests(limit);
        }
    }

    /// Whether the client has logged in with the key of a device.
    fn is_device(&self) -> bool {
        self.login.is_some_and(|login| login.is_device())
    }
}

impl RegistrationRouter {
    /// Gives a request of a client to the service.
    pub(super) fn ask_service(&mut self, context: &mut StateCoreContext, request: ServiceRequest) {
        let ServiceRequest {
            generation,
            number,
            object,
        } = request;
        let state = self.connections.get(&generation);
        let Some(bound) = state.and_then(|state| state.bound) else {
            return;
        };
        let client = ClientRequest { generation, number };
        let refused = match (object, self.edge.as_mut()) {
            (None, _) => Err(BUSY),
            (Some(object), Some(edge)) => edge.call(context, bound.user_id, client, object.bytes()),
            (Some(object), None) => {
                let asker = Asker::Client(client);
                self.serve(context, |conversations, context| {
                    conversations.ask(context, asker, bound.user_id, object);
                });
                Ok(())
            }
        };
        if let Err(failure) = refused {
            answer_client(context, client, refusal(&failure));
        }
    }

    /// Gives a request of an edge's client to the service.
    pub(super) fn serve_edge(&mut self, context: &mut StateCoreContext, call: ClientCall) {
        self.serve(context, |conversations, context| {
            conversations.ask(context, call.asker, call.user, call.request);
        });
    }

    /// Lets the service do something, and sends what it has for the clients then.
    pub(super) fn serve(
        &mut self,
        context: &mut StateCoreContext,
        step: impl FnOnce(&mut ConversationService, &mut StateCoreContext),
    ) {
        if let Some(conversations) = self.conversations.as_mut() {
            step(conversations, context);
            for (asker, answer) in conversations.take_answers() {
                match asker {
                    Asker::Client(request) => answer_client(context, request, answer),
                    Asker::Edge { link, call } => {
                        if let Some(federation) = &self.federation {
                            federation.answer_call(link, call, answer);
                        }
                    }
                }
            }
        }
        self.send_notices(context);
    }

    /// Tells clients what has changed in their conversations.
    pub(super) fn send_notices(&self, context: &mut StateCoreContext) {
        for (users, notice) in context.take_conversation_notices() {
            let elsewhere = self.notify(context, users, &notice);
            if let Some(federation) = &self.federation {
                federation.notify(context, elsewhere, &notice);
            }
        }
    }

    /// Sends a notice to the clients with these sessions. Returns the sessions that are not here.
    pub(super) fn notify(
        &self,
        context: &StateCoreContext,
        mut users: Vec<UserId>,
        notice: &Arc<[u8]>,
    ) -> Vec<UserId> {
        users.retain(|user| {
            let connection = context.sessions().sink_for_user(*user);
            if let Some((generation, sink)) = &connection
                && let Some(state) = self.connections.get(generation)
                && state.has(CAPABILITY)
            {
                sink.notice(Arc::clone(notice));
            }
            connection.is_none()
        });
        users
    }

    /// Sends a notice to all devices that are here.
    pub(super) fn notify_devices(&self, context: &StateCoreContext, notice: &Arc<[u8]>) {
        for (generation, state) in &self.connections {
            if state.bound.is_some()
                && state.is_device()
                && state.has(CAPABILITY)
                && let Some(sink) = context.sessions().sink_for_generation(*generation)
            {
                sink.notice(Arc::clone(notice));
            }
        }
    }
}

/// Sends the answer to a client, if it is still there.
pub(super) fn answer_client(
    context: &StateCoreContext,
    request: ClientRequest,
    answer: ServiceObject,
) {
    let sessions = context.sessions();
    if let Some(sink) = sessions.sink_for_generation(request.generation) {
        sink.answer(request.number, answer);
    }
}
