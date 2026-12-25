//! What clients of an edge ask for their encrypted conversations (section 12 of that protocol).
//!
//! Only the coordinator has conversations. The edge passes each request on as a call and gives the
//! client the answer that returns. It keeps nothing else and never repeats a call.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::Kind;
use agenc_relay_conversations::service::{Call, Failure, Notice, Notify};
use agenc_relay_types::UserId;

use super::indexed::{Entry, Indexed};
use super::request::EdgeCompletion;
use super::{EdgeFederation, Violation};
use crate::connection::{ClientRequest, ConnectionGeneration, Joined, ServiceObject};
use crate::conversations::{BUSY, refusal};
use crate::federation::link::link_memory;
use crate::state_core::StateCoreContext;

impl Entry for ClientRequest {
    type Second = ConnectionGeneration;

    fn second(&self) -> ConnectionGeneration {
        self.generation
    }
}

/// The calls over the live link that have no answer yet, by their numbers.
#[derive(Default)]
pub(super) struct Calls {
    last: u32,
    open: Indexed<u32, ClientRequest>,
}

impl Calls {
    /// Notes the request and gives its call a number: the next one that is free. After the largest
    /// number comes 1.
    fn begin(&mut self, request: ClientRequest) -> u32 {
        loop {
            self.last = self.last.checked_add(1).unwrap_or(1);
            if !self.open.contains_key(&self.last) {
                break;
            }
        }
        self.open.insert(self.last, request);
        self.last
    }

    /// Forgets the call of a client that has gone.
    pub(super) fn forget(&mut self, generation: ConnectionGeneration) {
        let calls: Vec<u32> = self.open.keys_with(generation).collect();
        for call in calls {
            self.open.remove(&call);
        }
    }

    /// Answers all calls, because their link has ended. The next link counts anew.
    pub(super) fn give_up(&mut self) -> Vec<EdgeCompletion> {
        let calls = std::mem::take(self);
        let requests = calls.open.iter().map(|(_, request)| *request);
        requests.map(|request| answered(request, None)).collect()
    }
}

/// Without an answer the client does not know whether its request was carried out.
fn answered(request: ClientRequest, answer: Option<ServiceObject>) -> EdgeCompletion {
    EdgeCompletion::ServiceAnswered {
        request,
        answer: answer.unwrap_or_else(|| refusal(&Failure::Unavailable)),
    }
}

/// Tells every client that its conversations may have changed.
pub(super) fn all_changed() -> EdgeCompletion {
    EdgeCompletion::ServiceNotice {
        users: Vec::new(),
        // The encoding of so little cannot fail.
        notice: Notice::Changed.encode().unwrap_or_default().into(),
    }
}

impl EdgeFederation {
    /// Passes the request of this session on. The error is the answer if that is not possible.
    pub(crate) fn call(
        &mut self,
        context: &StateCoreContext,
        user: UserId,
        client: ClientRequest,
        request: &[u8],
    ) -> Result<(), Failure> {
        let handle = match &self.live {
            Some(live) if self.network_available() => live.handle.clone(),
            _ => return Err(Failure::Unavailable),
        };
        let request = request.to_vec();
        let call = Call { user, request }.encode();
        let call = call.map_err(|_| Failure::Unavailable)?;
        let memory = link_memory(context.backing_reservations()).reserve(call.len());
        let call = ServiceObject::new(call, Some(memory.map_err(|_| BUSY)?));
        handle.send_object(Kind::Call, self.calls.begin(client), call);
        Ok(())
    }

    /// Takes an answer or a notice of the coordinator.
    pub(super) fn take_service_object(
        &mut self,
        joined: Joined,
    ) -> Result<Vec<EdgeCompletion>, Violation> {
        let Joined { kind, id, object } = joined;
        if kind == Kind::Return {
            // The client may have gone.
            let request = self.calls.open.remove(&id);
            let answer = request.map(|request| answered(request, object));
            return Ok(answer.into_iter().collect());
        }
        let Some(object) = object else {
            return Ok(vec![all_changed()]);
        };
        let notify = Notify::decode(object.bytes()).map_err(|_| Violation::Codec)?;
        Ok(vec![EdgeCompletion::ServiceNotice {
            users: notify.users,
            notice: notify.notice.into(),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbers_of_calls_start_again_and_leave_out_those_that_are_open() {
        let request = |number| ClientRequest {
            generation: ConnectionGeneration::new(1),
            number,
        };
        let mut calls = Calls::default();
        let first: Vec<_> = (1..=3).map(|number| calls.begin(request(number))).collect();
        assert_eq!(first, [1, 2, 3]);
        calls.open.remove(&2);
        calls.last = u32::MAX - 1;
        let next: Vec<_> = (4..=6).map(|number| calls.begin(request(number))).collect();
        assert_eq!(next, [u32::MAX, 2, 4]);
        assert_eq!(calls.open.get(&2), Some(&request(5)));
    }
}
