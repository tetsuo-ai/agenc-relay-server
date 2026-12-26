//! The requests that are not answered yet.
//!
//! The relay carries out the requests of a device one after the other, also if they come from
//! several sessions. A device that lost an answer with its connection asks again from the next
//! one, and then finds everything that its earlier request has done.

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_conversations::identity::{ConversationId, Device, Principal};
use agenc_relay_conversations::service::Request;
use agenc_relay_domain::DomainState;
use agenc_relay_types::{AccountId, UserId};

use super::Asker;
use super::budgets::Budget;
use super::rows::DeviceKey;
use super::update::device_key;
use crate::budget::MemoryPermit;
use crate::sync::Arc;

/// A request that has to be answered.
pub(super) struct Order {
    pub(super) asker: Asker,
    pub(super) user: UserId,
    pub(super) caller: Caller,
    pub(super) request: Arc<Request>,
    /// Whether the least price is paid.
    pub(super) is_paid: bool,
    /// The number of the group whose next commit it is, while that is being checked.
    pub(super) holds_group: Option<u64>,
    /// The memory of the request.
    pub(super) _memory: Option<MemoryPermit>,
}

/// Who sends a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Caller {
    /// A device of an account.
    Device(Device),
    /// A session of an account without a device: somebody has logged in with the password.
    Account(AccountId),
    /// A session without an account.
    Guest,
}

impl Caller {
    /// Whose session this is. `None`: it is over.
    pub(super) fn of(domain: &DomainState, user: UserId) -> Option<Self> {
        let session = domain.session(user)?;
        let Some(id) = session.account_id() else {
            return Some(Self::Guest);
        };
        let Some(device) = session.device() else {
            return Some(Self::Account(id));
        };
        let account = domain.account(id)?;
        Some(Self::Device(Device {
            principal: Principal {
                account: id,
                root: *account.root(),
            },
            leaf_hash: account.devices().get(device)?.leaf_hash,
        }))
    }

    /// The budget that pays for the requests of this session.
    pub(super) const fn budget(self, user: UserId) -> Budget {
        match self {
            Self::Device(device) => Budget::Account(device.principal.account),
            Self::Account(account) => Budget::Account(account),
            Self::Guest => Budget::Session(user),
        }
    }
}

/// Those whose requests are carried out one after the other.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Lane {
    Device(DeviceKey),
    Session(UserId),
}

impl Order {
    fn lane(&self) -> Lane {
        match self.caller {
            Caller::Device(device) => Lane::Device(device_key(&device)),
            Caller::Account(_) | Caller::Guest => Lane::Session(self.user),
        }
    }

    /// The conversation in which it is a new message, if it is one.
    pub(super) fn writes_to(&self) -> Option<ConversationId> {
        match &*self.request {
            Request::Send(send) => Some(send.conversation),
            _ => None,
        }
    }
}

/// The requests that wait, in the order in which they came.
#[derive(Default)]
pub(super) struct Lanes {
    waiting: VecDeque<Order>,
    /// Those with a request that is being carried out, and what they have asked since then.
    busy: BTreeMap<Lane, VecDeque<Order>>,
}

impl Lanes {
    pub(super) fn push(&mut self, order: Order) {
        match self.busy.get_mut(&order.lane()) {
            Some(rest) => rest.push_back(order),
            None => self.waiting.push_back(order),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Requests that are not answered yet.
    pub(super) fn len(&self) -> usize {
        let rest: usize = self.busy.values().map(VecDeque::len).sum();
        self.waiting.len() + self.busy.len() + rest
    }

    /// The next request to be carried out. Requests of sessions that are over are dropped.
    pub(super) fn next(&mut self, domain: &DomainState) -> Option<Order> {
        loop {
            let order = self.waiting.pop_front()?;
            if domain.session(order.user).is_none() {
                continue;
            }
            match self.busy.get_mut(&order.lane()) {
                Some(rest) => rest.push_back(order),
                None => {
                    self.busy.insert(order.lane(), VecDeque::new());
                    return Some(order);
                }
            }
        }
    }

    /// The request is answered. The next one of the same device may start.
    pub(super) fn finished(&mut self, order: &Order) {
        let rest = self.busy.remove(&order.lane());
        self.waiting.extend(rest.into_iter().flatten());
    }

    /// The request has to wait after all. It is the next one again.
    pub(super) fn put_back(&mut self, order: Order) {
        let rest = self.busy.remove(&order.lane());
        for order in rest.into_iter().flatten().rev() {
            self.waiting.push_front(order);
        }
        self.waiting.push_front(order);
    }
}
