//! The service for encrypted conversations.
//!
//! Only the node that keeps the accounts runs it. Clients of this node ask the service directly,
//! those of an edge through the federation. The service knows neither connections nor lines, only
//! who has to get an answer.
//!
//! What the relay knows of the conversations is in [`Conversations`], which belongs to the state
//! owner. The service keeps the requests that are not answered yet. Each goes through one or
//! several `steps`, and its answer leaves when everything that it says is stored.

mod budgets;
mod change;
mod follow;
mod jobs;
mod lanes;
mod links;
mod objects;
mod rows;
mod start;
mod state;
mod steps;
#[cfg(test)]
mod tests;
mod update;
mod upkeep;
mod view;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::Checker;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::service::{Failure, Request};
use agenc_relay_domain::federation::MutationContext;
use agenc_relay_storage::{MAX_BULK_ROWS, StorageError};
use agenc_relay_types::{NetworkId, UserId};

use crate::RuntimeError;
use crate::bridge::crypto::{CryptoJobOutput, RuntimeCryptoJob};
use crate::bridge::{
    CryptoCompletionMessage, CryptoJobId, StorageReadCompletionMessage, StorageReadId,
};
use crate::budget::{BackingReservationPort, MemoryPermit};
use crate::connection::{ClientRequest, ServiceObject};
use crate::federation::LinkId;
use crate::federation::link::link_memory;
use crate::mutation_render::render_ended_sessions;
use crate::state_core::{StageAccepted, StageRefused, StateCoreContext};
use crate::sync::Arc;

use budgets::Budgets;
use change::Refused;
use lanes::{Caller, Lanes, Order};
use links::Links;
use objects::Objects;
use steps::{Change, Next, Read, Reading, Step, Then};
use upkeep::Upkeep;

pub(crate) use jobs::{ConversationJob, ConversationJobOutput};
pub(crate) use rows::conversation_key;
pub(crate) use start::FoundRows;
pub(crate) use state::{Conversation, Conversations, KeepLimits};
pub(crate) use update::Update;

/// Requests that are started at once, apart from messages.
const STARTED_AT_ONCE: usize = 64;
/// Messages that are stored in one batch.
const MESSAGES_PER_BATCH: usize = 1_024;
/// The bytes of these messages. The logs of their conversations have to fit into the batch too.
const MESSAGE_BYTES_PER_BATCH: usize = 6 * 1_024 * 1_024;
// Storage has to take them: an entry for each message, and the log of its conversation.
const _: () = assert!(2 * MESSAGES_PER_BATCH <= MAX_BULK_ROWS);
/// What storage reads for the service at the same time. Others need it too.
const READS_AT_ONCE: usize = 8;
/// The share of a connection in the memory of the relay covers answers up to this size.
const SMALL_ANSWER_BYTES: usize = 1_024;
/// How many figures [`ConversationService::figures`] returns.
pub(crate) const CONVERSATION_FIGURES: usize = 11;

/// The answer when something is in the way that is gone in a moment.
pub(crate) const BUSY: Failure = Failure::Busy { retry_after: 1_000 };

/// Who asked and gets the answer. A connection and an edge number their requests themselves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Asker {
    /// A client of this node.
    Client(ClientRequest),
    /// The client of an edge, in this call of the link.
    Edge { link: LinkId, call: u32 },
}

impl Asker {
    /// Where the memory of a long answer comes from.
    fn memory(self, context: &StateCoreContext) -> BackingReservationPort {
        let memory = context.backing_reservations();
        match self {
            Self::Client(_) => memory,
            Self::Edge { .. } => link_memory(memory),
        }
    }
}

/// What is being stored.
enum Staged {
    /// What these requests change, the answers to them, and what else follows.
    Requests(Vec<(Order, Vec<u8>)>, Then),
    /// What the relay does by itself.
    Upkeep,
}

/// The service.
pub(crate) struct ConversationService {
    network: NetworkId,
    checker: Arc<Checker>,
    lanes: Lanes,
    budgets: Budgets,
    links: Links,
    objects: Objects,
    upkeep: Upkeep,
    /// The relay's own work and that of the clients take turns.
    is_upkeeps_turn: bool,
    /// The conversations of which a commit is being checked, and the commits that wait for that.
    commits: BTreeMap<ConversationId, VecDeque<Order>>,
    /// Requests that need something from storage, once fewer reads are under way.
    for_storage: VecDeque<(Order, Box<Read>)>,
    /// The conversations with a message that storage has refused. The next one of each has a batch
    /// of its own: a damaged page may be the reason, and others need not wait for that.
    apart: BTreeSet<ConversationId>,
    jobs: BTreeMap<CryptoJobId, Order>,
    reads: BTreeMap<StorageReadId, (Order, Reading, MemoryPermit)>,
    staged: Option<Staged>,
    answers: Vec<(Asker, ServiceObject)>,
}

impl ConversationService {
    pub(crate) fn new(network: NetworkId) -> Result<Self, RuntimeError> {
        let checker = Checker::new(network).map_err(|_| RuntimeError::InvalidValue)?;
        Ok(Self {
            network,
            checker: Arc::new(checker),
            lanes: Lanes::default(),
            budgets: Budgets::default(),
            links: Links::default(),
            objects: Objects::default(),
            upkeep: Upkeep::default(),
            is_upkeeps_turn: false,
            commits: BTreeMap::new(),
            for_storage: VecDeque::new(),
            apart: BTreeSet::new(),
            jobs: BTreeMap::new(),
            reads: BTreeMap::new(),
            staged: None,
            answers: Vec::new(),
        })
    }

    /// Takes a request of a session. A connection has at most one that is not answered. The answer
    /// comes through [`Self::take_answers`], possibly at once.
    pub(crate) fn ask(
        &mut self,
        context: &StateCoreContext,
        asker: Asker,
        user: UserId,
        request: ServiceObject,
    ) {
        let Some(caller) = Caller::of(context.domain(), user) else {
            return;
        };
        let (bytes, memory) = request.into_parts();
        match Request::decode(&bytes) {
            Ok(decoded) => self.lanes.push(Order {
                asker,
                user,
                caller,
                request: Arc::new(decoded),
                is_paid: false,
                holds_group: None,
                _memory: memory,
            }),
            Err(error) => {
                let budget = caller.budget(user);
                self.budgets.charge(context.now(), budget, 1);
                self.answers.push((asker, refusal(&Failure::from(error))));
            }
        }
    }

    /// Whether [`Self::work`] has something to do.
    pub(crate) fn has_work(&self, context: &StateCoreContext) -> bool {
        !self.lanes.is_empty() || self.upkeep.has_work(context)
    }

    /// Goes on with the requests that wait, and stages at most one batch. The state owner calls it
    /// only while no batch is pending.
    pub(crate) fn work(&mut self, context: &mut StateCoreContext) {
        self.is_upkeeps_turn = !self.is_upkeeps_turn;
        if self.is_upkeeps_turn || self.lanes.is_empty() {
            self.do_upkeep(context);
        }
        if !context.is_storing() {
            self.start_requests(context);
        }
        self.start_reads(context);
    }

    /// The answers since the last call.
    pub(crate) fn take_answers(&mut self) -> Vec<(Asker, ServiceObject)> {
        std::mem::take(&mut self.answers)
    }

    /// What `STATS CONVERSATIONS` shows, in the order of its fields.
    pub(crate) fn figures(&self, context: &StateCoreContext) -> [u64; CONVERSATION_FIGURES] {
        let figure = |count| u64::try_from(count).unwrap_or(u64::MAX);
        let known = context.conversations();
        let [direct, channels, frozen, replaced, devices] = known.counts().map(figure);
        [
            direct,
            channels,
            frozen,
            replaced,
            devices,
            known.bytes(),
            known.limits.total,
            known.memory(),
            known.limits.memory,
            figure(self.links.waiting(context.now())),
            figure(self.lanes.len()),
        ]
    }

    pub(crate) fn owns_job(&self, id: CryptoJobId) -> bool {
        self.jobs.contains_key(&id)
    }

    pub(crate) fn owns_read(&self, id: StorageReadId) -> bool {
        self.reads.contains_key(&id)
    }

    /// A worker has finished one of the service's jobs.
    pub(crate) fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
        let Some(order) = self.jobs.remove(&message.job_id) else {
            return;
        };
        let next = match message.output {
            Ok(CryptoJobOutput::Conversation(output)) => {
                self.go_on_checked(context, &order, output)
            }
            _ => Err(RuntimeError::Cancelled.into()),
        };
        self.go_on(context, order, next);
        self.start_reads(context);
    }

    /// Storage has read something for the service.
    pub(crate) fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: StorageReadCompletionMessage,
    ) {
        let Some((mut order, reading, _memory)) = self.reads.remove(&message.read_id) else {
            return;
        };
        let next = match message.result {
            Ok(result) => self.go_on_with_rows(context, &mut order, reading, result.records),
            Err(error) => Err(RuntimeError::Storage(error).into()),
        };
        self.go_on(context, order, next);
        self.start_reads(context);
    }

    /// The batch that was pending is stored.
    pub(crate) fn batch_applied(&mut self, context: &mut StateCoreContext) {
        let Some(Staged::Requests(orders, then)) = self.staged.take() else {
            return;
        };
        if let Some((roster, approved)) = then.approved {
            self.approve(context, &roster, approved);
        }
        if let Some(budget) = then.budget {
            self.budgets.charge(context.now(), budget, 1);
        }
        for (order, answer) in orders {
            if let Some(id) = order.writes_to() {
                self.apart.remove(&id);
            }
            self.finish(context, order, answer);
        }
    }

    /// The batch that was pending is not stored.
    pub(crate) fn batch_rejected(&mut self, context: &StateCoreContext, error: StorageError) {
        let orders = match &self.staged {
            Some(Staged::Requests(orders, _)) => orders.as_slice(),
            _ => &[],
        };
        let written = orders.iter().filter_map(|(order, _)| order.writes_to());
        self.apart.extend(written);
        let failure = match error {
            // Several messages may have been too much together.
            StorageError::LimitExceeded if orders.len() <= 1 => Failure::Limit,
            _ => BUSY,
        };
        self.not_stored(context, &failure);
    }

    /// The relay starts.
    pub(crate) fn startup(&mut self, context: &mut StateCoreContext) {
        let damaged = context.conversations().damaged_rows;
        if damaged > 0 {
            context.conversation_rows_damaged(damaged);
        }
        self.upkeep.sweep(context);
    }

    /// It is time for the next sweep.
    pub(crate) fn timer_fired(&mut self, context: &mut StateCoreContext) {
        let known = context.conversations();
        self.apart.retain(|id| known.get(*id).is_some());
        self.upkeep.sweep(context);
    }

    /// Has a worker check a request.
    fn check(
        &mut self,
        context: &mut StateCoreContext,
        order: Order,
        group: Option<Arc<ServiceObject>>,
    ) {
        let (Caller::Device(sender), Ok(now)) = (order.caller, context.utc_milliseconds()) else {
            return self.refuse(context, order, Failure::Unavailable.into());
        };
        let job = ConversationJob {
            network: self.network,
            checker: Arc::clone(&self.checker),
            request: Arc::clone(&order.request),
            sender,
            now: now.get(),
            group,
        };
        let job = RuntimeCryptoJob::Conversation(Box::new(job));
        match context.crypto_mut().submit(job) {
            Ok(id) => {
                self.jobs.insert(id, order);
            }
            Err(_) => self.refuse(context, order, Failure::Unavailable.into()),
        }
    }

    /// Has storage read what the next requests need. Each read reserves the memory for all that it
    /// may find, so only a few are under way at a time.
    fn start_reads(&mut self, context: &mut StateCoreContext) {
        while self.reads.len() < READS_AT_ONCE
            && let Some((order, read)) = self.for_storage.pop_front()
        {
            let Read {
                plan,
                reading,
                bytes,
            } = *read;
            let port = context.backing_reservations();
            let started = self.reserve(&port, bytes).and_then(|memory| {
                let id = context.submit_storage_read(plan)?;
                Ok((id, memory))
            });
            match started {
                Ok((id, memory)) => {
                    self.reads.insert(id, (order, reading, memory));
                }
                Err(error) => self.refuse(context, order, error.into()),
            }
        }
    }

    /// Lets the relay do a step of its own work.
    fn do_upkeep(&mut self, context: &mut StateCoreContext) {
        if !self.upkeep.has_work(context) {
            return;
        }
        context.tidy_up(|context| match self.upkeep.next(context) {
            Ok(update) if update.is_empty() => {}
            Ok(update) => {
                let change = Change {
                    update,
                    ..Change::default()
                };
                self.stage(context, change, Staged::Upkeep);
            }
            Err(_) => self.upkeep.rejected(context),
        });
    }

    /// Starts requests until one of them changes something. Messages are collected, so that one
    /// batch can store those of many devices.
    fn start_requests(&mut self, context: &mut StateCoreContext) {
        let mut messages = Update::default();
        let mut sent = Vec::new();
        let (mut others, mut bytes) = (0, 0);
        while others < STARTED_AT_ONCE
            && sent.len() < MESSAGES_PER_BATCH
            && bytes < MESSAGE_BYTES_PER_BATCH
            && let Some(mut order) = self.lanes.next(context.domain())
        {
            let request = Arc::clone(&order.request);
            let is_apart = matches!(*request, Request::Leave(_) | Request::Close(_))
                || order.writes_to().is_some_and(|id| self.apart.contains(&id));
            if is_apart && !sent.is_empty() {
                // Its batch comes after that of the messages.
                self.lanes.put_back(order);
                break;
            }
            if let Err(busy) = self.pay(context, &mut order) {
                self.refuse(context, order, busy.into());
                continue;
            }
            let Request::Send(send) = &*request else {
                others += 1;
                let next = self.begin(context, &mut order);
                self.go_on(context, order, next);
                if context.is_storing() {
                    return;
                }
                continue;
            };
            match self.send(context, &order, send, &mut messages) {
                Ok(answer) => {
                    bytes += send.message.len();
                    sent.push((order, answer));
                    if is_apart {
                        break;
                    }
                }
                Err(refused) => self.refuse(context, order, refused),
            }
        }
        if !sent.is_empty() {
            let change = Change {
                update: messages,
                ..Change::default()
            };
            self.stage(context, change, Staged::Requests(sent, Then::default()));
        }
    }

    /// Takes the least that a request costs from the budget of its account.
    fn pay(&mut self, context: &StateCoreContext, order: &mut Order) -> Result<(), Failure> {
        if !order.is_paid {
            let price = order.request.units(0);
            let budget = order.caller.budget(order.user);
            self.budgets.take(context.now(), budget, price)?;
            order.is_paid = true;
        }
        Ok(())
    }

    /// Lets a request go on with its next step.
    fn go_on(&mut self, context: &mut StateCoreContext, order: Order, next: Next) {
        match next {
            Ok(Step::Answer(answer)) => self.finish(context, order, answer),
            Ok(Step::Read(read)) => self.for_storage.push_back((order, read)),
            Ok(Step::Check(group)) => self.check(context, order, group),
            Ok(Step::Wait(id)) => self.commits.entry(id).or_default().push_back(order),
            Ok(Step::Change(mut change, answer)) => {
                let then = std::mem::take(&mut change.then);
                let staged = Staged::Requests(vec![(order, answer)], then);
                if change.update.is_empty() && change.plan.is_none() {
                    self.staged = Some(staged);
                    self.batch_applied(context);
                } else {
                    self.stage(context, *change, staged);
                }
            }
            Err(refused) => self.refuse(context, order, refused),
        }
    }

    /// Has a change stored.
    fn stage(&mut self, context: &mut StateCoreContext, change: Change, staged: Staged) {
        self.staged = Some(staged);
        match stage(context, change) {
            Ok(StageAccepted::Staged) => {}
            Ok(StageAccepted::AppliedInStep) => self.batch_applied(context),
            Err(StageRefused::Busy | StageRefused::Fanout(_)) => self.not_stored(context, &BUSY),
            Err(StageRefused::Quiescing | StageRefused::Domain(_)) => {
                self.not_stored(context, &Failure::Unavailable);
            }
        }
    }

    fn not_stored(&mut self, context: &StateCoreContext, failure: &Failure) {
        match self.staged.take() {
            Some(Staged::Requests(orders, _)) => {
                for (order, _) in orders {
                    self.refuse(context, order, failure.clone().into());
                }
            }
            Some(Staged::Upkeep) => self.upkeep.rejected(context),
            None => {}
        }
    }

    fn refuse(&mut self, context: &StateCoreContext, order: Order, refused: Refused) {
        // The encoding of a failure cannot fail. An empty answer would end the connection.
        let answer = refused.answer().encode().unwrap_or_default();
        self.finish(context, order, answer);
    }

    /// Answers a request. The next one of the same device may start.
    fn finish(&mut self, context: &StateCoreContext, order: Order, answer: Vec<u8>) {
        let request = &order.request;
        let rest = request.units(answer.len()) - request.units(0);
        let budget = order.caller.budget(order.user);
        self.budgets.charge(context.now(), budget, rest);
        if order.holds_group.is_some()
            && let Request::Commit(commit) = &**request
        {
            let waiting = self.commits.remove(&commit.conversation);
            for order in waiting.into_iter().flatten().rev() {
                self.lanes.put_back(order);
            }
        }
        self.lanes.finished(&order);
        let answer = self.keep(&order.asker.memory(context), answer);
        let answer = answer.unwrap_or_else(|_| refusal(&BUSY));
        self.answers.push((order.asker, answer));
    }

    /// Reserves memory for something that stays for a while.
    fn keep(
        &mut self,
        port: &BackingReservationPort,
        bytes: Vec<u8>,
    ) -> Result<ServiceObject, RuntimeError> {
        let memory = if bytes.len() > SMALL_ANSWER_BYTES {
            Some(self.reserve(port, bytes.len())?)
        } else {
            None
        };
        Ok(ServiceObject::new(bytes, memory))
    }

    fn reserve(
        &mut self,
        port: &BackingReservationPort,
        bytes: usize,
    ) -> Result<MemoryPermit, RuntimeError> {
        port.reserve(bytes).or_else(|_| {
            self.objects.clear();
            port.reserve(bytes)
        })
    }
}

/// Hands a change to storage.
fn stage(context: &mut StateCoreContext, change: Change) -> Result<StageAccepted, StageRefused> {
    let plan = match change.plan {
        Some(plan) => plan,
        None => context
            .domain()
            .plan_account_service_checkpoint()
            .map_err(StageRefused::Domain)?,
    };
    let lines = render_ended_sessions(context, &plan, &MutationContext::default())
        .map_err(|error| StageRefused::Fanout(error.into()))?;
    context.stage_conversations(plan, lines, change.update)
}

/// An answer without a result.
pub(crate) fn refusal(failure: &Failure) -> ServiceObject {
    ServiceObject::new(failure.encode().unwrap_or_default(), None)
}
