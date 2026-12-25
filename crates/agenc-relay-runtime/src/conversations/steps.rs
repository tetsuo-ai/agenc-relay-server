//! What is done for each request, step by step.
//!
//! A request that needs storage or a worker goes on when that is done. By then the relay may have
//! changed, so every step judges by what is true at its moment.

mod commits;
mod messages;
mod objects;
mod packages;
mod rosters;

use std::collections::BTreeMap;

use agenc_relay_conversations::identity::{ConversationId, Device, Principal, Roster};
use agenc_relay_conversations::link::LinkApproved;
use agenc_relay_conversations::service::{
    Acknowledge, Answer, Close, Commit, Create, DescribeAccounts, Failure, FindAccount,
    FindChannel, Leave, LinkGet, LinkOpen, ListChannels, Operation, PutPackages, Request,
    RosterEntry, Sync,
};
use agenc_relay_domain::MutationPlan;
use agenc_relay_storage::{ReadPlan, ReadRecord, StoredKey};

use self::commits::commit_budget;
use self::messages::{acknowledge, begin_fetch};
use self::packages::Picked;
use self::rosters::{begin_rosters, finish_rosters};
use super::ConversationService;
use super::change::{Changed, Refused};
use super::jobs::ConversationJobOutput;
use super::lanes::{Caller, Order};
use super::objects::ObjectKey;
use super::update::Update;
use super::view::{Span, View};
use crate::RuntimeError;
use crate::connection::ServiceObject;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// The next step of a request.
pub(super) enum Step {
    /// The request is answered with this.
    Answer(Vec<u8>),
    /// Storage reads something first.
    Read(Box<Read>),
    /// A worker checks the request first. For a commit it needs the group.
    Check(Option<Arc<ServiceObject>>),
    /// Another commit of this conversation is being checked. This one waits for that.
    Wait(ConversationId),
    /// Something changes. The request is answered with this when it is stored.
    Change(Box<Change>, Vec<u8>),
}

pub(super) type Next = Result<Step, Refused>;

/// What storage reads for a request.
pub(super) struct Read {
    pub(super) plan: ReadPlan,
    /// The most bytes that come.
    pub(super) bytes: usize,
    pub(super) reading: Reading,
}

/// How a request goes on with what storage has read.
pub(super) enum Reading {
    /// Rosters. Those that the relay has to read are not in the list yet.
    Rosters(Vec<Option<RosterEntry>>),
    /// The roster that the account had at this number, to be compared with a new one.
    Installed(Box<Roster>, u64),
    /// Entries of a log.
    Entries(Span),
    /// Key packages.
    Packages(Picked),
    /// A group or a Welcome. When it is there, the request starts again.
    Object(ObjectKey),
}

/// A change that is stored before the requests for it are answered.
#[derive(Default)]
pub(super) struct Change {
    pub(super) update: Update,
    /// What changes for the accounts.
    pub(super) plan: Option<MutationPlan>,
    /// A new device whose link is approved with it.
    pub(super) approved: Option<(Box<Roster>, LinkApproved)>,
}

/// The rows that storage has read. A row that cannot be opened is missing.
struct Rows(BTreeMap<StoredKey, Vec<u8>>);

impl Rows {
    fn open(context: &StateCoreContext, records: Vec<ReadRecord>) -> Self {
        let open = |record: ReadRecord| {
            let row = context
                .open_storage_plaintext(record.table, &record.key, &record.sealed_record)
                .ok()?;
            Some((record.key, row.expose_for_storage_codec().to_vec()))
        };
        Self(records.into_iter().filter_map(open).collect())
    }

    fn take(&mut self, key: &StoredKey) -> Option<Vec<u8>> {
        self.0.remove(key)
    }
}

/// The request is answered.
fn done<O: Operation>(answer: Answer<O::Output>) -> Next {
    Ok(Step::Answer(O::encode_answer(&answer)?))
}

/// The request is answered when what it changes is stored.
fn change<O: Operation>(make: impl FnOnce(&mut Update) -> Changed<O::Output>) -> Next {
    let mut update = Update::default();
    let output = make(&mut update)?;
    store::<O>(update, output)
}

/// The request is answered when this is stored.
fn store<O: Operation>(update: Update, output: O::Output) -> Next {
    let answer = O::encode_answer(&Ok(output))?;
    if update.is_empty() {
        return Ok(Step::Answer(answer));
    }
    let change = Change {
        update,
        ..Change::default()
    };
    Ok(Step::Change(Box::new(change), answer))
}

fn read(plan: ReadPlan, bytes: usize, reading: Reading) -> Next {
    let read = Read {
        plan,
        bytes,
        reading,
    };
    Ok(Step::Read(Box::new(read)))
}

impl ConversationService {
    /// Starts a request, or starts it again.
    pub(super) fn begin(&mut self, context: &mut StateCoreContext, order: &mut Order) -> Next {
        let request = Arc::clone(&order.request);
        match (&*request, order.caller) {
            (Request::LinkOpen(open), _) => {
                done::<LinkOpen>(self.links.open(order.user, open, context.now()))
            }
            (Request::LinkGet(get), _) => done::<LinkGet>(self.links.get(get.link, context.now())),
            (request, Caller::Device(caller)) => self.begin_as(context, order, &caller, request),
            (Request::GetRosters(get), Caller::Account(own))
                if get.accounts.iter().all(|known| known.account == own) =>
            {
                let account = context.domain().account(own);
                let root = account.map(|account| *account.root());
                let root = root.ok_or(Failure::Forbidden)?;
                begin_rosters(context, &Principal { account: own, root }, get)
            }
            _ => Err(Failure::Forbidden.into()),
        }
    }

    /// Starts a request of a device.
    fn begin_as(
        &mut self,
        context: &mut StateCoreContext,
        order: &mut Order,
        caller: &Device,
        request: &Request,
    ) -> Next {
        let view = View::of(context);
        let now = context.now();
        match request {
            Request::GetRosters(get) => begin_rosters(context, &caller.principal, get),
            Request::PutRoster(put) => {
                require_time(context)?;
                let mut links = put.approved.iter().map(|approved| approved.link);
                if links.any(|link| !self.links.has(link, now)) {
                    return Err(Failure::NotFound.into());
                }
                Ok(Step::Check(None))
            }
            Request::DescribeAccounts(describe) => {
                done::<DescribeAccounts>(Ok(view.describe(caller, describe)))
            }
            Request::FindAccount(find) => done::<FindAccount>(view.find_account(caller, find)),
            Request::FindChannel(find) => done::<FindChannel>(view.find_channel(caller, find)),
            Request::ListChannels(list) => done::<ListChannels>(Ok(view.list_channels(list))),
            Request::PutPackages(_) | Request::Create(_) => {
                require_time(context)?;
                Ok(Step::Check(None))
            }
            Request::ClaimPackages(claim) => self.begin_claim(context, caller, claim),
            Request::Sync(_) => done::<Sync>(Ok(view.sync(caller))),
            Request::Commit(commit) => self.begin_commit(context, order, caller, commit),
            Request::Leave(leave) => {
                change::<Leave>(|update| view.leave(caller, leave.conversation, update))
            }
            Request::Fetch(fetch) => begin_fetch(&view, caller, fetch),
            Request::Download(download) => self.begin_download(context, caller, download),
            Request::Acknowledge(positions) => {
                acknowledge(context, caller, positions);
                done::<Acknowledge>(Ok(()))
            }
            Request::Close(close) => {
                change::<Close>(|update| view.close(caller, close.conversation, update))
            }
            // Messages are collected, and the first arms are there for everybody.
            Request::Send(_) | Request::LinkOpen(_) | Request::LinkGet(_) => {
                Err(RuntimeError::InvalidValue.into())
            }
        }
    }

    /// Goes on with the rows that storage has read.
    pub(super) fn go_on_with_rows(
        &mut self,
        context: &mut StateCoreContext,
        order: &mut Order,
        reading: Reading,
        records: Vec<ReadRecord>,
    ) -> Next {
        let rows = Rows::open(context, records);
        let request = Arc::clone(&order.request);
        match (reading, &*request, order.caller) {
            (Reading::Rosters(entries), Request::GetRosters(get), _) => {
                finish_rosters(get, entries, rows)
            }
            (Reading::Installed(roster, number), Request::PutRoster(put), _) => {
                self.compare_roster(context, put, roster, Some((number, rows)))
            }
            (Reading::Entries(span), Request::Fetch(fetch), Caller::Device(caller)) => {
                self.finish_fetch(context, &caller, fetch, span, rows)
            }
            (Reading::Packages(picked), Request::ClaimPackages(claim), Caller::Device(caller)) => {
                self.packages_read(context, &caller, claim, picked, rows)
            }
            (Reading::Object(key), _, _) => {
                self.object_read(context, key, rows)?;
                self.begin(context, order)
            }
            _ => Err(RuntimeError::InvalidValue.into()),
        }
    }

    /// Goes on with what a worker has found.
    pub(super) fn go_on_checked(
        &mut self,
        context: &StateCoreContext,
        order: &Order,
        output: ConversationJobOutput,
    ) -> Next {
        let Caller::Device(caller) = order.caller else {
            return Err(RuntimeError::InvalidValue.into());
        };
        require_time(context)?;
        let view = View::of(context);
        match (output, &*order.request) {
            (ConversationJobOutput::Roster(roster), Request::PutRoster(put)) => {
                let roster = roster.map_err(Failure::from)?;
                self.compare_roster(context, put, roster, None)
            }
            (ConversationJobOutput::Packages(expiry), Request::PutPackages(put)) => {
                let expiry = expiry.map_err(|refusal| refusal.answer(0, 0))?;
                change::<PutPackages>(|update| view.put_packages(&caller, put, &expiry, update))
            }
            (ConversationJobOutput::Conversation(new), Request::Create(create)) => {
                let new = new.map_err(|refusal| refusal.answer(0, 0))?;
                change::<Create>(|update| view.create(&caller, create, *new, update))
            }
            (ConversationJobOutput::Epoch(next), Request::Commit(commit)) => {
                let known = view.known.get(commit.conversation);
                let known = known.ok_or(Failure::NotFound)?;
                if known.group.as_ref().map(|group| group.number) != order.holds_group {
                    // It was made for an earlier conversation with this ID.
                    return Err(known.stale().into());
                }
                let next = next.map_err(|refusal| self.refuse_commit(context, commit, &refusal))?;
                let step = change::<Commit>(|update| view.commit(&caller, commit, *next, update))?;
                if let Some(budget) = commit_budget(&view, &caller, commit) {
                    self.budgets.charge(context.now(), budget, 1);
                }
                Ok(step)
            }
            (ConversationJobOutput::Failed, _) => {
                context.conversation_check_failed();
                // Asking again would not help.
                Err(Failure::invalid("the relay cannot check this").into())
            }
            _ => Err(RuntimeError::InvalidValue.into()),
        }
    }
}

/// Whoever stores something that carries a time needs to know it.
pub(super) fn require_time(context: &StateCoreContext) -> Result<(), Failure> {
    match context.utc_now() {
        Ok(_) => Ok(()),
        Err(_) => Err(Failure::Unavailable),
    }
}
