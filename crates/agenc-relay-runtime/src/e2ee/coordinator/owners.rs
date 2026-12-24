//! Durable ownership accounts of retained objects (companion 15 and 16).
//!
//! Every table-22 object is owned by the table-23 rows that name it: the
//! sequencer, candidate, proof, policy and membership rows of a conversation,
//! the route and reservation rows, the directory rows of an account, key
//! packages and claims, attach challenges, mailbox items and tokens, replay
//! rows, and the outbox and barrier rows of delivered events. The owning set
//! is derived from those rows, never declared separately, so one derivation
//! serves live batches and startup reconstruction alike. A route row also
//! holds the binding package of the binding it names (companion 11.7 and
//! 15): the batch that binds the route, or installs it at a ReInit
//! activation, stages that package, every later rewrite of the row keeps it,
//! since a route's binding never changes in place, and startup derives it
//! from the package the route was restored from. Only the row's deletion
//! releases it. A route row also holds the device rosters its conversation's
//! statements name (companion 9.3, 9.4, 13.7.3 and 15; `roster_holds`): the
//! roster heads its binding names, the roster each stored leaf-membership
//! proof names, and, for each root a retained policy names, the earliest
//! retained roster of that root that verifies the policy, each charged to
//! the conversation. The batch that stores the statement acquires them and
//! every later rewrite of the row keeps them, also once a later proof
//! replaces the proof that named one; startup derives them from the
//! statements each restored route holds and keeps every roster whose stored
//! account records that route row as a holder. An account's roster row owns
//! only its current roster, so a replaced roster that no live conversation
//! names retires when the account replaces it, unless a device's capability
//! row still holds it: that row holds the roster its head names, against
//! which a restart re-verifies the head (companion 8.5 and 14), until a
//! later head names another roster or the row is deleted, and startup
//! derives the holding from each restored head. Each object's
//! `owner/v1/` row persists what the rows cannot say: the retention class the
//! owners imply, the trusted time of acceptance, and the trusted time the last
//! owner retired. The per-conversation and global disk quotas are charged from
//! the same accounts, once per object however many rows name it.

#![forbid(unsafe_code)]

mod mailbox;

use super::CompanionState;
use crate::state_core::durable::AccountServiceDurableWrite as Write;
use agenc_relay_crypto::SemanticHashDomain;
use agenc_relay_e2ee::ids::semantic_id_of;
use agenc_relay_e2ee::limits::{
    MAX_BINDING_OBJECT, MAX_STORED_BYTES_PER_CONVERSATION, RECOVERY_HEADROOM_BYTES,
};
use agenc_relay_e2ee::object::{ArcWireObject, ArcWireObjectKind, ObjectId};
use agenc_relay_e2ee::objects::conversation::ArcConversationBindingPackage;
use agenc_relay_e2ee::tls::{DecodeBudget, TlsDecode};
use agenc_relay_e2ee::wire::reply::E2eeReplyCode as Code;
use agenc_relay_storage::e2ee_records::delivery_recovery::DeliveryRecoveryRow;
use agenc_relay_storage::e2ee_records::delivery_recovery::outbox::OUTBOX_PREFIX;
use agenc_relay_storage::e2ee_records::{
    ATTACH_ROW_KIND, AttachRow, BARRIER_ROW_KIND, CLAIM_ROW_KIND, ClaimRow,
    DELIVERY_RECOVERY_ROW_KIND, DIRECTORY_ROW_KIND, DirectoryRow, MAILBOX_ROW_KIND, MailboxRow,
    OBJECT_RECORD_KIND, OWNER_ROW_KIND, ObjectOwnerRow, ObjectRow, PACKAGE_ROW_KIND, PackageRow,
    RECOVERY_RECORD_ROW_KIND, RECOVERY_SUBMISSION_ROW_KIND, REPLAY_ROW_KIND, ROUTE_ROW_KIND,
    RecoveryRecordRow, RecoverySubmissionRow, ReplayRow, RetentionClass, RouteRow,
    SEQUENCER_ROW_KIND, SequencerRow, barrier, prefix,
};
use agenc_relay_storage::{
    MAX_RECORD_REFERENCES, PersistentRecordValue, RecordReference, StoredKey, TableId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

/// The table-23 key bytes of one owning row.
pub(crate) type OwnerKey = Vec<u8>;

/// The second recorded for an acceptance or retirement whose trusted time
/// is unknown (`UNDATED_SECOND`): a reconstructed account persisted, or a
/// last owner retired, by a batch admitted without a trusted clock, or an
/// account whose every owner a restore dropped. The next dated batch that
/// touches the account replaces it, and nothing ages by this value.
pub(crate) const UNDATED: u64 = agenc_relay_storage::e2ee_records::UNDATED_SECOND;

/// One object's ownership account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Account {
    /// The `ArcWireObjectKind` wire value.
    pub(crate) kind: u8,
    /// The complete encoded object length.
    pub(crate) size: u64,
    /// The strongest retention class an owner implies.
    pub(crate) retention: RetentionClass,
    /// The trusted acceptance time, or the reconstruction floor.
    pub(crate) accepted_at: u64,
    /// Whether `accepted_at` is a reconstruction floor.
    pub(crate) reconstructed: bool,
    /// The trusted time the last owner retired.
    pub(crate) retired_at: Option<u64>,
    /// Every owning row and the conversation it charges, if any.
    pub(crate) owners: BTreeMap<OwnerKey, Option<[u8; 32]>>,
}

impl Account {
    /// The conversations this object is charged to.
    pub(crate) fn conversations(&self) -> BTreeSet<[u8; 32]> {
        self.owners.values().flatten().copied().collect()
    }

    fn row(&self) -> ObjectOwnerRow {
        ObjectOwnerRow {
            kind: self.kind,
            size: self.size,
            retention: self.retention,
            accepted_at: self.accepted_at,
            reconstructed: self.reconstructed,
            retired_at: self.retired_at,
        }
    }
}

/// Every account, with the indexes the quotas and retirements need.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Ledger {
    accounts: BTreeMap<[u8; 32], Account>,
    by_owner: BTreeMap<OwnerKey, BTreeSet<[u8; 32]>>,
    conversation_bytes: BTreeMap<[u8; 32], u64>,
    mailbox: mailbox::Usage,
    total_bytes: u64,
}

impl Ledger {
    pub(crate) fn account(&self, id: &[u8; 32]) -> Option<&Account> {
        self.accounts.get(id)
    }

    #[cfg(test)]
    pub(crate) fn accounts(&self) -> impl Iterator<Item = (&[u8; 32], &Account)> {
        self.accounts.iter()
    }

    /// The bytes charged to one conversation.
    pub(crate) fn conversation_bytes(&self, conversation: &[u8; 32]) -> u64 {
        self.conversation_bytes
            .get(conversation)
            .copied()
            .unwrap_or(0)
    }

    /// The bytes of every accounted object.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(crate) fn owned_by(&self, owner: &[u8]) -> Option<&BTreeSet<[u8; 32]>> {
        self.by_owner.get(owner)
    }

    /// Every account after `cursor`, in the key order of the `owner/v1/`
    /// rows, so a persisted continuation resumes exactly where a committed
    /// pass stopped.
    pub(crate) fn after(
        &self,
        cursor: Option<[u8; 32]>,
    ) -> impl Iterator<Item = (&[u8; 32], &Account)> {
        let start = cursor.map_or(Unbounded, Excluded);
        self.accounts.range((start, Unbounded))
    }

    /// Drops one account and unwinds every index and charge it made. The
    /// caller invokes this only after the batch that deleted the object and
    /// its `owner/v1/` row committed.
    pub(crate) fn remove(&mut self, id: &[u8; 32]) {
        self.retire_indexes(id);
    }

    /// Installs one account, replacing the previous one and its indexes.
    pub(crate) fn install(&mut self, id: [u8; 32], account: Account) {
        self.retire_indexes(&id);
        self.mailbox.install(&account);
        for owner in account.owners.keys() {
            self.by_owner.entry(owner.clone()).or_default().insert(id);
        }
        for conversation in account.conversations() {
            let bytes = self.conversation_bytes.entry(conversation).or_default();
            *bytes = bytes.saturating_add(account.size);
        }
        self.total_bytes = self.total_bytes.saturating_add(account.size);
        self.accounts.insert(id, account);
    }

    fn retire_indexes(&mut self, id: &[u8; 32]) {
        let Some(previous) = self.accounts.remove(id) else {
            return;
        };
        self.mailbox.retire(&previous);
        for owner in previous.owners.keys() {
            // Every owner of an installed account is indexed.
            let emptied = self.by_owner.get_mut(owner).is_some_and(|ids| {
                ids.remove(id);
                ids.is_empty()
            });
            if emptied {
                self.by_owner.remove(owner);
            }
        }
        for conversation in previous.conversations() {
            let drained = self
                .conversation_bytes
                .get_mut(&conversation)
                .is_some_and(|bytes| {
                    *bytes = bytes.saturating_sub(previous.size);
                    *bytes == 0
                });
            if drained {
                self.conversation_bytes.remove(&conversation);
            }
        }
        self.total_bytes = self.total_bytes.saturating_sub(previous.size);
    }
}

/// One object a row names, with the retention its row implies and the
/// conversation it charges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Owned {
    pub(crate) object_id: [u8; 32],
    pub(crate) retention: RetentionClass,
    pub(crate) conversation: Option<[u8; 32]>,
}

fn owned(object_id: [u8; 32], retention: RetentionClass, conversation: Option<[u8; 32]>) -> Owned {
    Owned {
        object_id,
        retention,
        conversation,
    }
}

/// The retention a stronger class supersedes: a proof outlives ordinary
/// material, which outlives a mailbox payload, which outlives replay state.
fn strength(class: RetentionClass) -> u8 {
    match class {
        RetentionClass::SecurityProof => 3,
        RetentionClass::Ordinary => 2,
        RetentionClass::Mailbox => 1,
        RetentionClass::Replay => 0,
    }
}

fn stronger(left: RetentionClass, right: RetentionClass) -> RetentionClass {
    if strength(right) > strength(left) {
        right
    } else {
        left
    }
}

fn invalid<E>(_: E) -> Code {
    Code::InvalidFragment
}

/// The objects one table-23 row owns. A row kind that names no object owns
/// nothing; an undecodable row is refused.
pub(crate) fn owned_by(key: &StoredKey, kind: u16, body: &[u8]) -> Result<Vec<Owned>, Code> {
    owned_by_in_batch(key, kind, body, &BTreeMap::new())
}

/// [`owned_by`] for a row written by a batch that stages the binding
/// packages `staged`, by binding identifier: a route row also acquires the
/// package of the binding it names when its batch stages it, as the batch
/// that binds a route or installs a ReInit successor does.
fn owned_by_in_batch(
    key: &StoredKey,
    kind: u16,
    body: &[u8],
    staged: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<Vec<Owned>, Code> {
    let bytes = key.as_bytes();
    Ok(match kind {
        ROUTE_ROW_KIND => route_owned(key, body, staged)?,
        agenc_relay_storage::e2ee_records::bound_reservation::KIND => {
            let row = agenc_relay_storage::e2ee_records::bound_reservation::BoundReservation::decode_keyed(key, body).map_err(invalid)?;
            vec![owned(
                row.object,
                RetentionClass::SecurityProof,
                Some(row.conversation),
            )]
        }
        agenc_relay_storage::e2ee_records::binding_admission::KIND => {
            let row = agenc_relay_storage::e2ee_records::binding_admission::BindingAdmissionRow::decode_keyed(key, body).map_err(invalid)?;
            [
                row.previous_binding_object,
                row.binding_object,
                row.terminal_record_object,
            ]
            .map(|id| owned(id, RetentionClass::SecurityProof, Some(row.conversation_id)))
            .to_vec()
        }
        CLAIM_ROW_KIND => claim_owned(body)?,
        SEQUENCER_ROW_KIND => sequencer_owned(key, body)?,
        DIRECTORY_ROW_KIND => directory_owned(body)?,
        PACKAGE_ROW_KIND => package_owned(body)?,
        ATTACH_ROW_KIND => attach_owned(body)?,
        MAILBOX_ROW_KIND => mailbox_owned(body)?,
        REPLAY_ROW_KIND if bytes.starts_with(prefix::REPLAY) => replay_owned(body)?,
        BARRIER_ROW_KIND if bytes.starts_with(prefix::BARRIER_PART) => barrier_owned(body)?,
        DELIVERY_RECOVERY_ROW_KIND if bytes.starts_with(OUTBOX_PREFIX) => outbox_owned(body)?,
        RECOVERY_SUBMISSION_ROW_KIND => recovery_submission_owned(key, body)?,
        RECOVERY_RECORD_ROW_KIND => recovery_record_owned(key, body)?,
        // Other key families of these kinds (delivery owners, ACK ranges, cut
        // pages, barrier heads, origin sequences) name no retained object.
        _ => vec![],
    })
}

fn route_owned(
    key: &StoredKey,
    body: &[u8],
    staged: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<Vec<Owned>, Code> {
    let row = RouteRow::decode(body).map_err(invalid)?;
    let conversation = RouteRow::parse_key(key).map_err(invalid)?;
    let id = *ObjectId::compute(&row.route_state).as_bytes();
    let package = staged.get(&row.binding_id).copied();
    Ok(std::iter::once(id)
        .chain(package)
        .map(|id| owned(id, RetentionClass::SecurityProof, Some(conversation)))
        .collect())
}

/// The binding identifier of a staged `conversation_binding` object, or
/// `None` for bytes that are not a decodable binding package.
fn staged_binding_id(bytes: &[u8]) -> Option<[u8; 32]> {
    let mut budget = DecodeBudget::new(MAX_BINDING_OBJECT, 1 << 16);
    let object = ArcWireObject::decode_kind(
        bytes,
        Some(ArcWireObjectKind::ConversationBinding),
        &mut budget,
    )
    .ok()?;
    let mut budget = DecodeBudget::new(MAX_BINDING_OBJECT, 1 << 16);
    let package = ArcConversationBindingPackage::decode_exact(object.body(), &mut budget).ok()?;
    semantic_id_of(SemanticHashDomain::BindingId, &package.binding.tbs).ok()
}

/// Whether a rewrite of the row `owner` keeps holding an object of `kind`
/// that its new body no longer names: a route row keeps its binding package
/// and the rosters its conversation's statements name, while a superseded
/// route state is released. Only the row's deletion releases what it keeps.
fn kept_on_rewrite(owner: &[u8], kind: u8) -> bool {
    owner.starts_with(prefix::ROUTE)
        && (kind == ArcWireObjectKind::ConversationBinding.value()
            || kind == ArcWireObjectKind::DeviceRoster.value())
}

fn claim_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(match ClaimRow::decode(body).map_err(invalid)? {
        ClaimRow::Reservation {
            reservation_object_id,
            ..
        } => vec![owned(reservation_object_id, RetentionClass::Ordinary, None)],
        ClaimRow::Lock { .. } => vec![],
    })
}

fn directory_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(match DirectoryRow::decode(body).map_err(invalid)? {
        DirectoryRow::Identity {
            object_id,
            chain_object_ids,
            ..
        } => std::iter::once(object_id)
            .chain(chain_object_ids)
            .map(|id| owned(id, RetentionClass::SecurityProof, None))
            .collect(),
        DirectoryRow::Roster { object_id, .. } | DirectoryRow::BindingLock { object_id, .. } => {
            vec![owned(object_id, RetentionClass::SecurityProof, None)]
        }
        DirectoryRow::Capability { object_id, .. } => {
            vec![owned(object_id, RetentionClass::Ordinary, None)]
        }
    })
}

fn package_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(match PackageRow::decode(body).map_err(invalid)? {
        PackageRow::Package { object_id, .. } => {
            vec![owned(object_id, RetentionClass::Ordinary, None)]
        }
        PackageRow::Claim { object_id, .. } => object_id
            .map(|id| owned(id, RetentionClass::Ordinary, None))
            .into_iter()
            .collect(),
    })
}

fn attach_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(AttachRow::decode(body)
        .map_err(invalid)?
        .challenge
        .map(|challenge| owned(challenge.object_id, RetentionClass::Ordinary, None))
        .into_iter()
        .collect())
}

fn mailbox_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(match MailboxRow::decode(body).map_err(invalid)? {
        MailboxRow::Item { object_id, .. }
        | MailboxRow::Token { object_id, .. }
        | MailboxRow::Ack { object_id, .. } => {
            vec![owned(object_id, RetentionClass::Mailbox, None)]
        }
    })
}

fn replay_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    let row = ReplayRow::decode(body).map_err(invalid)?;
    Ok(std::iter::once(row.request_object_id)
        .chain(row.result_object_id)
        .chain(row.response_object_ids)
        .map(|id| owned(id, RetentionClass::Replay, None))
        .collect())
}

fn barrier_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    let part = barrier::BarrierPart::decode(body).map_err(invalid)?;
    Ok(std::iter::once(part.event_object_id)
        .chain(part.payload_object_id)
        .map(|id| owned(id, RetentionClass::Replay, None))
        .collect())
}

fn outbox_owned(body: &[u8]) -> Result<Vec<Owned>, Code> {
    Ok(match DeliveryRecoveryRow::decode(body).map_err(invalid)? {
        DeliveryRecoveryRow::Outbox(row) => std::iter::once(row.event_object_id())
            .chain(row.payload_object_id())
            .map(|id| owned(id, RetentionClass::Replay, None))
            .collect(),
        DeliveryRecoveryRow::Owner(_)
        | DeliveryRecoveryRow::CutPage(_)
        | DeliveryRecoveryRow::Barrier(_) => vec![],
    })
}

fn recovery_submission_owned(key: &StoredKey, body: &[u8]) -> Result<Vec<Owned>, Code> {
    let row = RecoverySubmissionRow::decode(body).map_err(invalid)?;
    let (conversation, _) = RecoverySubmissionRow::parse_key(key).map_err(invalid)?;
    let mut owned_objects = vec![owned(
        row.submission_object_id,
        RetentionClass::Ordinary,
        Some(conversation),
    )];
    if row.element_retained {
        // Records and closes are the proofs a recovery adopts; references
        // are the ordinary material they name.
        let class = if row.element_kind == 3 {
            RetentionClass::Ordinary
        } else {
            RetentionClass::SecurityProof
        };
        owned_objects.push(owned(row.element_object_id, class, Some(conversation)));
    }
    Ok(owned_objects)
}

fn recovery_record_owned(key: &StoredKey, body: &[u8]) -> Result<Vec<Owned>, Code> {
    let row = RecoveryRecordRow::decode(body).map_err(invalid)?;
    let (conversation, _) = RecoveryRecordRow::parse_key(key).map_err(invalid)?;
    Ok(vec![owned(
        row.record_object_id,
        RetentionClass::SecurityProof,
        Some(conversation),
    )])
}

fn sequencer_owned(key: &StoredKey, body: &[u8]) -> Result<Vec<Owned>, Code> {
    let row = SequencerRow::decode(body).map_err(invalid)?;
    let conversation = sequencer_conversation(key)?;
    Ok(match row {
        SequencerRow::Record {
            record_object_id,
            security_proof,
            ..
        } => {
            let class = if security_proof {
                RetentionClass::SecurityProof
            } else {
                RetentionClass::Ordinary
            };
            vec![owned(record_object_id, class, Some(conversation))]
        }
        SequencerRow::Candidate {
            commit_object_id, ..
        } => vec![owned(
            commit_object_id,
            RetentionClass::Ordinary,
            Some(conversation),
        )],
        SequencerRow::Proof { object_id, .. } => {
            vec![owned(
                object_id,
                RetentionClass::Ordinary,
                Some(conversation),
            )]
        }
        SequencerRow::Policy { object_id, .. } | SequencerRow::Membership { object_id, .. } => {
            vec![owned(
                object_id,
                RetentionClass::SecurityProof,
                Some(conversation),
            )]
        }
    })
}

/// The conversation a sequencer row's key names.
fn sequencer_conversation(key: &StoredKey) -> Result<[u8; 32], Code> {
    let bytes = key.as_bytes();
    if bytes.starts_with(prefix::RECORD) {
        SequencerRow::parse_record_key(key).map(|(conversation, _)| conversation)
    } else if bytes.starts_with(prefix::CANDIDATE) {
        SequencerRow::parse_candidate_key(key).map(|(conversation, _)| conversation)
    } else if bytes.starts_with(prefix::POLICY) {
        SequencerRow::parse_policy_key(key).map(|(conversation, _)| conversation)
    } else if bytes.starts_with(prefix::MEMBERSHIP) {
        SequencerRow::parse_membership_key(key).map(|(conversation, ..)| conversation)
    } else {
        SequencerRow::parse_proof_key(key).map(|parts| parts.conversation_id)
    }
    .map_err(invalid)
}

/// The accounts one batch changes, and the owner rows that persist them.
pub(crate) struct Staged {
    accounts: BTreeMap<[u8; 32], Account>,
    pub(crate) writes: Vec<Write>,
}

impl Staged {
    /// Installs the accounts; the owner rows are already part of the batch.
    pub(crate) fn apply(self, state: &mut CompanionState) {
        for (id, account) in self.accounts {
            state.owners.install(id, account);
        }
        sync_conversation_bytes(state);
    }
}

/// Mirrors the ledger's per-conversation charge into each retained
/// conversation's `stored_bytes` after a collector released accounts.
pub(crate) fn sync_charges(state: &mut CompanionState) {
    sync_conversation_bytes(state);
}

/// Mirrors the ledger's per-conversation charge into each retained
/// conversation's `stored_bytes`.
fn sync_conversation_bytes(state: &mut CompanionState) {
    for (conversation, bytes) in &state.owners.conversation_bytes {
        if let Some(retained) = state.conversations.get_mut(conversation) {
            retained.stored_bytes = *bytes;
        }
    }
}

/// The sizes and kinds of the objects a batch may account for.
struct Sizes<'a> {
    state: &'a CompanionState,
    staged: BTreeMap<[u8; 32], (u8, u64)>,
}

impl Sizes<'_> {
    fn of(&self, id: &[u8; 32]) -> Option<(u8, u64)> {
        if let Some(found) = self.staged.get(id) {
            return Some(*found);
        }
        if let Some(account) = self.state.owners.account(id) {
            return Some((account.kind, account.size));
        }
        let bytes = self.state.objects.get(id)?;
        let (kind, _) = ArcWireObject::peek(bytes).ok()?;
        Some((kind.value(), u64::try_from(bytes.len()).ok()?))
    }
}

/// The account of `id` as this batch will leave it: the retained account
/// copied on first touch, or a fresh one for an object the batch introduces.
/// A reconstructed account without a trusted acceptance time takes this
/// batch's time as its floor. `None` is an object this coordinator does not
/// retain, which no row can charge.
fn account_of<'a>(
    sizes: &Sizes<'_>,
    touched: &'a mut BTreeMap<[u8; 32], Account>,
    id: [u8; 32],
    now: u64,
) -> Result<Option<&'a mut Account>, Code> {
    if let std::collections::btree_map::Entry::Vacant(slot) = touched.entry(id) {
        let account = match sizes.state.owners.account(&id) {
            Some(existing) => {
                let mut copied = existing.clone();
                // An unknown acceptance time takes this batch's trusted
                // time as its floor, or stays undated without one.
                if copied.accepted_at == 0 || (copied.accepted_at == UNDATED && now != 0) {
                    copied.accepted_at = if now == 0 { UNDATED } else { now };
                    copied.reconstructed = true;
                }
                copied
            }
            None => {
                let Some((kind, size)) = sizes.of(&id) else {
                    return Ok(None);
                };
                Account {
                    kind,
                    size,
                    retention: RetentionClass::Replay,
                    accepted_at: now,
                    reconstructed: false,
                    retired_at: None,
                    owners: BTreeMap::new(),
                }
            }
        };
        slot.insert(account);
    }
    touched.get_mut(&id).map(Some).ok_or(Code::InvalidFragment)
}

/// Derives every ownership change of `writes` against `state`, checks the
/// per-conversation, headroom and global quotas, and returns the owner rows
/// to add to the batch. Nothing here allocates a durable row before the
/// quota admitted it; a refusal leaves the batch unstaged.
pub(crate) fn stage(
    state: &CompanionState,
    network_id: &[u8; 32],
    writes: &[Write],
    now: u64,
    security_mutation: bool,
    global_limit: u64,
    mailbox_limit: u64,
) -> Result<Staged, Code> {
    let invalid = |_| Code::InvalidFragment;
    let touched = derive(state, network_id, writes, now)?;
    check_quotas(state, &touched, security_mutation, global_limit)?;
    mailbox::check(&state.owners, &touched, mailbox_limit)?;
    let mut staged_writes = Vec::with_capacity(touched.len());
    for (id, account) in &touched {
        if account.owners.len() > MAX_RECORD_REFERENCES {
            return Err(Code::RateLimited);
        }
        let references = account
            .owners
            .keys()
            .map(|owner| {
                StoredKey::new(owner.clone())
                    .and_then(|key| RecordReference::new(TableId::E2eeState, key))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let body = account.row().encode().map_err(invalid)?;
        let encoded = PersistentRecordValue::new(
            TableId::E2eeState,
            OWNER_ROW_KIND,
            1,
            0,
            None,
            references,
            body,
        )
        .and_then(|value| value.encode())
        .map_err(invalid)?;
        let key = ObjectOwnerRow::key(id).map_err(invalid)?;
        staged_writes
            .push(Write::put(TableId::E2eeState, key, encoded).map_err(|_| Code::InvalidFragment)?);
    }
    Ok(Staged {
        accounts: touched,
        writes: staged_writes,
    })
}

/// The accounts `writes` change. A batch that introduces an account or an
/// owner needs a trusted time; without one (`now == 0`) it is refused
/// rather than dated, while a batch that only retires owners records an
/// undated retirement.
fn derive(
    state: &CompanionState,
    network_id: &[u8; 32],
    writes: &[Write],
    now: u64,
) -> Result<BTreeMap<[u8; 32], Account>, Code> {
    let invalid = |_| Code::InvalidFragment;
    let mut sizes = Sizes {
        state,
        staged: BTreeMap::new(),
    };
    // The binding packages this batch stages, by binding identifier.
    let mut staged_bindings = BTreeMap::new();
    for write in writes {
        let Some((TableId::E2eeObject, _, encoded)) = write.encoded_record() else {
            continue;
        };
        let value = PersistentRecordValue::decode(TableId::E2eeObject, encoded).map_err(invalid)?;
        // Table 22 admits only object records; the codec refused anything else.
        (value.record_kind() == OBJECT_RECORD_KIND)
            .then_some(())
            .ok_or(Code::InvalidFragment)?;
        let row = ObjectRow::decode(value.body()).map_err(invalid)?;
        let id = *ObjectId::compute(&row.bytes).as_bytes();
        let kind = row.kind().map_err(invalid)?;
        if kind == ArcWireObjectKind::ConversationBinding
            && let Some(binding_id) = staged_binding_id(&row.bytes)
        {
            staged_bindings.insert(binding_id, id);
        }
        let size = u64::try_from(row.bytes.len()).map_err(|_| Code::RateLimited)?;
        sizes.staged.insert(id, (kind.value(), size));
    }

    let mut touched: BTreeMap<[u8; 32], Account> = BTreeMap::new();
    // Whether the batch introduces an account or an owner, which needs a
    // trusted acceptance time; retirements alone can be left undated.
    let mut dated = false;
    for write in writes {
        match write {
            Write::Put { table, key, .. } if *table == TableId::E2eeState => {
                // A put always carries its encoded record.
                let (_, _, encoded) = write.encoded_record().ok_or(Code::InvalidFragment)?;
                let value =
                    PersistentRecordValue::decode(TableId::E2eeState, encoded).map_err(invalid)?;
                if value.record_kind() == OWNER_ROW_KIND {
                    // Only this module writes owner rows.
                    return Err(Code::InvalidFragment);
                }
                let owner = key.as_bytes().to_vec();
                let new: Vec<Owned> =
                    owned_by_in_batch(key, value.record_kind(), value.body(), &staged_bindings)?;
                let named: BTreeSet<[u8; 32]> = new.iter().map(|o| o.object_id).collect();
                // Every object the index names is accounted, so the account exists.
                for previous in state.owners.owned_by(&owner).into_iter().flatten() {
                    let kept = state
                        .owners
                        .account(previous)
                        .is_some_and(|account| kept_on_rewrite(&owner, account.kind));
                    if !named.contains(previous) && !kept {
                        account_of(&sizes, &mut touched, *previous, now)?
                            .ok_or(Code::InvalidFragment)?
                            .owners
                            .remove(&owner);
                    }
                }
                for item in new {
                    let Some(account) = account_of(&sizes, &mut touched, item.object_id, now)?
                    else {
                        continue;
                    };
                    account.retention = stronger(account.retention, item.retention);
                    if account
                        .owners
                        .insert(owner.clone(), item.conversation)
                        .is_none()
                    {
                        dated = true;
                    }
                    account.retired_at = None;
                }
            }
            Write::Delete { table, key } if *table == TableId::E2eeState => {
                let owner = key.as_bytes().to_vec();
                for previous in state.owners.owned_by(&owner).into_iter().flatten() {
                    account_of(&sizes, &mut touched, *previous, now)?
                        .ok_or(Code::InvalidFragment)?
                        .owners
                        .remove(&owner);
                }
            }
            _ => {}
        }
    }
    dated |= hold_named_rosters(state, network_id, writes, &sizes, &mut touched, now)?;
    dated |= hold_capability_rosters(state, writes, &sizes, &mut touched, now)?;
    // An object put without any owner is accounted as already retired.
    for id in sizes.staged.keys() {
        if !touched.contains_key(id) && state.owners.account(id).is_none() {
            account_of(&sizes, &mut touched, *id, now)?;
            dated = true;
        }
    }
    if dated && now == 0 {
        return Err(Code::RateLimited);
    }
    let retired_at = if now == 0 { UNDATED } else { now };
    for account in touched.values_mut() {
        if account.owners.is_empty() {
            // A retirement dated by an earlier trusted batch keeps its time;
            // an undated one takes this batch's trusted time.
            if account
                .retired_at
                .is_none_or(|at| at == UNDATED && now != 0)
            {
                account.retired_at = Some(retired_at);
            }
        }
    }
    Ok(touched)
}

/// Makes the route row of each statement's conversation a holder, charged to
/// that conversation, of every roster the statements `writes` store name
/// (`roster_holds`). A roster whose account already lists
/// `MAX_RECORD_REFERENCES` owners is retained by them and takes no further
/// holder, so naming it refuses no batch. Returns whether a holder was
/// added, which needs a trusted time.
fn hold_named_rosters(
    state: &CompanionState,
    network_id: &[u8; 32],
    writes: &[Write],
    sizes: &Sizes<'_>,
    touched: &mut BTreeMap<[u8; 32], Account>,
    now: u64,
) -> Result<bool, Code> {
    let mut dated = false;
    for (conversation, roster) in super::roster_holds::of_batch(state, network_id, writes) {
        let holder = RouteRow::key(&conversation)
            .map_err(invalid)?
            .as_bytes()
            .to_vec();
        let current = touched
            .get(&roster)
            .or_else(|| state.owners.account(&roster));
        if current.is_some_and(|account| {
            account.owners.contains_key(&holder) || account.owners.len() >= MAX_RECORD_REFERENCES
        }) {
            continue;
        }
        let held = account_of(sizes, touched, roster, now)?.map(|account| {
            account.retention = stronger(account.retention, RetentionClass::SecurityProof);
            account.owners.insert(holder, Some(conversation));
            account.retired_at = None;
        });
        dated |= held.is_some();
    }
    Ok(dated)
}

/// Makes each capability row `writes` stores a holder of the resident
/// roster its device's head names, not charged to any conversation: a
/// restart re-verifies the head against that roster (companion 8.5 and
/// 14). The row holds the roster only while its head names it, so a
/// rewrite naming the next roster releases the earlier one, as the row's
/// deletion does. A roster that already lists `MAX_RECORD_REFERENCES`
/// owners is retained by them and takes no further holder, so naming it
/// refuses no publication. Returns whether a holder was added, which needs
/// a trusted time.
fn hold_capability_rosters(
    state: &CompanionState,
    writes: &[Write],
    sizes: &Sizes<'_>,
    touched: &mut BTreeMap<[u8; 32], Account>,
    now: u64,
) -> Result<bool, Code> {
    let mut dated = false;
    for (holder, roster) in capability_holders_in(state, writes)? {
        let current = touched
            .get(&roster)
            .or_else(|| state.owners.account(&roster));
        if current.is_some_and(|account| account.owners.len() >= MAX_RECORD_REFERENCES) {
            continue;
        }
        let held = account_of(sizes, touched, roster, now)?.map(|account| {
            account.retention = stronger(account.retention, RetentionClass::SecurityProof);
            account.retired_at = None;
            account.owners.insert(holder, None).is_none()
        });
        dated |= held.unwrap_or(false);
    }
    Ok(dated)
}

/// The capability rows `writes` stores, each with the resident roster its
/// head names.
fn capability_holders_in(
    state: &CompanionState,
    writes: &[Write],
) -> Result<Vec<(OwnerKey, [u8; 32])>, Code> {
    let mut holders = Vec::new();
    for write in writes {
        let Some((TableId::E2eeState, key, encoded)) = write.encoded_record() else {
            continue;
        };
        let value = PersistentRecordValue::decode(TableId::E2eeState, encoded).map_err(invalid)?;
        if value.record_kind() != DIRECTORY_ROW_KIND {
            continue;
        }
        if let DirectoryRow::Capability { roster_id, .. } =
            DirectoryRow::decode(value.body()).map_err(invalid)?
        {
            let roster = super::roster_holds::named(state, &roster_id);
            holders.extend(roster.map(|roster| (key.as_bytes().to_vec(), roster)));
        }
    }
    Ok(holders)
}

/// Charges every touched conversation and the global ceiling before the batch
/// stages: an object counts once per conversation, a proof-producing batch
/// must leave the recovery headroom free, and a refusal changes nothing.
fn check_quotas(
    state: &CompanionState,
    touched: &BTreeMap<[u8; 32], Account>,
    security_mutation: bool,
    global_limit: u64,
) -> Result<(), Code> {
    let mut conversation_delta: BTreeMap<[u8; 32], i128> = BTreeMap::new();
    let mut total_delta: i128 = 0;
    for (id, account) in touched {
        let previous = state.owners.account(id);
        let previous_conversations = previous.map(Account::conversations).unwrap_or_default();
        let size = i128::from(account.size);
        for conversation in account.conversations() {
            if !previous_conversations.contains(&conversation) {
                *conversation_delta.entry(conversation).or_default() += size;
            }
        }
        for conversation in previous_conversations {
            if !account.conversations().contains(&conversation) {
                *conversation_delta.entry(conversation).or_default() -= size;
            }
        }
        if previous.is_none() {
            total_delta += size;
        }
    }
    let quota = i128::from(MAX_STORED_BYTES_PER_CONVERSATION);
    let headroom = i128::from(RECOVERY_HEADROOM_BYTES);
    for (conversation, delta) in conversation_delta {
        let projected = i128::from(state.owners.conversation_bytes(&conversation)) + delta;
        if projected > quota || (security_mutation && delta > 0 && projected + headroom > quota) {
            return Err(Code::RateLimited);
        }
    }
    if global_limit != 0
        && i128::from(state.owners.total_bytes()) + total_delta > i128::from(global_limit)
    {
        return Err(Code::RateLimited);
    }
    Ok(())
}

/// Startup reconstruction: the accounts read back, the retained objects'
/// identities, and the owners derived from every row, reconciled once all
/// rows are known.
#[derive(Default)]
pub(crate) struct Rebuild {
    objects: BTreeMap<[u8; 32], (u8, u64)>,
    stored: BTreeMap<[u8; 32], (ObjectOwnerRow, BTreeSet<OwnerKey>)>,
    derived: BTreeMap<[u8; 32], DerivedOwners>,
    /// The conversations whose route rows were read, by row key.
    routes: BTreeMap<OwnerKey, [u8; 32]>,
    /// The network whose root chains verify the rosters a policy names.
    network_id: [u8; 32],
    diagnostics: Diagnostics,
}

/// What reconstruction had to conclude without complete evidence. Nothing
/// here deletes: an object without trustworthy ownership evidence is
/// retained, its account rebuilt from the authoritative rows, and its age
/// left unknown until a later batch dates it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Diagnostics {
    /// Objects without an account, rebuilt without a trusted acceptance time.
    pub reconstructed: usize,
    /// Objects no row names, retained because nothing proves their
    /// retention ended.
    pub unowned: usize,
    /// Accounts whose references, kind, size, or retirement disagree with
    /// the rows that name their object; the rows win.
    pub mismatched: usize,
    /// Accounts of objects that no longer exist, ignored.
    pub orphaned: usize,
    /// Rows or accounts that did not decode, which restore nothing.
    pub undecodable: usize,
}

impl Diagnostics {
    /// Whether reconstruction found every account complete and consistent.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        *self == Self::default()
    }
}

impl Rebuild {
    /// The reconstruction of `network_id`'s store.
    pub(crate) const fn for_network(mut self, network_id: [u8; 32]) -> Self {
        self.network_id = network_id;
        self
    }

    /// Records the identity, kind and size of one retained object.
    pub(crate) fn admit_object(&mut self, key: &StoredKey, value: &PersistentRecordValue) {
        let parsed = ObjectRow::decode(value.body()).ok().and_then(|row| {
            Some((
                row.kind().ok()?.value(),
                u64::try_from(row.bytes.len()).ok()?,
            ))
        });
        let id: Option<[u8; 32]> = key.as_bytes().try_into().ok();
        match (id, parsed) {
            (Some(id), Some(meta)) => {
                self.objects.insert(id, meta);
            }
            _ => self.diagnostics.undecodable += 1,
        }
    }

    /// Records one owner row. References outside table 23 are not owners
    /// this module wrote, so the account cannot be trusted.
    fn admit_owner(&mut self, key: &StoredKey, value: &PersistentRecordValue) {
        self.diagnostics.undecodable += usize::from(self.owner_account(key, value).is_none());
    }

    fn owner_account(&mut self, key: &StoredKey, value: &PersistentRecordValue) -> Option<()> {
        let id = ObjectOwnerRow::parse_key(key).ok()?;
        let row = ObjectOwnerRow::decode(value.body()).ok()?;
        let references = value
            .references()
            .iter()
            .map(|reference| {
                (reference.table() == TableId::E2eeState)
                    .then(|| reference.key().as_bytes().to_vec())
            })
            .collect::<Option<BTreeSet<_>>>()?;
        self.stored.insert(id, (row, references));
        Some(())
    }

    /// Derives the objects one state row owns.
    pub(crate) fn admit_row(&mut self, key: &StoredKey, value: &PersistentRecordValue) {
        if value.record_kind() == OWNER_ROW_KIND {
            self.admit_owner(key, value);
            return;
        }
        let items = owned_by(key, value.record_kind(), value.body()).unwrap_or_else(|_| {
            self.diagnostics.undecodable += 1;
            Vec::new()
        });
        if value.record_kind() == ROUTE_ROW_KIND
            && let Ok(conversation) = RouteRow::parse_key(key)
        {
            self.routes.insert(key.as_bytes().to_vec(), conversation);
        }
        for item in items {
            let entry = self
                .derived
                .entry(item.object_id)
                .or_insert((item.retention, BTreeMap::new()));
            entry.0 = stronger(entry.0, item.retention);
            entry.1.insert(key.as_bytes().to_vec(), item.conversation);
        }
    }

    /// Reconciles the accounts against the retained objects and the rows
    /// that name them. A stored account is trusted only when it names
    /// exactly those rows with the object's kind and size; otherwise the
    /// rows rebuild it. Nothing is aged by invention: a rebuilt account
    /// keeps a trusted acceptance time only when the stored row proved the
    /// same object.
    pub(crate) fn finish(mut self, state: &mut CompanionState) -> Diagnostics {
        self.derive_held(state);
        let mut ledger = Ledger::default();
        self.diagnostics.orphaned += self
            .stored
            .keys()
            .filter(|id| !self.objects.contains_key(*id))
            .count();
        let objects = std::mem::take(&mut self.objects);
        for (id, (kind, size)) in &objects {
            let account = reconcile(
                &mut self.diagnostics,
                self.stored.get(id),
                self.derived.get(id),
                *kind,
                *size,
            );
            ledger.install(*id, account);
        }
        state.owners = ledger;
        sync_conversation_bytes(state);
        self.diagnostics
    }
}

impl Rebuild {
    /// Adds what a row holds beyond what its body names, from the state the
    /// rows restored: each restored route's row holds the binding package
    /// the route was restored from, every roster its conversation's
    /// statements name (`roster_holds`) and every roster whose stored
    /// account records it as a holder, each charged to the conversation.
    fn derive_held(&mut self, state: &CompanionState) {
        let network_id = &self.network_id;
        let mut resolved = super::roster_holds::Resolved::new();
        let mut packages = Vec::new();
        let mut rosters: BTreeMap<[u8; 32], BTreeMap<OwnerKey, Option<[u8; 32]>>> = BTreeMap::new();
        let restored = self.routes.iter().filter_map(|(owner, conversation)| {
            Some((owner, conversation, state.conversations.get(conversation)?))
        });
        for (owner, conversation, retained) in restored {
            packages.push((retained.binding_object_id, owner.clone(), *conversation));
            let named =
                super::roster_holds::of_conversation(state, network_id, retained, &mut resolved);
            for roster in named {
                let holders = rosters.entry(roster).or_default();
                holders.insert(owner.clone(), Some(*conversation));
            }
        }
        for (roster, recorded) in self.recorded_route_holders(state) {
            rosters.entry(roster).or_default().extend(recorded);
        }
        for (roster, holder) in restored_capability_holders(state) {
            rosters.entry(roster).or_default().insert(holder, None);
        }
        for (object, owner, conversation) in packages {
            let entry = self
                .derived
                .entry(object)
                .or_insert((RetentionClass::SecurityProof, BTreeMap::new()));
            entry.0 = stronger(entry.0, RetentionClass::SecurityProof);
            entry.1.insert(owner, Some(conversation));
        }
        for (roster, holders) in rosters {
            self.hold_roster(roster, holders);
        }
    }

    /// Adds the route rows that hold `roster` to the rows that name it, up
    /// to `MAX_RECORD_REFERENCES` owners in all, as a live batch adds no
    /// holder beyond that: the holders its stored account records come
    /// first, then the others in key order.
    fn hold_roster(&mut self, roster: [u8; 32], holders: BTreeMap<OwnerKey, Option<[u8; 32]>>) {
        let recorded = self.stored.get(&roster).map(|(_, references)| references);
        let (first, rest): (Vec<_>, Vec<_>) = holders.into_iter().partition(|(holder, _)| {
            recorded.is_some_and(|references| references.contains(holder))
        });
        let entry = self
            .derived
            .entry(roster)
            .or_insert((RetentionClass::SecurityProof, BTreeMap::new()));
        entry.0 = stronger(entry.0, RetentionClass::SecurityProof);
        let room = MAX_RECORD_REFERENCES.saturating_sub(entry.1.len());
        entry.1.extend(first.into_iter().chain(rest).take(room));
    }

    /// The restored route rows each stored roster account records as its
    /// holders. A route row keeps every roster it acquired until its
    /// deletion (`kept_on_rewrite`), so it still holds a roster that no
    /// statement it restores names any more, such as the roster of a leaf
    /// proof that a later proof replaced. Only an account whose kind and
    /// size are those of the resident roster object counts.
    fn recorded_route_holders(
        &self,
        state: &CompanionState,
    ) -> BTreeMap<[u8; 32], BTreeMap<OwnerKey, Option<[u8; 32]>>> {
        let roster = ArcWireObjectKind::DeviceRoster.value();
        let mut held = BTreeMap::new();
        for (id, (row, references)) in &self.stored {
            if row.kind != roster || self.objects.get(id) != Some(&(row.kind, row.size)) {
                continue;
            }
            let restored = references.iter().filter_map(|reference| {
                let conversation = self.routes.get(reference)?;
                state
                    .conversations
                    .contains_key(conversation)
                    .then(|| (reference.clone(), Some(*conversation)))
            });
            let holders: BTreeMap<OwnerKey, Option<[u8; 32]>> = restored.collect();
            if !holders.is_empty() {
                held.insert(*id, holders);
            }
        }
        held
    }
}

/// The resident roster each restored capability head names, with that
/// head's capability row, which holds it (`hold_capability_rosters`).
fn restored_capability_holders(state: &CompanionState) -> Vec<([u8; 32], OwnerKey)> {
    state
        .capabilities
        .keys()
        .filter_map(|(digest, device)| {
            let head = state
                .directory
                .account(digest)
                .and_then(|entry| entry.capabilities.get(device));
            let roster = head.and_then(|head| super::roster_holds::named(state, &head.roster_id));
            let holder = DirectoryRow::capability_key(digest, device).ok();
            roster.zip(holder.map(|key| key.as_bytes().to_vec()))
        })
        .collect()
}

type StoredAccount = (ObjectOwnerRow, BTreeSet<OwnerKey>);
type DerivedOwners = (RetentionClass, BTreeMap<OwnerKey, Option<[u8; 32]>>);

/// One object's account after reconciliation, counting what the evidence
/// could not support.
fn reconcile(
    diagnostics: &mut Diagnostics,
    stored: Option<&StoredAccount>,
    derived: Option<&DerivedOwners>,
    kind: u8,
    size: u64,
) -> Account {
    // An object no row names has the weakest class, as a fresh account
    // does before its first owner; its age, not its class, retains it.
    let empty = (RetentionClass::Replay, BTreeMap::new());
    let (retention, owners) = derived.unwrap_or(&empty);
    let same_object = stored.is_some_and(|(row, _)| row.kind == kind && row.size == size);
    let consistent = stored.is_some_and(|(row, references)| {
        same_object
            && *references == owners.keys().cloned().collect::<BTreeSet<_>>()
            && row.retired_at.is_some() == owners.is_empty()
    });
    let mut account = Account {
        kind,
        size,
        retention: *retention,
        accepted_at: 0,
        reconstructed: true,
        retired_at: None,
        owners: owners.clone(),
    };
    match stored {
        Some((row, _)) if consistent => {
            account.retention = stronger(row.retention, *retention);
            account.accepted_at = row.accepted_at;
            account.reconstructed = row.reconstructed;
            account.retired_at = row.retired_at;
        }
        Some((row, _)) => {
            diagnostics.mismatched += 1;
            if same_object {
                account.retention = stronger(row.retention, *retention);
                account.accepted_at = row.accepted_at;
            }
        }
        None => diagnostics.reconstructed += 1,
    }
    if !consistent && owners.is_empty() {
        diagnostics.unowned += 1;
    }
    account
}
