//! The coordinator side of the companion profile (companion Sections 11.5,
//! 11.6, 12, 13): every federation opcode executes here against the pure
//! domain models, produces one exact result with its response objects and
//! event copies, and commits as one durable batch beside the base state.
//!
//! The coordinator never decrypts. It sequences Commits by signing receipts
//! with the sequencer key, stores opaque objects under their IDs, dispenses
//! one-use KeyPackages, runs device mailboxes, and projects route state.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agenc_relay_crypto::{Ed25519SecretKey, SemanticHashDomain, SignatureDomain, sign_canonical};
use agenc_relay_domain::e2ee::RouteTable;
use agenc_relay_domain::e2ee::directory::Directory;
use agenc_relay_domain::e2ee::lifecycle::Lifecycle;
use agenc_relay_domain::e2ee::mailbox::Mailboxes;
use agenc_relay_domain::e2ee::projection::RouteEntitlements;
use agenc_relay_domain::e2ee::sequencer_log::SequencerLog;
use agenc_relay_e2ee::error::E2eeError;
use agenc_relay_e2ee::federation::frames::{CompanionFrame, Correlation};
use agenc_relay_e2ee::identity::{VerifiedCapabilities, VerifiedRoot, VerifiedRoster};
use agenc_relay_e2ee::ids::semantic_id_of;
use agenc_relay_e2ee::object::{ArcWireObject, ArcWireObjectKind};
use agenc_relay_e2ee::sequencer::SequencerKeySet;
use agenc_relay_e2ee::tls::TlsEncode;
use agenc_relay_e2ee::wire::assembly::{
    AssemblyKey, Direction, E2eeAssembler, Ingest, QuotaLimits, QuotaScopes, RecentCeiling, Sender,
};
use agenc_relay_e2ee::wire::carrier::CarrierCommand;
use agenc_relay_e2ee::wire::reply::E2eeReplyCode;
use agenc_relay_federation_wire::FederationLineText;
use agenc_relay_storage::e2ee_records::ReplayRow;
use agenc_relay_types::ServerId;

use crate::federation::LinkId;
use crate::state_core::durable::AccountServiceDurableWrite;

mod bound_reservation;
mod delivery_owner;
mod direct_release;
mod direct_renewal;
pub(crate) mod object_read;
pub(crate) use delivery_owner::acknowledgement::read::{
    Job as AckReadJob, Request as AckReadRequest,
};
pub(crate) use delivery_owner::restore::replay::Request as ReplayRestoreRequest;
pub(crate) use delivery_owner::retention::cleanup as replay_cleanup;
pub(crate) use delivery_owner::retention::maintenance::{
    Candidate as ReplayMaintenanceCandidate, Job as ReplayMaintenanceJob,
    Prepared as PreparedReplayMaintenance,
};
mod empty_claims;
pub mod events;
pub mod execute;
pub(crate) mod mailbox_expiry;
mod mailbox_restore;
mod membership_restore;
pub(crate) mod object_expiry;
pub mod ops;
pub(crate) mod owners;
mod recovery_gates;
pub(crate) mod recovery_lineage;
pub mod request;
pub(crate) mod request_expiry;
mod reservations;
mod resident;
pub(crate) mod response_read;
pub mod results;
mod roster_holds;
mod roster_snapshots;
mod sequencer_signing;
pub(crate) mod signer_startup;
pub use signer_startup::SignerReport;
mod startup;
pub mod sync;
#[cfg(test)]
pub(crate) mod tests;

/// The largest retained in-memory object set, in bytes, before new objects
/// are refused with `E2EE_RATE_LIMITED`.
pub const MAX_RETAINED_OBJECT_BYTES: usize = 256 * 1024 * 1024;
/// Requests one peer may queue behind an in-flight batch, and requests one
/// peer may hold open waiting for their payloads.
pub const MAX_QUEUED_COMPANION_REQUESTS: usize = 64;

/// The signing material and identity of the logical sequencer.
pub struct SequencerSigner {
    /// The private key.
    pub key: Ed25519SecretKey,
    /// The credential identifier of the key.
    pub credential_id: [u8; 32],
}

/// The at most three private signers a coordinator holds, one per
/// companion 9.2.1 role: the active signer every new binding pins, the
/// successor signer present while the advertised set holds a successor, and
/// the retired-retained signer of a credential absent from the advertised set
/// that a live route still pins or an unfinished receipt still names.
pub struct SequencerSigners {
    /// The active signer.
    pub active: SequencerSigner,
    /// The successor signer.
    pub successor: Option<SequencerSigner>,
    /// The retired-retained signer with its public credential, which the
    /// advertised set no longer carries.
    pub retired: Option<(
        SequencerSigner,
        agenc_relay_e2ee::sequencer::VerifiedSequencerCredential,
    )>,
}

impl SequencerSigners {
    /// The signer of `credential_id` in any role.
    #[must_use]
    pub fn owner(&self, credential_id: &[u8; 32]) -> Option<&SequencerSigner> {
        self.issuing_owner(credential_id).or_else(|| {
            self.retired
                .as_ref()
                .map(|(signer, _)| signer)
                .filter(|signer| signer.credential_id == *credential_id)
        })
    }

    /// The signer of `credential_id` that may issue a new receipt: the
    /// active or the successor signer, never the retired-retained one.
    #[must_use]
    pub fn issuing_owner(&self, credential_id: &[u8; 32]) -> Option<&SequencerSigner> {
        std::iter::once(&self.active)
            .chain(self.successor.as_ref())
            .find(|signer| signer.credential_id == *credential_id)
    }
}

impl SequencerSigner {
    /// Signs a TBS under `domain`.
    pub fn sign(
        &self,
        domain: SignatureDomain,
        tbs: &impl TlsEncode,
    ) -> Result<[u8; 64], E2eeError> {
        let encoded = tbs.encode()?;
        sign_canonical(&self.key, domain, &encoded)
            .map(|signature| *signature.as_bytes())
            .map_err(|_| E2eeError::SignatureInvalid)
    }
}

/// One attached companion origin mirrored from the base origin table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompanionOrigin {
    /// The home edge.
    pub home_server_id: [u8; 16],
    /// Server incarnation.
    pub server_incarnation: [u8; 16],
    /// Origin identity.
    pub origin_id: [u8; 16],
    /// Origin generation.
    pub generation: u64,
    /// The next expected operation sequence.
    pub next_sequence: u64,
    /// The authenticated Account ID, absent for a guest.
    pub account_id: Option<[u8; 24]>,
    /// The account digest.
    pub account_digest: Option<[u8; 32]>,
    /// The attached device and its session generation.
    pub device: Option<([u8; 16], u64)>,
    /// The connection nonce registered by the edge.
    pub connection_nonce: [u8; 32],
    /// The base connection identity, for attach challenges.
    pub connection_id: [u8; 16],
    /// The object identifier of the accepted origin state object.
    pub object_id: [u8; 32],
    /// The semantic identifier of the accepted origin state object.
    pub state_id: [u8; 32],
    /// The predecessor state identifier the object named.
    pub previous_state_id: [u8; 32],
    /// Set while the link is down or before the origin is re-declared.
    pub suspended: bool,
    /// Set by EORIGIN DEL or an incarnation change; never cleared.
    pub fenced: bool,
}

/// The origin key of one companion origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct CompanionOriginKey {
    /// Home edge.
    pub home_server_id: [u8; 16],
    /// Server incarnation.
    pub server_incarnation: [u8; 16],
    /// Origin identity.
    pub origin_id: [u8; 16],
}

impl From<&Correlation> for CompanionOriginKey {
    fn from(correlation: &Correlation) -> Self {
        Self {
            home_server_id: correlation.peer_server_id,
            server_incarnation: correlation.server_incarnation,
            origin_id: correlation.origin_id,
        }
    }
}

/// The in-memory companion state the coordinator executes against.
#[derive(Default)]
pub struct CompanionState {
    /// Routes.
    pub routes: RouteTable,
    reservations: reservations::Leases,
    /// Sequencer logs by conversation.
    pub logs: BTreeMap<[u8; 32], SequencerLog>,
    /// (Originating conversation, standalone terminal ID) to its retained
    /// history wrapper. Index ownership follows the wrapper's lifetime.
    terminal_certificates: BTreeMap<([u8; 32], [u8; 32]), [u8; 32]>,
    /// Lifecycles by conversation.
    pub lifecycles: BTreeMap<[u8; 32], Lifecycle>,
    /// The directory.
    pub directory: Directory,
    /// Charged retained no-stock operations; they own no E2EE object.
    empty_claims: empty_claims::Slots,
    /// One retained permit per successful claim or excluded legacy stock row.
    spent_package_rows: BTreeMap<agenc_relay_storage::StoredKey, crate::budget::MemoryPermit>,
    /// Mailboxes.
    pub mailboxes: Mailboxes,
    /// Process-local cuts; opaque mailbox cursors never survive reconstruction.
    pub(crate) mailbox_snapshots: ops::mailbox_snapshot::Store,
    /// Scheduled expiry ownership is independent of candidate snapshot effects.
    pub(crate) mailbox_expiry_armed: Option<u64>,
    /// Monotonic receipt time used before publishing a prepared mailbox or
    /// listing cut.
    pub(crate) mailbox_snapshot_now: u64,
    /// Process-local listing cuts; their cursors never survive
    /// reconstruction.
    pub(crate) listing_snapshots: ops::listing_snapshot::Store,
    /// The armed expiry of the listing cuts, owned apart from their effects.
    pub(crate) listing_expiry_armed: Option<u64>,
    /// Route entitlements per edge.
    pub entitlements: RouteEntitlements,
    /// Companion origins.
    pub origins: BTreeMap<CompanionOriginKey, CompanionOrigin>,
    /// Retained objects by identifier.
    pub objects: BTreeMap<[u8; 32], Vec<u8>>,
    /// Retained object bytes.
    pub object_bytes: usize,
    /// The durable continuation of the expired-object collector.
    pub(crate) object_expiry: object_expiry::Progress,
    /// Replay rows by key.
    pub replays: BTreeMap<agenc_relay_storage::e2ee_records::ReplayKey, ReplayRow>,
    /// Durable next-sequence floors, independent of replay result retention.
    pub origin_sequences:
        BTreeMap<CompanionOriginKey, agenc_relay_storage::e2ee_records::origin::OriginSequenceRow>,
    /// Exact declared recovery provenance retains its memory owner after startup.
    pub(crate) recovery_gates: recovery_gates::Gates,
    /// Retained results and responses by request object identifier.
    pub results: results::Store,
    /// Per-conversation retained state the sequencer needs between records.
    pub conversations: BTreeMap<[u8; 32], ConversationState>,
    /// Gates awaiting the outer owner's independent base-stream validation.
    pub(crate) restored_barriers:
        BTreeMap<ServerId, agenc_relay_storage::e2ee_records::delivery_recovery::DeliveryBarrier>,
    /// Delivery streams per target edge.
    pub streams: BTreeMap<ServerId, events::DeliveryStream>,
    /// Verified root and roster heads by account digest.
    pub principals: BTreeMap<[u8; 32], (VerifiedRoot, VerifiedRoster)>,
    /// Verified capability heads by account digest and device.
    pub capabilities: BTreeMap<([u8; 32], [u8; 16]), VerifiedCapabilities>,
    /// Retained roster snapshot objects by roster identifier, so a statement
    /// naming a predecessor roster resolves as it does at startup
    /// (companion 13.7.3).
    pub(crate) roster_snapshots: roster_snapshots::Index,
    /// The same roster objects by signing root and roster generation, so the
    /// earliest roster that verifies a policy is found without a scan
    /// (`roster_holds`).
    pub(crate) roster_generations: roster_snapshots::Generations,
    /// Roots published before their first roster.
    pub pending_roots: BTreeMap<[u8; 32], VerifiedRoot>,
    /// Outstanding attach challenges by account digest and device.
    pub challenges: BTreeMap<([u8; 32], [u8; 16]), [u8; 32]>,
    /// Binding lock object identifiers by account digest, root, and sequence.
    pub binding_locks: BTreeMap<([u8; 32], [u8; 32]), LockChain>,
    /// Restored object bytes drop before their backing reservations.
    pub(crate) object_memory: BTreeMap<[u8; 32], crate::budget::MemoryPermit>,
    /// The concrete next Direct nonce survives expiry of its signed grant.
    renewals: direct_renewal::Nonces,
    /// Complete reservation address selected by each accepted original BIND.
    bound_reservations: bound_reservation::Grants,
    /// Process backing held for retained binding-admission metadata.
    pub(crate) binding_memory: BTreeMap<([u8; 32], u64), crate::budget::MemoryPermit>,
    /// The durable ownership account of every retained object (companion 15, 16).
    pub(crate) owners: owners::Ledger,
    /// The recovery submissions and records of pending routes (companion 13.7.4).
    pub recovery: recovery_lineage::Recoveries,
}

impl CompanionState {
    /// The device attachment `origin` mirrors when it is the device's
    /// current one: the directory holds that session generation for the
    /// origin's account, and the device is roster-active. An origin keeps
    /// mirroring an attachment another attachment of its device superseded;
    /// such a connection lacks a current attachment and holds no device
    /// (companion 11.6, 11.9 `E2EE_DEVICE_REQUIRED`).
    #[must_use]
    pub(crate) fn current_attachment(&self, origin: &CompanionOrigin) -> Option<([u8; 16], u64)> {
        let digest = origin.account_digest?;
        let (device, session) = origin.device?;
        let active = self
            .directory
            .account(&digest)
            .is_some_and(|entry| entry.device_active(&device));
        (active && self.directory.session_generation(&digest, &device) == session)
            .then_some((device, session))
    }
}

/// The root binding locks of one (account, root fingerprint) by sequence.
pub type LockChain = BTreeMap<u64, LockEntry>;

/// One retained root binding lock: its semantic identifier, which the next
/// lock of the chain names, and its retained object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockEntry {
    /// The lock identifier.
    pub lock_id: [u8; 32],
    /// The retained lock object.
    pub object_id: [u8; 32],
}
/// Approval object IDs by (root fingerprint, device) for one candidate.
pub type ApprovalSlots = BTreeMap<([u8; 32], [u8; 16]), [u8; 32]>;

/// A committed result and its response objects, for exact replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredResult {
    /// The encoded `ArcFederationResult` wire object.
    pub result: Vec<u8>,
    /// Response object identifiers in descriptor order.
    pub responses: Vec<[u8; 32]>,
}

/// The old leaf each signing `(account, device)` acknowledged for one
/// candidate or attempt.
pub type AckSigners = BTreeMap<([u8; 24], [u8; 16]), u32>;

/// Retained per-conversation facts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConversationState {
    /// The current binding package object identifier.
    pub binding_object_id: [u8; 32],
    /// The current binding identifier.
    pub binding: [u8; 32],
    /// The current context core identifier.
    pub context_core_id: [u8; 32],
    /// The context digest carried on BIND.
    pub context_digest: [u8; 32],
    /// The binding's cipher suite.
    pub cipher_suite: u16,
    /// The MLS group identifier.
    pub group_id: Vec<u8>,
    /// The concrete route binding.
    pub route_binding: [u8; 32],
    /// The semantic route lock identifier.
    pub lock_id: [u8; 32],
    /// The channel name hash for a channel route.
    pub channel_name_hash: [u8; 32],
    /// The direct accounts for a direct route.
    pub direct_accounts: Option<([u8; 24], [u8; 24])>,
    /// Object identifiers of retained proofs per subject, canonical.
    pub approvals: BTreeMap<[u8; 32], ApprovalSlots>,
    /// ACK object identifiers per candidate or attempt.
    pub acks: BTreeMap<[u8; 32], BTreeMap<u32, [u8; 32]>>,
    /// The old leaf each proof-identified signing device acknowledged, per
    /// candidate or attempt (companion 13.7.3): one ACK per signer.
    pub ack_signers: BTreeMap<[u8; 32], AckSigners>,
    /// Sequencer record object identifiers by route sequence.
    pub records: BTreeMap<u64, [u8; 32]>,
    /// The retained finality request object per terminal identifier.
    pub proofs: BTreeMap<[u8; 32], [u8; 32]>,
    /// The current route state object identifier.
    pub route_object_id: [u8; 32],
    /// Bytes stored for this conversation.
    pub stored_bytes: u64,
    /// The last validation time accepted on a Commit AAD.
    pub last_validation_time: u64,
    /// The binding's principal accounts, whose rosters resolve policy
    /// approvals and finality votes.
    pub principal_accounts: Vec<[u8; 24]>,
    /// The binding's generation-zero policy identifier.
    pub initial_policy_id: [u8; 32],
    /// The binding's required operational policy identifier.
    pub required_operational_policy_id: [u8; 32],
    /// The policy the last finalization installed: the binding's initial
    /// policy before the first, and the old policy of the next candidate.
    pub current_policy_id: [u8; 32],
    /// The sequencer credential the current accepted context pins: new
    /// receipts are signed under it alone (companion 9.2.1).
    pub sequencer_credential_id: [u8; 32],
    /// The retired credential this route is blocked on: it accepts no
    /// candidate, ReInit attempt or policy change until it closes or an
    /// already issued old-credential transition terminal completes.
    pub blocked_credential_id: Option<[u8; 32]>,
    /// The close this incarnation succeeds, for the route row.
    pub predecessor_close_id: Option<[u8; 32]>,
    /// Published policies by policy identifier (companion 9.3).
    pub policies: BTreeMap<[u8; 32], RetainedPolicy>,
    /// Retained terminal requests below quorum per candidate or attempt,
    /// each owned by its retained-request row until the slot's terminal.
    pub pending_requests: BTreeMap<[u8; 32], std::collections::BTreeSet<[u8; 32]>>,
    /// Council votes counted so far per candidate or attempt (12.4).
    pub vote_ledgers: BTreeMap<[u8; 32], agenc_relay_e2ee::finality::QuorumLedger>,
    /// Accepted leaf-membership proofs by old leaf (companion 13.7.3):
    /// the public device-to-leaf mapping that identifies ACK signers.
    pub memberships: agenc_relay_e2ee::membership::LeafMembershipSet,
    /// Durable vote rows a reload could not count again: the row names no
    /// retained request, no vote of its signer, or a signer on neither
    /// council. Zero on every consistent store; never silently dropped.
    pub unreplayed_votes: u32,
    /// The finalized ReInit Commit that is the accepted state while the old
    /// group is in its ReInit phase, reduced to the hash links its
    /// finalization proof binds, among them the authorized
    /// `transition_target_digest` every attempt is checked against
    /// (companion 13.8). `None` outside the phase, and when the finalization
    /// that entered it carries no proof `AuthorizedReinit::from_proof`
    /// admits, so no attempt can follow it.
    pub reinit: Option<agenc_relay_e2ee::reinit_target::AuthorizedReinit>,
    /// Accepted binding action that fences the old concrete route until BIND.
    pub(crate) pending_binding: Option<BindingFinality>,
    /// All admitted binding generations in this group, excluding its genesis or ReInit anchor.
    pub(crate) binding_admissions:
        BTreeMap<u64, agenc_relay_storage::e2ee_records::binding_admission::BindingAdmissionRow>,
    /// Encoded package bytes accumulated along this group's binding chain.
    pub(crate) binding_chain_bytes: usize,
    /// The facts of the current binding a ReInit successor must replace
    /// (companion 13.8), taken from the binding as it was verified when it
    /// was bound or installed, and at a restart from the retained binding
    /// package the route restores from. The attempt check, the activation
    /// and the restore of an installed successor read them, never the
    /// rosters that verified the binding. `None` only in a state no bind,
    /// install or restore produced.
    pub reinit_facts: Option<agenc_relay_e2ee::reinit_target::ReinitPredecessor>,
}

/// The authoritative position of the old group's finalized binding action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BindingFinality {
    pub(crate) target: [u8; 32],
    pub(crate) sequence: u64,
    pub(crate) record_object: [u8; 32],
}

/// One published policy the sequencer retains for its quorum check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedPolicy {
    /// The retained `policy` object identifier.
    pub object_id: [u8; 32],
    /// The complete object length, counted against `MAX_POLICY_CHAIN_BYTES`.
    pub object_bytes: usize,
    /// The verified policy.
    pub policy: agenc_relay_e2ee::policy::VerifiedPolicy,
}

impl ConversationState {
    /// Retained policy bytes of the conversation.
    #[must_use]
    pub fn policy_bytes(&self) -> usize {
        self.policies.values().fold(0, |total, retained| {
            total.saturating_add(retained.object_bytes)
        })
    }
}

/// An in-memory change applied when the batch commits.
pub type Effect = Box<dyn FnOnce(&mut CompanionState) + Send>;

/// The batch one companion request staged.
pub struct PendingCompanion {
    /// The link the result goes back on.
    pub link: LinkId,
    /// The home edge.
    pub peer: ServerId,
    /// The request correlation.
    pub correlation: Correlation,
    /// The request object identifier.
    pub request_object_id: [u8; 32],
    /// Authenticated owner of this pending security transition or successful route grant.
    pub(crate) security_owner: Option<[u8; 32]>,
    /// Both participants of a verified Direct binding staged for commit.
    pub(crate) new_direct_binding: Option<agenc_relay_domain::e2ee::DirectPair>,
    /// The encoded result object.
    pub result: Vec<u8>,
    /// Response objects in descriptor order.
    pub responses: Vec<Vec<u8>>,
    /// Event copies to deliver after commit.
    pub events: Vec<events::CopyToSend>,
    /// The in-memory effects to apply on commit.
    pub effects: Vec<Effect>,
    /// The cross-profile barriers the batch opens.
    pub barriers: Vec<execute::BarrierPlanned>,
    /// A cold response keeps its input, staging, and output backing through publication.
    pub(crate) object_backing: Option<std::sync::Arc<crate::budget::MemoryPermit>>,
    /// The request itself, answered with its failed result when storage
    /// refuses this batch.
    pub(crate) request: CompleteRequest,
}

/// A request waiting behind an in-flight batch.
pub struct QueuedCompanion {
    /// Link.
    pub link: LinkId,
    /// Home edge.
    pub peer: ServerId,
    /// Correlation.
    pub correlation: Correlation,
    /// The request object.
    pub request: super::spool::CompanionBytes,
    /// The payload object, if any.
    pub payload: Option<super::spool::CompanionBytes>,
    /// The refusal the request is answered with, if any.
    pub refusal: Option<E2eeReplyCode>,
}

/// One companion request with its optional payload, complete.
pub struct CompleteRequest {
    /// Correlation.
    pub correlation: Correlation,
    /// Request bytes.
    pub request: super::spool::CompanionBytes,
    /// Payload bytes.
    pub payload: Option<super::spool::CompanionBytes>,
    /// Set when the request is refused rather than run: a fresh request is
    /// answered with this failed result, which consumes its operation
    /// sequence and commits no semantic mutation (companion 12.5).
    pub refusal: Option<E2eeReplyCode>,
}

/// What one fragment did to its assembly.
enum Ingested {
    /// The object is complete.
    Complete(super::spool::CompanionBytes),
    /// More fragments are needed, or this one repeated.
    Pending,
    /// The object completed recently; the prior outcome applies.
    Recent,
}

/// An EREQUEST whose EPAYLOAD has not arrived.
struct OpenRequest {
    descriptor: AssemblyKey,
    first_payload_deadline: Option<u64>,
    large_control: Option<(CarrierCommand, [u8; 32])>,
    correlation: Correlation,
    request: super::spool::CompanionBytes,
    payload_object_id: [u8; 32],
    refusal: Option<E2eeReplyCode>,
}

/// The coordinator.
pub struct CompanionCoordinator {
    pub(crate) spool: Option<super::spool::SpoolResources>,
    /// Network identity.
    pub network_id: [u8; 32],
    /// This server.
    pub server_id: ServerId,
    /// The local server name for rendered lines.
    pub server_name: String,
    delivery_identity: Option<delivery_owner::LocalIdentity>,
    signer: Option<SequencerSigners>,
    /// The configured retired-retained key, held until startup matches it
    /// to the credential history and installs it or refuses it.
    pending_retired_key: Option<Ed25519SecretKey>,
    /// The permanent credential history, by credential identifier.
    signer_history: BTreeMap<[u8; 32], agenc_relay_storage::e2ee_records::SequencerHistoryRow>,
    /// What startup found before its reconciliation batch committed.
    signer_startup: Option<Box<signer_startup::Proposal>>,
    /// The signer facts the last startup reported.
    signer_report: SignerReport,
    key_set: Option<SequencerKeySet>,
    current_credential: Option<agenc_relay_e2ee::objects::conversation::ArcSequencerCredential>,
    global_disk_bytes: u64,
    mailbox_bytes_per_account: u64,
    /// What startup ownership reconstruction concluded without evidence.
    pub owner_reconstruction: owners::Diagnostics,
    /// The ownership accounts of the batch in flight, installed on commit.
    pending_owners: Option<owners::Staged>,
    assembler: E2eeAssembler,
    /// The monotonic second the assembler last expired its open assemblies
    /// and recent-object cache at.
    recent_expired_at: u64,
    /// The generation of the last refused declaration of each origin whose
    /// principal or device attachment the base origin or the directory did
    /// not hold; the refusal fenced the origin until the edge deletes it.
    refused_origins: BTreeMap<CompanionOriginKey, u64>,
    open: BTreeMap<(ServerId, [u8; 16]), OpenRequest>,
    queued: BTreeMap<ServerId, VecDeque<QueuedCompanion>>,
    /// The state.
    pub state: CompanionState,
    /// The batch in flight.
    pub pending: Option<sync::PendingWork>,
    /// The synchronization state of every edge.
    pub peers: BTreeMap<ServerId, sync::PeerSync>,
    /// Lines to send, drained by the owner.
    pub outbound: VecDeque<(ServerId, FederationLineText)>,
    /// Durable rows collected during the startup reload.
    restore: startup::Restore,
}

/// Why a companion frame failed the link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompanionFault {
    /// The frame violated the companion federation grammar or order.
    Protocol,
    /// Reassembly refused the fragment.
    Assembly(E2eeReplyCode),
    /// A per-peer ceiling was crossed.
    Ceiling,
    /// The batch could not be staged.
    Storage,
}

impl std::fmt::Display for CompanionFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol => {
                formatter.write_str("companion frame violated the federation grammar")
            }
            Self::Assembly(code) => write!(formatter, "reassembly refused: {}", code.token()),
            Self::Ceiling => formatter.write_str("companion per-peer ceiling crossed"),
            Self::Storage => formatter.write_str("companion batch could not be staged"),
        }
    }
}

impl std::error::Error for CompanionFault {}

impl CompanionCoordinator {
    /// A coordinator for `network_id` at `server_id`.
    #[must_use]
    pub fn new(network_id: [u8; 32], server_id: ServerId, server_name: String) -> Self {
        Self {
            network_id,
            server_id,
            server_name,
            delivery_identity: None,
            signer: None,
            pending_retired_key: None,
            signer_history: BTreeMap::new(),
            signer_startup: None,
            signer_report: SignerReport::default(),
            key_set: None,
            global_disk_bytes: 0,
            mailbox_bytes_per_account: agenc_relay_e2ee::limits::MAX_MAILBOX_BYTES_PER_ACCOUNT,
            owner_reconstruction: owners::Diagnostics::default(),
            pending_owners: None,
            current_credential: None,
            spool: None,
            assembler: E2eeAssembler::with_ceiling(
                QuotaLimits::default(),
                RecentCeiling::PerSender,
            ),
            recent_expired_at: 0,
            refused_origins: BTreeMap::new(),
            open: BTreeMap::new(),
            queued: BTreeMap::new(),
            state: CompanionState::default(),
            pending: None,
            peers: BTreeMap::new(),
            outbound: VecDeque::new(),
            restore: startup::Restore::default(),
        }
    }

    /// Collects one durable E2EE row during the coordinator's startup
    /// reload; the state is rebuilt by [`Self::finish_restore`].
    pub fn admit_restored(
        &mut self,
        table: agenc_relay_storage::TableId,
        key: &agenc_relay_storage::StoredKey,
        value: &agenc_relay_storage::PersistentRecordValue,
    ) {
        self.restore.admit(table, key, value, None);
    }

    /// Supplies backing before a declared recovery row allocates retained metadata.
    pub(crate) fn admit_restored_with_backing(
        &mut self,
        table: agenc_relay_storage::TableId,
        key: &agenc_relay_storage::StoredKey,
        value: &agenc_relay_storage::PersistentRecordValue,
        backing: &crate::budget::BackingReservationPort,
    ) {
        if table == agenc_relay_storage::TableId::E2eeState
            && value.record_kind() == agenc_relay_storage::e2ee_records::RECOVERY_GATE_KIND
        {
            self.restore.admit_gate(key, value, backing);
        } else {
            self.restore.admit(table, key, value, Some(backing));
        }
    }

    /// Rebuilds the companion state from the collected rows.
    pub fn finish_restore(&mut self) -> Result<(), CompanionFault> {
        let restore = std::mem::take(&mut self.restore);
        startup::rebuild(self, restore)
    }

    /// The composed storage adapter supplies the existing process memory budget.
    pub(crate) fn finish_restore_with_backing(
        &mut self,
        backing: crate::budget::BackingReservationPort,
    ) -> Result<(), CompanionFault> {
        self.restore.set_backing(backing);
        self.finish_restore()
    }

    /// The installed current verified sequencer credential, if any.
    pub(crate) fn current_verified_credential(
        &self,
    ) -> Option<&agenc_relay_e2ee::sequencer::VerifiedSequencerCredential> {
        self.key_set.as_ref()?.current()
    }

    /// The verified sequencer credential with `credential_id`, if installed.
    pub(crate) fn credential(
        &self,
        credential_id: &[u8; 32],
    ) -> Option<&agenc_relay_e2ee::sequencer::VerifiedSequencerCredential> {
        self.key_set
            .as_ref()
            .and_then(|set| set.credential(credential_id))
            .or_else(|| {
                self.signer
                    .as_ref()
                    .and_then(|signers| signers.retired.as_ref())
                    .map(|(_, credential)| credential)
                    .filter(|credential| credential.credential_id == *credential_id)
            })
    }

    /// Records the configured logical E2EE disk ceiling for `STATS E2EE`.
    pub fn set_global_disk_bytes(&mut self, bytes: u64) {
        self.global_disk_bytes = bytes;
    }

    pub(crate) fn set_storage_limits(&mut self, config: &agenc_relay_config::E2eeConfig) {
        self.set_global_disk_bytes(config.global_disk_bytes);
        self.set_mailbox_bytes_per_account(config.mailbox_bytes_per_account);
    }

    /// Limits the sum of all mailbox item bytes of one account across its devices and kinds.
    pub fn set_mailbox_bytes_per_account(&mut self, bytes: u64) {
        self.mailbox_bytes_per_account =
            bytes.min(agenc_relay_e2ee::limits::MAX_MAILBOX_BYTES_PER_ACCOUNT);
    }

    /// The nine `STATS E2EE` values (spec 22.3, companion 17): counts and
    /// bytes only.
    #[must_use]
    pub fn stats(&self) -> [u64; 9] {
        use agenc_relay_domain::e2ee::RecoveryState;
        let count = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
        let active = self
            .state
            .routes
            .routes()
            .filter(|route| route.accepts_traffic())
            .count();
        let recovery_pending = self
            .state
            .routes
            .routes()
            .filter(|route| route.recovery == RecoveryState::Pending)
            .count();
        let pending_candidates = self
            .state
            .logs
            .values()
            .filter(|log| log.has_candidate())
            .count();
        [
            1,
            count(active),
            count(recovery_pending),
            count(self.state.directory.entry_count()),
            count(self.state.mailboxes.item_count()),
            count(self.state.objects.len()),
            count(self.state.object_bytes),
            self.global_disk_bytes,
            count(pending_candidates),
        ]
    }

    /// Installs the sequencer key, the verified key set, and the raw current
    /// credential that reservations embed.
    pub fn install_sequencer(
        &mut self,
        key: Ed25519SecretKey,
        key_set: SequencerKeySet,
        current: agenc_relay_e2ee::objects::conversation::ArcSequencerCredential,
    ) -> Result<(), E2eeError> {
        self.install_signers(key, key_set, current, None, None)
    }

    /// Installs the active signer of `current` together with the successor
    /// signer the set may name and a retired-retained signer, or changes
    /// nothing: every key is verified against the exact credential it
    /// serves before any owner is replaced (companion 9.2.1).
    pub fn install_signers(
        &mut self,
        key: Ed25519SecretKey,
        key_set: SequencerKeySet,
        current: agenc_relay_e2ee::objects::conversation::ArcSequencerCredential,
        successor: Option<Ed25519SecretKey>,
        retired: Option<(
            Ed25519SecretKey,
            agenc_relay_e2ee::sequencer::VerifiedSequencerCredential,
        )>,
    ) -> Result<(), E2eeError> {
        let signers = sequencer_signing::verify_owners(
            &self.network_id,
            key,
            &key_set,
            &current,
            successor,
            retired,
        )?;
        self.signer = Some(signers);
        self.key_set = Some(key_set);
        self.current_credential = Some(current);
        Ok(())
    }

    /// The installed signers, if any.
    #[must_use]
    pub const fn signers(&self) -> Option<&SequencerSigners> {
        self.signer.as_ref()
    }

    /// Holds the configured retired-retained key for startup, which
    /// installs it for the one retired credential the durable history and
    /// the live routes or unfinished receipts still require.
    pub fn configure_retired_key(&mut self, key: Ed25519SecretKey) {
        self.pending_retired_key = Some(key);
    }

    /// The signer facts the last startup reported.
    #[must_use]
    pub const fn signer_report(&self) -> SignerReport {
        self.signer_report
    }

    /// The routes blocked on a retired credential right now.
    #[must_use]
    pub fn blocked_routes(&self) -> u64 {
        let blocked = self
            .state
            .conversations
            .values()
            .filter(|state| state.blocked_credential_id.is_some())
            .count();
        u64::try_from(blocked).unwrap_or(u64::MAX)
    }

    /// The startup proposal awaiting its durable reconciliation, if any.
    pub(crate) fn take_signer_startup(&mut self) -> Option<Box<signer_startup::Proposal>> {
        self.signer_startup.take()
    }

    /// The raw current sequencer credential.
    #[must_use]
    pub const fn current_credential(
        &self,
    ) -> Option<&agenc_relay_e2ee::objects::conversation::ArcSequencerCredential> {
        self.current_credential.as_ref()
    }

    /// The sequencer signer, if this node is the coordinator.
    #[must_use]
    pub const fn signer(&self) -> Option<&SequencerSigner> {
        match self.signer.as_ref() {
            Some(signers) => Some(&signers.active),
            None => None,
        }
    }

    /// The key set.
    #[must_use]
    pub const fn key_set(&self) -> Option<&SequencerKeySet> {
        self.key_set.as_ref()
    }

    /// Restores one companion origin (startup reload or EORIGIN).
    pub fn restore_origin(&mut self, origin: CompanionOrigin) {
        let key = CompanionOriginKey {
            home_server_id: origin.home_server_id,
            server_incarnation: origin.server_incarnation,
            origin_id: origin.origin_id,
        };
        self.state.origins.insert(key, origin);
    }

    /// Tests: records a refused declaration of `key` at `generation`, as a
    /// declaration the coordinator refused for its origin does.
    #[cfg(test)]
    pub(crate) fn refuse_for_test(&mut self, key: CompanionOriginKey, generation: u64) {
        self.refused_origins.insert(key, generation);
    }

    pub(crate) fn set_ingress(
        &mut self,
        peer: ServerId,
        ingress: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    ) {
        self.peers.entry(peer).or_default().ingress = ingress;
    }

    /// Handles one admitted companion frame from `peer` on `link`.
    pub(crate) fn on_frame(
        &mut self,
        link: LinkId,
        peer: ServerId,
        frame: CompanionFrame,
        now_millis: u64,
        host: &dyn sync::CompanionHost,
        entropy: &mut dyn agenc_relay_types::EntropySource,
    ) -> Result<Vec<sync::Action>, CompanionFault> {
        let sync = self.peers.entry(peer).or_default();
        if sync.link.is_some_and(|current| current != link) {
            return Err(CompanionFault::Protocol);
        }
        sync.link = Some(link);
        match frame {
            CompanionFrame::Request {
                correlation,
                object_id,
                fragment,
            } => self.on_request_fragment(peer, correlation, object_id, fragment, now_millis, host),
            CompanionFrame::Payload {
                correlation,
                object_id,
                fragment,
            } => self.on_payload_fragment(peer, correlation, object_id, fragment, now_millis),
            CompanionFrame::Ack(position) => {
                events::on_ack(self, link, peer, position, host.trusted_ack_unix_seconds())
            }
            other => self.on_sync_frame(peer, other, now_millis, host, entropy),
        }
    }

    fn assembly_key(
        peer: ServerId,
        correlation: &Correlation,
        command: CarrierCommand,
        object_id: [u8; 32],
    ) -> AssemblyKey {
        AssemblyKey {
            direction: Direction::Remote,
            sender: Sender::Origin(correlation.origin_id),
            command,
            route: correlation.request_id_route(),
            scope: None,
            object_id: agenc_relay_e2ee::ObjectId::from_bytes(object_id),
        }
        .with_peer(peer)
    }

    fn ingest(
        &mut self,
        key: AssemblyKey,
        peer: ServerId,
        fragment: &agenc_relay_e2ee::wire::fragment::FragmentTag,
        now_millis: u64,
    ) -> Result<Ingested, CompanionFault> {
        let scopes = QuotaScopes {
            peer: Some(*peer.as_bytes()),
            ..QuotaScopes::default()
        };
        let now = now_millis / 1_000;
        self.expire_assemblies(now);
        let link = self.peers.get(&peer).and_then(|peer| peer.ingress.clone());
        match super::spool::ingest_control(
            &mut self.assembler,
            self.spool.as_ref(),
            link,
            key,
            scopes,
            fragment,
            now,
        ) {
            Ok(Ingest::Complete(bytes)) => Ok(Ingested::Complete(bytes)),
            Ok(Ingest::Incomplete | Ingest::Duplicate) => Ok(Ingested::Pending),
            Ok(Ingest::Recent) => Ok(Ingested::Recent),
            Err(error) => Err(CompanionFault::Assembly(error.reply_code())),
        }
    }

    /// At most once a second, discards every open assembly past its idle
    /// or absolute deadline, which releases its peer's and the global
    /// reassembly quota, and forgets every completed object whose
    /// recent-object idempotency window has ended (companion 11.8, 16).
    fn expire_assemblies(&mut self, now: u64) {
        if now > self.recent_expired_at {
            self.recent_expired_at = now;
            let expired: BTreeSet<_> = self.assembler.expire(now).into_iter().collect();
            self.open.retain(|_, open| {
                let mut payload = open.descriptor.clone();
                payload.object_id = agenc_relay_e2ee::ObjectId::from_bytes(open.payload_object_id);
                let waiting_expired = open
                    .first_payload_deadline
                    .is_some_and(|until| now >= until);
                if waiting_expired || expired.contains(&payload) {
                    self.assembler.forget(&open.descriptor);
                    false
                } else {
                    true
                }
            });
        }
    }

    /// A request's answer is durable or was replayed: its replay row answers
    /// any later copy (companion 12.5), so its request and payload objects
    /// leave the recent-object cache and release their peer's slots.
    pub fn request_answered(&mut self, peer: ServerId, correlation: &Correlation) {
        let sender = Sender::Peer(*peer.as_bytes());
        let requests = CarrierCommand::Federation(ArcWireObjectKind::FederationRequest);
        let route = correlation.request_id_route();
        self.assembler.forget_recent(|key| {
            key.sender == sender && key.command == requests && key.route == route
        });
    }

    /// Whether the completed object of `key` keeps a recent tuple: one that
    /// does not completed past its peer's ceiling, and its request is
    /// refused (companion 11.8, 16).
    fn refusal_for(&self, key: &AssemblyKey) -> Option<E2eeReplyCode> {
        (!self.assembler.is_recent(key)).then_some(E2eeReplyCode::ReassemblyLimit)
    }

    /// EREQUEST: a complete request executes; a retransmitted request the
    /// coordinator already answered replays its stored result.
    fn on_request_fragment(
        &mut self,
        peer: ServerId,
        correlation: Correlation,
        object_id: [u8; 32],
        fragment: agenc_relay_e2ee::wire::fragment::FragmentTag,
        now_millis: u64,
        host: &dyn sync::CompanionHost,
    ) -> Result<Vec<sync::Action>, CompanionFault> {
        if correlation.peer_server_id != *self.server_id.as_bytes() {
            return Err(CompanionFault::Protocol);
        }
        // On the wire the request names this coordinator; inside, every
        // correlation names the home edge the request came from.
        let correlation = Correlation {
            peer_server_id: *peer.as_bytes(),
            ..correlation
        };
        let command = CarrierCommand::Federation(ArcWireObjectKind::FederationRequest);
        let key = Self::assembly_key(peer, &correlation, command, object_id);
        // The recent cache retains the address. Reassemble a multipart retransmission to
        // recover its authenticated opcode before applying the negotiated link profile.
        if fragment.count > 1 && self.assembler.is_recent(&key) {
            self.assembler.forget(&key);
        }
        let bytes = match self.ingest(key.clone(), peer, &fragment, now_millis)? {
            Ingested::Complete(bytes) => bytes,
            Ingested::Pending => return Ok(Vec::new()),
            Ingested::Recent => {
                if agenc_relay_e2ee::ObjectId::compute(&fragment.segment).as_bytes() != &object_id {
                    return Err(CompanionFault::Protocol);
                }
                let original = request::decode_request(&fragment.segment)
                    .map_err(|_| CompanionFault::Protocol)?;
                if !request_profile_allowed(&original, host, fragment.count) {
                    return Err(CompanionFault::Protocol);
                }
                return self.replay_recent(peer, &correlation, object_id, |n| {
                    host.reserve_cut_backing(n).ok()
                });
            }
        };
        let decoded = request::decode_request(&bytes).map_err(|_| CompanionFault::Protocol)?;
        if !request_profile_allowed(&decoded, host, fragment.count) {
            return Err(CompanionFault::Protocol);
        }
        let refusal = self.refusal_for(&key);
        if decoded.payload_object_id.as_slice().is_empty() {
            return Ok(vec![sync::Action::Execute(CompleteRequest {
                correlation,
                request: bytes,
                payload: None,
                refusal,
            })]);
        }
        let payload_object_id = decoded
            .payload_object_id
            .exactly::<32>()
            .map_err(|_| CompanionFault::Protocol)?;
        // A peer only occupies its own bounded descriptor waits.
        let waiting = self
            .open
            .range((peer, [0; 16])..=(peer, [u8::MAX; 16]))
            .count();
        if waiting >= MAX_QUEUED_COMPANION_REQUESTS {
            return Err(CompanionFault::Ceiling);
        }
        let large_control = request::large_control(&decoded, &self.network_id, &correlation);
        let carrier = large_control.map_or(CarrierCommand::DeliverWelcome, |(carrier, _)| carrier);
        let (absolute, idle) = carrier.limit().deadline.seconds();
        let until = (now_millis / 1_000).saturating_add(idle.min(absolute));
        let open = OpenRequest {
            descriptor: key,
            first_payload_deadline: Some(until),
            large_control,
            correlation,
            request: bytes,
            payload_object_id,
            refusal,
        };
        self.open.insert((peer, correlation.request_id), open);
        Ok(Vec::new())
    }

    /// The stored answer of a request object the assembler already saw;
    /// its replay row must name this object under this correlation.
    fn replay_recent(
        &self,
        peer: ServerId,
        correlation: &Correlation,
        object_id: [u8; 32],
        reserve: impl FnOnce(usize) -> Option<crate::budget::MemoryPermit>,
    ) -> Result<Vec<sync::Action>, CompanionFault> {
        let home = *peer.as_bytes();
        let key = agenc_relay_storage::e2ee_records::ReplayKey {
            home_server_id: home,
            server_incarnation: correlation.server_incarnation,
            origin_id: correlation.origin_id,
            origin_generation: correlation.origin_generation,
            operation_sequence: correlation.operation_sequence,
        };
        let row = self
            .state
            .replays
            .get(&key)
            .filter(|row| {
                row.request_object_id == object_id && row.request_id == correlation.request_id
            })
            .ok_or(CompanionFault::Protocol)?;
        let stored = self
            .state
            .results
            .get(&row.request_object_id)
            .ok_or(CompanionFault::Protocol)?;
        let responses = stored
            .responses
            .iter()
            .map(|id| self.state.objects.get(id).map(Vec::as_slice))
            .collect::<Option<Vec<_>>>();
        let Some(responses) = responses else {
            return Ok(vec![sync::Action::ReadResponses(response_read::Identity {
                peer,
                correlation: *correlation,
                request_object_id: object_id,
            })]);
        };
        let reply = crate::e2ee::outbound::Reply::retained(
            &self.server_name,
            *correlation,
            home,
            &stored.result,
            &responses,
            reserve,
        )
        .map_err(|_| CompanionFault::Ceiling)?;
        Ok(vec![sync::Action::Replay(reply)])
    }

    /// EPAYLOAD: completes the open request; a retransmitted payload the
    /// coordinator retains completes it from the retained bytes.
    fn on_payload_fragment(
        &mut self,
        peer: ServerId,
        correlation: Correlation,
        object_id: [u8; 32],
        fragment: agenc_relay_e2ee::wire::fragment::FragmentTag,
        now_millis: u64,
    ) -> Result<Vec<sync::Action>, CompanionFault> {
        if correlation.peer_server_id != *self.server_id.as_bytes() {
            return Err(CompanionFault::Protocol);
        }
        let correlation = Correlation {
            peer_server_id: *peer.as_bytes(),
            ..correlation
        };
        let now = now_millis / 1_000;
        self.expire_assemblies(now);
        let open = self
            .open
            .get(&(peer, correlation.request_id))
            .filter(|open| open.correlation == correlation)
            .ok_or(CompanionFault::Protocol)?;
        if open.payload_object_id != object_id {
            return Err(CompanionFault::Protocol);
        }
        let large_control = open.large_control;
        let key = Self::assembly_key(
            peer,
            &correlation,
            CarrierCommand::Federation(ArcWireObjectKind::FederationRequest),
            object_id,
        );
        let peer_scope = QuotaScopes {
            peer: Some(*peer.as_bytes()),
            ..QuotaScopes::default()
        };
        let total = usize::try_from(fragment.total).map_err(|_| CompanionFault::Ceiling)?;
        let large = total > agenc_relay_e2ee::limits::MAX_LIVE_REASSEMBLY_BYTES_PER_CONNECTION;
        let link = self.peers.get(&peer).and_then(|sync| sync.ingress.clone());
        let result = if let Some(spool) = self.spool.as_ref() {
            let origin = self
                .state
                .origins
                .get(&CompanionOriginKey::from(&correlation))
                .filter(|origin| {
                    origin.generation == correlation.origin_generation
                        && !origin.suspended
                        && !origin.fenced
                });
            let account = origin.and_then(|origin| origin.account_digest);
            let authorized = account.is_some()
                && origin
                    .and_then(|origin| self.state.current_attachment(origin))
                    .is_some();
            let (carrier, route) =
                large_control.unwrap_or((CarrierCommand::DeliverWelcome, [0; 32]));
            if large && (large_control.is_none() || !authorized || link.is_none()) {
                self.assembler.discard(&key);
                return Err(CompanionFault::Assembly(E2eeReplyCode::ReassemblyLimit));
            }
            let scopes = QuotaScopes {
                account,
                route: large_control.map(|_| route),
                ..peer_scope
            };
            let admission = super::spool::Admission {
                key: key.clone(),
                carrier,
                scopes,
                authenticated_spool: authorized && large_control.is_some(),
            };
            spool.ingest(&mut self.assembler, admission, &fragment, now, link.clone())
        } else {
            // The standalone executor has no authenticated disk allocator.
            if large {
                return Err(CompanionFault::Assembly(E2eeReplyCode::ReassemblyLimit));
            }
            self.assembler.ingest_backed(
                key.clone(),
                peer_scope,
                CarrierCommand::DeliverWelcome.limit(),
                &fragment,
                now,
                agenc_relay_e2ee::wire::assembly::AssemblyBacking::Memory(&|_| Ok(Box::new(()))),
            )
        }
        .map_err(|error| CompanionFault::Assembly(error.reply_code()))?;
        let (bytes, refusal) = match result {
            Ingest::Complete(object) => (
                super::spool::CompanionBytes::from(object),
                self.refusal_for(&key),
            ),
            Ingest::Duplicate | Ingest::Incomplete => {
                let open = self
                    .open
                    .get_mut(&(peer, correlation.request_id))
                    .ok_or(CompanionFault::Protocol)?;
                // The assembler now owns the payload's absolute and idle deadlines.
                open.first_payload_deadline = None;
                return Ok(Vec::new());
            }
            Ingest::Recent => {
                let bytes = self
                    .state
                    .objects
                    .get(&object_id)
                    .ok_or(CompanionFault::Protocol)?;
                let copy = match &self.spool {
                    Some(spool) => spool
                        .copy_for_dispatch(bytes, link)
                        .map_err(|e| CompanionFault::Assembly(e.reply_code()))?,
                    None => bytes.clone().into(),
                };
                (copy, None)
            }
        };
        let open = self
            .open
            .remove(&(peer, correlation.request_id))
            .ok_or(CompanionFault::Protocol)?;
        Ok(vec![sync::Action::Execute(CompleteRequest {
            correlation: open.correlation,
            request: open.request,
            payload: Some(bytes),
            refusal: open.refusal.or(refusal),
        })])
    }

    /// Queues a complete request behind an in-flight batch.
    pub fn enqueue(
        &mut self,
        link: LinkId,
        peer: ServerId,
        request: CompleteRequest,
    ) -> Result<(), CompanionFault> {
        let queue = self.queued.entry(peer).or_default();
        if queue.len() >= MAX_QUEUED_COMPANION_REQUESTS {
            return Err(CompanionFault::Ceiling);
        }
        queue.push_back(QueuedCompanion {
            link,
            peer,
            correlation: request.correlation,
            request: request.request,
            payload: request.payload,
            refusal: request.refusal,
        });
        Ok(())
    }

    /// The next queued request once the batch slot is free.
    pub fn dequeue(&mut self) -> Option<QueuedCompanion> {
        if self.pending.is_some() {
            return None;
        }
        self.queued.values_mut().find_map(VecDeque::pop_front)
    }

    /// Whether `peer` has a queued request.
    #[must_use]
    pub fn has_queued(&self, peer: ServerId) -> bool {
        self.queued
            .get(&peer)
            .is_some_and(|queue| !queue.is_empty())
    }

    /// Both local and forwarded confirmations consult the same current pair, pending
    /// security owner and reservation. A unilateral grant holds its requester. A verified
    /// Direct binding holds both participants from staging through the route's close.
    /// A missing trusted clock cannot release a retained lease early.
    pub(crate) fn blocks_account_deletion(
        &self,
        context: &crate::state_core::StateCoreContext,
        account: agenc_relay_types::AccountId,
    ) -> bool {
        let Ok(owner) = agenc_relay_e2ee::ids::account_id_digest(
            &self.network_id,
            account.to_text().as_bytes(),
        ) else {
            return true;
        };
        // A published identity awaits its first verified roster, including
        // across restart and while an older root's roster is still usable.
        if self.state.pending_roots.contains_key(&owner) {
            return true;
        }
        if self.state.routes.has_unclosed_direct(account) {
            return true;
        }
        if let Some(sync::PendingWork::Request(work)) = &self.pending
            && (work
                .new_direct_binding
                .is_some_and(|pair| account == pair.smaller() || account == pair.larger())
                || work.security_owner == Some(owner))
        {
            return true;
        }
        let now = context
            .utc_now()
            .ok()
            .filter(|wall| context.drift().accepts_wall(context.now(), *wall))
            .map_or(0, |wall| wall.get());
        self.state.reservations.live_for_owner(owner, now)
    }

    /// Whether a staged batch awaits its commit.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Drops every open assembly and queued request of `peer`, releases the
    /// listing cuts of its origins, and forgets which of its request and
    /// payload objects completed. The next link may
    /// carry a request again exactly as first sent (12.5); that copy is
    /// assembled and classified against the replay rows (20.5), so an
    /// executed request returns its stored result and one that never ran
    /// runs at its sequence.
    pub fn link_closed(&mut self, peer: ServerId) {
        self.link_lost(peer);
        self.state.listing_snapshots.close_home(*peer.as_bytes());
        self.open.retain(|(open_peer, _), _| *open_peer != peer);
        self.queued.remove(&peer);
        let sender = Sender::Peer(*peer.as_bytes());
        self.assembler.discard_sender(&sender);
        let requests = CarrierCommand::Federation(ArcWireObjectKind::FederationRequest);
        self.assembler
            .forget_recent(|key| key.sender == sender && key.command == requests);
    }

    /// Marks the batch the owner just staged for this executor.
    pub fn set_pending(&mut self, work: sync::PendingWork) {
        self.pending = Some(work);
    }

    /// The durable continuation of the expired-object collector, restored
    /// from the `object-expiry/v1` row and advanced only by a commit.
    pub(crate) const fn expiry_progress(&self) -> object_expiry::Progress {
        self.state.object_expiry
    }

    /// Derives the ownership changes of a batch (companion 15, 16), appends
    /// the owner rows at `revision`, and returns the accounts to install
    /// once the batch commits. `now` is the trusted UTC second, or zero when
    /// none is available, in which case a batch that changes any account is
    /// refused. The quotas refuse here, before any row is staged.
    pub(crate) fn stage_owners(
        &self,
        writes: &mut Vec<AccountServiceDurableWrite>,
        now: u64,
        security_mutation: bool,
        revision: u64,
    ) -> Result<owners::Staged, E2eeReplyCode> {
        let mut staged = owners::stage(
            &self.state,
            &self.network_id,
            writes,
            now,
            security_mutation,
            self.global_disk_bytes,
            self.mailbox_bytes_per_account,
        )?;
        for write in staged.writes.drain(..) {
            writes.push(
                write
                    .at_revision(revision)
                    .map_err(|_| E2eeReplyCode::InvalidFragment)?,
            );
        }
        Ok(staged)
    }

    /// Keeps the ownership accounts of the batch the owner just staged.
    pub(crate) fn set_pending_owners(&mut self, staged: owners::Staged) {
        self.pending_owners = Some(staged);
    }

    /// Applies the committed batch's effects and hands back what to send.
    /// The historical base epoch is part of the captured durable owner.
    pub fn batch_applied(
        &mut self,
        resync_epoch: Option<u64>,
    ) -> Result<Option<sync::Committed>, CompanionFault> {
        if let Some(staged) = self.pending_owners.take() {
            staged.apply(&mut self.state);
        }
        match self.pending.take() {
            None => Ok(None),
            Some(sync::PendingWork::Activate { peer, link, owner }) => self
                .activate_committed(peer, link, owner, resync_epoch)
                .map(|lines| Some(sync::Committed::Lines(lines))),
            Some(sync::PendingWork::Snapshot(publication)) => {
                Ok(Some(sync::Committed::Snapshot(publication)))
            }
            Some(sync::PendingWork::Fetch(publication)) => {
                Ok(Some(sync::Committed::Fetch(publication)))
            }
            Some(sync::PendingWork::Acknowledgement(ack)) => {
                let peer = ack.peer();
                ack.apply(self)?;
                Ok(Some(sync::Committed::Acknowledged(peer)))
            }
            Some(sync::PendingWork::Request(mut pending)) => {
                for effect in std::mem::take(&mut pending.effects) {
                    effect(&mut self.state);
                }
                self.request_answered(pending.peer, &pending.correlation);
                Ok(Some(sync::Committed::Request(pending)))
            }
        }
    }

    /// The durable vote rows the last reload could not count again, over
    /// every conversation (companion 12.4).
    #[must_use]
    pub fn unreplayed_votes(&self) -> u64 {
        self.state
            .conversations
            .values()
            .map(|state| u64::from(state.unreplayed_votes))
            .sum()
    }

    /// Drops the staged batch after a rejected commit and returns the
    /// request it would have answered, if it was a request's batch.
    pub fn batch_rejected(&mut self) -> Option<CompleteRequest> {
        self.pending_owners = None;
        match self.pending.take() {
            Some(sync::PendingWork::Request(pending)) => Some(pending.request),
            _ => None,
        }
    }

    /// Installs an explicit object in a test fixture. Live requests use resident admission.
    #[cfg(test)]
    pub(crate) fn retain_object(
        state: &mut CompanionState,
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], E2eeReplyCode> {
        let object_id = *agenc_relay_e2ee::ObjectId::compute(&bytes).as_bytes();
        if state.objects.contains_key(&object_id) {
            return Ok(object_id);
        }
        let total = state
            .object_bytes
            .checked_add(bytes.len())
            .ok_or(E2eeReplyCode::RateLimited)?;
        if total > MAX_RETAINED_OBJECT_BYTES {
            return Err(E2eeReplyCode::RateLimited);
        }
        state.object_bytes = total;
        state.objects.insert(object_id, bytes);
        Ok(object_id)
    }

    /// The durable row of a retained object.
    pub(crate) fn object_write(bytes: &[u8]) -> Result<AccountServiceDurableWrite, E2eeReplyCode> {
        let row = agenc_relay_storage::e2ee_records::ObjectRow::new(bytes.to_vec())
            .map_err(|_| E2eeReplyCode::InvalidFragment)?;
        let key = row.key().map_err(|_| E2eeReplyCode::InvalidFragment)?;
        let body = row.encode().map_err(|_| E2eeReplyCode::InvalidFragment)?;
        request::state_row(
            agenc_relay_storage::TableId::E2eeObject,
            agenc_relay_storage::e2ee_records::OBJECT_RECORD_KIND,
            key,
            body,
        )
    }

    /// The semantic identifier of an encoded TBS.
    pub(crate) fn id_of(
        domain: SemanticHashDomain,
        tbs: &impl TlsEncode,
    ) -> Result<[u8; 32], E2eeReplyCode> {
        semantic_id_of(domain, tbs).map_err(|_| E2eeReplyCode::InvalidFragment)
    }

    /// Peeks the kind of retained object bytes.
    pub(crate) fn kind_of(bytes: &[u8]) -> Option<ArcWireObjectKind> {
        ArcWireObject::peek(bytes).ok().map(|(kind, _)| kind)
    }
}

trait AssemblyKeyExt {
    fn with_peer(self, peer: ServerId) -> Self;
}

impl AssemblyKeyExt for AssemblyKey {
    fn with_peer(mut self, peer: ServerId) -> Self {
        self.sender = Sender::Peer(*peer.as_bytes());
        self
    }
}

trait CorrelationExt {
    fn request_id_route(&self) -> [u8; 32];
}

impl CorrelationExt for Correlation {
    /// Object assembly is keyed per request; the request identifier fills
    /// the route slot of the assembly tuple.
    fn request_id_route(&self) -> [u8; 32] {
        let mut route = [0; 32];
        if let Some(head) = route.get_mut(..16) {
            head.copy_from_slice(&self.request_id);
        }
        route
    }
}

impl CompanionCoordinator {
    /// Seals complete mailbox metadata before the composed loader reads object bodies.
    pub(crate) fn select_restored_objects(
        &mut self,
        backing: crate::budget::BackingReservationPort,
    ) -> Result<(), CompanionFault> {
        self.restore.select_objects(backing)
    }
}

/// Authenticate each supported optional operation before either new execution or replay.
fn request_profile_allowed(
    request: &agenc_relay_e2ee::objects::federation::ArcFederationRequest,
    host: &dyn sync::CompanionHost,
    fragments: u32,
) -> bool {
    use agenc_relay_e2ee::objects::federation::ArcFederationOpcode as Op;
    let (negotiated, size) = match request.opcode {
        Op::ProveRootHead => (host.terminal_root_profile(), 16),
        Op::FetchReservation => (host.bound_reservation_profile(), 64),
        _ => return true,
    };
    negotiated
        && fragments == 1
        && request.encoded_parameters.len() == size
        && request.payload_object_id.is_empty()
}
