//! Route operations: application fanout, reservations, binding, queries,
//! and close (companion Sections 11.3 to 11.5, 12.5).

use agenc_relay_crypto::{SemanticHashDomain, SignatureDomain};
use agenc_relay_domain::e2ee::lifecycle::Lifecycle;
use agenc_relay_domain::e2ee::projection::{EntitlementReason, EventKind};
use agenc_relay_domain::e2ee::sequencer_log::SequencerLog;
use agenc_relay_domain::e2ee::{
    BindingSummary, ConversationId, DirectPair, ReservationId, RouteTarget, SemanticLockId,
};
use agenc_relay_e2ee::envelope::{RouteExpectation, verify_application_view};
use agenc_relay_e2ee::limits::{
    MAX_ABORT_OBJECT, MAX_APPLICATION_MLS_OBJECT, MAX_BINDING_OBJECT, MAX_CAPABILITY_OBJECT,
    MAX_CLOSE_OBJECT, MAX_COMMIT_ACK_OBJECT, MAX_COMMIT_APPROVAL_OBJECT, MAX_FINALIZATION_OBJECT,
    MAX_IDENTITY_OBJECT, MAX_KEY_PACKAGE_OBJECT, MAX_LIVE_FRAGMENT_COUNT, MAX_LIVE_OBJECT,
    MAX_MAILBOX_FRAGMENT_COUNT, MAX_REINIT_OBJECT, MAX_ROOT_CHAIN_OBJECT, MAX_ROSTER_OBJECT,
    MAX_WELCOME_MAILBOX_OBJECT, RESERVATION_TIMEOUT_SECONDS,
};
use agenc_relay_e2ee::object::{ArcWireObject, ArcWireObjectKind};
use agenc_relay_e2ee::objects::conversation::{
    ArcCloseAuthorization, ArcConversationBindingPackage, ArcConversationKind, ArcReservation,
    ArcReservationTbs,
};
use agenc_relay_e2ee::objects::federation::{ArcFederationRouteState, ArcRouteStateKind};
use agenc_relay_e2ee::objects::sequencing::ArcGroupGenesisTbs;
use agenc_relay_e2ee::route::{
    PrincipalRosters, VerifiedBinding, channel_name_hash, channel_route_binding,
    direct_route_binding, verify_binding_package,
};
use agenc_relay_e2ee::tls::{DecodeBudget, Opaque, TlsDecode, TlsEncode};
use agenc_relay_e2ee::wire::reply::E2eeReplyCode;
use agenc_relay_storage::TableId;
use agenc_relay_storage::e2ee_records::{
    CLAIM_ROW_KIND, ClaimRow, DirectoryRow, ROUTE_ROW_KIND, RouteLifecycle as RowLifecycle,
    RouteRow,
};
use agenc_relay_types::{AccountId, ChannelInstanceId, ServerId};

use super::super::request::{Outcome, ResponseObject, ResultBody, state_row};
use super::super::{CompanionCoordinator, ConversationState};
use super::directory::directory_write;
use super::{Exec, Fail, account};

fn conversation_state<'a>(
    exec: &Exec<'a>,
    conversation_id: &[u8; 32],
) -> Result<&'a ConversationState, Fail> {
    exec.coordinator
        .state
        .conversations
        .get(conversation_id)
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, conversation_id))
}

/// The route expectation every object on `conversation_id` must name.
pub fn expectation_for(
    exec: &Exec<'_>,
    conversation_id: [u8; 32],
) -> Result<RouteExpectation, Fail> {
    expectation(exec, conversation_id)
}

fn expectation(exec: &Exec<'_>, conversation_id: [u8; 32]) -> Result<RouteExpectation, Fail> {
    let state = conversation_state(exec, &conversation_id)?;
    let group_id: [u8; 32] = state
        .group_id
        .as_slice()
        .try_into()
        .map_err(|_| Fail::from(E2eeReplyCode::RouteInvalid))?;
    Ok(RouteExpectation {
        network_id: exec.coordinator.network_id,
        conversation_id,
        route_binding: state.route_binding,
        group_id,
    })
}

/// The audience of a semantic event on `conversation_id`.
pub fn audience(exec: &Exec<'_>, conversation_id: &[u8; 32]) -> Result<Vec<ServerId>, Fail> {
    let route = exec
        .coordinator
        .state
        .routes
        .route(&ConversationId(*conversation_id))
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, conversation_id))?;
    Ok(match route.target {
        agenc_relay_domain::e2ee::RouteTarget::Channel(channel) => (exec.hosting)(channel),
        agenc_relay_domain::e2ee::RouteTarget::Direct(_) => {
            let state = conversation_state(exec, conversation_id)?;
            let (a, b) = state
                .direct_accounts
                .ok_or_else(|| Fail::from(E2eeReplyCode::RouteInvalid))?;
            let mut edges = (exec.attached_edges)(&digest(exec, &a)?);
            edges.extend((exec.attached_edges)(&digest(exec, &b)?));
            edges.sort();
            edges.dedup();
            edges
        }
    })
}

fn digest(exec: &Exec<'_>, account: &[u8; 24]) -> Result<[u8; 32], Fail> {
    agenc_relay_e2ee::ids::account_id_digest(&exec.coordinator.network_id, account)
        .map_err(|_| E2eeReplyCode::InvalidFragment.into())
}

/// The named route if this requester currently belongs to the channel or fixed Direct pair.
pub(super) fn member_route<'a>(
    exec: &Exec<'a>,
    conversation_id: &[u8; 32],
) -> Result<&'a agenc_relay_domain::e2ee::RouteEntry, Fail> {
    let account = exec.account_id()?;
    let route = exec
        .coordinator
        .state
        .routes
        .route(&ConversationId(*conversation_id))
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, conversation_id))?;
    let bound = match route.target {
        agenc_relay_domain::e2ee::RouteTarget::Channel(channel) => (exec.channel_member)(channel),
        agenc_relay_domain::e2ee::RouteTarget::Direct(_) => {
            conversation_state(exec, conversation_id)?
                .direct_accounts
                .is_some_and(|(a, b)| a == account || b == account)
        }
    };
    bound
        .then_some(route)
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, conversation_id))
}

fn sender_bound(exec: &Exec<'_>, conversation_id: &[u8; 32]) -> Result<(), Fail> {
    if !member_route(exec, conversation_id)?.accepts_traffic() {
        return Err(Fail::with(E2eeReplyCode::RouteInvalid, conversation_id));
    }
    Ok(())
}

// agenc-review: focus owner=runtime reviewed=2026-09-03 reason=one handler verifies the application envelope against route state and stages the object, the replay row, and the fanout events as one atomic set
/// `application_channel` and `application_direct`.
pub fn application(exec: &mut Exec<'_>) -> Result<Outcome, Fail> {
    let channel = exec.opcode()
        == agenc_relay_e2ee::objects::federation::ArcFederationOpcode::ApplicationChannel;
    let (conversation_id, instance) = exec.params().read(|reader| {
        let conversation = reader.fixed::<32>()?;
        let instance = if channel {
            Some(reader.fixed::<16>()?)
        } else {
            None
        };
        Ok((conversation, instance))
    })?;
    exec.attached_device()?;
    sender_bound(exec, &conversation_id)?;
    let (object, bytes) = exec.payload()?;
    let log = exec
        .coordinator
        .state
        .logs
        .get(&conversation_id)
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    let lifecycle = exec
        .coordinator
        .state
        .lifecycles
        .get(&conversation_id)
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    // Application traffic waits for the bootstrap activation certificate
    // (companion 7.4): that refusal names finality, every other one the route.
    lifecycle.check_application(log).map_err(|error| {
        let code = match error {
            agenc_relay_domain::e2ee::lifecycle::LifecycleError::BootstrapPending => {
                E2eeReplyCode::FinalityRequired
            }
            _ => E2eeReplyCode::RouteInvalid,
        };
        Fail::with(code, &conversation_id)
    })?;
    if let Some(instance) = instance {
        let matches = exec
            .coordinator
            .state
            .routes
            .channel_route(&ChannelInstanceId::from_bytes(instance))
            .is_some_and(|route| route.conversation_id.0 == conversation_id);
        if !matches {
            return Err(Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id));
        }
    }
    let mut budget = DecodeBudget::new(MAX_APPLICATION_MLS_OBJECT, 4_096);
    verify_application_view(object, &expectation(exec, conversation_id)?, &mut budget)
        .map_err(|_| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    let kind = if channel {
        EventKind::ChannelApplication
    } else {
        EventKind::DirectApplication
    };
    let mut outcome = Outcome::scalar(ResultBody::AcceptedEvent);
    outcome
        .writes
        .push(CompanionCoordinator::object_write(bytes)?);
    let targets = if channel {
        audience(exec, &conversation_id)?
    } else {
        super::offline_application::prepare(exec, &mut outcome, conversation_id, bytes)?
    };
    for target in targets {
        outcome.events.push(exec.event(
            kind,
            Some(conversation_id),
            target,
            log.head().sequence,
            Vec::new(),
            Some(bytes.to_vec()),
        ));
    }
    Ok(outcome)
}

fn reservation_tbs(
    exec: &mut Exec<'_>,
    reservation_id: [u8; 16],
    kind: ArcConversationKind,
    route_binding: [u8; 32],
    instance: Option<[u8; 16]>,
    nonce: Option<[u8; 32]>,
) -> Result<ArcReservationTbs, Fail> {
    let sequencer = exec
        .coordinator
        .current_credential()
        .cloned()
        .ok_or_else(|| Fail::from(E2eeReplyCode::Syncing))?;
    let limit = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    Ok(ArcReservationTbs {
        profile_version: 1,
        network_id: exec.coordinator.network_id,
        reservation_id,
        kind,
        route_binding,
        channel_instance_id: Opaque::new(instance.map_or_else(Vec::new, |id| id.to_vec()))
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        conversation_nonce: Opaque::new(nonce.map_or_else(Vec::new, |id| id.to_vec()))
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        sequencer,
        application_object_limit: limit(MAX_APPLICATION_MLS_OBJECT),
        live_object_limit: limit(MAX_LIVE_OBJECT),
        key_package_object_limit: limit(MAX_KEY_PACKAGE_OBJECT),
        identity_object_limit: limit(MAX_IDENTITY_OBJECT),
        root_chain_object_limit: limit(MAX_ROOT_CHAIN_OBJECT),
        roster_object_limit: limit(MAX_ROSTER_OBJECT),
        capability_object_limit: limit(MAX_CAPABILITY_OBJECT),
        binding_object_limit: limit(MAX_BINDING_OBJECT),
        commit_approval_object_limit: limit(MAX_COMMIT_APPROVAL_OBJECT),
        commit_ack_object_limit: limit(MAX_COMMIT_ACK_OBJECT),
        finalization_object_limit: limit(MAX_FINALIZATION_OBJECT),
        abort_object_limit: limit(MAX_ABORT_OBJECT),
        reinit_object_limit: limit(MAX_REINIT_OBJECT),
        close_object_limit: limit(MAX_CLOSE_OBJECT),
        welcome_object_limit: limit(MAX_WELCOME_MAILBOX_OBJECT),
        live_part_limit: u16::try_from(MAX_LIVE_FRAGMENT_COUNT).unwrap_or(u16::MAX),
        mailbox_part_limit: u16::try_from(MAX_MAILBOX_FRAGMENT_COUNT).unwrap_or(u16::MAX),
        expires_at: exec
            .now
            .checked_add(RESERVATION_TIMEOUT_SECONDS)
            .ok_or_else(|| Fail::from(E2eeReplyCode::RateLimited))?,
    })
}

/// Retry a collision with a retained grant without replacing its durable owner.
fn fresh_grant_id(exec: &mut Exec<'_>) -> Result<[u8; 16], Fail> {
    for _ in 0..4 {
        let id = exec.random()?;
        if !exec.coordinator.state.reservations.contains(&id) {
            return Ok(id);
        }
    }
    Err(E2eeReplyCode::RateLimited.into())
}

// agenc-review: focus owner=runtime reviewed=2026-09-03 reason=one handler validates the reservation, checks the lock slot, and stages the reservation and lock rows as one atomic set
/// `reserve_channel` and `reserve_direct`.
pub fn reserve(exec: &mut Exec<'_>) -> Result<Outcome, Fail> {
    let channel =
        exec.opcode() == agenc_relay_e2ee::objects::federation::ArcFederationOpcode::ReserveChannel;
    let requester = exec.account_id()?;
    let device = exec.attached_device()?.0;
    let reservation_id = fresh_grant_id(exec)?;
    let (kind, route_binding, instance, nonce, pair) = if channel {
        let (instance, name) = exec.params().read(|reader| {
            let instance = reader.fixed::<16>()?;
            let name = reader.opaque(1, 255)?;
            Ok((instance, name))
        })?;
        agenc_relay_e2ee::route::canonical_channel_name(&name)
            .map_err(|_| Fail::from(E2eeReplyCode::RouteInvalid))?;
        if !(exec.channel_member)(ChannelInstanceId::from_bytes(instance)) {
            return Err(Fail::with(E2eeReplyCode::RouteInvalid, &instance));
        }
        let binding = channel_route_binding(&exec.coordinator.network_id, &instance)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        (
            ArcConversationKind::Channel,
            binding,
            Some(instance),
            None,
            None,
        )
    } else {
        let peer = exec.params().read(account)?;
        let first = AccountId::parse_wire_bytes(&requester)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        let second = AccountId::parse_wire_bytes(&peer)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        let pair =
            DirectPair::new(first, second).map_err(|_| Fail::from(E2eeReplyCode::RouteInvalid))?;
        let existing = super::super::direct_renewal::selected(&exec.coordinator.state, &pair);
        let nonce = match existing {
            Some(nonce) => nonce,
            None => exec.random()?,
        };
        let (a, b) = if requester <= peer {
            (requester, peer)
        } else {
            (peer, requester)
        };
        let binding = direct_route_binding(&exec.coordinator.network_id, &nonce, &a, &b)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        (
            ArcConversationKind::Direct,
            binding,
            None,
            Some(nonce),
            Some(pair),
        )
    };
    let tbs = reservation_tbs(exec, reservation_id, kind, route_binding, instance, nonce)?;
    let signer = exec
        .coordinator
        .signer()
        .ok_or_else(|| Fail::from(E2eeReplyCode::Syncing))?;
    let reservation = ArcReservation {
        sequencer_signature: signer
            .sign(SignatureDomain::Reservation, &tbs)
            .map_err(|_| Fail::from(E2eeReplyCode::Syncing))?,
        tbs,
    };
    let body = reservation
        .encode()
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    let bytes = ArcWireObject::new(ArcWireObjectKind::Reservation, body)
        .and_then(|object| object.encode())
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    let object_id = *agenc_relay_e2ee::ObjectId::compute(&bytes).as_bytes();
    let expires_at = reservation.tbs.expires_at;
    let owner = AccountId::parse_wire_bytes(&requester)
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    let mut probe = exec.coordinator.state.routes.clone();
    let target = match (instance, pair) {
        (Some(instance), None) => RouteTarget::Channel(ChannelInstanceId::from_bytes(instance)),
        (None, Some(pair)) => RouteTarget::Direct(pair),
        _ => return Err(E2eeReplyCode::InvalidFragment.into()),
    };
    let digest = exec.account_digest()?;
    let leases = &exec.coordinator.state.reservations;
    if leases.conflict(
        &exec.coordinator.network_id,
        &digest,
        target,
        exec.now,
        None,
    ) {
        return Err(Fail::from(E2eeReplyCode::GroupConflict));
    }
    let expired = leases
        .superseded(target, digest, exec.now)
        .ok_or_else(|| Fail::from(E2eeReplyCode::RateLimited))?;
    for id in &expired {
        probe.remove_reservation(ReservationId(*id));
    }
    let grant = agenc_relay_domain::e2ee::RouteReservation {
        reservation_id: ReservationId(reservation_id),
        target,
        owner,
        expires_at,
        conversation_nonce: nonce,
    };
    let migration = super::binding_change::reservation_group(exec, target)?;
    let predecessor = migration
        .and_then(|id| exec.coordinator.state.conversations.get(&id.0))
        .map(|group| group.binding);
    let claim = if let Some(conversation) = migration {
        probe.reserve_binding_change(conversation, grant)
    } else {
        match target {
            RouteTarget::Channel(instance) => {
                probe.reserve_channel(ReservationId(reservation_id), instance, owner, expires_at)
            }
            RouteTarget::Direct(pair) => probe.reserve_direct(
                ReservationId(reservation_id),
                pair,
                nonce.unwrap_or([0; 32]),
                owner,
                expires_at,
            ),
        }
    };
    claim.map_err(|_| Fail::from(E2eeReplyCode::GroupConflict))?;
    let mut outcome = Outcome::scalar(ResultBody::Reserved(reservation_id, object_id));
    if let (Some(conversation), Some(previous), Some(nonce)) = (migration, predecessor, nonce) {
        let hint = agenc_relay_storage::e2ee_records::direct_renewal::DirectRenewal {
            conversation: conversation.0,
            previous,
            nonce,
            route: route_binding,
        };
        super::super::direct_renewal::remember(exec, &mut outcome, hint)?;
    }
    let backing = super::super::reservations::Lease::reserve_backing(&exec.backing)
        .map_err(|_| Fail::from(E2eeReplyCode::RateLimited))?;
    let lease = super::super::reservations::Lease::new(
        &reservation,
        object_id,
        digest,
        device,
        predecessor,
        Some(backing),
    )
    .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    for id in &expired {
        outcome.writes.push(
            super::super::reservations::delete(*id)
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        );
    }
    outcome.snapshot_token = Some(exec.random()?);
    outcome.responses.push(ResponseObject {
        bytes: bytes.clone(),
        delivery_token: None,
        target_device_id: None,
    });
    outcome
        .writes
        .push(CompanionCoordinator::object_write(&bytes)?);
    let row = ClaimRow::Reservation {
        owner_account_digest: digest,
        owner_device_id: device,
        previous_binding: predecessor,
        kind: u16::from(kind.value()),
        lock_id: [0; 32],
        route_binding,
        reservation_object_id: object_id,
        expires_at,
    };
    outcome.writes.push(state_row(
        TableId::E2eeState,
        CLAIM_ROW_KIND,
        ClaimRow::reservation_key(&reservation_id)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        row.encode()
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
    )?);
    outcome.effects.push(Box::new(move |state| {
        for id in expired {
            state.reservations.remove(id);
        }
        state.reservations.insert(lease);
        state.routes = probe;
    }));
    Ok(outcome)
}

/// The principal accounts a binding package names.
pub(super) fn principal_accounts(
    package: &ArcConversationBindingPackage,
) -> Result<Vec<[u8; 24]>, Fail> {
    package
        .binding
        .tbs
        .principals
        .as_slice()
        .iter()
        .map(|principal| {
            principal
                .account_id
                .as_slice()
                .try_into()
                .map_err(|_| Fail::from(E2eeReplyCode::BindingAuthInvalid))
        })
        .collect()
}

/// The current root and roster heads of `accounts`, keyed by Account ID,
/// as policy and vote verification expect them.
pub(super) fn rosters_of(exec: &Exec<'_>, accounts: &[[u8; 24]]) -> Result<PrincipalRosters, Fail> {
    let mut rosters = PrincipalRosters::new();
    for account in accounts {
        let (root, roster) = exec
            .coordinator
            .state
            .principals
            .get(&digest(exec, account)?)
            .ok_or_else(|| Fail::with(E2eeReplyCode::BindingAuthInvalid, account))?;
        rosters.insert(*account, (*root, roster.clone()));
    }
    Ok(rosters)
}

fn principals(
    exec: &Exec<'_>,
    package: &ArcConversationBindingPackage,
) -> Result<PrincipalRosters, Fail> {
    rosters_of(exec, &principal_accounts(package)?)
}

/// The durable route row and retained route-state object that record the
/// head `log` now has. Every terminal that moves the head stages one, so a
/// route-state cut and a reload carry the coordinator's current head
/// (companion 12.5) instead of the head at binding time.
pub(super) struct HeadRefresh {
    pub(super) route_object: Vec<u8>,
    pub(super) route_object_id: [u8; 32],
    pub(super) writes: Vec<crate::state_core::durable::AccountServiceDurableWrite>,
}

pub(super) fn refresh_head(
    exec: &Exec<'_>,
    conversation_id: [u8; 32],
    state: &ConversationState,
    log: &SequencerLog,
) -> Result<HeadRefresh, Fail> {
    let entry = exec
        .coordinator
        .state
        .routes
        .route(&ConversationId(conversation_id))
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    refresh_entry(exec, conversation_id, state, log, entry)
}

/// Builds the state object and row against the entry this batch will install.
pub(super) fn refresh_entry(
    exec: &Exec<'_>,
    conversation_id: [u8; 32],
    state: &ConversationState,
    log: &SequencerLog,
    entry: &agenc_relay_domain::e2ee::RouteEntry,
) -> Result<HeadRefresh, Fail> {
    use agenc_relay_domain::e2ee::{RecoveryState, RouteLifecycle, RouteTarget};
    let (kind, instance) = match entry.target {
        RouteTarget::Channel(channel) => (ArcConversationKind::Channel, Some(*channel.as_bytes())),
        RouteTarget::Direct(_) => (ArcConversationKind::Direct, None),
    };
    let (lifecycle, route_kind, close_id) = match entry.lifecycle {
        RouteLifecycle::Active => (RowLifecycle::Active, ArcRouteStateKind::ActiveRoute, None),
        RouteLifecycle::Closing => (RowLifecycle::Closing, ArcRouteStateKind::ActiveRoute, None),
        RouteLifecycle::Tombstone { close_id } => (
            RowLifecycle::Tombstone,
            ArcRouteStateKind::EncryptedTombstone,
            Some(close_id),
        ),
    };
    let route_object = route_state_object(
        exec,
        state,
        log,
        kind,
        instance,
        route_kind,
        exec.state_generation,
    )?;
    let route_object_id = *agenc_relay_e2ee::ObjectId::compute(&route_object).as_bytes();
    let row = RouteRow {
        route_state: route_object.clone(),
        lifecycle,
        binding_id: state.binding,
        lock_id: state.lock_id,
        accepted_state_id: *log.accepted_state_id(),
        sequencer_head_id: log.head().record_id,
        route_sequence: log.head().sequence,
        close_id,
        predecessor_close_id: state.predecessor_close_id,
        recovery_gate: entry.recovery == RecoveryState::Pending,
        stored_bytes: state.stored_bytes,
        sequencer_credential_id: Some(state.sequencer_credential_id),
        blocked_credential_id: state.blocked_credential_id,
    };
    let writes = vec![
        CompanionCoordinator::object_write(&route_object)?,
        state_row(
            TableId::E2eeState,
            ROUTE_ROW_KIND,
            RouteRow::key(&conversation_id)
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
            row.encode()
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        )?,
    ];
    Ok(HeadRefresh {
        route_object,
        route_object_id,
        writes,
    })
}

pub(super) fn route_state_object(
    exec: &Exec<'_>,
    state: &ConversationState,
    log: &SequencerLog,
    kind: ArcConversationKind,
    instance: Option<[u8; 16]>,
    route_kind: ArcRouteStateKind,
    state_generation: u64,
) -> Result<Vec<u8>, Fail> {
    let (a, b) = state.direct_accounts.unwrap_or(([0; 24], [0; 24]));
    let direct = state.direct_accounts.is_some();
    let route = ArcFederationRouteState {
        profile_version: 1,
        network_id: exec.coordinator.network_id,
        state_generation,
        conversation_id: *log.conversation_id(),
        conversation_kind: kind,
        route_binding: state.route_binding,
        semantic_route_lock_id: state.lock_id,
        channel_instance_id: Opaque::new(instance.map_or_else(Vec::new, |id| id.to_vec()))
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        canonical_channel_name_hash: state.channel_name_hash,
        direct_account_a: Opaque::new(if direct { a.to_vec() } else { Vec::new() })
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        direct_account_b: Opaque::new(if direct { b.to_vec() } else { Vec::new() })
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        binding_id: state.binding_id(),
        finalized_epoch: log.accepted_epoch(),
        accepted_state_id: *log.accepted_state_id(),
        sequencer_record_head_sequence: log.head().sequence,
        sequencer_record_head_id: log.head().record_id,
        state: route_kind,
    };
    let body = route
        .encode()
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    ArcWireObject::new(ArcWireObjectKind::FederationState, body)
        .and_then(|object| object.encode())
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))
}

// agenc-review: focus owner=runtime reviewed=2026-09-03 reason=one handler verifies the binding package, derives genesis, and stages the route row, objects, events, and commit effects as one atomic set
/// `bind_group`.
pub fn bind(exec: &mut Exec<'_>) -> Result<Outcome, Fail> {
    let (reservation_id, conversation_id, context_digest) = exec.params().read(|reader| {
        Ok((
            reader.fixed::<16>()?,
            reader.fixed::<32>()?,
            reader.fixed::<32>()?,
        ))
    })?;
    let account = exec.account_id()?;
    exec.attached_device()?;
    let (object, bytes) = exec.payload()?;
    let mut budget = DecodeBudget::new(MAX_BINDING_OBJECT, 1 << 16);
    let package = ArcConversationBindingPackage::decode_exact(object.body(), &mut budget)
        .map_err(|_| Fail::from(E2eeReplyCode::BindingAuthInvalid))?;
    if package.binding.tbs.binding_generation != 0 {
        return super::binding_change::install(
            exec,
            reservation_id,
            conversation_id,
            context_digest,
            &package,
            bytes,
        );
    }
    let rosters = principals(exec, &package)?;
    let verified = verify_binding_package(&exec.coordinator.network_id, &package, &rosters)
        .map_err(|_| Fail::with(E2eeReplyCode::BindingAuthInvalid, &conversation_id))?;
    if verified.conversation_id != conversation_id {
        return Err(Fail::with(
            E2eeReplyCode::BindingAuthInvalid,
            &conversation_id,
        ));
    }
    // The binding pins a credential this coordinator issues receipts under:
    // the active credential the reservation named or the advertised
    // successor (companion 9.2.1).
    exec.coordinator
        .signers()
        .and_then(|signers| signers.issuing_owner(&verified.sequencer_credential_id))
        .map(|_| ())
        .ok_or_else(|| Fail::with(E2eeReplyCode::BindingAuthInvalid, &conversation_id))?;
    let owner = AccountId::parse_wire_bytes(&account)
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    let locks = chained_locks(exec, &package, &verified, &conversation_id)?;
    let mut routes = exec.coordinator.state.routes.clone();
    let summary = binding_summary(&verified, &exec.coordinator.network_id)?;
    let grant_object = exec
        .coordinator
        .state
        .reservations
        .prepare_bind(&mut routes, reservation_id, owner, exec, &summary)
        .ok_or_else(|| Fail::with(E2eeReplyCode::BindingAuthInvalid, &conversation_id))?;
    let entry = routes
        .bind(ReservationId(reservation_id), owner, summary, exec.now)
        .map_err(|conflict| match conflict {
            agenc_relay_domain::e2ee::RouteConflict::GroupConflict
            | agenc_relay_domain::e2ee::RouteConflict::ForkedLineage => {
                Fail::with(E2eeReplyCode::GroupConflict, &conversation_id)
            }
            _ => Fail::with(E2eeReplyCode::BindingAuthInvalid, &conversation_id),
        })?;
    let genesis = ArcGroupGenesisTbs {
        network_id: exec.coordinator.network_id,
        conversation_id,
        group_id: package.binding.tbs.group_id.clone(),
        binding_id: verified.binding_id,
        context_core_id: verified.context_core_id,
    };
    let genesis_id = CompanionCoordinator::id_of(SemanticHashDomain::GroupGenesisId, &genesis)?;
    let (log, lifecycle) = (
        SequencerLog::genesis(conversation_id, genesis_id),
        Lifecycle::bootstrap(),
    );
    let kind = verified.route.kind;
    let mut state = bound_state(&verified, &package, bytes)?;
    state.context_digest = context_digest;
    let direct_accounts = state.direct_accounts;
    let route_object = route_state_object(
        exec,
        &state,
        &log,
        kind,
        verified.channel_instance_id,
        ArcRouteStateKind::ActiveRoute,
        exec.state_generation,
    )?;
    state.route_object_id = *agenc_relay_e2ee::ObjectId::compute(&route_object).as_bytes();
    let mut outcome = Outcome::scalar(ResultBody::Bound {
        conversation_id,
        binding_id: verified.binding_id,
        binding_object_id: state.binding_object_id,
    });
    super::super::bound_reservation::record(
        exec,
        &mut outcome,
        conversation_id,
        verified.binding_id,
        reservation_id,
        grant_object,
    )?;
    outcome.writes.push(
        super::super::reservations::delete(reservation_id)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
    );
    outcome.security_mutation = true;
    if let agenc_relay_domain::e2ee::RouteTarget::Direct(pair) = entry.target {
        outcome.new_direct_binding = Some(pair);
    }
    if let Some(instance) = verified.channel_instance_id {
        outcome.base_plan = (exec.plan_binding)(
            ChannelInstanceId::from_bytes(instance),
            &verified.principals,
        )
        .map_err(|code| Fail::with(code, &conversation_id))?;
    }
    outcome
        .writes
        .push(CompanionCoordinator::object_write(bytes)?);
    outcome
        .writes
        .push(CompanionCoordinator::object_write(&route_object)?);
    for lock in &locks {
        outcome
            .writes
            .push(CompanionCoordinator::object_write(&lock.object)?);
        outcome.writes.push(directory_write(
            DirectoryRow::binding_lock_key(&lock.account_digest, &lock.root, lock.sequence)
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
            &DirectoryRow::BindingLock {
                lock_id: lock.entry.lock_id,
                binding_id: verified.binding_id,
                object_id: lock.entry.object_id,
            },
        )?);
    }
    let row = RouteRow {
        route_state: route_object.clone(),
        lifecycle: RowLifecycle::Active,
        binding_id: verified.binding_id,
        lock_id: verified.route.lock_id,
        accepted_state_id: *log.accepted_state_id(),
        sequencer_head_id: log.head().record_id,
        route_sequence: 0,
        close_id: None,
        predecessor_close_id: (verified.route.incarnation > 0)
            .then_some(verified.route.predecessor_close_id),
        recovery_gate: false,
        stored_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        sequencer_credential_id: Some(verified.sequencer_credential_id),
        blocked_credential_id: None,
    };
    outcome.writes.push(state_row(
        TableId::E2eeState,
        ROUTE_ROW_KIND,
        RouteRow::key(&conversation_id).map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        row.encode()
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
    )?);
    let targets: Vec<ServerId> = match entry.target {
        agenc_relay_domain::e2ee::RouteTarget::Channel(channel) => exec
            .peers
            .iter()
            .copied()
            .filter(|peer| (exec.holds_channel)(*peer, channel))
            .collect(),
        agenc_relay_domain::e2ee::RouteTarget::Direct(_) => vec![exec.home],
    };
    let hosts = targets.clone();
    for target in targets {
        outcome.events.push(exec.event(
            EventKind::RouteStateChanged,
            Some(conversation_id),
            target,
            0,
            Vec::new(),
            Some(route_object.clone()),
        ));
    }
    let home = exec.home;
    outcome.effects.push(Box::new(move |companion| {
        companion.reservations.remove(reservation_id);
        companion.routes = routes;
        companion.logs.insert(conversation_id, log);
        companion.lifecycles.insert(conversation_id, lifecycle);
        companion.conversations.insert(conversation_id, state);
        // Every edge hosting the channel holds the route from this copy on
        // (companion 12.5 projection entitlement).
        if direct_accounts.is_none() {
            for host in hosts {
                companion
                    .entitlements
                    .set_channel(host, conversation_id, true);
            }
        }
        for lock in locks {
            companion
                .binding_locks
                .entry((lock.account_digest, lock.root))
                .or_default()
                .insert(lock.sequence, lock.entry);
        }
        if direct_accounts.is_some() {
            let _ = companion.entitlements.require_direct(
                home,
                conversation_id,
                EntitlementReason::Operation,
            );
        }
    }));
    Ok(outcome)
}

/// What the route table admits of a verified binding: its own semantic
/// lock, its route's lineage, the lock of the route's incarnation zero
/// (companion 9.4), and the account pair a direct route names, which must be
/// the pair its reservation reserved (companion 11.5).
pub(in crate::e2ee::coordinator) fn binding_summary(
    verified: &VerifiedBinding,
    network_id: &[u8; 32],
) -> Result<BindingSummary, Fail> {
    let lineage = verified
        .route
        .lineage_lock_id(network_id)
        .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
    let direct_pair = match &verified.route.key {
        agenc_relay_e2ee::route::SemanticRouteKey::Direct {
            account_a,
            account_b,
        } => Some(
            AccountId::parse_wire_bytes(account_a)
                .and_then(|first| {
                    AccountId::parse_wire_bytes(account_b).map(|second| (first, second))
                })
                .ok()
                .and_then(|(first, second)| DirectPair::new(first, second).ok())
                .ok_or_else(|| Fail::from(E2eeReplyCode::BindingAuthInvalid))?,
        ),
        agenc_relay_e2ee::route::SemanticRouteKey::Channel { .. } => None,
    };
    Ok(BindingSummary {
        conversation_id: ConversationId(verified.conversation_id),
        lock: SemanticLockId(verified.route.lock_id),
        lineage: SemanticLockId(lineage),
        incarnation: verified.route.incarnation,
        predecessor_close_id: verified.route.predecessor_close_id,
        binding_id: verified.binding_id,
        binding_generation: verified.generation,
        previous_binding_id: verified.previous_binding_id,
        channel_instance_id: verified
            .channel_instance_id
            .map(ChannelInstanceId::from_bytes),
        conversation_nonce: verified.conversation_nonce,
        direct_pair,
    })
}

/// The retained facts a conversation bound by the verified binding of
/// `package`, whose complete wire object is `bytes`, starts with: its
/// route, principals and initial policies, with the context digest and the
/// route object left to the caller.
pub(super) fn bound_state(
    verified: &VerifiedBinding,
    package: &ArcConversationBindingPackage,
    bytes: &[u8],
) -> Result<ConversationState, Fail> {
    let direct_accounts = match verified.principals.as_slice() {
        [a, b] if verified.route.kind == ArcConversationKind::Direct => Some((*a, *b)),
        _ => None,
    };
    let channel_name_hash = match &verified.route.key {
        agenc_relay_e2ee::route::SemanticRouteKey::Channel { canonical_name, .. } => {
            channel_name_hash(canonical_name)
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?
        }
        agenc_relay_e2ee::route::SemanticRouteKey::Direct { .. } => [0; 32],
    };
    let tbs = &package.binding.tbs;
    Ok(ConversationState {
        binding_object_id: *agenc_relay_e2ee::ObjectId::compute(bytes).as_bytes(),
        binding_chain_bytes: bytes.len(),
        context_core_id: verified.context_core_id,
        cipher_suite: verified.cipher_suite,
        group_id: tbs.group_id.as_slice().to_vec(),
        route_binding: verified.route_binding,
        lock_id: verified.route.lock_id,
        channel_name_hash,
        direct_accounts,
        binding: verified.binding_id,
        sequencer_credential_id: verified.sequencer_credential_id,
        principal_accounts: principal_accounts(package)?,
        initial_policy_id: tbs.initial_policy_id,
        required_operational_policy_id: tbs.required_operational_policy_id,
        current_policy_id: tbs.initial_policy_id,
        predecessor_close_id: (verified.route.incarnation > 0)
            .then_some(verified.route.predecessor_close_id),
        reinit_facts: Some(
            agenc_relay_e2ee::reinit_target::ReinitPredecessor::of_binding(verified),
        ),
        ..ConversationState::default()
    })
}

/// `query_channel` and `query_direct`.
pub fn query(exec: &mut Exec<'_>) -> Result<Outcome, Fail> {
    let channel =
        exec.opcode() == agenc_relay_e2ee::objects::federation::ArcFederationOpcode::QueryChannel;
    let requester = exec.account_id()?;
    let route = if channel {
        let (instance, _name) = exec
            .params()
            .read(|reader| Ok((reader.fixed::<16>()?, reader.opaque(1, 255)?)))?;
        exec.coordinator
            .state
            .routes
            .channel_route(&ChannelInstanceId::from_bytes(instance))
    } else {
        let peer = exec.params().read(account)?;
        let first = AccountId::parse_wire_bytes(&requester)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        let second = AccountId::parse_wire_bytes(&peer)
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?;
        let pair =
            DirectPair::new(first, second).map_err(|_| Fail::from(E2eeReplyCode::RouteInvalid))?;
        exec.coordinator.state.routes.direct_route(&pair)
    };
    let Some(route) = route.filter(|route| route.accepts_traffic()) else {
        return Ok(Outcome::scalar(ResultBody::Empty(
            agenc_relay_domain::e2ee::projection::EmptyKind::Binding,
        )));
    };
    let conversation_id = route.conversation_id.0;
    let state = conversation_state(exec, &conversation_id)?;
    let bytes = exec
        .coordinator
        .state
        .objects
        .get(&state.binding_object_id)
        .cloned()
        .ok_or_else(|| Fail::from(E2eeReplyCode::ObjectNotFound))?;
    let mut outcome = Outcome::scalar(ResultBody::Bound {
        conversation_id,
        binding_id: route.binding_id,
        binding_object_id: state.binding_object_id,
    });
    outcome.snapshot_token = Some(exec.random()?);
    outcome.responses.push(ResponseObject {
        bytes,
        delivery_token: None,
        target_device_id: None,
    });
    Ok(outcome)
}

// agenc-review: focus owner=runtime reviewed=2026-09-03 reason=one handler verifies the close authorization, tombstones the route, and stages the rows, events, and commit effects as one atomic set
/// `close_group`.
pub fn close(exec: &mut Exec<'_>) -> Result<Outcome, Fail> {
    let (conversation_id, reason) = exec
        .params()
        .read(|reader| Ok((reader.fixed::<32>()?, reader.u16()?)))?;
    exec.attached_device()?;
    sender_bound(exec, &conversation_id)?;
    let (object, bytes) = exec.payload()?;
    let mut budget = DecodeBudget::new(MAX_CLOSE_OBJECT, 1 << 16);
    let close = ArcCloseAuthorization::decode_exact(object.body(), &mut budget)
        .map_err(|_| Fail::from(E2eeReplyCode::BindingAuthInvalid))?;
    let close_id = super::close_authority::verify(exec, &conversation_id, reason, &close)?;
    let state = conversation_state(exec, &conversation_id)?;
    let log = exec
        .coordinator
        .state
        .logs
        .get(&conversation_id)
        .ok_or_else(|| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    let mut log = log.clone();
    let position = log
        .close(close_id)
        .map_err(|_| Fail::with(E2eeReplyCode::CandidateActive, &conversation_id))?;
    let mut routes = exec.coordinator.state.routes.clone();
    let grant = exec
        .coordinator
        .state
        .reservations
        .for_predecessor(&state.binding);
    if let Some(id) = grant {
        routes.remove_reservation(ReservationId(id));
    }
    routes
        .begin_close(&ConversationId(conversation_id))
        .and_then(|()| routes.close(&ConversationId(conversation_id), close_id))
        .map_err(|_| Fail::with(E2eeReplyCode::RouteInvalid, &conversation_id))?;
    let kind = if state.direct_accounts.is_some() {
        ArcConversationKind::Direct
    } else {
        ArcConversationKind::Channel
    };
    let instance = exec
        .coordinator
        .state
        .routes
        .route(&ConversationId(conversation_id))
        .and_then(|route| match route.target {
            agenc_relay_domain::e2ee::RouteTarget::Channel(channel) => Some(*channel.as_bytes()),
            agenc_relay_domain::e2ee::RouteTarget::Direct(_) => None,
        });
    let route_object = route_state_object(
        exec,
        state,
        &log,
        kind,
        instance,
        ArcRouteStateKind::EncryptedTombstone,
        exec.state_generation,
    )?;
    let mut outcome = Outcome::scalar(ResultBody::Closed {
        conversation_id,
        close_id,
    });
    super::super::direct_renewal::forget(exec, &mut outcome, conversation_id)?;
    outcome.security_mutation = true;
    if let Some(id) = grant {
        outcome.writes.push(
            super::super::reservations::delete(id)
                .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        );
    }
    outcome
        .writes
        .push(CompanionCoordinator::object_write(bytes)?);
    outcome
        .writes
        .push(CompanionCoordinator::object_write(&route_object)?);
    let row = RouteRow {
        route_state: route_object.clone(),
        lifecycle: RowLifecycle::Tombstone,
        binding_id: state.binding,
        lock_id: state.lock_id,
        accepted_state_id: *log.accepted_state_id(),
        sequencer_head_id: close_id,
        route_sequence: position.route_sequence,
        close_id: Some(close_id),
        predecessor_close_id: state.predecessor_close_id,
        recovery_gate: false,
        stored_bytes: state.stored_bytes,
        sequencer_credential_id: Some(state.sequencer_credential_id),
        blocked_credential_id: None,
    };
    outcome.writes.push(state_row(
        TableId::E2eeState,
        ROUTE_ROW_KIND,
        RouteRow::key(&conversation_id).map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
        row.encode()
            .map_err(|_| Fail::from(E2eeReplyCode::InvalidFragment))?,
    )?);
    let mut encoded = Vec::with_capacity(32);
    encoded.extend_from_slice(&close_id);
    for target in audience(exec, &conversation_id)? {
        outcome.events.push(exec.event(
            EventKind::RouteStateChanged,
            Some(conversation_id),
            target,
            position.route_sequence,
            Vec::new(),
            Some(route_object.clone()),
        ));
        outcome.events.push(exec.event(
            EventKind::Closed,
            Some(conversation_id),
            target,
            position.route_sequence,
            encoded.clone(),
            None,
        ));
    }
    let route_object_id = *agenc_relay_e2ee::ObjectId::compute(&route_object).as_bytes();
    outcome.effects.push(Box::new(move |companion| {
        if let Some(id) = grant {
            companion.reservations.remove(id);
        }
        companion.routes = routes;
        companion.logs.insert(conversation_id, log);
        if let Some(state) = companion.conversations.get_mut(&conversation_id) {
            state.route_object_id = route_object_id;
        }
    }));
    Ok(outcome)
}

impl ConversationState {
    /// The binding identifier.
    #[must_use]
    pub const fn binding_id(&self) -> [u8; 32] {
        self.binding
    }
}

/// One root binding lock of a package, checked against the root's chain.
struct ChainedLock {
    account_digest: [u8; 32],
    root: [u8; 32],
    sequence: u64,
    entry: super::super::LockEntry,
    object: Vec<u8>,
}

/// Checks every root lock of a generation-zero package against the head of
/// its (account, root) chain: the first lock of a chain has sequence zero
/// and no predecessor, a later lock names the head's identifier and
/// follows its sequence (companion 9.2). Returns the locks to retain.
fn chained_locks(
    exec: &Exec<'_>,
    package: &ArcConversationBindingPackage,
    verified: &agenc_relay_e2ee::route::VerifiedBinding,
    conversation_id: &[u8; 32],
) -> Result<Vec<ChainedLock>, Fail> {
    let invalid = || Fail::with(E2eeReplyCode::BindingAuthInvalid, conversation_id);
    let mut chained = Vec::new();
    for (lock, object) in verified
        .locks
        .iter()
        .zip(package.root_binding_locks.as_slice())
    {
        let account_digest = digest(exec, &lock.account_id)?;
        let head = exec
            .coordinator
            .state
            .binding_locks
            .get(&(account_digest, lock.root_fingerprint))
            .and_then(|chain| chain.last_key_value());
        let continues = match head {
            None => lock.sequence == 0 && lock.previous_lock_id == [0; 32],
            Some((sequence, entry)) => {
                sequence.checked_add(1) == Some(lock.sequence)
                    && lock.previous_lock_id == entry.lock_id
            }
        };
        if !continues {
            return Err(invalid());
        }
        let bytes = object
            .encode()
            .and_then(|body| ArcWireObject::new(ArcWireObjectKind::RootBindingLock, body))
            .and_then(|object| object.encode())
            .map_err(|_| invalid())?;
        chained.push(ChainedLock {
            account_digest,
            root: lock.root_fingerprint,
            sequence: lock.sequence,
            entry: super::super::LockEntry {
                lock_id: lock.lock_id,
                object_id: *agenc_relay_e2ee::ObjectId::compute(&bytes).as_bytes(),
            },
            object: bytes,
        });
    }
    Ok(chained)
}
