//! What the commands of registered clients cost.
//!
//! The relay that a client is connected to counts every command, and by the address of a guest the
//! channel keys that it tries. The relay that carries a command out, which is the same one or the
//! coordinator, counts the rest.

use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_domain::{
    CanonicalCommand, CanonicalCommandView, DomainError, MessageKind, RateBucket, RateCharge,
};

use super::plan::SessionCommandError;
use crate::RuntimeError;
use crate::admission::{BucketDemand, BucketKey, BucketKind, RateLimits, domain_bucket};
use crate::connection::sink::ConnectionGeneration;
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;

/// How many channel keys a command has that are to be tried.
pub(crate) fn channel_keys_of(message: &ParsedMessage) -> u16 {
    match (message.command(), message.parameters()) {
        ("JOIN", [_, keys]) => keys.split(',').map(|_| 1).sum(),
        _ => 0,
    }
}

/// Counts as many of the `wanted` attempts with a channel key as a client may make, and tells how
/// many these are. They count for its account, or for the session and the address of a guest. The
/// address of a guest of an edge counts there.
pub(super) fn charge_channel_keys(
    context: &mut StateCoreContext,
    client: BoundSession,
    wanted: u16,
) -> Result<u16, RuntimeError> {
    let user = client.user_id;
    let session = context.domain().session(user);
    let account = session.ok_or(RuntimeError::InvalidValue)?.account_id();
    let mut keys = vec![account.map_or(BucketKey::Session(user), BucketKey::Account)];
    let connection = context.sessions().generation_for_user(user);
    if let (None, Some(connection)) = (account, connection) {
        keys.push(address_of(context, connection)?);
    }
    charge_attempts(context, &keys, wanted)
}

/// The same for the address of a guest that is connected here.
pub(crate) fn charge_channel_keys_by_address(
    context: &mut StateCoreContext,
    connection: ConnectionGeneration,
    wanted: u16,
) -> Result<u16, RuntimeError> {
    let address = address_of(context, connection)?;
    charge_attempts(context, &[address], wanted)
}

fn address_of(
    context: &StateCoreContext,
    connection: ConnectionGeneration,
) -> Result<BucketKey, RuntimeError> {
    let connection = context.sessions().connection(connection);
    connection
        .map(|connection| connection.source_bucket())
        .ok_or(RuntimeError::InvalidValue)
}

/// Counts for each of `keys` as many attempts as all of them have left, at most `wanted`.
fn charge_attempts(
    context: &mut StateCoreContext,
    keys: &[BucketKey],
    wanted: u16,
) -> Result<u16, RuntimeError> {
    let (now, kind) = (context.now(), BucketKind::ChannelKeyAttempt);
    let buckets = context.buckets_mut();
    let mut count = u64::from(wanted);
    for key in keys {
        count = count.min(buckets.available(now, kind, *key));
    }
    if count == 0 {
        return Ok(0);
    }
    let demands: Result<Vec<_>, _> = keys
        .iter()
        .map(|key| BucketDemand::new(kind, *key, count))
        .collect();
    if buckets.charge_all_or_nothing(now, &demands?).is_err() {
        return Ok(0);
    }
    u16::try_from(count).map_err(|_| RuntimeError::Overflow)
}

/// Counts what a command costs besides being one. Its channel keys count when they are tried.
pub(super) fn charge_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    command: &CanonicalCommand,
) -> Result<(), SessionCommandError> {
    let charges = context.domain().command_charges(bound.user_id, command);
    let demands = command_demands(&charges, *context.buckets_mut().limits())?;
    let now = context.now();
    let charged = context.buckets_mut().charge_all_or_nothing(now, &demands);
    charged.map_err(|_| SessionCommandError::Public {
        error: DomainError::ServerBusy,
        silent: command_is_silent(command),
    })
}

fn command_demands(
    charges: &[RateCharge],
    limits: RateLimits,
) -> Result<Vec<BucketDemand>, RuntimeError> {
    let counted_already =
        |charge: &&RateCharge| matches!(charge.bucket(), RateBucket::RegisteredCommand(_));
    let demand = |charge: &RateCharge| {
        let (kind, key) = domain_bucket(charge.bucket());
        // A LIST of many channels takes what a client can have saved, not more.
        let tokens = charge.tokens().min(limits.rate(kind).burst());
        BucketDemand::new(kind, key, tokens)
    };
    let charges = charges.iter().filter(|charge| !counted_already(charge));
    charges.map(demand).collect()
}

pub(super) fn command_is_silent(command: &CanonicalCommand) -> bool {
    matches!(
        command.view(),
        CanonicalCommandView::Message(message) if message.kind() == MessageKind::Notice
    )
}
