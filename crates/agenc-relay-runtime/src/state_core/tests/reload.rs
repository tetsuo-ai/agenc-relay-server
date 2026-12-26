//! Another configuration comes into effect in one step, whatever else the state owner does.
#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, sync_channel};

use agenc_relay_auth::{CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES};
use agenc_relay_config::{Config, LimitKey, NodeRole, RateKey, RateSpec, SchemaKey};
use agenc_relay_crypto::CryptoError;
use agenc_relay_domain::OperationalLimits;
use agenc_relay_storage::StorageRuntimeLimits;

use super::support::account_plan;
use super::*;
use crate::admission::{BucketDemand, BucketKey, TransportAdmission};
use crate::bridge::crypto::{ChannelKeyConstructJob, ChannelKeyVerifier, RuntimeCryptoJob};
use crate::listener::{AcceptAdmission as _, AdmissionVerdict};
use crate::runtime_config::{
    ReloadRefusal, ReloadRequest, RuntimeConfigHandle, RuntimeConfigParts, RuntimeConfigSnapshot,
};
use crate::state_core::durable::AccountingCeilings;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCore, StateCoreContext,
    whowas,
};
use crate::sync::lock;
use crate::test_support::{golden_config, golden_parts, golden_snapshot, varied_entropy};

const GIBIBYTE: u64 = 1 << 30;

/// Hands a configuration to the state owner and returns its answer.
fn reload(
    state: &mut StateCore,
    config: Config,
    parts: RuntimeConfigParts,
) -> TestResult<Result<(), ReloadRefusal>> {
    let (reply, mut answer) = oneshot::channel();
    let next = Arc::new(RuntimeConfigSnapshot::from_parts(config, parts));
    state.step_reload(ReloadRequest { next, reply });
    Ok(answer.try_recv()?)
}

/// The parts of a configuration with this message of the day and these limits of the storage.
fn parts(motd: &str, database: u64, backup: u64) -> TestResult<RuntimeConfigParts> {
    let mut parts = golden_parts("AgenC", Some(motd))?;
    parts.storage_limits = StorageRuntimeLimits::new(database, backup, 10_000)?;
    Ok(parts)
}

/// A router that remembers the last name of the network.
struct Named(Arc<Mutex<Option<Arc<str>>>>);

impl CommandRouter for Named {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn config_reloaded(&mut self, _context: &mut StateCoreContext, next: &RuntimeConfigSnapshot) {
        *lock(&self.0) = Some(next.display_name());
    }
}

/// How many connections one address can open.
fn connections_of_an_address(admission: &TransportAdmission) -> usize {
    let source = SourceAddressKey::ipv4([127, 0, 0, 1]);
    (0..10)
        .filter(|_| admission.admit(ListenerPurpose::ClientTls, source) == AdmissionVerdict::Admit)
        .count()
}

/// Derives no key before the test has ended.
struct Held(Mutex<Receiver<()>>);

impl ChannelKeyVerifier for Held {
    fn derive(
        &self,
        _secret: &[u8],
        _salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], CryptoError> {
        let _has_ended = lock(&self.0).recv().is_err();
        Ok([0; CHANNEL_KEY_HASH_BYTES])
    }
}

#[tokio::test]
async fn everything_that_can_change_changes_in_one_step() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let (_port, admission) = fixture.install_reload_port(handle.clone())?;
    let mut news = handle.subscribe();
    let state = fixture.state_mut()?;
    let name = Arc::default();
    state.router = Box::new(Named(Arc::clone(&name)));

    let mut config = golden_config()?;
    config.privacy.whowas_records = 7;
    config.conversations.total_max_bytes = 2_000_000;
    let limits = config.limits.values;
    config.limits.values = limits
        .with(LimitKey::ResponseBatchBytes, 65_536)
        .with(LimitKey::DirectConnectionsPerAddress, 3)
        .with(LimitKey::ChannelKeyJobs, 1);
    let mut parts = parts("Welcome", 3 * GIBIBYTE, 5 * GIBIBYTE)?;
    parts.display_name = Arc::from("Another");
    parts.public_info = Some(Arc::from("Ask the operator"));
    let mut limits = parts.operational_limits.values();
    limits.invites_per_channel = 11;
    parts.operational_limits = OperationalLimits::new(limits)?;
    let kind = RateKey::ChannelMessage;
    config.limits.rates = config.limits.rates.with(kind, RateSpec::new(1, 3_600, 2));
    assert_eq!(reload(state, config, parts)?, Ok(()));

    let context = &mut state.context;
    assert_eq!(context.motd.as_deref(), Some("Welcome"));
    assert_eq!(context.public_info.as_deref(), Some("Ask the operator"));
    assert_eq!(context.whowas.limit, 7);
    let conversations = context.conversations();
    assert!(conversations.has_room(2_000_000) && !conversations.has_room(2_000_001));
    assert_eq!(context.resource_limits.response_batch_bytes(), 65_536);
    let limits = context.domain.operational_limits().values();
    assert_eq!(limits.invites_per_channel, 11);
    let ceilings = AccountingCeilings {
        database_max_bytes: 3 * GIBIBYTE,
        backup_max_bytes: 5 * GIBIBYTE,
    };
    assert_eq!(context.ceilings, ceilings);
    let now = context.now();
    let key = BucketKey::Connection(ConnectionGeneration::new(1));
    for (tokens, is_accepted) in [(3, false), (2, true)] {
        let demand = BucketDemand::new(kind, key, tokens);
        let charged = context.buckets.charge_all_or_nothing(now, &[demand]);
        assert_eq!(charged.is_ok(), is_accepted, "{tokens}");
    }
    assert_eq!(lock(&name).as_deref(), Some("Another"));
    assert_eq!(connections_of_an_address(&admission), 3);
    let (_ends_with_the_test, end) = sync_channel(0);
    let keys = Arc::new(Held(Mutex::new(end)));
    for _ in 0..2 {
        let salt = [1; CHANNEL_KEY_SALT_BYTES];
        let job = ChannelKeyConstructJob::new(keys.clone(), salt, b"secretkey".to_vec())?;
        let job = RuntimeCryptoJob::ChannelKeyConstruct(job);
        context.crypto.submit(job)?;
    }
    assert_eq!(context.crypto.admitted(), 1);
    let storage = fixture.storage_port()?.try_statistics()?.wait()?;
    let [_, _, _, database_max_bytes, _, backup_max_bytes, ..] = storage.values();
    assert_eq!(database_max_bytes, 3 * GIBIBYTE);
    assert_eq!(backup_max_bytes, 5 * GIBIBYTE);
    assert!(news.has_changed()?);
    assert_eq!(news.borrow_and_update().motd().as_deref(), Some("Welcome"));
    assert_eq!(handle.load().motd().as_deref(), Some("Welcome"));
    Ok(())
}

#[test]
fn only_the_coordinator_remembers_earlier_nicknames() -> TestResult {
    let mut config = golden_config()?;
    config.privacy.whowas_records = 7;
    assert_eq!(whowas::records_of(&config), 7);
    config.network.role = NodeRole::Edge;
    assert_eq!(whowas::records_of(&config), 0);
    Ok(())
}

/// The next batch would be refused, and with it nearly everything that clients do.
#[test]
fn a_limit_below_what_is_stored_refuses_the_whole_configuration() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let _port = fixture.install_reload_port(handle.clone())?;
    let state = fixture.state_mut()?;
    let ample = parts("Before", 4 * GIBIBYTE, 4 * GIBIBYTE)?;
    assert_eq!(reload(state, golden_config()?, ample)?, Ok(()));
    let before = state.context.ceilings;
    let head = &mut state.context.head;
    head.logical_database_bytes = GIBIBYTE;
    head.bulk_database_bytes = GIBIBYTE;
    head.backup_stream_bytes = 3 * GIBIBYTE;

    for (database, backup, setting) in [
        (2 * GIBIBYTE - 1, 4 * GIBIBYTE, "database_max_bytes"),
        (2 * GIBIBYTE, 3 * GIBIBYTE - 1, "backup_max_bytes"),
    ] {
        let parts = parts("After", database, backup)?;
        let refusal = ReloadRefusal::BelowUse(SchemaKey::new("storage", setting));
        assert_eq!(reload(state, golden_config()?, parts)?, Err(refusal));
        assert_eq!(state.context.ceilings, before);
        assert_eq!(state.context.motd.as_deref(), Some("Before"));
        assert_eq!(handle.load().motd().as_deref(), Some("Before"));
    }
    let exact = parts("After", 2 * GIBIBYTE, 3 * GIBIBYTE)?;
    assert_eq!(reload(state, golden_config()?, exact)?, Ok(()));
    assert_eq!(handle.load().motd().as_deref(), Some("After"));
    Ok(())
}

/// Such a relay has started with less than it holds. It would be no help to refuse everything.
#[test]
fn a_relay_above_its_limits_can_change_its_other_settings() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let _port = fixture.install_reload_port(handle.clone())?;
    let state = fixture.state_mut()?;
    let ceilings = state.context.ceilings;
    let (database, backup) = (ceilings.database_max_bytes, ceilings.backup_max_bytes);
    state.context.head.logical_database_bytes = database + 2;
    state.context.head.backup_stream_bytes = backup + 2;
    for (motd, database, backup) in [
        ("The same limits", database, backup),
        ("Higher ones, and still too low", database + 1, backup + 1),
    ] {
        let parts = parts(motd, database, backup)?;
        assert_eq!(reload(state, golden_config()?, parts)?, Ok(()));
        assert_eq!(handle.load().motd().as_deref(), Some(motd));
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_that_is_with_storage_is_stored_as_if_nothing_had_changed() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let _port = fixture.install_reload_port(handle)?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    let plan = account_plan(&state.context, 7)?;
    let staged = state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(state.step_batch(), None);
    let next = self::parts("Welcome", 4 * GIBIBYTE, 4 * GIBIBYTE)?;
    assert_eq!(reload(state, golden_config()?, next)?, Ok(()));
    let stored = parts.storage.recv().await.ok_or("no answer")?;
    assert_eq!(state.step_completion(stored), None);
    let account = agenc_relay_testkit::account_id(7);
    assert!(state.context.domain().account(account).is_some());
    Ok(())
}
