//! A relay with its administration, put together as the daemon does it.
#![forbid(unsafe_code)]

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_admin::{
    AdminAuditPhase, AdminPeer, AuditEvent, OperatorRecord, OperatorRegistry, RelayIdentity,
};
use agenc_relay_client_wire::CapabilityState;
use agenc_relay_config::{Config, NodeRole, PeerConfig, TrustedKey};
use agenc_relay_crypto::SigningKey;
use agenc_relay_domain::{CanonicalCommand, ChannelCommand, ChannelNameValue, ChannelTarget};
use agenc_relay_storage::{PersistentRecordValue, SealedRecord, TableId};
use agenc_relay_testkit::{DomainTestIdentity, ScriptedEntropy};
use agenc_relay_types::{
    AccountId, AdminPermission, AdminPermissionSet, ChannelInstanceId, ClockError, MonotonicClock,
    MonotonicTick, OperatorId, ServerId, ServerName, UtcMillisecond, WallClock,
};

use super::super::*;
use super::running::{Core, Running, counting};
use super::tap::Tap;
use crate::budget::MemoryBudget;
use crate::cancel::CancellationToken;
use crate::federation::owner::FederationControl;
use crate::observe::health::{Liveness, ReadinessGate};
use crate::runtime_config::{
    ConfigRevision, PreparedReload, ReloadPort, RuntimeConfigHandle, RuntimeConfigParts,
    RuntimeConfigSnapshot, reload_preparation_channel,
};
use crate::state_core::admin::admin_core_channel;
use crate::state_core::reconstruct::scan_table;
use crate::sync::Arc;
pub(super) use crate::test_support::TestResult;
use crate::test_support::audit::{AuditFixtureSource, audit_history, audit_key, operator_key};
use crate::test_support::{
    FrameSink, StateCoreFixture, TestDirectory, bind_live_session, golden_config, golden_parts,
    observer, varied_entropy,
};

/// The second at which the relay starts, unless a test sets the clock.
pub(super) const NOW: u64 = 1_000;
/// The audit key counts up to this second.
pub(super) const KEY_END: u64 = 1_000_000_000;
/// Longer than anything takes that a test waits for.
const PATIENCE: Duration = Duration::from_secs(120);

/// Somebody who can be an operator.
pub(super) struct Person {
    id: u8,
    /// Which user of the machine this is.
    uid: u32,
    pub(super) key: SigningKey,
}

/// The operator who may do everything.
pub(super) static OPERATOR: LazyLock<Person> = LazyLock::new(|| Person {
    id: 24,
    uid: 1_000,
    key: operator_key(),
});
/// Somebody who is an operator only if a test says so.
pub(super) static COLLEAGUE: LazyLock<Person> = LazyLock::new(|| Person {
    id: 25,
    uid: 1_001,
    key: SigningKey::from_seed(&[26; 64]),
});

impl Person {
    /// Whom the relay sees at the other end of the connection.
    pub(super) const fn peer(&self) -> AdminPeer {
        AdminPeer::Local {
            uid: self.uid,
            gid: self.uid,
        }
    }

    /// Makes an operator who may do these things.
    pub(super) fn may(&self, permissions: &[AdminPermission]) -> OperatorRecord {
        let mut set = AdminPermissionSet::EMPTY;
        for permission in permissions {
            set.insert(*permission);
        }
        OperatorRecord {
            operator_id: OperatorId::from_bytes([self.id; 16]),
            signing_key_fingerprint: self.key.public_key().fingerprint(),
            tls_spki_sha256: None,
            local_uids: vec![self.uid],
            local_gids: Vec::new(),
            permissions: set,
            enabled: true,
        }
    }
}

/// Waits for something that happens as soon as the computer gets to it.
pub(super) async fn soon<T>(event: impl Future<Output = T>) -> TestResult<T> {
    let result = tokio::time::timeout(PATIENCE, event).await;
    result.map_err(|_| "it does not happen".into())
}

/// A clock that a test sets. Seconds tell the time of day and milliseconds what has passed.
#[derive(Clone)]
pub(super) struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn at(time: u64) -> Self {
        Self(Arc::new(AtomicU64::new(time)))
    }

    pub(super) fn set(&self, time: u64) {
        self.0.store(time, Ordering::SeqCst);
    }
}

impl WallClock for TestClock {
    /// The clock shows no time while it stands at zero.
    fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        match self.0.load(Ordering::SeqCst) {
            0 => Err(ClockError::Unavailable),
            second => Ok(UtcMillisecond::from_unix_milliseconds(second * 1_000)),
        }
    }
}

impl MonotonicClock for TestClock {
    fn now(&self) -> MonotonicTick {
        MonotonicTick::from_ticks(self.0.load(Ordering::SeqCst))
    }
}

/// An edge that the relay knows.
pub(super) fn edge(seed: u8) -> TestResult<PeerConfig> {
    Ok(PeerConfig {
        server_id: ServerId::from_bytes([seed; 16]),
        server_name: ServerName::parse(&format!("edge-{seed}.example"))?,
        role: NodeRole::Edge,
        endpoints: Vec::new(),
        tls_spki_sha256: [seed; 32],
        signing_key_fingerprint: [seed; 32],
        enabled: true,
    })
}

/// What of a relay outlives a stop, and what a test wants of it.
pub(super) struct Relay {
    pub(super) fixture: StateCoreFixture,
    /// What time it is.
    pub(super) clock: TestClock,
    /// How many milliseconds have passed.
    pub(super) ticks: TestClock,
    pub(super) config: RuntimeConfigHandle,
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) federation: Option<FederationControl>,
    pub(super) readiness: Arc<ReadinessGate>,
    pub(super) liveness: Arc<Liveness>,
    /// The random bytes that the owner finds at a start.
    pub(super) entropy: Vec<u8>,
    pub(super) backups: TestDirectory,
    /// The backup key counts up to this second.
    pub(super) backup_key_end: u64,
    /// When the backup was made from which the relay was restored.
    pub(super) restored_backup_time: Option<u64>,
}

/// Whom and what the commands of a test are about.
pub(super) struct Cast {
    pub(super) account: AccountId,
    /// The user "Warden", who has the account.
    pub(super) member: DomainTestIdentity,
    /// The user "Quill", a guest.
    pub(super) guest: DomainTestIdentity,
    /// The connection of the guest.
    pub(super) connection: Arc<FrameSink>,
    /// The registered channel "#lobby" of the account.
    pub(super) channel: ChannelInstanceId,
}

impl Relay {
    pub(super) fn new() -> TestResult<Self> {
        Self::with(StateCoreFixture::with_registration_router(varied_entropy())?)
    }

    pub(super) fn with(fixture: StateCoreFixture) -> TestResult<Self> {
        let (config, parts) = configuration(|_, _| Ok(()))?;
        let first = RuntimeConfigSnapshot::from_parts(ConfigRevision::INITIAL, config, parts);
        Ok(Self {
            fixture,
            clock: TestClock::at(NOW),
            ticks: TestClock::at(0),
            config: RuntimeConfigHandle::new(Arc::new(first)),
            budget: Arc::new(MemoryBudget::new(256 * 1_024 * 1_024)),
            federation: None,
            readiness: Arc::new(ReadinessGate::new()),
            liveness: Arc::new(Liveness::new()),
            entropy: varied_entropy(),
            backups: TestDirectory::create()?,
            backup_key_end: KEY_END,
            restored_backup_time: None,
        })
    }

    /// A relay in whose log somebody asked for its version at each of these seconds.
    pub(super) fn with_history(seconds: impl IntoIterator<Item = u64>) -> TestResult<Self> {
        let rows = audit_history("VERSION", seconds)?;
        let entropy = varied_entropy();
        let fixture = StateCoreFixture::with_registration_router_and_records(entropy, rows)?;
        Self::with(fixture)
    }

    /// Brings a member, a guest and a channel into the relay, which keeps a history of it. The
    /// relay must not run yet.
    pub(super) async fn populate(&mut self) -> TestResult<Cast> {
        let account = self.fixture.store_account(9).await?;
        let member = self
            .fixture
            .store_session(1, "Warden", Some(account))
            .await?;
        let name = ChannelNameValue::parse("#lobby")?;
        let target = || ChannelTarget::new(name.clone(), false);
        let join = || CanonicalCommand::join(vec![target()]);
        self.fixture.store_change(member, &join).await?;
        let channel = self.fixture.context_mut()?.domain().resolve_channel(&name);
        let channel = channel.ok_or("no channel")?;
        let register = || Ok(CanonicalCommand::channel(ChannelCommand::Register(channel)));
        self.fixture.store_change(member, &register).await?;

        let guest = self.fixture.store_session(2, "Quill", None).await?;
        self.fixture.context_mut()?.enable_history_for_test(true);
        Ok(Cast {
            account: account.0,
            member,
            guest,
            connection: self.connect_user(guest)?,
            channel,
        })
    }

    /// Lets time pass until the clock shows this second.
    pub(super) fn wait_until(&self, second: u64) -> TestResult {
        let passed = second - self.clock.utc_now()?.get();
        self.ticks.set(self.ticks.now().get() + passed * 1_000);
        self.clock.set(second);
        Ok(())
    }

    /// Gives a user a connection. It does not outlive a stop.
    pub(super) fn connect_user(&mut self, user: DomainTestIdentity) -> TestResult<Arc<FrameSink>> {
        let context = self.fixture.context_mut()?;
        bind_live_session(context, 2, user, CapabilityState::default(), true)
    }

    /// Puts a configuration into effect that has only these operators.
    pub(super) fn set_operators(&self, records: Vec<OperatorRecord>) -> TestResult {
        self.configure(|_, parts| {
            parts.operators = OperatorRegistry::from_records(records)?;
            Ok(())
        })
    }

    /// Puts another configuration into effect: the usual one with some changes.
    pub(super) fn configure(
        &self,
        change: impl FnOnce(&mut Config, &mut RuntimeConfigParts) -> TestResult,
    ) -> TestResult {
        let current = self.config.load().revision();
        let (config, parts) = configuration(change)?;
        let revision = ConfigRevision::new(current.get() + 1)?;
        let next = Arc::new(RuntimeConfigSnapshot::from_parts(revision, config, parts));
        self.config.publish_after(current, next, || Ok(()))?;
        Ok(())
    }

    /// Prepares the usual configuration with some changes, as the daemon does it for `REHASH`.
    pub(super) fn prepare(
        &self,
        change: impl FnOnce(&mut Config, &mut RuntimeConfigParts) -> TestResult,
    ) -> TestResult<PreparedReload> {
        let (config, parts) = configuration(change)?;
        let mut prepared = PreparedReload::new(&self.config.load(), config, parts)?;
        prepared.attach_lease(self.config.begin_reload()?);
        Ok(prepared)
    }

    pub(super) fn start(&mut self) -> TestResult<Running> {
        let (reload, _admission) = self.fixture.install_reload_port(self.config.clone())?;
        self.start_with(reload)
    }

    /// Starts with somebody else in the state owner's place where new configurations come in.
    pub(super) fn start_with(&mut self, reload: ReloadPort) -> TestResult<Running> {
        let identity = RelayIdentity {
            network_id: self.fixture.identity.network_id,
            server_id: self.fixture.identity.server_id,
        };
        let core = self.fixture.install_admin_port()?;
        let (reload, reloads) = reload_preparation_channel(reload);
        let (observer, observed) = observer();
        let (ticks, clock) = (self.ticks.clone(), self.clock.clone());
        let context = self.fixture.context_mut()?;
        context.use_clocks_for_test(Box::new(ticks), Box::new(clock));
        let AuditFixtureSource {
            scope,
            keys,
            storage,
        } = self.fixture.audit_source()?;
        let trusted = [TrustedKey {
            public_key: audit_key().public_key(),
            not_before: 1,
            not_after: KEY_END,
        }];
        let audit =
            AuditAuthority::reconstruct(scope, audit_key(), &trusted, storage.clone(), keys)?;

        let tap = Tap::default();
        let (tapped, requests) = admin_core_channel();
        let (process, orders) = admin_process_channel();
        let services = AdminServices {
            relay: identity,
            core: tapped,
            config: self.config.clone(),
            reload,
            storage,
            backups: self
                .fixture
                .admin_backups(self.backups.0.clone(), self.backup_key_end)?,
            restored_backup_time: self.restored_backup_time,
            federation: self.federation.clone(),
            process,
            readiness: Arc::clone(&self.readiness),
            liveness: Arc::clone(&self.liveness),
            observer,
            budget: Arc::clone(&self.budget),
            entropy: Box::new(ScriptedEntropy::new(self.entropy.clone())?),
            monotonic: Box::new(self.ticks.clone()),
            wall: Box::new(self.clock.clone()),
        };
        let (port, inbox) = admin_transport_channel(identity);
        let (control, lifecycle) = admin_lifecycle_channel();
        let token = CancellationToken::root();
        let owner = AdminOwner::new(audit, services).run(inbox, lifecycle, token.child()?);
        let turns = Arc::new(AtomicU64::new(0));
        Ok(Running {
            identity,
            port,
            control,
            orders,
            reloads,
            observed,
            owner: tokio::spawn(counting(Arc::clone(&turns), owner)),
            turns,
            carrier: tokio::spawn(tap.clone().run(requests, core)),
            core: Core::start(&mut self.fixture, token.child()?)?,
            tap,
            token,
            connections: AtomicU64::new(1),
        })
    }

    /// Opens the database again after a stop. Everything that was not stored is gone.
    pub(super) fn reopen(&mut self) -> TestResult {
        self.fixture.restart_storage(varied_entropy(), true)
    }

    /// Starts again after a stop.
    pub(super) fn restart(&mut self) -> TestResult<Running> {
        self.reopen()?;
        self.start()
    }

    /// The stored log: how far which command had got.
    pub(super) fn log(&self) -> TestResult<Vec<(AdminAuditPhase, String)>> {
        let events = self.events()?.into_iter().map(|event| match event {
            AuditEvent::Admin(event) => {
                let tbs = event.tbs();
                Ok((tbs.phase, tbs.command.tbs.command.clone()))
            }
            AuditEvent::Maintenance(_) => Err("nobody has done maintenance".into()),
        });
        events.collect()
    }

    pub(super) fn events(&self) -> TestResult<Vec<AuditEvent>> {
        let AuditFixtureSource { keys, storage, .. } = self.fixture.audit_source()?;
        let mut events = Vec::new();
        scan_table(&storage, TableId::Audit, |key, sealed| {
            let row = keys.open(TableId::Audit, &key, &SealedRecord::decode(&sealed)?)?;
            let row = row.expose_for_storage_codec();
            let value = PersistentRecordValue::decode(TableId::Audit, row)?;
            let event = AuditEvent::decode_exact(value.body());
            events.push(event.map_err(|_| RuntimeError::InvalidValue)?);
            Ok(())
        })?;
        Ok(events)
    }
}

/// The usual configuration with some changes.
fn configuration(
    change: impl FnOnce(&mut Config, &mut RuntimeConfigParts) -> TestResult,
) -> TestResult<(Config, RuntimeConfigParts)> {
    let mut config = golden_config()?;
    let mut parts = golden_parts("TestNetwork", None)?;
    let operator = OPERATOR.may(&AdminPermission::ALL);
    parts.operators = OperatorRegistry::from_records(vec![operator])?;
    change(&mut config, &mut parts)?;
    Ok((config, parts))
}
